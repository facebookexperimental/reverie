/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Classic-BPF seccomp filter for LD_PRELOAD instrumentation.
//!
//! The filter traps every real syscall entry with `SECCOMP_RET_TRAP` and the
//! run's own data, `RUN_TRAP_TAG` (delivering a thread-directed `SIGSYS`)
//! **except**:
//!
//! * `rt_sigreturn`, which must run to unwind the signal frame; and
//! * the runtime's exact trusted syscall sites (see [`crate::trap`]). The
//!   lifecycle installs a private-memory gate and a guest-permissions gate.
//!   The sites let the handler and
//!   dispatcher execute real syscalls without re-trapping, avoiding infinite
//!   recursion.
//!
//! Coverage boundaries (proven by the `research-ldpreload-derisking` task) are
//! documented on [`SeccompFilter`]: vDSO fast paths and the ~40 loader/startup
//! syscalls before the constructor runs are *not* covered, and this filter is
//! for trusted, dynamically linked, non-`AT_SECURE`, no-exec guests only.

use std::io;
use std::ptr;

/// `AUDIT_ARCH_X86_64` from `<linux/audit.h>`. The builders below compare
/// against [`crate::arch::AUDIT_ARCH_NATIVE`]; this constant names the x86-64
/// value explicitly for the filter-evaluator tests, which pin exact verdicts
/// per architecture word. Compiled for tests on every architecture (the
/// aarch64 verdict tests name it as a foreign word), not only on x86-64.
#[cfg(any(test, target_arch = "x86_64"))]
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
#[cfg(target_arch = "x86_64")]
const _: () = assert!(AUDIT_ARCH_X86_64 == crate::arch::AUDIT_ARCH_NATIVE);

// Offsets into `struct seccomp_data`.
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
const SECCOMP_DATA_IP_LOW_OFFSET: u32 = 8;
const SECCOMP_DATA_IP_HIGH_OFFSET: u32 = 12;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// The data the runtime's own filters return with `SECCOMP_RET_TRAP`
/// (`SECCOMP_RET_DATA`, the low 16 bits). Linux hands it to the SIGSYS
/// handler as `si_errno` (kernel/signal.c `force_sig_seccomp`), so a handler
/// can tell a trap of the run's own filter from a trap of another filter: the
/// exec window's handler (`trap/fixed_gates.rs`) forwards only a trap that
/// carries it, and the installation reporter (`trap::inherited_filter`) names
/// which filter trapped.
///
/// Whose data arrives when several filters trap the same call: Linux walks a
/// task's filters newest first and replaces its result only with a strictly
/// higher-precedence action (Linux 7.1.3 kernel/seccomp.c:423-429, "the lowest
/// BPF return value always takes priority (ignoring the DATA)"), so on a TRAP
/// tie the newest filter's data is delivered. A filter newer than the run's
/// that traps a call therefore shows its own data, whatever it keys on, the
/// instruction pointer included.
///
/// Limits. The data's equality says which filter's TRAP won, not that the
/// other filters' decisions are kept: at a call the run's filter traps, its
/// TRAP outranks every ERRNO, USER_NOTIF, TRACE and LOG of every other filter,
/// newer or older, and an older filter's TRAP loses the tie to it. Only
/// KILL_THREAD and KILL_PROCESS rank above TRAP: either, from any filter,
/// newer or older, still wins at that call and ends the thread or the process
/// there. A call the runtime forwards meets the other filters again at the
/// gate, where a rule keyed on the instruction pointer sees the gate's
/// address. The data is 16 bits, so a filter that traps with this same value
/// cannot be told from the run's own. A filter older than the run's never
/// shows its data on a call the run's filter also traps (the run's newer data
/// wins the tie): an older filter whose rule is keyed on the instruction
/// pointer and allows the gate's address is escaped by the guest calls the
/// runtime makes at its gate (a known gap); a fresh launch's
/// installation reporter sees such a filter only if it traps a call
/// installation makes. The value is ASCII "Re".
pub(crate) const RUN_TRAP_TAG: u32 = 0x5265;
const _: () = assert!(RUN_TRAP_TAG != 0 && RUN_TRAP_TAG <= 0xffff);

/// The verdict of the runtime's own filters for a call they trap.
const RUN_FILTER_TRAP: u32 = SECCOMP_RET_TRAP | RUN_TRAP_TAG;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

/// Whether a seccomp `program` may read the calling instruction pointer: an
/// instruction that loads a 32-bit word of `struct seccomp_data` at its
/// `instruction_pointer` offsets (`BPF_LD | BPF_W | BPF_ABS` with `k` 8 or
/// 12). The test is syntactic, so it misses no program Linux accepts that
/// reads the pointer: a seccomp program reads `seccomp_data` only by that load
/// at an aligned offset below 64, and Linux refuses every other load from it
/// (Linux 7.1.3 kernel/seccomp.c `seccomp_check_filter`). It is not exact the
/// other way: such a load counts even where the program can never reach it,
/// so a program that never reads the pointer can be counted. A program without
/// such a load decides a call the same way at any address.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn program_reads_instruction_pointer(program: &[libc::sock_filter]) -> bool {
    program.iter().any(|instruction| {
        instruction.code == BPF_LD_W_ABS
            && (instruction.k == SECCOMP_DATA_IP_LOW_OFFSET
                || instruction.k == SECCOMP_DATA_IP_HIGH_OFFSET)
    })
}

/// The address range of the trusted syscall gate.
///
/// Both addresses must live in the same 4 GiB half so the classic-BPF filter
/// can match the 64-bit instruction pointer with a single high-word compare
/// plus a low-word compare.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedGate {
    /// Address of the trusted `syscall` instruction.
    pub syscall_ip: u64,
    /// Address immediately after it (its return site).
    pub return_ip: u64,
}

impl TrustedGate {
    /// Returns an error if the gate straddles a 4 GiB boundary, which the
    /// single-high-word filter design cannot express.
    fn validate(&self) -> io::Result<()> {
        if self.syscall_ip >> 32 != self.return_ip >> 32 {
            return Err(io::Error::other(
                "trusted syscall gate crosses a 4GiB boundary",
            ));
        }
        Ok(())
    }
}

/// A built seccomp program ready to install.
pub struct SeccompFilter {
    program: Vec<libc::sock_filter>,
}

impl SeccompFilter {
    /// Build the trap-everything-but-the-gate filter for `gate`.
    pub fn for_trusted_gate(gate: TrustedGate) -> io::Result<Self> {
        Self::for_trusted_gate_abi(crate::arch::FILTER_ABI_NATIVE, gate)
    }

    /// [`Self::for_trusted_gate`] for an explicit filter ABI, so tests can
    /// evaluate another architecture's verdicts on this host.
    fn for_trusted_gate_abi(abi: crate::arch::FilterAbi, gate: TrustedGate) -> io::Result<Self> {
        gate.validate()?;
        let high = (gate.syscall_ip >> 32) as u32;
        let program = vec![
            // Reject any non-native syscall ABI outright.
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET),
            jump(BPF_JMP_JEQ_K, abi.audit_arch, 1, 0),
            stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
            // Load the syscall number.
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET),
            // rt_sigreturn must always be allowed to unwind the signal frame.
            jump(BPF_JMP_JEQ_K, abi.rt_sigreturn, 6, 0),
            // Compare the calling instruction pointer against the trusted gate.
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_HIGH_OFFSET),
            jump(BPF_JMP_JEQ_K, high, 0, 3),
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_LOW_OFFSET),
            jump(BPF_JMP_JEQ_K, gate.syscall_ip as u32, 2, 0),
            jump(BPF_JMP_JEQ_K, gate.return_ip as u32, 1, 0),
            // Untrusted entry: trap to the SIGSYS handler.
            stmt(BPF_RET_K, RUN_FILTER_TRAP),
            // Trusted gate (or the allowed return site): let it run.
            stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        ];
        Ok(Self { program })
    }

    /// Build an exact-address filter for runtime-private and guest-forwarding
    /// gates. Each pair is checked independently, including its full high word;
    /// no address range or low-word alias is implicitly trusted.
    pub fn for_trusted_gates(first: TrustedGate, second: TrustedGate) -> io::Result<Self> {
        Self::for_trusted_gates_with_signal_return(first, second, None)
    }

    /// [`Self::for_trusted_gates`], optionally admitting `rt_sigreturn` only
    /// when Linux reports `signal_return` as its instruction pointer (the
    /// runtime's private restorer, `signal::signal_restorer_return_ip`),
    /// compared over the full 64 bits. That check comes first, so neither gate
    /// admits `rt_sigreturn`; any other `rt_sigreturn` traps. Without it,
    /// `rt_sigreturn` is admitted from anywhere, as before.
    pub fn for_trusted_gates_with_signal_return(
        first: TrustedGate,
        second: TrustedGate,
        signal_return: Option<u64>,
    ) -> io::Result<Self> {
        Self::for_trusted_gates_with_signal_return_abi(
            crate::arch::FILTER_ABI_NATIVE,
            first,
            second,
            signal_return,
        )
    }

    /// [`Self::for_trusted_gates_with_signal_return`] for an explicit filter
    /// ABI, so tests can evaluate another architecture's verdicts here.
    fn for_trusted_gates_with_signal_return_abi(
        abi: crate::arch::FilterAbi,
        first: TrustedGate,
        second: TrustedGate,
        signal_return: Option<u64>,
    ) -> io::Result<Self> {
        first.validate()?;
        second.validate()?;
        let mut program = vec![
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET),
            jump(BPF_JMP_JEQ_K, abi.audit_arch, 1, 0),
            stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET),
        ];
        if let Some(address) = signal_return {
            program.extend([
                // rt_sigreturn: the six instructions below, else the gates.
                jump(BPF_JMP_JEQ_K, abi.rt_sigreturn, 0, 6),
                stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_HIGH_OFFSET),
                jump(BPF_JMP_JEQ_K, (address >> 32) as u32, 0, 3),
                stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_LOW_OFFSET),
                jump(BPF_JMP_JEQ_K, address as u32, 0, 1),
                stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
                stmt(BPF_RET_K, RUN_FILTER_TRAP),
            ]);
        } else {
            program.push(jump(BPF_JMP_JEQ_K, abi.rt_sigreturn, 11, 0));
        }
        program.extend([
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_HIGH_OFFSET),
            jump(BPF_JMP_JEQ_K, (first.syscall_ip >> 32) as u32, 0, 3),
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_LOW_OFFSET),
            jump(BPF_JMP_JEQ_K, first.syscall_ip as u32, 7, 0),
            jump(BPF_JMP_JEQ_K, first.return_ip as u32, 6, 0),
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_HIGH_OFFSET),
            jump(BPF_JMP_JEQ_K, (second.syscall_ip >> 32) as u32, 0, 3),
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_IP_LOW_OFFSET),
            jump(BPF_JMP_JEQ_K, second.syscall_ip as u32, 2, 0),
            jump(BPF_JMP_JEQ_K, second.return_ip as u32, 1, 0),
            stmt(BPF_RET_K, RUN_FILTER_TRAP),
            stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        ]);
        Ok(Self { program })
    }

    /// Build the distinct native first-domain inherited filter.
    ///
    /// The 46-instruction prefix denies namespace changes, process creation,
    /// x32 entry and filter stacking even at trusted gates. The unchanged
    /// exact 23-instruction signal-return/two-gate suffix follows it. This is
    /// one installed filter with a new identity, never the ordinary 23 recipe.
    // The fixed gates and restorer this recipe names are x86-64 sites, and the
    // prefix denies fork/vfork numbers that only exist there; the aarch64
    // recipe arrives with its fixed gates.
    #[cfg(all(feature = "exec-native-injection", target_arch = "x86_64"))]
    pub fn for_native_exec_domain() -> io::Result<Self> {
        let mut prefix = vec![
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET),
            jump(BPF_JMP_JEQ_K, crate::arch::AUDIT_ARCH_NATIVE, 1, 0),
            stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
            stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET),
            jump(0x45, 0x4000_0000, 0, 1),
            stmt(BPF_RET_K, 0x0005_0000 | libc::EPERM as u32),
        ];
        for number in [
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_open_tree,
            libc::SYS_move_mount,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_fsmount,
            libc::SYS_fspick,
            libc::SYS_mount_setattr,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_seccomp,
        ] {
            prefix.extend([
                jump(BPF_JMP_JEQ_K, number as u32, 0, 1),
                stmt(BPF_RET_K, 0x0005_0000 | libc::EPERM as u32),
            ]);
        }
        prefix.extend([
            jump(BPF_JMP_JEQ_K, libc::SYS_prctl as u32, 0, 3),
            stmt(BPF_LD_W_ABS, 16), // Low word of actual prctl arg0.
            jump(BPF_JMP_JEQ_K, libc::PR_SET_SECCOMP as u32, 0, 1),
            stmt(BPF_RET_K, 0x0005_0000 | libc::EPERM as u32),
        ]);
        assert_eq!(prefix.len(), 46);
        let suffix = Self::for_trusted_gates_with_signal_return(
            TrustedGate {
                syscall_ip: crate::trap::FIXED_GATE_BASE + 0x80,
                return_ip: crate::trap::FIXED_GATE_BASE + 0x82,
            },
            TrustedGate {
                syscall_ip: crate::trap::FIXED_GATE_BASE + 0x200,
                return_ip: crate::trap::FIXED_GATE_BASE + 0x202,
            },
            Some(crate::trap::FIXED_SIGNAL_RESTORER_RETURN_IP),
        )?;
        assert_eq!(suffix.program.len(), 23);
        prefix.extend(suffix.program);
        assert_eq!(prefix.len(), 69);
        Ok(Self { program: prefix })
    }

    /// Canonical little-endian bytes of the distinct native filter recipe.
    /// Content comparison is not authority to install or attest a filter.
    #[cfg(all(feature = "exec-native-injection", target_arch = "x86_64"))]
    pub fn native_exec_recipe_bytes() -> io::Result<[u8; 69 * 8]> {
        let filter = Self::for_native_exec_domain()?;
        let mut bytes = [0; 69 * 8];
        for (chunk, instruction) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(&filter.program) {
            chunk[..2].copy_from_slice(&instruction.code.to_le_bytes());
            chunk[2] = instruction.jt;
            chunk[3] = instruction.jf;
            chunk[4..].copy_from_slice(&instruction.k.to_le_bytes());
        }
        Ok(bytes)
    }

    #[cfg(all(feature = "exec-native-injection", feature = "launcher"))]
    pub(crate) fn native_program(&mut self) -> libc::sock_fprog {
        // Only a prebuilt exact native recipe is passed by the child owner.
        libc::sock_fprog {
            len: self.program.len() as u16,
            filter: self.program.as_mut_ptr(),
        }
    }

    /// Canonical kernel instruction bytes; numeric serialization grants no
    /// filter installation or image qualification authority.
    #[cfg(all(feature = "exec-stop", feature = "loader-private-runtime"))]
    pub(crate) fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.program.len() * 8);
        for instruction in &self.program {
            bytes.extend_from_slice(&instruction.code.to_le_bytes());
            bytes.push(instruction.jt);
            bytes.push(instruction.jf);
            bytes.extend_from_slice(&instruction.k.to_le_bytes());
        }
        bytes
    }

    /// The number of BPF instructions in the program.
    pub fn len(&self) -> usize {
        self.program.len()
    }

    /// Whether the program is empty (never true for a validly built filter).
    pub fn is_empty(&self) -> bool {
        self.program.is_empty()
    }

    /// Install the filter on every thread of the calling process.
    ///
    /// Sets `PR_SET_NO_NEW_PRIVS` (required to load a filter without privilege)
    /// then `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, ...)`.
    /// The filter is inherited atomically across `fork`/`clone` and persists
    /// across `execve`, so there is no post-fork installation race.
    ///
    /// # Safety
    ///
    /// Installs process-wide, irreversible kernel state. Call exactly once,
    /// before untrusted application threads start, after the SIGSYS handler is
    /// in place.
    pub unsafe fn install(&mut self) -> io::Result<()> {
        // Raw syscalls, not libc's interposable prctl and syscall wrappers.
        crate::guest::support::raw_zero_result(unsafe {
            crate::trap::raw_syscall6(
                libc::SYS_prctl,
                [libc::PR_SET_NO_NEW_PRIVS as u64, 1, 0, 0, 0, 0],
            )
        })?;
        let program = libc::sock_fprog {
            len: u16::try_from(self.program.len())
                .map_err(|_| io::Error::other("seccomp filter too long"))?,
            filter: self.program.as_mut_ptr(),
        };
        tsync_filter_outcome(unsafe {
            crate::trap::raw_syscall6(
                libc::SYS_seccomp,
                [
                    u64::from(libc::SECCOMP_SET_MODE_FILTER),
                    libc::SECCOMP_FILTER_FLAG_TSYNC,
                    ptr::addr_of!(program) as u64,
                    0,
                    0,
                    0,
                ],
            )
        })?;
        // Recorded without a syscall, so that nothing changes for a process
        // that never registers a creation hook.
        RUNTIME_FILTER_INSTALLED.store(true, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Install this filter as one the process inherited across an exec
    /// (attach-around-exec tests): the same program and flags as
    /// [`Self::install`], but without the record of the runtime's own
    /// filter, which a successor image's runtime starts without.
    ///
    /// Compiled only where its callers are, the successor-install and
    /// failed-exec tests in `guest::exec_route`, so a test build without
    /// them (for example with `exec-native-injection` alone) has no dead
    /// code.
    ///
    /// # Safety
    /// As [`Self::install`].
    #[cfg(all(
        test,
        feature = "coordinator-rpc",
        feature = "rcb-clock",
        feature = "fixed-syscall-gates",
        target_arch = "x86_64"
    ))]
    pub(crate) unsafe fn install_as_inherited_for_test(&mut self) -> io::Result<()> {
        let recorded = runtime_filter_installed();
        // SAFETY: the caller's.
        let installed = unsafe { self.install() };
        RUNTIME_FILTER_INSTALLED.store(recorded, core::sync::atomic::Ordering::Relaxed);
        installed
    }
}

/// What `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, ...)`
/// returned, as the installation's outcome. Only 0 means the filter is
/// installed on every thread. A negative value is the error it names. A
/// positive value is the id of a thread the kernel could not synchronize
/// (one with a filter of its own that does not descend from the caller's):
/// the filter was installed on no thread, so that is refused too, naming the
/// thread, rather than taken as success.
fn tsync_filter_outcome(result: i64) -> io::Result<()> {
    if result > 0 {
        return Err(io::Error::other(format!(
            "seccomp filter not installed: SECCOMP_FILTER_FLAG_TSYNC could not \
             synchronize thread {result}, whose own filter does not descend from \
             this thread's"
        )));
    }
    crate::guest::support::raw_zero_result(result)
}

static RUNTIME_FILTER_INSTALLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Whether [`SeccompFilter::install`] has succeeded in this process (or the
/// parent it was forked from), so that every later guest syscall is
/// intercepted.
pub fn runtime_filter_installed() -> bool {
    RUNTIME_FILTER_INSTALLED.load(core::sync::atomic::Ordering::Relaxed)
}

/// The seccomp filters this image had at adoption, when one of them is the
/// runtime's own ([`inherit_runtime_filter`]); 0 in every other image.
static FILTERS_WITH_INHERITED_RUNTIME_FILTER: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Record that this process image runs under the runtime filter its
/// predecessor installed (attach-around-exec), one of `filters` in all, so
/// installation keeps that filter instead of stacking another (`lifecycle`).
/// Only the successor installer (`trap::adopt_successor_gates`) records it.
#[cfg(all(
    feature = "fixed-syscall-gates",
    target_arch = "x86_64",
    feature = "coordinator-rpc",
    feature = "rcb-clock"
))]
pub(crate) fn inherit_runtime_filter(filters: core::num::NonZeroU64) {
    FILTERS_WITH_INHERITED_RUNTIME_FILTER
        .store(filters.get(), core::sync::atomic::Ordering::Relaxed);
}

/// How many filters this process image had when it recorded the runtime's own
/// among them ([`inherit_runtime_filter`]), or `None` in an image that
/// installs its own.
pub(crate) fn runtime_filter_inherited() -> Option<core::num::NonZeroU64> {
    core::num::NonZeroU64::new(
        FILTERS_WITH_INHERITED_RUNTIME_FILTER.load(core::sync::atomic::Ordering::Relaxed),
    )
}

/// Whether, before this image's runtime installs or keeps its filter, no
/// filter but the runtime's own judges the process's calls. A successor image
/// already has the runtime's own, and any other image has none of it yet. An
/// unreadable count answers no.
#[cfg(feature = "rcb-clock")]
pub(crate) fn no_foreign_filter_before_install() -> bool {
    let own = u64::from(runtime_filter_inherited().is_some());
    crate::r#unsafe::seccomp_filter_count() == Some(own)
}

/// Record the inherited runtime filter as installed: from here on every
/// guest syscall is intercepted, as after [`SeccompFilter::install`].
pub(crate) fn keep_inherited_runtime_filter() {
    RUNTIME_FILTER_INSTALLED.store(true, core::sync::atomic::Ordering::Relaxed);
}

const fn stmt(code: u16, value: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k: value,
    }
}

const fn jump(code: u16, value: u32, jump_true: u8, jump_false: u8) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: jump_true,
        jf: jump_false,
        k: value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a 0 return installs the filter: a negative one is its error, and
    /// a positive one (the thread TSYNC could not synchronize) is refused by
    /// that thread's id.
    #[test]
    fn only_a_zero_tsync_return_counts_as_installed() {
        assert!(tsync_filter_outcome(0).is_ok());
        let error = tsync_filter_outcome(-i64::from(libc::EINVAL)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
        let error = tsync_filter_outcome(4242).unwrap_err();
        assert_eq!(error.raw_os_error(), None);
        assert!(
            error
                .to_string()
                .contains("could not synchronize thread 4242"),
            "{error}"
        );
    }

    #[cfg(all(feature = "exec-stop", feature = "loader-private-runtime"))]
    #[test]
    fn mapped_serialized_filter_preserves_exact_target_sites_and_rejects_guest_patch() {
        let gate = reverie_loader::artifact::RUNTIME_WINDOW.start + 4096;
        let original = SeccompFilter::for_trusted_gates_with_signal_return(
            TrustedGate {
                syscall_ip: gate + 0x80,
                return_ip: gate + 0x82,
            },
            TrustedGate {
                syscall_ip: gate + 0x200,
                return_ip: gate + 0x202,
            },
            Some(gate + 0x30b),
        )
        .unwrap();
        let bytes = original.canonical_bytes();
        assert_eq!(bytes.len(), 23 * 8);
        let decoded = SeccompFilter {
            program: bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|chunk| libc::sock_filter {
                    code: u16::from_le_bytes(chunk[..2].try_into().unwrap()),
                    jt: chunk[2],
                    jf: chunk[3],
                    k: u32::from_le_bytes(chunk[4..].try_into().unwrap()),
                })
                .collect(),
        };
        for address in [gate + 0x80, gate + 0x82, gate + 0x200, gate + 0x202] {
            assert_eq!(
                evaluate(&decoded, AUDIT_ARCH_X86_64, libc::SYS_gettid, address),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                evaluate(&decoded, AUDIT_ARCH_X86_64, libc::SYS_rt_sigreturn, address),
                RUN_FILTER_TRAP
            );
        }
        for address in [
            0x401003,
            0x5000_0000_0082,
            gate + 0x83,
            gate ^ (1_u64 << 32),
        ] {
            assert_eq!(
                evaluate(&decoded, AUDIT_ARCH_X86_64, libc::SYS_gettid, address),
                RUN_FILTER_TRAP
            );
        }
        assert_eq!(
            evaluate(
                &decoded,
                AUDIT_ARCH_X86_64,
                libc::SYS_rt_sigreturn,
                gate + 0x30b
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(
                &decoded,
                AUDIT_ARCH_X86_64,
                libc::SYS_rt_sigreturn,
                gate + 0x30a
            ),
            RUN_FILTER_TRAP
        );
        assert_eq!(
            evaluate(&decoded, 0x4000_0003, libc::SYS_gettid, gate + 0x82),
            SECCOMP_RET_KILL_PROCESS
        );
    }

    fn evaluate(filter: &SeccompFilter, arch: u32, number: i64, ip: u64) -> u32 {
        evaluate_with_args(filter, arch, number, ip, [0; 6])
    }

    /// Classic-BPF interpreter for exactly the subset the builders emit:
    /// `LD_W_ABS` over every `seccomp_data` word (nr, arch, both IP words,
    /// and both words of each argument), `JEQ_K`, `JSET_K` (code 0x45, the
    /// native recipe's x32-bit test), and `RET_K`. Anything else panics
    /// rather than risk a silent mis-verdict.
    fn evaluate_with_args(
        filter: &SeccompFilter,
        arch: u32,
        number: i64,
        ip: u64,
        args: [u64; 6],
    ) -> u32 {
        const BPF_JMP_JSET_K: u16 = 0x45;
        const SECCOMP_DATA_ARGS_OFFSET: u32 = 16;
        fn load_word(offset: u32, arch: u32, number: i64, ip: u64, args: &[u64; 6]) -> u32 {
            match offset {
                SECCOMP_DATA_ARCH_OFFSET => arch,
                SECCOMP_DATA_NR_OFFSET => number as u32,
                SECCOMP_DATA_IP_LOW_OFFSET => ip as u32,
                SECCOMP_DATA_IP_HIGH_OFFSET => (ip >> 32) as u32,
                SECCOMP_DATA_ARGS_OFFSET..=60 if offset.is_multiple_of(4) => {
                    let index = ((offset - SECCOMP_DATA_ARGS_OFFSET) / 8) as usize;
                    if offset.is_multiple_of(8) {
                        args[index] as u32
                    } else {
                        (args[index] >> 32) as u32
                    }
                }
                offset => panic!("unexpected seccomp data offset {offset}"),
            }
        }
        let mut accumulator = 0;
        let mut pc = 0;
        loop {
            let instruction = &filter.program[pc];
            match instruction.code {
                BPF_LD_W_ABS => {
                    accumulator = load_word(instruction.k, arch, number, ip, &args);
                }
                BPF_JMP_JEQ_K => {
                    pc += usize::from(if accumulator == instruction.k {
                        instruction.jt
                    } else {
                        instruction.jf
                    });
                }
                BPF_JMP_JSET_K => {
                    pc += usize::from(if accumulator & instruction.k != 0 {
                        instruction.jt
                    } else {
                        instruction.jf
                    });
                }
                BPF_RET_K => return instruction.k,
                code => panic!("unexpected BPF instruction {code}"),
            }
            pc += 1;
        }
    }

    /// The aarch64 verdicts of the same builders, evaluated on this host
    /// against the arch word and syscall numbers the trap probe measured on
    /// aarch64 hardware: the gate admits only its exact svc/return sites
    /// (return = svc + 4 there), every other aarch64 entry traps, and any
    /// other architecture word — x86-64 or compat32 — is killed outright.
    #[test]
    fn aarch64_filter_verdicts_match_the_measured_abi() {
        const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
        const AUDIT_ARCH_ARM: u32 = 0x4000_0028; // compat32: EM_ARM | __AUDIT_ARCH_LE
        const AARCH64_RT_SIGRETURN: i64 = 139;
        const AARCH64_GETPID: i64 = 172;
        let abi = crate::arch::FILTER_ABI_AARCH64;
        assert_eq!(abi.audit_arch, AUDIT_ARCH_AARCH64);
        assert_eq!(abi.rt_sigreturn, AARCH64_RT_SIGRETURN as u32);

        let gate = TrustedGate {
            syscall_ip: 0x0000_aaaa_0000_1000,
            return_ip: 0x0000_aaaa_0000_1004,
        };
        let single = SeccompFilter::for_trusted_gate_abi(abi, gate).unwrap();
        for ip in [gate.syscall_ip, gate.return_ip] {
            assert_eq!(
                evaluate(&single, AUDIT_ARCH_AARCH64, AARCH64_GETPID, ip),
                SECCOMP_RET_ALLOW
            );
        }
        assert_eq!(
            evaluate(
                &single,
                AUDIT_ARCH_AARCH64,
                AARCH64_GETPID,
                0x7fff_dead_beef
            ),
            RUN_FILTER_TRAP
        );
        assert_eq!(
            evaluate(
                &single,
                AUDIT_ARCH_AARCH64,
                AARCH64_RT_SIGRETURN,
                0x7fff_dead_beef
            ),
            SECCOMP_RET_ALLOW
        );
        for arch in [AUDIT_ARCH_X86_64, AUDIT_ARCH_ARM] {
            assert_eq!(
                evaluate(&single, arch, AARCH64_GETPID, gate.return_ip),
                SECCOMP_RET_KILL_PROCESS
            );
        }

        let second = TrustedGate {
            syscall_ip: 0x0000_bbbb_0000_2000,
            return_ip: 0x0000_bbbb_0000_2004,
        };
        let restorer_svc = 0x0000_cccc_0000_3000u64;
        let two = SeccompFilter::for_trusted_gates_with_signal_return_abi(
            abi,
            gate,
            second,
            Some(restorer_svc + 4),
        )
        .unwrap();
        // rt_sigreturn is admitted only at the reported return IP (svc + 4).
        assert_eq!(
            evaluate(
                &two,
                AUDIT_ARCH_AARCH64,
                AARCH64_RT_SIGRETURN,
                restorer_svc + 4
            ),
            SECCOMP_RET_ALLOW
        );
        for ip in [restorer_svc, gate.return_ip, second.return_ip] {
            assert_eq!(
                evaluate(&two, AUDIT_ARCH_AARCH64, AARCH64_RT_SIGRETURN, ip),
                RUN_FILTER_TRAP,
                "{ip:#x}"
            );
        }
        assert_eq!(
            evaluate(&two, AUDIT_ARCH_AARCH64, AARCH64_GETPID, second.return_ip),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(&two, AUDIT_ARCH_X86_64, AARCH64_GETPID, second.return_ip),
            SECCOMP_RET_KILL_PROCESS
        );
    }

    /// With the runtime's restorer named, `rt_sigreturn` is admitted only at
    /// its exact full address: not at either gate, not at an address sharing
    /// its low or high word, not anywhere else. Every other syscall is filtered
    /// exactly as without it.
    #[test]
    fn signal_return_is_admitted_only_at_the_restorer() {
        let first = TrustedGate {
            syscall_ip: 0x1234_0000_1000,
            return_ip: 0x1234_0000_1002,
        };
        let second = TrustedGate {
            syscall_ip: 0x5678_0000_2000,
            return_ip: 0x5678_0000_2002,
        };
        let restorer = 0x9abc_0000_3007;
        let native_arch = crate::arch::FILTER_ABI_NATIVE.audit_arch;
        let filter =
            SeccompFilter::for_trusted_gates_with_signal_return(first, second, Some(restorer))
                .unwrap();
        assert_eq!(filter.len(), 23);
        let sigreturn = libc::SYS_rt_sigreturn;
        assert_eq!(
            evaluate(&filter, native_arch, sigreturn, restorer),
            SECCOMP_RET_ALLOW
        );
        for elsewhere in [
            first.syscall_ip,
            first.return_ip,
            second.syscall_ip,
            second.return_ip,
            restorer + 1,
            (restorer & 0xffff_ffff) | (0x1234 << 32),
            (restorer & !0xffff_ffff) | 0x3008,
            0x7fff_dead_beef,
        ] {
            assert_eq!(
                evaluate(&filter, native_arch, sigreturn, elsewhere),
                RUN_FILTER_TRAP,
                "{elsewhere:#x}"
            );
        }
        let plain = SeccompFilter::for_trusted_gates(first, second).unwrap();
        for number in [libc::SYS_write, libc::SYS_openat, libc::SYS_rt_sigaction] {
            for address in [
                first.syscall_ip,
                second.return_ip,
                restorer,
                0x7fff_dead_beef,
            ] {
                assert_eq!(
                    evaluate(&filter, native_arch, number, address),
                    evaluate(&plain, native_arch, number, address),
                    "{number} at {address:#x}"
                );
            }
        }
        assert_eq!(
            evaluate(&filter, 0x4000_0003, libc::SYS_write, first.syscall_ip),
            SECCOMP_RET_KILL_PROCESS
        );
        // Without a restorer, rt_sigreturn is admitted anywhere, as before.
        assert_eq!(
            evaluate(&plain, native_arch, sigreturn, 0x7fff_dead_beef),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn two_gates_allow_only_exact_full_addresses() {
        let first = TrustedGate {
            syscall_ip: 0x1234_0000_1000,
            return_ip: 0x1234_0000_1002,
        };
        let second = TrustedGate {
            syscall_ip: 0x5678_0000_2000,
            return_ip: 0x5678_0000_2002,
        };
        let native_arch = crate::arch::FILTER_ABI_NATIVE.audit_arch;
        let filter = SeccompFilter::for_trusted_gates(first, second).unwrap();
        assert_eq!(filter.len(), 17);
        for gate in [first, second] {
            for address in [gate.syscall_ip, gate.return_ip] {
                assert_eq!(
                    evaluate(&filter, native_arch, libc::SYS_write, address),
                    SECCOMP_RET_ALLOW
                );
                for forbidden in [
                    address - 1,
                    address + 1,
                    address ^ (1 << 32),
                    address as u32 as u64,
                ] {
                    assert_eq!(
                        evaluate(&filter, native_arch, libc::SYS_write, forbidden),
                        RUN_FILTER_TRAP,
                        "{forbidden:#x}"
                    );
                }
                assert_eq!(
                    evaluate(&filter, 0x4000_0003, libc::SYS_write, address),
                    SECCOMP_RET_KILL_PROCESS
                );
            }
        }
        assert_eq!(
            evaluate(&filter, native_arch, libc::SYS_rt_sigreturn, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(&filter, 0x4000_0003, libc::SYS_rt_sigreturn, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            evaluate(&filter, native_arch, libc::SYS_write, 0x1234_0000_2000),
            RUN_FILTER_TRAP
        );
        assert_eq!(
            evaluate(&filter, native_arch, libc::SYS_write, 0x5678_0000_1000),
            RUN_FILTER_TRAP
        );
        let invalid = TrustedGate {
            syscall_ip: u32::MAX as u64,
            return_ip: 1 << 32,
        };
        assert!(SeccompFilter::for_trusted_gates(invalid, second).is_err());
        assert!(SeccompFilter::for_trusted_gates(first, invalid).is_err());
    }

    #[test]
    fn rejects_gate_across_4gib_boundary() {
        let gate = TrustedGate {
            syscall_ip: 0x0000_0000_ffff_fff8,
            return_ip: 0x0000_0001_0000_0000,
        };
        assert!(SeccompFilter::for_trusted_gate(gate).is_err());
    }

    #[test]
    fn builds_fixed_length_program_for_valid_gate() {
        let gate = TrustedGate {
            syscall_ip: 0x5555_0000_1000,
            return_ip: 0x5555_0000_1002,
        };
        let filter = SeccompFilter::for_trusted_gate(gate).unwrap();
        assert_eq!(filter.len(), 12);
        assert!(!filter.is_empty());
    }

    #[test]
    fn program_traps_untrusted_and_allows_gate() {
        let gate = TrustedGate {
            syscall_ip: 0x1234_5678,
            return_ip: 0x1234_567a,
        };
        let filter = SeccompFilter::for_trusted_gate(gate).unwrap();
        // The two terminal returns must be TRAP (untrusted) then ALLOW (gate).
        let ret_ks: Vec<u32> = filter
            .program
            .iter()
            .filter(|i| i.code == BPF_RET_K)
            .map(|i| i.k)
            .collect();
        assert!(ret_ks.contains(&RUN_FILTER_TRAP));
        assert!(ret_ks.contains(&SECCOMP_RET_ALLOW));
        assert!(ret_ks.contains(&SECCOMP_RET_KILL_PROCESS));
    }

    /// Every TRAP the run's own filters return carries the run's data
    /// ([`RUN_TRAP_TAG`]), in each builder, so that a handler can tell their
    /// traps from another filter's.
    #[test]
    fn the_runs_filters_trap_only_with_the_runs_data() {
        let first = TrustedGate {
            syscall_ip: 0x1234_0000_1000,
            return_ip: 0x1234_0000_1002,
        };
        let second = TrustedGate {
            syscall_ip: 0x5678_0000_2000,
            return_ip: 0x5678_0000_2002,
        };
        let restorer = Some(0x9abc_0000_3007);
        let check = |filter: SeccompFilter| {
            let traps: Vec<u32> = filter
                .program
                .iter()
                .filter(|i| i.code == BPF_RET_K && (i.k & 0xffff_0000) == SECCOMP_RET_TRAP)
                .map(|i| i.k)
                .collect();
            assert!(!traps.is_empty());
            assert!(traps.iter().all(|&k| k == RUN_FILTER_TRAP), "{traps:#x?}");
        };
        check(SeccompFilter::for_trusted_gate(first).unwrap());
        check(SeccompFilter::for_trusted_gates(first, second).unwrap());
        check(
            SeccompFilter::for_trusted_gates_with_signal_return(first, second, restorer).unwrap(),
        );
        #[cfg(all(feature = "exec-native-injection", target_arch = "x86_64"))]
        check(SeccompFilter::for_native_exec_domain().unwrap());
    }

    /// The native-exec prefix verdicts that only the extended evaluator can
    /// reach: the x32 syscall-bit deny (a `JSET` on the number), the denied
    /// numbers, and the `prctl(PR_SET_SECCOMP)` deny keyed on argument 0 —
    /// each refused even at a trusted gate — while ordinary calls at the
    /// fixed gates and the restorer return site still pass the suffix.
    /// Any aarch64 native recipe must pin its prefix the same way before it
    /// exists; until then this guards the x86-64 recipe's JSET/arg words.
    #[cfg(all(feature = "exec-native-injection", target_arch = "x86_64"))]
    #[test]
    fn native_exec_prefix_denies_x32_stacking_and_creation_even_at_gates() {
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
        let eperm = SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let filter = SeccompFilter::for_native_exec_domain().unwrap();
        assert_eq!(filter.len(), 69);
        let gate = crate::trap::FIXED_GATE_BASE + 0x82;
        let guest_gate = crate::trap::FIXED_GATE_BASE + 0x202;
        let restorer = crate::trap::FIXED_SIGNAL_RESTORER_RETURN_IP;
        // Wrong arch is killed before any prefix or gate logic.
        assert_eq!(
            evaluate_with_args(&filter, 0x4000_0003, libc::SYS_gettid, gate, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );
        // The x32 bit on an otherwise ordinary number is denied by JSET,
        // even from a gate; without the bit the same call passes.
        let x32_write = libc::SYS_write | 0x4000_0000;
        assert_eq!(
            evaluate_with_args(&filter, AUDIT_ARCH_X86_64, x32_write, gate, [0; 6]),
            eperm
        );
        assert_eq!(
            evaluate_with_args(&filter, AUDIT_ARCH_X86_64, libc::SYS_write, gate, [0; 6]),
            SECCOMP_RET_ALLOW
        );
        // Denied numbers are refused even at the gates.
        for number in [
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_unshare,
            libc::SYS_mount,
            libc::SYS_seccomp,
        ] {
            for ip in [gate, guest_gate] {
                assert_eq!(
                    evaluate_with_args(&filter, AUDIT_ARCH_X86_64, number, ip, [0; 6]),
                    eperm,
                    "{number} at {ip:#x}"
                );
            }
        }
        // prctl is denied only when arg0 is PR_SET_SECCOMP (low word at
        // seccomp_data offset 16), including with garbage in the high word
        // the filter never loads; other prctl ops reach the suffix.
        let set_seccomp = [
            libc::PR_SET_SECCOMP as u64 | (0xdead_beef << 32),
            0,
            0,
            0,
            0,
            0,
        ];
        assert_eq!(
            evaluate_with_args(
                &filter,
                AUDIT_ARCH_X86_64,
                libc::SYS_prctl,
                gate,
                set_seccomp
            ),
            eperm
        );
        let get_seccomp = [21, 0, 0, 0, 0, 0]; // PR_GET_SECCOMP
        assert_eq!(
            evaluate_with_args(
                &filter,
                AUDIT_ARCH_X86_64,
                libc::SYS_prctl,
                gate,
                get_seccomp
            ),
            SECCOMP_RET_ALLOW
        );
        // The gate suffix is unchanged behind the prefix.
        assert_eq!(
            evaluate_with_args(
                &filter,
                AUDIT_ARCH_X86_64,
                libc::SYS_gettid,
                guest_gate,
                [0; 6]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_with_args(
                &filter,
                AUDIT_ARCH_X86_64,
                libc::SYS_gettid,
                0x7fff_dead_beef,
                [0; 6]
            ),
            RUN_FILTER_TRAP
        );
        assert_eq!(
            evaluate_with_args(
                &filter,
                AUDIT_ARCH_X86_64,
                libc::SYS_rt_sigreturn,
                restorer,
                [0; 6]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_with_args(
                &filter,
                AUDIT_ARCH_X86_64,
                libc::SYS_rt_sigreturn,
                gate,
                [0; 6]
            ),
            RUN_FILTER_TRAP
        );
    }
}
