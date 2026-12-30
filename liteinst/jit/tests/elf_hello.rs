/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! End-to-end ELF64 hello-world translation witness tests (Stage 1 static/no-libc
//! ELF64 binaries + Stage 2 ordinary dynamically-linked glibc ELF64 binaries).
//!
//! Execution model (stated accurately, with no hidden fallback):
//! - Every non-syscall guest instruction executes as JIT-translated code inside
//!   the placed RX arena(s), or by explicit dispatcher emulation (`ret`, indirect
//!   control transfer resolution/push, and Stage 2 `cpuid`/`xgetbv(0)`/
//!   `rdtsc`/`rdtscp`/`SYS_rseq`).
//! - Each non-emulated allowlisted Linux `syscall` instruction retires natively at its
//!   original `exit_src` PC bounded strictly to one 2-byte `syscall` under
//!   `PTRACE_SYSCALL` (both `SyscallEntry` and `SyscallExit` verified at
//!   `exit_src + 2` with `orig_rax == nr`), after an explicit `exit_kind::SYSCALL`
//!   exit.
//! - During guest execution (after spawn-time arena-placement injection resets
//!   the `Checked<T>` resume counters), zero `PTRACE_SINGLESTEP` calls are
//!   issued (`single_steps == 0`, counted in every build at
//!   `Checked::single_step`). Stage 1 (`remote.rs`) additionally reports
//!   `original_step_attempts == Some(0)` on its single `planted::plant` path;
//!   Stage 2 (`program.rs`) reports `original_step_attempts == None` because
//!   `program.rs` contains no `planted::plant` path (`source_guard` `plant-pin`).
//!   Every `PTRACE_CONT` / `PTRACE_SYSCALL` request through `Checked<T>` during
//!   the run is accounted for (`cont_requests == cache_entries == exits`,
//!   `cont_syscall_requests == 2 * stepped_syscalls`).
//!
//! Witness layers (fail closed; no layer is skipped):
//! - L1 (Seam resume & code-path bounds): every-build `Checked<T>` counters,
//!   exact `cont_requests`/`cont_syscall_requests` accounting, `source_guard` pins.
//! - L2 (Differential): exact stdout/stderr/exit vs independent raw-opcode O1
//!   single-stepper (Stage 1) and native run (Stage 2).
//! - L3 (Fail-closed hardware PMU): exact x86 retired-conditional-branch PMU
//!   equation `pmu_delta == branches + poll_entries` using the validated
//!   family/model selector table matching `reverie/src/pmu.rs` (AMD Zen 1–6
//!   `0x5100d1`, Intel pre-Ice Lake `0x5101c4`, Intel Ice Lake/Tiger Lake/
//!   Sapphire Rapids/Emerald Rapids `0x5111c4`); missing perf or unvalidated
//!   CPUs fail closed as `NO_PMU`.
//! - L4 (Non-vacuous coverage & runtime indirect discovery): initial vs final
//!   block counts, non-empty `discovered_indirect_targets`, exit-kind closure.
//! - L5 (Controls): C1a raw native bypass, C1b adversarial forged-counts bypass
//!   caught ONLY by hardware PMU mismatch, C1c `NO_PMU` fail-closed control,
//!   C2 `DenyWriteForControl` proving syscall exit interception, C3 named refusals.

#[path = "common/deadline.rs"]
mod deadline;

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::MutexGuard;

use liteinst_jit::Refuse;
use liteinst_jit::exec::RunError;
use liteinst_jit::program::DynamicSyscallPolicy;
use liteinst_jit::remote::ProgramOutcome;
use liteinst_jit::remote::ProgramSyscallPolicy;

static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Declared Buck guest ELF resolution (Cargo fallback compiles tests/guests/*)
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("minijit-elf-{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_tool(mut cmd: Command, what: &str) {
    let status =
        deadline::command_status(&mut cmd).unwrap_or_else(|e| panic!("failed to run {what}: {e}"));
    assert!(status.success(), "{what} failed ({status})");
}

fn guest_source(filename: &str) -> PathBuf {
    let manifest = std::env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    manifest.join("tests").join("guests").join(filename)
}

/// Resolve a Buck-declared prebuilt ELF target via `env_key` (zero runtime
/// toolchain shelling under `buck2 test`), falling back to `cc` compilation of
/// `tests/guests/<src_name>` only when run outside Buck (e.g., plain Cargo).
/// When Buck test environment markers are present (`MINIJIT_BUCK_GUESTS`,
/// `BUCK_SCRATCH_PATH`, or `TEST_PILOT`), a missing `env_key` panics by name
/// instead of silently falling back to `cc` on `PATH`.
fn resolve_guest_elf(
    env_key: &str,
    dir: &Path,
    bin_name: &str,
    src_name: &str,
    cc_flags: &[&str],
) -> PathBuf {
    if let Ok(path) = std::env::var(env_key) {
        let p = PathBuf::from(&path);
        assert!(
            p.is_file(),
            "{env_key} points to missing guest binary: {path}"
        );
        return p;
    }
    let in_buck = std::env::var_os("MINIJIT_BUCK_GUESTS").is_some()
        || std::env::var_os("BUCK_SCRATCH_PATH").is_some()
        || std::env::var_os("TEST_PILOT").is_some();
    assert!(
        !in_buck,
        "Buck test environment is active but declared guest env var {env_key} is missing \
         (refusing to fall back silently to host cc)"
    );
    let src = guest_source(src_name);
    let out = dir.join(bin_name);
    let cc_bin = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let mut cmd = Command::new(cc_bin);
    cmd.args(cc_flags).arg(&src).arg("-o").arg(&out);
    run_tool(cmd, &format!("cc {bin_name}"));
    out
}

fn guest_hello_asm_static(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HELLO_ASM_STATIC",
        dir,
        "hello_asm_static",
        "hello_asm_static.S",
        &["-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none"],
    )
}

fn guest_hello_c_nopie(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HELLO_C_NOPIE",
        dir,
        "hello_c_nopie",
        "hello_c_nostdlib.c",
        &[
            "-O1",
            "-mno-sse",
            "-mno-sse2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-asynchronous-unwind-tables",
            "-fno-stack-protector",
            "-nostdlib",
            "-static",
            "-fno-pie",
            "-no-pie",
            "-Wl,--entry=_start,--build-id=none",
        ],
    )
}

fn guest_hello_c_pie(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HELLO_C_PIE",
        dir,
        "hello_c_pie",
        "hello_c_nostdlib.c",
        &[
            "-O1",
            "-mno-sse",
            "-mno-sse2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-asynchronous-unwind-tables",
            "-fno-stack-protector",
            "-nostdlib",
            "-fPIE",
            "-pie",
            "-Wl,--no-dynamic-linker,--entry=_start,--build-id=none",
        ],
    )
}

fn guest_refusal_syscall(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_REFUSAL_SYSCALL",
        dir,
        "refusal_syscall",
        "hello_refusal_syscall.S",
        &["-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none"],
    )
}

fn guest_refusal_insn(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_REFUSAL_INSN",
        dir,
        "refusal_insn",
        "hello_refusal_insn.S",
        &["-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none"],
    )
}

fn guest_loop_class(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_LOOP_CLASS",
        dir,
        "loop_class",
        "loop_class.S",
        &["-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none"],
    )
}

fn guest_hello_ordinary(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HELLO_ORDINARY",
        dir,
        "hello_ordinary",
        "hello_ordinary.c",
        &["-O2"],
    )
}

fn guest_hello_printf(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HELLO_PRINTF",
        dir,
        "hello_printf",
        "hello_printf.c",
        &["-O2"],
    )
}

fn guest_hello_fork(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HELLO_FORK",
        dir,
        "hello_fork",
        "hello_fork.c",
        &["-O2"],
    )
}

fn guest_hello_rseq(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HELLO_RSEQ",
        dir,
        "hello_rseq",
        "hello_rseq.c",
        &["-O2"],
    )
}

fn guest_exec_merge(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_EXEC_MERGE",
        dir,
        "hello_exec_merge",
        "hello_exec_merge.c",
        &["-O2"],
    )
}

fn guest_mremap_fixed(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_MREMAP_FIXED",
        dir,
        "hello_mremap_fixed",
        "hello_mremap_fixed.c",
        &["-O2"],
    )
}

fn guest_unlisted_syscall(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_UNLISTED_SYSCALL",
        dir,
        "hello_unlisted_syscall",
        "hello_unlisted_syscall.c",
        &["-O2"],
    )
}

fn guest_query_syscalls(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_QUERY_SYSCALLS",
        dir,
        "hello_query_syscalls",
        "hello_query_syscalls.c",
        &["-O2"],
    )
}

fn guest_prctl(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_PRCTL",
        dir,
        "hello_prctl",
        "hello_prctl.c",
        &["-O2"],
    )
}

fn guest_socket(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_SOCKET",
        dir,
        "hello_socket",
        "hello_socket.c",
        &["-O2"],
    )
}

fn guest_handler(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_HANDLER",
        dir,
        "hello_handler",
        "hello_handler.c",
        &["-O2"],
    )
}

fn guest_cache_cycle(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_CACHE_CYCLE",
        dir,
        "hello_cache_cycle",
        "hello_cache_cycle.c",
        &["-O2"],
    )
}

fn guest_maskmov(dir: &Path) -> PathBuf {
    resolve_guest_elf(
        "MINIJIT_ELF_MASKMOV",
        dir,
        "hello_maskmov",
        "hello_maskmov.c",
        &["-O2"],
    )
}

// ---------------------------------------------------------------------------
// Layer 3: Fail-closed hardware PMU retired conditional branch counter
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Default)]
struct PerfAttr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
}

const PERF_TYPE_RAW: u32 = 4;
const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;
const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;
const PERF_FLAG_FD_CLOEXEC: u64 = 1 << 3;
const ATTR_PINNED: u64 = 1 << 2;
const ATTR_EXCLUDE_KERNEL: u64 = 1 << 5;
const ATTR_EXCLUDE_HV: u64 = 1 << 6;
const ATTR_EXCLUDE_GUEST: u64 = 1 << 20;

#[derive(Clone, Copy, Debug)]
struct PerfSample {
    value: u64,
    time_enabled: u64,
    time_running: u64,
}

fn rcb_event() -> Result<u64, String> {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let leaf1 = core::arch::x86_64::__cpuid(1).eax;
    let base_family = ((leaf1 >> 8) & 0x0f) as u8;
    let ext_family = ((leaf1 >> 20) & 0xff) as u8;
    let base_model = ((leaf1 >> 4) & 0x0f) as u8;
    let ext_model = ((leaf1 >> 16) & 0x0f) as u8;
    let family = if base_family == 0x0f {
        base_family.wrapping_add(ext_family)
    } else {
        base_family
    };
    let model = if base_family == 0x06 || base_family == 0x0f {
        (ext_model << 4) | base_model
    } else {
        base_model
    };
    // Exact x86 RCB selector table matching `reverie/src/pmu.rs` (`ConditionalBranchesRetiredUserV1`).
    match (leaf0.ebx, leaf0.edx, leaf0.ecx) {
        // AuthenticAMD Zen 1–6 (families 17h, 19h, 1Ah): PMCx0D1.
        (0x6874_7541, 0x6974_6e65, 0x444d_4163) if matches!(family, 0x17 | 0x19 | 0x1A) => {
            Ok(0x5100d1)
        }
        // GenuineIntel family 06h: pre-Ice Lake BR_INST_RETIRED.CONDITIONAL (C4/01),
        // Ice Lake / Tiger Lake / Sapphire Rapids / Emerald Rapids BR_INST_RETIRED.COND (C4/11).
        // Hybrid models and model 0x86 are refused by name.
        (0x756e_6547, 0x4965_6e69, 0x6c65_746e) if family == 0x06 => match model {
            0x1A | 0x1E | 0x2E | 0x25 | 0x2C | 0x2F | 0x2A | 0x2D | 0x3E | 0x3A | 0x3C | 0x3F
            | 0x45 | 0x46 | 0x3D | 0x47 | 0x4F | 0x56 | 0x4E | 0x55 | 0x5E | 0x8E | 0x9E | 0xA5
            | 0xA6 => Ok(0x5101c4),
            0x6A | 0x6C | 0x7D | 0x7E | 0x8D | 0x8F | 0xCF => Ok(0x5111c4),
            _ => Err(format!(
                "unsupported Intel CPU model {model:#x} (no validated RCB PMU profile)"
            )),
        },
        _ => Err(format!(
            "unsupported CPU vendor/family (family={family:#x} model={model:#x})"
        )),
    }
}

fn perf_open(pid: i32) -> Result<i32, String> {
    let event = rcb_event()?;
    let attr = PerfAttr {
        kind: PERF_TYPE_RAW,
        size: core::mem::size_of::<PerfAttr>() as u32,
        config: event,
        read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
        flags: ATTR_PINNED | ATTR_EXCLUDE_KERNEL | ATTR_EXCLUDE_HV | ATTR_EXCLUDE_GUEST,
        ..PerfAttr::default()
    };
    // SAFETY: `attr` is a live, fully initialized VER0 record.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            core::ptr::addr_of!(attr),
            pid,
            -1i32,
            -1i32,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if fd >= 0 {
        Ok(fd as i32)
    } else {
        Err(format!(
            "perf_event_open failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

fn perf_read(fd: i32) -> Result<PerfSample, String> {
    let mut words = [0u64; 3];
    let size = core::mem::size_of_val(&words);
    // SAFETY: reads 24 bytes (`value`, `time_enabled`, `time_running`) into a live `[u64; 3]`.
    let n = unsafe { libc::read(fd, words.as_mut_ptr().cast(), size) };
    if n == 0 {
        return Err("pinned PMU event descheduled by kernel (EOF)".to_string());
    }
    if n as usize != size {
        return Err(format!(
            "perf read failed (n={n}): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(PerfSample {
        value: words[0],
        time_enabled: words[1],
        time_running: words[2],
    })
}

fn perf_delta(
    before: Result<PerfSample, String>,
    after: Result<PerfSample, String>,
) -> Result<u64, String> {
    let b = before?;
    let a = after?;
    let d_enabled = a
        .time_enabled
        .checked_sub(b.time_enabled)
        .ok_or_else(|| "PMU time_enabled regressed".to_string())?;
    let d_running = a
        .time_running
        .checked_sub(b.time_running)
        .ok_or_else(|| "PMU time_running regressed".to_string())?;
    if d_enabled == 0 || d_running < d_enabled {
        return Err(format!(
            "PMU multiplexed or descheduled (time_running={d_running} < time_enabled={d_enabled}, raw_delta={})",
            a.value.wrapping_sub(b.value)
        ));
    }
    Ok(a.value.wrapping_sub(b.value))
}

fn perf_close(fd: Result<i32, String>) {
    if let Ok(fd) = fd {
        // SAFETY: closing our perf fd.
        unsafe {
            libc::close(fd);
        }
    }
}

// ---------------------------------------------------------------------------
// Layer 2 (Stage 1): Independent O1 single-step oracle with raw-opcode
// classification (does NOT import or call liteinst-jit's decoder/branch logic)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct O1ElfOutcome {
    exit_status: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    steps: u64,
    instructions: u64,
    /// Every conditional branch: Jcc plus the loop-like ones below.
    branches: u64,
    /// `LOOP`/`LOOPE`/`LOOPNE`/`JRCXZ`/`JECXZ` that jumped to their target.
    loop_like_taken: u64,
    /// The same instructions falling through.
    loop_like_not_taken: u64,
    syscall_nrs: BTreeMap<u32, u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RawOpClass {
    Jcc,
    /// Opcodes `E0..E3`, with the instruction's whole length.
    LoopLike {
        len: u64,
    },
    Syscall,
    Other,
}

/// Independent x86-64 raw-opcode classifier for conditional branches (`70..7F`,
/// `0F 80..8F`, `E0..E3`) and `syscall` (`0F 05`), avoiding shared
/// classification logic with `liteinst_jit::decode`.
fn classify_raw_x86_64(bytes: &[u8]) -> RawOpClass {
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            // Legacy prefixes
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 => i += 1,
            // REX prefix
            0x40..=0x4f => i += 1,
            _ => break,
        }
    }
    if i >= bytes.len() {
        return RawOpClass::Other;
    }
    match bytes[i] {
        0x70..=0x7f => RawOpClass::Jcc,
        // One opcode byte and a rel8 after the prefixes.
        0xe0..=0xe3 => RawOpClass::LoopLike { len: i as u64 + 2 },
        0x0f if i + 1 < bytes.len() => match bytes[i + 1] {
            0x80..=0x8f => RawOpClass::Jcc,
            0x05 => RawOpClass::Syscall,
            _ => RawOpClass::Other,
        },
        _ => RawOpClass::Other,
    }
}

fn o1_get_regs(pid: i32) -> libc::user_regs_struct {
    let mut regs = std::mem::MaybeUninit::<libc::user_regs_struct>::uninit();
    // SAFETY: ptrace PTRACE_GETREGS on stopped child `pid`.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGS,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            regs.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0, "O1 PTRACE_GETREGS failed");
    // SAFETY: initialized by kernel on rc == 0.
    unsafe { regs.assume_init() }
}

fn o1_get_siginfo(pid: i32) -> libc::siginfo_t {
    let mut si = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
    // SAFETY: ptrace PTRACE_GETSIGINFO on stopped child `pid`.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETSIGINFO,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            si.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0, "O1 PTRACE_GETSIGINFO failed");
    // SAFETY: initialized by kernel on rc == 0.
    unsafe { si.assume_init() }
}

fn o1_read_bytes(pid: i32, addr: u64, buf: &mut [u8]) {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: live local slice and stopped child `pid`.
    let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    assert_eq!(
        n as usize,
        buf.len(),
        "O1 process_vm_readv at {addr:#x} failed (n={n})"
    );
}

fn o1_wait(pid: i32) -> i32 {
    loop {
        let mut status: i32 = 0;
        // SAFETY: waitpid on our child `pid`.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            return status;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR),
            "O1 waitpid failed"
        );
    }
}

/// Independent O1 single-step oracle: spawns `prog` with `PTRACE_TRACEME`,
/// single-steps every instruction from `_start` to process exit, classifies
/// conditional branches and syscalls from raw opcode bytes, and collects
/// stdout/stderr/exit status.
fn o1_run_elf(prog: &Path, args: &[&str]) -> O1ElfOutcome {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: async-signal-safe PTRACE_TRACEME before exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::ptrace(
                libc::PTRACE_TRACEME,
                0,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let (mut child, deadline) = deadline::command_child(&mut cmd).expect("O1 spawn elf");
    let pid = child.id() as i32;
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let init_status = o1_wait(pid);
    assert!(
        libc::WIFSTOPPED(init_status) && libc::WSTOPSIG(init_status) == libc::SIGTRAP,
        "O1 expected exec SIGTRAP, got {init_status:#x}"
    );
    // SAFETY: set EXITKILL on our traced child.
    let opt_rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            libc::PTRACE_O_EXITKILL as *mut libc::c_void,
        )
    };
    assert_eq!(opt_rc, 0, "O1 PTRACE_SETOPTIONS failed");

    let mut steps: u64 = 0;
    let mut instructions: u64 = 0;
    let mut branches: u64 = 0;
    let mut loop_like_taken: u64 = 0;
    let mut loop_like_not_taken: u64 = 0;
    let mut syscall_nrs: BTreeMap<u32, u64> = BTreeMap::new();
    const MAX_STEPS: u64 = 50_000;
    const TRAP_TRACE: i32 = 2;
    const TRAP_BRKPT: i32 = 1;

    let exit_status = loop {
        assert!(steps < MAX_STEPS, "O1 exceeded {MAX_STEPS} single-steps");
        let before = o1_get_regs(pid);
        let mut code = [0u8; 16];
        o1_read_bytes(pid, before.rip, &mut code);
        let op_class = classify_raw_x86_64(&code);

        // SAFETY: PTRACE_SINGLESTEP on stopped child `pid`.
        let step_rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SINGLESTEP,
                pid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        assert_eq!(step_rc, 0, "O1 PTRACE_SINGLESTEP failed");
        steps += 1;

        let st = o1_wait(pid);
        if libc::WIFEXITED(st) {
            instructions += 1;
            if op_class == RawOpClass::Syscall {
                *syscall_nrs.entry(before.rax as u32).or_insert(0) += 1;
            }
            break libc::WEXITSTATUS(st);
        }
        assert!(
            libc::WIFSTOPPED(st) && libc::WSTOPSIG(st) == libc::SIGTRAP,
            "O1 unexpected stop {st:#x} at rip={:#x}",
            before.rip
        );
        let si = o1_get_siginfo(pid);
        let after = o1_get_regs(pid);
        let syscall_step = op_class == RawOpClass::Syscall
            && si.si_code == TRAP_BRKPT
            && after.rip == before.rip.wrapping_add(2);
        assert!(
            si.si_code == TRAP_TRACE || syscall_step,
            "O1 unexpected si_code={} at rip={:#x} -> {:#x}",
            si.si_code,
            before.rip,
            after.rip
        );
        instructions += 1;
        match op_class {
            RawOpClass::Jcc => branches += 1,
            RawOpClass::LoopLike { len } => {
                branches += 1;
                if after.rip == before.rip.wrapping_add(len) {
                    loop_like_not_taken += 1;
                } else {
                    loop_like_taken += 1;
                }
            }
            RawOpClass::Syscall | RawOpClass::Other => {}
        }
        if op_class == RawOpClass::Syscall {
            *syscall_nrs.entry(before.rax as u32).or_insert(0) += 1;
        }
    };

    drop(deadline);
    let _ = child.try_wait();
    let stdout = out_reader.join().expect("O1 stdout reader");
    let stderr = err_reader.join().expect("O1 stderr reader");
    O1ElfOutcome {
        exit_status,
        stdout,
        stderr,
        steps,
        instructions,
        branches,
        loop_like_taken,
        loop_like_not_taken,
        syscall_nrs,
    }
}

// ---------------------------------------------------------------------------
// Shared fail-closed Stage 1 witness verifier
// ---------------------------------------------------------------------------

fn verify_witness(
    label: &str,
    jit: &ProgramOutcome,
    o1: &O1ElfOutcome,
    pmu_delta: Result<u64, String>,
    expected_stdout: &[u8],
    expected_exit: i32,
) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    let ec = &jit.exit_counts;

    // Output and exit status parity
    if jit.stdout != expected_stdout || o1.stdout != expected_stdout {
        errs.push(format!(
            "{label}: stdout mismatch: jit={:?} o1={:?} expected={:?}",
            String::from_utf8_lossy(&jit.stdout),
            String::from_utf8_lossy(&o1.stdout),
            String::from_utf8_lossy(expected_stdout),
        ));
    }
    if jit.stderr != o1.stderr {
        errs.push(format!(
            "{label}: stderr mismatch: jit={:?} o1={:?}",
            String::from_utf8_lossy(&jit.stderr),
            String::from_utf8_lossy(&o1.stderr),
        ));
    }
    if jit.exit_status != expected_exit || o1.exit_status != expected_exit {
        errs.push(format!(
            "{label}: exit_status mismatch: jit={} o1={} expected={expected_exit}",
            jit.exit_status, o1.exit_status
        ));
    }

    // L1: every-build Checked<T> seam resume accounting
    if ec.single_steps != 0 || ec.original_step_attempts != Some(0) {
        errs.push(format!(
            "{label}: unexpected native step counts: single_steps={} original_step_attempts={:?}",
            ec.single_steps, ec.original_step_attempts
        ));
    }
    if ec.cache_entries == 0 || ec.cache_entries != jit.exits {
        errs.push(format!(
            "{label}: cache_entries={} != exits={}",
            ec.cache_entries, jit.exits
        ));
    }
    if ec.cont_requests != ec.cache_entries {
        errs.push(format!(
            "{label}: cont_requests={} != cache_entries={}",
            ec.cont_requests, ec.cache_entries
        ));
    }
    if ec.cont_syscall_requests != 2 * ec.syscalls {
        errs.push(format!(
            "{label}: cont_syscall_requests={} != 2 * syscalls ({})",
            ec.cont_syscall_requests,
            2 * ec.syscalls
        ));
    }

    // L2: exact O1 differential (strict step == instruction equality)
    if jit.branches != o1.branches {
        errs.push(format!(
            "{label}: branches jit={} vs o1={}",
            jit.branches, o1.branches
        ));
    }
    if jit.instructions != o1.instructions {
        errs.push(format!(
            "{label}: instructions jit={} vs o1={}",
            jit.instructions, o1.instructions
        ));
    }
    if ec.syscall_nrs != o1.syscall_nrs {
        errs.push(format!(
            "{label}: syscall_nrs jit={:?} vs o1={:?}",
            ec.syscall_nrs, o1.syscall_nrs
        ));
    }
    if o1.steps == 0 || o1.steps != o1.instructions {
        errs.push(format!(
            "{label}: O1 oracle step/instruction mismatch (steps={} insns={})",
            o1.steps, o1.instructions
        ));
    }

    // L3: Fail-closed hardware PMU witness (`PMCx0D1`: delta == branches + poll_entries)
    match pmu_delta {
        Ok(delta) => {
            let expected_pmu = jit.branches + ec.poll_entries;
            if ec.poll_entries == 0 || delta != expected_pmu {
                errs.push(format!(
                    "{label}: PMU mismatch: delta={delta} expected(branches+poll_entries)={expected_pmu} (branches={} poll_entries={})",
                    jit.branches, ec.poll_entries
                ));
            }
        }
        Err(reason) => {
            errs.push(format!("{label}: NO_PMU ({reason})"));
        }
    }

    // L4: non-vacuous coverage, runtime indirect discovery, and exit-kind sum
    if jit.exits == 0 {
        errs.push(format!("{label}: vacuous exits=0"));
    }
    if ec.blocks_translated < 4 || ec.blocks_translated <= ec.initial_blocks_translated {
        errs.push(format!(
            "{label}: blocks_translated={} did not grow past initial_blocks_translated={}",
            ec.blocks_translated, ec.initial_blocks_translated
        ));
    }
    if ec.discovered_indirect_targets.is_empty() {
        errs.push(format!(
            "{label}: no runtime indirect targets discovered (initial={} final={})",
            ec.initial_blocks_translated, ec.blocks_translated
        ));
    }
    if ec.poll_entries <= ec.blocks_translated as u64 {
        errs.push(format!(
            "{label}: poll_entries={} not greater than blocks_translated={}",
            ec.poll_entries, ec.blocks_translated
        ));
    }
    if ec.returns == 0 || ec.indirects == 0 || ec.retranslations == 0 || ec.syscalls < 2 {
        errs.push(format!(
            "{label}: incomplete exit coverage: returns={} indirects={} retranslations={} syscalls={}",
            ec.returns, ec.indirects, ec.retranslations, ec.syscalls
        ));
    }
    let sum =
        ec.returns + ec.indirects + ec.syscalls + ec.nondets + ec.polls + ec.untranslated_edges;
    if sum != jit.exits {
        errs.push(format!(
            "{label}: exit_counts sum={sum} != total exits={}",
            jit.exits
        ));
    }

    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

fn run_elf_witnessed(
    label: &str,
    prog: &Path,
    args: &[&str],
    expected_stdout: &[u8],
    expected_exit: i32,
) -> (ProgramOutcome, O1ElfOutcome, u64) {
    let o1 = o1_run_elf(prog, args);
    let (elf, _deadline) = deadline::elf_spawn(prog, args).expect("spawn elf under minijit");
    let pmu_fd = perf_open(elf.pid());
    let before = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    let jit = elf
        .run(ProgramSyscallPolicy::StaticMinimal)
        .unwrap_or_else(|e| panic!("{label}: minijit run failed: {e}"));
    let after = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    perf_close(pmu_fd);
    let pmu_delta = perf_delta(before, after);

    let ec = &jit.exit_counts;
    println!(
        "WITNESS[{label}]: exit={} entry={:#x} arena={:#x} blocks={}=>{} disc_ind={} \
         poll_entries={} branches={} (o1={}) insns={} (o1={}) exits={} \
         [ret={} ind={} sysc={} nondet={} poll={}] retrans={} syscalls={:?} \
         seam=(step={},orig={:?},cont={},cont_sysc={}) o1_steps={} pmu={:?} expected_pmu={} stdout={:?}",
        jit.exit_status,
        jit.entry_rip,
        jit.arena_code_base,
        ec.initial_blocks_translated,
        ec.blocks_translated,
        ec.discovered_indirect_targets.len(),
        ec.poll_entries,
        jit.branches,
        o1.branches,
        jit.instructions,
        o1.instructions,
        jit.exits,
        ec.returns,
        ec.indirects,
        ec.syscalls,
        ec.nondets,
        ec.polls,
        ec.retranslations,
        ec.syscall_nrs,
        ec.single_steps,
        ec.original_step_attempts,
        ec.cont_requests,
        ec.cont_syscall_requests,
        o1.steps,
        pmu_delta,
        jit.branches + ec.poll_entries,
        String::from_utf8_lossy(&jit.stdout),
    );
    if let Err(errs) = verify_witness(
        label,
        &jit,
        &o1,
        pmu_delta.clone(),
        expected_stdout,
        expected_exit,
    ) {
        panic!("witness FAILED for {label}:\n{}", errs.join("\n"));
    }
    (jit, o1, pmu_delta.expect("verified PMU delta must be Ok"))
}

// ---------------------------------------------------------------------------
// Stage 1 tests: static/no-libc ELF64 programs + strengthened controls
// ---------------------------------------------------------------------------

#[test]
fn elf_hello_asm_static_matches_o1_and_pmu() {
    let _g = lock();
    let dir = TempDir::new("asm-static");
    let bin = guest_hello_asm_static(dir.path());
    run_elf_witnessed(
        "hello_asm_static",
        &bin,
        &[],
        b"hello from minijit (asm static)\n",
        0,
    );
}

#[test]
fn elf_hello_c_nostdlib_nopie_matches_o1_and_pmu() {
    let _g = lock();
    let dir = TempDir::new("c-nopie");
    let bin = guest_hello_c_nopie(dir.path());
    run_elf_witnessed(
        "hello_c_nostdlib_nopie",
        &bin,
        &[],
        b"hello from minijit (c nostdlib)\n",
        0,
    );
}

#[test]
fn elf_hello_c_nostdlib_pie_and_nonzero_exit_matches_o1_and_pmu() {
    let _g = lock();
    let dir = TempDir::new("c-pie");
    let bin = guest_hello_c_pie(dir.path());
    run_elf_witnessed(
        "hello_c_nostdlib_pie_exit0",
        &bin,
        &[],
        b"hello from minijit (c nostdlib)\n",
        0,
    );
    run_elf_witnessed(
        "hello_c_nostdlib_pie_exit42",
        &bin,
        &["42"],
        b"hello from minijit (c nostdlib)\n",
        42,
    );
}

#[test]
fn elf_control_c1_native_bypass_and_forged_counts_fail_witness() {
    let _g = lock();
    let dir = TempDir::new("ctrl-c1");
    let bin = guest_hello_asm_static(dir.path());
    let (genuine, o1, _genuine_pmu) = run_elf_witnessed(
        "c1_baseline_genuine",
        &bin,
        &[],
        b"hello from minijit (asm static)\n",
        0,
    );

    let (elf, _deadline) = deadline::elf_spawn(&bin, &[]).expect("spawn C1 bypass elf");
    let pmu_fd = perf_open(elf.pid());
    let before = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    let bypassed = elf
        .run_native_bypass_control_for_test()
        .expect("native bypass control runs to exit");
    let after = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    perf_close(pmu_fd);
    let native_pmu = perf_delta(before, after).expect("C1 requires live measured RCB PMU");

    assert_eq!(bypassed.stdout, b"hello from minijit (asm static)\n");
    assert_eq!(bypassed.exit_status, 0);
    // Direct proof that native execution retires exactly guest branches with 0 poll jnz:
    assert_eq!(
        native_pmu, o1.branches,
        "native bypass PMU ({native_pmu}) must equal O1 guest branches ({})",
        o1.branches
    );

    // C1a: raw native bypass (zero self-reported counts) fails every counter layer + PMU.
    let errs_raw = verify_witness(
        "c1a_native_bypass",
        &bypassed,
        &o1,
        Ok(native_pmu),
        b"hello from minijit (asm static)\n",
        0,
    )
    .expect_err("C1a raw native bypass must fail verify_witness");
    println!(
        "CONTROL[C1a_native_bypass] native_pmu={native_pmu} (== o1.branches={}) caught {} defects: {:?}",
        o1.branches,
        errs_raw.len(),
        errs_raw
    );
    assert!(errs_raw.iter().any(|e| e.contains("branches jit=0")));
    assert!(errs_raw.iter().any(|e| e.contains("PMU mismatch")));

    // C1b: adversarial forged-counts bypass (real native output/exit + cloned
    // genuine software counts + real native PMU) MUST be caught SOLELY by PMU mismatch!
    let mut forged = genuine.clone();
    forged.stdout = bypassed.stdout.clone();
    forged.stderr = bypassed.stderr.clone();
    forged.exit_status = bypassed.exit_status;
    let errs_forged = verify_witness(
        "c1b_forged_counts_bypass",
        &forged,
        &o1,
        Ok(native_pmu),
        b"hello from minijit (asm static)\n",
        0,
    )
    .expect_err("C1b adversarial forged-counts bypass must fail on PMU mismatch");
    println!(
        "CONTROL[C1b_forged_counts_bypass] caught {} defect(s): {:?}",
        errs_forged.len(),
        errs_forged
    );
    assert_eq!(
        errs_forged.len(),
        1,
        "C1b forged counts must pass every software check and fail ONLY on PMU: {errs_forged:?}"
    );
    assert!(errs_forged[0].contains("PMU mismatch"));

    // C1c: fail-closed NO_PMU control (genuine run with missing PMU must FAIL as NO_PMU).
    let errs_nopmu = verify_witness(
        "c1c_no_pmu",
        &genuine,
        &o1,
        Err("simulated missing PMU".to_string()),
        b"hello from minijit (asm static)\n",
        0,
    )
    .expect_err("C1c missing PMU must fail closed");
    println!("CONTROL[C1c_no_pmu] caught: {errs_nopmu:?}");
    assert_eq!(errs_nopmu.len(), 1);
    assert!(errs_nopmu[0].contains("NO_PMU"));
}

#[test]
fn elf_control_c2_deny_write_proves_syscall_exit_interception() {
    let _g = lock();
    let dir = TempDir::new("ctrl-c2");
    let bin = guest_hello_asm_static(dir.path());
    let (elf, _deadline) = deadline::elf_spawn(&bin, &[]).expect("spawn C2 elf");
    let (res, stdout, _stderr) = elf.run_with_output(ProgramSyscallPolicy::DenyWriteForControl);
    assert!(
        matches!(res, Err(RunError::Refuse(Refuse::NoHandler { .. }))),
        "C2 expected Refuse::NoHandler on SYS_write, got {res:?}"
    );
    assert!(
        stdout.is_empty(),
        "C2 must produce zero stdout bytes when SYS_write is refused; got {:?}",
        String::from_utf8_lossy(&stdout)
    );
    println!("CONTROL[C2_deny_write] cleanly refused {res:?} with 0 stdout bytes");
}

#[test]
fn elf_control_c3_named_refusals_never_fall_back() {
    let _g = lock();
    let dir = TempDir::new("ctrl-c3");

    let bin_sysc = guest_refusal_syscall(dir.path());
    let (elf, _deadline) = deadline::elf_spawn(&bin_sysc, &[]).expect("spawn C3a elf");
    let (res, stdout, _stderr) = elf.run_with_output(ProgramSyscallPolicy::StaticMinimal);
    assert!(
        matches!(res, Err(RunError::Refuse(Refuse::NoHandler { .. }))),
        "C3a expected Refuse::NoHandler on SYS_getuid, got {res:?}"
    );
    assert!(stdout.is_empty());
    println!("CONTROL[C3a_refusal_syscall] cleanly refused {res:?}");

    let bin_insn = guest_refusal_insn(dir.path());
    let spawn_res = deadline::elf_spawn(&bin_insn, &[]);
    assert!(
        matches!(
            spawn_res,
            Err(Refuse::Unrelocatable { reason, .. })
                if reason == "direct flags stack access outside P1a envelope"
        ),
        "C3b expected the exact flags-stack refusal, got {:?}",
        spawn_res.err()
    );
    println!(
        "CONTROL[C3b_refusal_insn] cleanly refused {:?}",
        spawn_res.err()
    );
}

// ---------------------------------------------------------------------------
// Loop-like branch class: the translator credits LOOPcc and JRCXZ as conditional
// branches, so the hardware event it is checked against must count them too
// ---------------------------------------------------------------------------

/// One `argv[1]` class of `guests/loop_class.S`, and what it must retire.
struct LoopClass {
    arg: &'static str,
    name: &'static str,
    /// Loop-like branches only; the class's Jcc count comes from O1.
    taken: u64,
    not_taken: u64,
    exit: i32,
    /// `false` for the 67h (ECX-counting) forms, which the translator refuses.
    translated: bool,
}

/// Every loop-like row takes some branches and not others, so a counter that sees
/// only one kind can't match; the two counts differ, so the test can say which.
const LOOP_CLASSES: [LoopClass; 7] = {
    const fn row(
        arg: &'static str,
        name: &'static str,
        (taken, not_taken): (u64, u64),
        exit: i32,
        translated: bool,
    ) -> LoopClass {
        LoopClass {
            arg,
            name,
            taken,
            not_taken,
            exit,
            translated,
        }
    }
    [
        row("0", "jcc_control", (0, 0), 42, true),
        row("1", "loop", (35, 7), 48, true),
        row("2", "loope", (35, 14), 56, true),
        row("3", "loopne", (35, 14), 56, true),
        row("4", "jrcxz", (10, 30), 30, true),
        row("5", "jecxz", (10, 30), 30, false),
        row("6", "loop_ecx", (35, 7), 42, false),
    ]
};

const LOOP_CLASS_STDOUT: &[u8] = b"loop class done\n";

/// O1's run of one class, with the class's own retirement counts proven.
fn loop_class_o1(bin: &Path, c: &LoopClass) -> O1ElfOutcome {
    let o1 = o1_run_elf(bin, &[c.arg]);
    assert_eq!(
        (o1.exit_status, o1.stdout.as_slice()),
        (c.exit, LOOP_CLASS_STDOUT),
        "{}: O1 exit/stdout",
        c.name
    );
    assert_eq!(
        (o1.loop_like_taken, o1.loop_like_not_taken),
        (c.taken, c.not_taken),
        "{}: O1 loop-like (taken, not taken)",
        c.name
    );
    o1
}

/// What a driver must get right with no counter: the class's own result, exactly
/// O1's branches and instructions, and one resume per exit with no native step.
fn assert_loop_class_run(driver: &str, c: &LoopClass, o1: &O1ElfOutcome, jit: &ProgramOutcome) {
    let ec = &jit.exit_counts;
    assert_eq!(
        (jit.exit_status, jit.stdout.as_slice()),
        (c.exit, LOOP_CLASS_STDOUT),
        "{}: {driver} driver exit/stdout",
        c.name
    );
    assert_eq!(
        (jit.branches, jit.instructions),
        (o1.branches, o1.instructions),
        "{}: {driver} driver (branches, instructions) vs O1",
        c.name
    );
    assert_eq!(
        (ec.single_steps, ec.cont_requests),
        (0, jit.exits),
        "{}: {driver} driver (single steps, resumes)",
        c.name
    );
}

/// Run `f` with the RCB counter open on `pid`, returning its delta over `f`.
fn with_rcb_pmu<T>(pid: i32, f: impl FnOnce() -> T) -> (T, Result<u64, String>) {
    let fd = perf_open(pid);
    let read = || {
        fd.as_ref()
            .map_err(Clone::clone)
            .and_then(|&fd| perf_read(fd))
    };
    let before = read();
    let out = f();
    let delta = perf_delta(before, read());
    perf_close(fd);
    (out, delta)
}

/// Which loop-like branches a native reading includes, given O1's counts.
fn loop_class_counted(native_pmu: u64, o1: &O1ElfOutcome) -> &'static str {
    let jcc = o1.branches - o1.loop_like_taken - o1.loop_like_not_taken;
    if native_pmu == o1.branches {
        "all"
    } else if native_pmu == jcc + o1.loop_like_taken {
        "taken only"
    } else if native_pmu == jcc + o1.loop_like_not_taken {
        "not taken only"
    } else if native_pmu == jcc {
        "none"
    } else {
        "unexplained"
    }
}

/// No translation here: the guest runs natively, and this CPU's RCB event must
/// count every loop-like branch, taken or not. A miscount or a failed reading is
/// reported only after every class has run, so one log holds the whole CPU
/// profile.
#[test]
fn elf_loop_class_native_pmu_counts_every_loop_like_branch() {
    let _g = lock();
    let dir = TempDir::new("loop-class-native");
    let bin = guest_loop_class(dir.path());
    let mut mismatches = Vec::new();
    for c in &LOOP_CLASSES {
        let o1 = loop_class_o1(&bin, c);
        let (elf, _deadline) = deadline::elf_spawn(&bin, &[c.arg]).expect("spawn loop class");
        let (native, pmu) = with_rcb_pmu(elf.pid(), || {
            elf.run_native_bypass_control_for_test()
                .expect("native loop class runs to exit")
        });
        assert_eq!(native.exit_status, c.exit, "{}: native exit", c.name);
        let counted = match &pmu {
            Ok(delta) => loop_class_counted(*delta, &o1),
            Err(_) => "NO_PMU",
        };
        let line = format!(
            "LOOPCLASS[{}]: event={:x?} native_pmu={pmu:?} o1_branches={} loop_like_taken={} \
             loop_like_not_taken={} counted={counted}",
            c.name,
            rcb_event(),
            o1.branches,
            c.taken,
            c.not_taken,
        );
        println!("{line}");
        if counted != "all" {
            mismatches.push(line);
        }
    }
    assert!(
        mismatches.is_empty(),
        "this CPU's RCB event was not shown to count what the translator credits:\n{}",
        mismatches.join("\n")
    );
}

/// Both ELF drivers have their own loop-like emission. Each must credit exactly
/// O1's branches and instructions, and match the PMU with no loop-like slack.
#[test]
fn elf_loop_class_translation_matches_o1_and_pmu() {
    let _g = lock();
    let dir = TempDir::new("loop-class-jit");
    let bin = guest_loop_class(dir.path());
    for c in LOOP_CLASSES.iter().filter(|c| c.translated) {
        let o1 = loop_class_o1(&bin, c);
        run_elf_witnessed(
            &format!("loop_class_{}", c.name),
            &bin,
            &[c.arg],
            LOOP_CLASS_STDOUT,
            c.exit,
        );

        let (elf, _deadline) =
            deadline::dynamic_elf_spawn(&bin, &[c.arg]).expect("spawn loop class (dynamic driver)");
        let (jit, pmu) = with_rcb_pmu(elf.pid(), || {
            elf.run(DynamicSyscallPolicy::GlibcSingleThreaded)
                .unwrap_or_else(|e| panic!("{}: dynamic driver refused: {e}", c.name))
        });
        let ec = &jit.exit_counts;
        println!(
            "WITNESS[loop_class_{}_dynamic_driver]: exit={} branches={} (o1={}) insns={} (o1={}) \
             poll_entries={} exits={} seam=(step={},cont={}) pmu={pmu:?}",
            c.name,
            jit.exit_status,
            jit.branches,
            o1.branches,
            jit.instructions,
            o1.instructions,
            ec.poll_entries,
            jit.exits,
            ec.single_steps,
            ec.cont_requests,
        );
        assert_loop_class_run("dynamic", c, &o1, &jit);
        assert_eq!(
            pmu,
            Ok(jit.branches + ec.poll_entries),
            "{}: dynamic driver PMU vs branches + poll_entries",
            c.name
        );
    }
}

/// The same classes through both drivers with no counter, so this one also runs on
/// a host whose CPU has no usable one.
#[test]
fn elf_loop_class_translation_matches_o1() {
    let _g = lock();
    let dir = TempDir::new("loop-class-o1");
    let bin = guest_loop_class(dir.path());
    for c in LOOP_CLASSES.iter().filter(|c| c.translated) {
        let o1 = loop_class_o1(&bin, c);
        let (elf, _deadline) = deadline::elf_spawn(&bin, &[c.arg]).expect("spawn loop class");
        let closure = elf
            .run(ProgramSyscallPolicy::StaticMinimal)
            .unwrap_or_else(|e| panic!("{}: static driver refused: {e}", c.name));
        assert_loop_class_run("static", c, &o1, &closure);
        let (elf, _deadline) =
            deadline::dynamic_elf_spawn(&bin, &[c.arg]).expect("spawn loop class (dynamic driver)");
        let demand = elf
            .run(DynamicSyscallPolicy::GlibcSingleThreaded)
            .unwrap_or_else(|e| panic!("{}: dynamic driver refused: {e}", c.name));
        assert_loop_class_run("dynamic", c, &o1, &demand);
    }
}

/// The 67h forms count ECX and re-encode to three bytes, which neither driver
/// emits. Both must refuse by name before the guest writes anything.
#[test]
fn elf_loop_class_addr32_forms_refuse_by_name() {
    let _g = lock();
    let dir = TempDir::new("loop-class-addr32");
    let bin = guest_loop_class(dir.path());
    for c in LOOP_CLASSES.iter().filter(|c| !c.translated) {
        let (elf, _deadline) = deadline::elf_spawn(&bin, &[c.arg]).expect("spawn addr32 class");
        let (closure, closure_out, _) = elf.run_with_output(ProgramSyscallPolicy::StaticMinimal);
        let (elf, _deadline) =
            deadline::dynamic_elf_spawn(&bin, &[c.arg]).expect("spawn addr32 class (dynamic)");
        let (demand, demand_out, _) =
            elf.run_with_output(DynamicSyscallPolicy::GlibcSingleThreaded);
        for (driver, res, out) in [
            ("static", closure, closure_out),
            ("dynamic", demand, demand_out),
        ] {
            assert!(
                matches!(
                    res,
                    Err(RunError::Refuse(Refuse::Unrelocatable {
                        reason: "loop-like re-encode not rel8",
                        ..
                    }))
                ),
                "{} ({driver} driver): expected the named refusal, got {res:?}",
                c.name
            );
            assert!(
                out.is_empty(),
                "{} ({driver} driver): wrote {out:?}",
                c.name
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Stage 2: Ordinary dynamically-linked glibc hello-world programs
// ---------------------------------------------------------------------------

fn run_native_elf(prog: &Path, args: &[&str]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (mut child, deadline) = deadline::command_child(&mut cmd).expect("spawn native elf");
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let status = child.wait().expect("wait native elf");
    drop(deadline);
    let stdout = out_reader.join().expect("native stdout join");
    let stderr = err_reader.join().expect("native stderr join");
    (status.code().expect("native exit code"), stdout, stderr)
}

#[expect(
    clippy::too_many_arguments,
    reason = "dynamic witness verifier compares explicit outcome, native output, PMU, and expected outputs"
)]
fn verify_dynamic_witness(
    label: &str,
    jit: &ProgramOutcome,
    native_exit: i32,
    native_stdout: &[u8],
    native_stderr: &[u8],
    pmu_delta: Result<u64, String>,
    expected_stdout: &[u8],
    expected_exit: i32,
) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    let ec = &jit.exit_counts;

    if jit.stdout != expected_stdout || jit.stdout != native_stdout {
        errs.push(format!(
            "{label}: stdout mismatch: jit={:?} native={:?} expected={:?}",
            String::from_utf8_lossy(&jit.stdout),
            String::from_utf8_lossy(native_stdout),
            String::from_utf8_lossy(expected_stdout),
        ));
    }
    if jit.stderr != native_stderr {
        errs.push(format!("{label}: stderr mismatch"));
    }
    if jit.exit_status != expected_exit || jit.exit_status != native_exit {
        errs.push(format!(
            "{label}: exit_status jit={} native={} expected={expected_exit}",
            jit.exit_status, native_exit
        ));
    }

    // L1: every-build Checked<T> seam resume accounting (`program.rs` has no
    // `planted::plant` path, enforced by `source_guard` `plant-pin`, so
    // `original_step_attempts` is `None`).
    if ec.single_steps != 0 || ec.original_step_attempts.is_some() {
        errs.push(format!(
            "{label}: unexpected native step counts: single_steps={} original_step_attempts={:?}",
            ec.single_steps, ec.original_step_attempts
        ));
    }
    if ec.cache_entries == 0 || ec.cache_entries != jit.exits {
        errs.push(format!(
            "{label}: cache_entries={} != exits={}",
            ec.cache_entries, jit.exits
        ));
    }
    if ec.cont_requests != ec.cache_entries {
        errs.push(format!(
            "{label}: cont_requests={} != cache_entries={}",
            ec.cont_requests, ec.cache_entries
        ));
    }
    let rseq_emulated = ec
        .syscall_nrs
        .get(&(libc::SYS_rseq as u32))
        .copied()
        .unwrap_or(0);
    let stepped_syscalls = ec.syscalls.saturating_sub(rseq_emulated);
    let expected_cont_syscalls = 2 * stepped_syscalls;
    if ec.cont_syscall_requests != expected_cont_syscalls {
        errs.push(format!(
            "{label}: cont_syscall_requests={} != 2 * stepped_syscalls ({expected_cont_syscalls}, syscalls={} rseq_emulated={rseq_emulated})",
            ec.cont_syscall_requests, ec.syscalls
        ));
    }

    // L4: dynamic coverage & runtime indirect discovery
    if jit.branches == 0 || jit.instructions == 0 {
        errs.push(format!(
            "{label}: vacuous counts branches={} instructions={}",
            jit.branches, jit.instructions
        ));
    }
    if ec.regions_admitted < 3 {
        errs.push(format!(
            "{label}: regions_admitted={} < 3 (expected ld.so + main + libc)",
            ec.regions_admitted
        ));
    }
    if ec.arenas_placed < 2 {
        errs.push(format!("{label}: arenas_placed={} < 2", ec.arenas_placed));
    }
    if ec.blocks_translated < 50 || ec.blocks_translated <= ec.initial_blocks_translated {
        errs.push(format!(
            "{label}: blocks_translated={} did not grow past initial_blocks_translated={}",
            ec.blocks_translated, ec.initial_blocks_translated
        ));
    }
    if ec.discovered_indirect_targets.is_empty() {
        errs.push(format!("{label}: no runtime indirect targets discovered"));
    }
    if ec.poll_entries <= ec.blocks_translated as u64 {
        errs.push(format!(
            "{label}: poll_entries={} not greater than blocks_translated={}",
            ec.poll_entries, ec.blocks_translated
        ));
    }
    if ec.returns == 0
        || ec.indirects == 0
        || ec.syscalls < 10
        || ec.nondets == 0
        || ec.untranslated_edges == 0
        || ec.edges_patched == 0
    {
        errs.push(format!(
            "{label}: incomplete dynamic exit coverage: ret={} ind={} sysc={} nondet={} unlinked={} patched={}",
            ec.returns,
            ec.indirects,
            ec.syscalls,
            ec.nondets,
            ec.untranslated_edges,
            ec.edges_patched
        ));
    }
    if !ec.syscall_nrs.contains_key(&(libc::SYS_write as u32))
        || !ec.syscall_nrs.contains_key(&(libc::SYS_exit_group as u32))
    {
        errs.push(format!(
            "{label}: missing expected write/exit_group in syscall_nrs={:?}",
            ec.syscall_nrs
        ));
    }
    let sum =
        ec.returns + ec.indirects + ec.syscalls + ec.nondets + ec.polls + ec.untranslated_edges;
    if sum != jit.exits {
        errs.push(format!(
            "{label}: exit_counts sum={sum} != total exits={}",
            jit.exits
        ));
    }

    // L3: Fail-closed hardware PMU witness
    match pmu_delta {
        Ok(delta) => {
            let expected_pmu = jit.branches + ec.poll_entries;
            if ec.poll_entries == 0 || delta != expected_pmu {
                errs.push(format!(
                    "{label}: PMU mismatch: delta={delta} expected(branches+poll_entries)={expected_pmu} (branches={} poll_entries={})",
                    jit.branches, ec.poll_entries
                ));
            }
        }
        Err(reason) => {
            errs.push(format!("{label}: NO_PMU ({reason})"));
        }
    }

    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

fn run_dynamic_elf_witnessed(
    label: &str,
    prog: &Path,
    args: &[&str],
    expected_stdout: &[u8],
    expected_exit: i32,
) -> (ProgramOutcome, (i32, Vec<u8>, Vec<u8>), u64) {
    run_dynamic_elf_witnessed_capped(label, prog, args, expected_stdout, expected_exit, None)
}

fn run_dynamic_elf_witnessed_capped(
    label: &str,
    prog: &Path,
    args: &[&str],
    expected_stdout: &[u8],
    expected_exit: i32,
    code_cap: Option<usize>,
) -> (ProgramOutcome, (i32, Vec<u8>, Vec<u8>), u64) {
    let native = run_native_elf(prog, args);
    let (mut elf, _deadline) =
        deadline::dynamic_elf_spawn(prog, args).expect("spawn dynamic elf under minijit");
    if let Some(cap) = code_cap {
        elf.lower_code_cap_for_test(cap);
    }
    let pmu_fd = perf_open(elf.pid());
    let before = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    let jit = elf
        .run(DynamicSyscallPolicy::GlibcSingleThreaded)
        .unwrap_or_else(|e| panic!("{label}: dynamic minijit run failed: {e}"));
    let after = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    perf_close(pmu_fd);
    let pmu_delta = perf_delta(before, after);

    let ec = &jit.exit_counts;
    println!(
        "WITNESS[{label}]: exit={} regions={} arenas={} blocks={}=>{} disc_ind={} \
         poll_entries={} branches={} insns={} exits={} \
         [ret={} ind={} sysc={} nondet={} poll={} edge={}] patched={} \
         nondet_kinds={:?} seam=(step={},orig={:?},cont={},cont_sysc={}) \
         pmu={:?} expected_pmu={} stdout={:?}",
        jit.exit_status,
        ec.regions_admitted,
        ec.arenas_placed,
        ec.initial_blocks_translated,
        ec.blocks_translated,
        ec.discovered_indirect_targets.len(),
        ec.poll_entries,
        jit.branches,
        jit.instructions,
        jit.exits,
        ec.returns,
        ec.indirects,
        ec.syscalls,
        ec.nondets,
        ec.polls,
        ec.untranslated_edges,
        ec.edges_patched,
        ec.nondet_kinds,
        ec.single_steps,
        ec.original_step_attempts,
        ec.cont_requests,
        ec.cont_syscall_requests,
        pmu_delta,
        jit.branches + ec.poll_entries,
        String::from_utf8_lossy(&jit.stdout),
    );
    if let Err(errs) = verify_dynamic_witness(
        label,
        &jit,
        native.0,
        &native.1,
        &native.2,
        pmu_delta.clone(),
        expected_stdout,
        expected_exit,
    ) {
        panic!("dynamic witness FAILED for {label}:\n{}", errs.join("\n"));
    }
    (
        jit,
        native,
        pmu_delta.expect("verified dynamic PMU delta must be Ok"),
    )
}

#[test]
fn elf_hello_ordinary_glibc_puts_and_nonzero_exit_match_native_and_pmu() {
    let _g = lock();
    let dir = TempDir::new("glibc-puts");
    let bin = guest_hello_ordinary(dir.path());
    run_dynamic_elf_witnessed(
        "hello_ordinary_glibc_exit0",
        &bin,
        &[],
        b"hello from minijit (ordinary glibc)\n",
        0,
    );
    run_dynamic_elf_witnessed(
        "hello_ordinary_glibc_exit7",
        &bin,
        &["7"],
        b"hello from minijit (ordinary glibc)\n",
        7,
    );
}

#[test]
fn elf_hello_ordinary_glibc_printf_loop_matches_native_and_pmu() {
    let _g = lock();
    let dir = TempDir::new("glibc-printf");
    let bin = guest_hello_printf(dir.path());
    run_dynamic_elf_witnessed(
        "hello_printf_glibc",
        &bin,
        &[],
        b"hello sum=30 from minijit (glibc printf)\n",
        0,
    );
}

#[test]
fn elf_hello_ordinary_glibc_controls_c1_c2_c3() {
    let _g = lock();
    let dir = TempDir::new("glibc-controls");
    let bin = guest_hello_ordinary(dir.path());
    let (genuine, (native_exit, native_stdout, native_stderr), _genuine_pmu) =
        run_dynamic_elf_witnessed(
            "c1_dynamic_baseline_genuine",
            &bin,
            &[],
            b"hello from minijit (ordinary glibc)\n",
            0,
        );

    // C1a: raw native bypass produces identical output/exit, a native branch PMU
    // within ±128 of guest branches (far below translated PMU), and fails witness
    // verifier across all software layers + PMU.
    let (elf, _deadline) = deadline::dynamic_elf_spawn(&bin, &[]).expect("spawn C1 dynamic");
    let pmu_fd = perf_open(elf.pid());
    let before = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    let bypassed = elf
        .run_native_bypass_control_for_test()
        .expect("dynamic native bypass runs to exit");
    let after = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    perf_close(pmu_fd);
    let native_pmu = perf_delta(before, after).expect("C1 dynamic requires live measured RCB PMU");

    assert_eq!(bypassed.stdout, b"hello from minijit (ordinary glibc)\n");
    assert_eq!(bypassed.exit_status, 0);
    // Cross-process sanity bound between two separate executions of a dynamic
    // glibc binary: native execution retires guest branches with zero poll jnz
    // overhead (~404k below translated PMU). A narrow ±128 slack accommodates
    // minor loader/ASLR/environment-path branch variance between two distinct
    // processes while the translated run's own PMU equation stays exact (0
    // tolerance).
    assert!(
        native_pmu < genuine.branches + genuine.exit_counts.poll_entries
            && native_pmu.abs_diff(genuine.branches) <= 128,
        "dynamic native bypass PMU ({native_pmu}) must sit within ±128 of guest branches ({}) and far below translated PMU ({})",
        genuine.branches,
        genuine.branches + genuine.exit_counts.poll_entries
    );

    let errs_raw = verify_dynamic_witness(
        "c1a_dynamic_bypass",
        &bypassed,
        native_exit,
        &native_stdout,
        &native_stderr,
        Ok(native_pmu),
        b"hello from minijit (ordinary glibc)\n",
        0,
    )
    .expect_err("C1a dynamic native bypass must fail verify_dynamic_witness");
    println!(
        "CONTROL[C1a_dynamic_bypass] native_pmu={native_pmu} (jit_branches={} jit_pmu={}) caught {} defects",
        genuine.branches,
        genuine.branches + genuine.exit_counts.poll_entries,
        errs_raw.len()
    );
    assert!(errs_raw.iter().any(|e| e.contains("vacuous counts")));
    assert!(errs_raw.iter().any(|e| e.contains("PMU mismatch")));

    // C1b: adversarial forged-counts bypass (real native output/exit + cloned
    // genuine software counts + real native PMU) MUST fail SOLELY on PMU mismatch!
    let mut forged = genuine.clone();
    forged.stdout = bypassed.stdout.clone();
    forged.stderr = bypassed.stderr.clone();
    forged.exit_status = bypassed.exit_status;
    let errs_forged = verify_dynamic_witness(
        "c1b_dynamic_forged_counts",
        &forged,
        native_exit,
        &native_stdout,
        &native_stderr,
        Ok(native_pmu),
        b"hello from minijit (ordinary glibc)\n",
        0,
    )
    .expect_err("C1b dynamic forged counts must fail on PMU mismatch");
    println!(
        "CONTROL[C1b_dynamic_forged_counts] caught {} defect(s): {:?}",
        errs_forged.len(),
        errs_forged
    );
    assert_eq!(errs_forged.len(), 1);
    assert!(errs_forged[0].contains("PMU mismatch"));

    // C1c: fail-closed NO_PMU control on dynamic verifier.
    let errs_nopmu = verify_dynamic_witness(
        "c1c_dynamic_no_pmu",
        &genuine,
        native_exit,
        &native_stdout,
        &native_stderr,
        Err("simulated missing PMU".to_string()),
        b"hello from minijit (ordinary glibc)\n",
        0,
    )
    .expect_err("C1c dynamic missing PMU must fail closed");
    println!("CONTROL[C1c_dynamic_no_pmu] caught: {errs_nopmu:?}");
    assert_eq!(errs_nopmu.len(), 1);
    assert!(errs_nopmu[0].contains("NO_PMU"));

    // C2: DenyWriteForControl refuses SYS_write to fd 1 with 0 stdout bytes.
    let (elf2, _deadline2) = deadline::dynamic_elf_spawn(&bin, &[]).expect("spawn C2 dynamic");
    let (res2, stdout2, _stderr2) = elf2.run_with_output(DynamicSyscallPolicy::DenyWriteForControl);
    assert!(
        matches!(res2, Err(RunError::Refuse(Refuse::NoHandler { .. }))),
        "C2 dynamic expected Refuse::NoHandler on SYS_write, got {res2:?}"
    );
    assert!(
        stdout2.is_empty(),
        "C2 dynamic must produce no stdout when write is refused: {stdout2:?}"
    );
    println!("CONTROL[C2_dynamic_deny_write] cleanly refused {res2:?}");

    // C3: fork() in ordinary glibc program refuses ThreadLifecycle by name.
    let fork_bin = guest_hello_fork(dir.path());
    let (elf3, _deadline3) =
        deadline::dynamic_elf_spawn(&fork_bin, &[]).expect("spawn C3 fork dynamic");
    let (res3, _stdout3, _stderr3) =
        elf3.run_with_output(DynamicSyscallPolicy::GlibcSingleThreaded);
    assert!(
        matches!(res3, Err(RunError::Refuse(Refuse::ThreadLifecycle { .. }))),
        "C3 dynamic expected Refuse::ThreadLifecycle on fork(), got {res3:?}"
    );
    println!("CONTROL[C3_dynamic_fork_refusal] cleanly refused {res3:?}");

    // C3d: mremap(..., MREMAP_FIXED, ...) refuses MappingPolicy by name so a
    // guest cannot remap onto a placed JIT arena or admitted code region.
    let mremap_bin = guest_mremap_fixed(dir.path());
    let (elf4, _deadline4) =
        deadline::dynamic_elf_spawn(&mremap_bin, &[]).expect("spawn C3d mremap_fixed dynamic");
    let (res4, _stdout4, _stderr4) =
        elf4.run_with_output(DynamicSyscallPolicy::GlibcSingleThreaded);
    assert!(
        matches!(res4, Err(RunError::Refuse(Refuse::MappingPolicy { .. }))),
        "C3d dynamic expected Refuse::MappingPolicy on MREMAP_FIXED, got {res4:?}"
    );
    println!("CONTROL[C3d_dynamic_mremap_fixed_refusal] cleanly refused {res4:?}");
}

/// The guest runs code in one page, then the kernel merges newly executable pages
/// around it. Code in the grown mapping must be read and translated from there.
#[test]
fn elf_code_mapping_that_grew_around_an_admitted_one_runs() {
    let _g = lock();
    let dir = TempDir::new("glibc-exec-merge");
    let bin = guest_exec_merge(dir.path());
    let native = run_native_elf(&bin, &[]);
    // `merged=1` is the guest's own reading of its maps: the case happened.
    let expected = (23, b"merged=1 mid=11 high=12\n".to_vec(), Vec::new());
    assert_eq!(native, expected, "native run");
    let (elf, _deadline) =
        deadline::dynamic_elf_spawn(&bin, &[]).expect("spawn exec-merge dynamic elf");
    let jit = elf
        .run(DynamicSyscallPolicy::GlibcSingleThreaded)
        .unwrap_or_else(|e| panic!("exec-merge guest refused: {e}"));
    assert_eq!((jit.exit_status, jit.stdout, jit.stderr), expected);
}

#[test]
fn elf_hello_ordinary_glibc_emulated_rseq_matches_pmu_and_seam() {
    let _g = lock();
    let dir = TempDir::new("glibc-rseq");
    let bin = guest_hello_rseq(dir.path());

    // Native Linux implements SYS_rseq (so `--expect-enosys` sees EINVAL and
    // exits 1), proving the `-ENOSYS` observed below came from dispatcher
    // emulation and could not come from native kernel execution.
    let (native_enosys_exit, _, _) = run_native_elf(&bin, &["--expect-enosys"]);
    assert_eq!(
        native_enosys_exit, 1,
        "native kernel SYS_rseq must not return -ENOSYS"
    );

    let (native_exit, native_stdout, native_stderr) = run_native_elf(&bin, &[]);
    let (elf, _deadline) = deadline::dynamic_elf_spawn(&bin, &["--expect-enosys"])
        .expect("spawn rseq dynamic elf under minijit");
    let pmu_fd = perf_open(elf.pid());
    let before = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    let jit = elf
        .run(DynamicSyscallPolicy::GlibcSingleThreaded)
        .unwrap_or_else(|e| panic!("hello_rseq_glibc: dynamic minijit run failed: {e}"));
    let after = pmu_fd
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|&fd| perf_read(fd));
    perf_close(pmu_fd);
    let pmu_delta = perf_delta(before, after);

    let ec = &jit.exit_counts;
    let rseq_count = ec
        .syscall_nrs
        .get(&(libc::SYS_rseq as u32))
        .copied()
        .unwrap_or(0);
    println!(
        "WITNESS[hello_rseq_glibc]: exit={} regions={} arenas={} blocks={}=>{} \
         poll_entries={} branches={} insns={} exits={} syscalls={} rseq_emulated={} \
         seam=(step={},orig={:?},cont={},cont_sysc={}) pmu={:?} expected_pmu={} stdout={:?}",
        jit.exit_status,
        ec.regions_admitted,
        ec.arenas_placed,
        ec.initial_blocks_translated,
        ec.blocks_translated,
        ec.poll_entries,
        jit.branches,
        jit.instructions,
        jit.exits,
        ec.syscalls,
        rseq_count,
        ec.single_steps,
        ec.original_step_attempts,
        ec.cont_requests,
        ec.cont_syscall_requests,
        pmu_delta,
        jit.branches + ec.poll_entries,
        String::from_utf8_lossy(&jit.stdout),
    );
    assert!(
        rseq_count >= 1,
        "expected >= 1 emulated SYS_rseq, got {rseq_count}"
    );
    assert_eq!(
        ec.cont_syscall_requests,
        2 * (ec.syscalls - rseq_count),
        "each emulated SYS_rseq must subtract 2 PTRACE_SYSCALL resumes"
    );
    assert!(
        ec.cont_syscall_requests < 2 * ec.syscalls,
        "emulated SYS_rseq must issue strictly fewer PTRACE_SYSCALL resumes than 2 * syscalls"
    );
    if let Err(errs) = verify_dynamic_witness(
        "hello_rseq_glibc",
        &jit,
        native_exit,
        &native_stdout,
        &native_stderr,
        pmu_delta,
        b"hello from minijit (glibc rseq ENOSYS)\n",
        0,
    ) {
        panic!(
            "dynamic witness FAILED for hello_rseq_glibc:\n{}",
            errs.join("\n")
        );
    }
}

/// An unlisted syscall refuses with its number, and nothing past it runs.
/// The guest's `kill(pid, 0)` succeeds natively, so the native run is what
/// proves the call was really reached and really would have returned.
#[test]
fn elf_unlisted_syscall_refuses_with_its_number() {
    let _g = lock();
    let dir = TempDir::new("glibc-unlisted-syscall");
    let bin = guest_unlisted_syscall(dir.path());
    assert_eq!(
        run_native_elf(&bin, &[]),
        (0, b"before\nafter\n".to_vec(), Vec::new()),
        "native run"
    );
    let (elf, _deadline) =
        deadline::dynamic_elf_spawn(&bin, &[]).expect("spawn unlisted-syscall dynamic elf");
    let (res, stdout, stderr) = elf.run_with_output(DynamicSyscallPolicy::GlibcSingleThreaded);
    let Err(RunError::Refuse(Refuse::SyscallNotAllowed { nr, .. })) = res else {
        panic!("expected Refuse::SyscallNotAllowed on kill, got {res:?}");
    };
    assert_eq!(nr, libc::SYS_kill as u32, "refused syscall number");
    assert_eq!(stdout, b"before\n", "only the line before the call");
    assert!(stderr.is_empty(), "guest stderr: {stderr:?}");
}

/// Run one dynamic guest translated, refusing to let a refusal read as a
/// result, and hand back what a native run hands back.
fn run_dynamic_elf(bin: &Path, args: &[&str], what: &str) -> (i32, Vec<u8>, Vec<u8>) {
    let (elf, _deadline) = deadline::dynamic_elf_spawn(bin, args)
        .unwrap_or_else(|e| panic!("spawn {what} dynamic elf: {e}"));
    let jit = elf
        .run(DynamicSyscallPolicy::GlibcSingleThreaded)
        .unwrap_or_else(|e| panic!("{what} guest refused: {e}"));
    (jit.exit_status, jit.stdout, jit.stderr)
}

/// The identity, duplication and filesystem questions an ordinary program
/// asks first run translated, with the same answers the kernel gives
/// natively. The guest prints relations and errnos rather than pids, so
/// the two runs have to match byte for byte.
#[test]
fn elf_query_syscalls_match_native() {
    let _g = lock();
    let dir = TempDir::new("glibc-query-syscalls");
    let bin = guest_query_syscalls(dir.path());
    let native = run_native_elf(&bin, &[]);
    assert_eq!(native.0, 0, "native run: {native:?}");
    assert!(
        native
            .1
            .starts_with(b"dup\nppid=1 pgrp=1 dup=1 dup_write=4 statfs=0 "),
        "the guest really made the calls: {:?}",
        String::from_utf8_lossy(&native.1)
    );
    assert_eq!(run_dynamic_elf(&bin, &[], "query-syscalls"), native);
}

/// `prctl` runs for the option a listing needs and refuses the rest by
/// name. Admitting the call wholesale would also admit the options that
/// break tracing, so the refusing half is the point of this test.
#[test]
fn elf_prctl_runs_named_option_and_refuses_the_rest() {
    let _g = lock();
    let dir = TempDir::new("glibc-prctl");
    let bin = guest_prctl(dir.path());
    let native = run_native_elf(&bin, &[]);
    assert_eq!(native.0, 0, "native capbset run: {native:?}");
    assert_eq!(run_dynamic_elf(&bin, &[], "prctl capbset"), native);

    assert_eq!(
        run_native_elf(&bin, &["dumpable"]),
        (0, b"before\ndumpable=0\n".to_vec(), Vec::new()),
        "PR_SET_DUMPABLE succeeds natively"
    );
    let (elf, _deadline) =
        deadline::dynamic_elf_spawn(&bin, &["dumpable"]).expect("spawn prctl dynamic elf");
    let (res, stdout, _stderr) = elf.run_with_output(DynamicSyscallPolicy::GlibcSingleThreaded);
    let Err(RunError::Refuse(Refuse::SyscallArgumentNotAllowed { nr, argument, .. })) = res else {
        panic!("expected Refuse::SyscallArgumentNotAllowed on PR_SET_DUMPABLE, got {res:?}");
    };
    assert_eq!(nr, libc::SYS_prctl as u32);
    assert_eq!(argument, 4, "PR_SET_DUMPABLE");
    assert_eq!(stdout, b"before\n", "only the line before the call");
}

/// A Unix-socket peer the test owns, answering `connections` requests the
/// way a lookup daemon would: it reads the request and sends the reply
/// with a descriptor attached through `SCM_RIGHTS`. Bounded, so a guest
/// that never connects can't leave the test waiting.
fn serve_socket_peer(path: &Path, connections: usize) {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixListener;

    let listener = UnixListener::bind(path).expect("bind socket peer");
    listener
        .set_nonblocking(true)
        .expect("nonblocking socket peer");
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let mut served = 0;
        while served < connections && std::time::Instant::now() < deadline {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                }
                Err(_) => return,
            };
            let mut request = [0u8; 4];
            if stream.read_exact(&mut request).is_err() || &request != b"ping" {
                return;
            }
            let null = std::fs::File::open("/dev/null").expect("open /dev/null to pass");
            let reply = b"pong";
            let mut iov = libc::iovec {
                iov_base: reply.as_ptr() as *mut libc::c_void,
                iov_len: reply.len(),
            };
            let mut control = [0u8; 64];
            // SAFETY: `msg` points at `iov` and `control`, both of which
            // outlive the call, and the control buffer is larger than one
            // descriptor needs. `null` stays open until `sendmsg` returns,
            // which is what makes the passed descriptor valid.
            unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
                msg.msg_controllen = libc::CMSG_SPACE(4) as usize;
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(4) as usize;
                std::ptr::copy_nonoverlapping(
                    &null.as_raw_fd(),
                    libc::CMSG_DATA(cmsg) as *mut i32,
                    1,
                );
                libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
            }
            served += 1;
        }
    });
}

/// The lookup shape runs translated against a peer the test provides, so
/// nothing here depends on a system daemon. The descriptor in the reply
/// matters as much as the bytes: that's how a lookup cache arrives.
#[test]
fn elf_socket_lookup_shape_matches_native() {
    let _g = lock();
    let dir = TempDir::new("glibc-socket");
    let bin = guest_socket(dir.path());
    let path = dir.path().join("sock");
    serve_socket_peer(&path, 2);
    let arg = path.to_str().expect("socket path is UTF-8");
    let native = run_native_elf(&bin, &[arg]);
    assert_eq!(
        native,
        (0, b"reply=pong n=4 got_fd=1\n".to_vec(), Vec::new()),
        "native run"
    );
    assert_eq!(run_dynamic_elf(&bin, &[arg], "socket"), native);
}

/// A handler the program never receives isn't a reason to refuse it, and a
/// handler it would receive must never run. The faulting half carries the
/// weight here: natively the marker prints, and translated it can't.
#[test]
fn elf_handler_installs_but_delivery_refuses() {
    let _g = lock();
    let dir = TempDir::new("glibc-handler");
    let bin = guest_handler(dir.path());
    let native = run_native_elf(&bin, &[]);
    assert_eq!(
        native,
        (0, b"installed=1 marker_absent=1\n".to_vec(), Vec::new()),
        "native run"
    );
    assert_eq!(run_dynamic_elf(&bin, &[], "handler install"), native);

    assert_eq!(
        run_native_elf(&bin, &["fault"]),
        (42, b"before\nhandler\n".to_vec(), Vec::new()),
        "the handler really runs natively"
    );
    let (elf, _deadline) =
        deadline::dynamic_elf_spawn(&bin, &["fault"]).expect("spawn handler dynamic elf");
    let (res, stdout, stderr) = elf.run_with_output(DynamicSyscallPolicy::GlibcSingleThreaded);
    let Err(RunError::Refuse(Refuse::SignalOwnership { signum, .. })) = res else {
        panic!("expected Refuse::SignalOwnership on SIGSEGV delivery, got {res:?}");
    };
    assert_eq!(signum, libc::SIGSEGV);
    assert_eq!(
        stdout, b"before\n",
        "no handler marker, nothing past the fault"
    );
    assert!(stderr.is_empty(), "guest stderr: {stderr:?}");
}

/// A cyclic working set under a cache too small for it. Stages come
/// back after eviction through direct edges, returns and a
/// function-pointer table, and the PMU equation still has to hold
/// exactly, because the counters live in the tracer and a flush
/// happens while the guest is stopped.
#[test]
fn elf_cache_eviction_cycles_and_matches_pmu() {
    let _g = lock();
    let dir = TempDir::new("glibc-cache-cycle");
    let bin = guest_cache_cycle(dir.path());
    let native = run_native_elf(&bin, &[]);
    assert_eq!(native.0, 0, "native cycle: {native:?}");
    let (jit, _, _) = run_dynamic_elf_witnessed_capped(
        "cache_cycle_eviction",
        &bin,
        &[],
        &native.1,
        0,
        Some(32 * 1024),
    );
    let ec = &jit.exit_counts;
    println!(
        "EVICTION: flushes={} translations={} live={} discovered={}",
        ec.cache_flushes,
        ec.blocks_translated,
        ec.blocks_live,
        ec.discovered_indirect_targets.len()
    );
    assert!(
        ec.cache_flushes >= 2,
        "the small cache had to evict repeatedly: {ec:?}"
    );
    assert!(
        ec.blocks_translated > ec.blocks_live,
        "cumulative translations exceed the live cache: {ec:?}"
    );
    let mut targets = ec.discovered_indirect_targets.clone();
    targets.sort_unstable();
    targets.dedup();
    assert_eq!(
        targets.len(),
        ec.discovered_indirect_targets.len(),
        "rediscovered targets aren't recorded twice"
    );
}

/// Masked integer moves cross a page boundary with only the readable
/// elements masked in. The faulting half carries the weight: natively
/// a masked-in element in the PROT_NONE page runs the handler, and
/// translated it has to refuse at the delivery stop.
#[test]
fn elf_masked_integer_moves_cross_a_page_and_fault_by_name() {
    let _g = lock();
    let dir = TempDir::new("glibc-maskmov");
    let bin = guest_maskmov(dir.path());
    let native = run_native_elf(&bin, &[]);
    assert!(
        native.0 == 0 && native.1.starts_with(b"maskmov=exercised "),
        "this host must exercise AVX2 masked moves, not skip them: {native:?}"
    );
    assert_eq!(run_dynamic_elf(&bin, &[], "maskmov"), native);

    assert_eq!(
        run_native_elf(&bin, &["fault"]),
        (42, b"before\nhandler\n".to_vec(), Vec::new()),
        "a masked-in PROT_NONE element really faults natively"
    );
    let (elf, _deadline) =
        deadline::dynamic_elf_spawn(&bin, &["fault"]).expect("spawn maskmov dynamic elf");
    let (res, stdout, stderr) = elf.run_with_output(DynamicSyscallPolicy::GlibcSingleThreaded);
    let Err(RunError::Refuse(Refuse::SignalOwnership { signum, .. })) = res else {
        panic!("expected SignalOwnership on the masked fault, got {res:?}");
    };
    assert_eq!(signum, libc::SIGSEGV);
    assert_eq!(stdout, b"before\n", "no handler marker");
    assert!(stderr.is_empty(), "guest stderr: {stderr:?}");
}

#[test]
fn spawn_census() {
    deadline::spawn_census(include_str!("elf_hello.rs"), "elf_hello.rs");
}

#[test]
fn bound_census() {
    deadline::bound_census(
        include_str!("elf_hello.rs"),
        "elf_hello.rs",
        &["spawn_census", "bound_census"],
    );
}
