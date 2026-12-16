/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The attach-mode stretch driver (test seams only).
//!
//! It drives a budget stretch in a process the caller already traces
//! and whose arena the caller placed: no remote child, no mailbox, no
//! setup report and no signal-action dump. The caller (the test
//! harness) spawns the host, which stops itself under ptrace, then
//! places the arena with `crate::inject::place_arena` (one `mmap`,
//! then one `mprotect` of the code part to RX) and builds an
//! [`AttachedExecutable`]. That queries the host's 64 signal actions
//! through [`inject_syscall`] and wraps a `RemoteExecutable` built
//! over the attached tracee, so the stretch engine is the remote
//! engine's own code, unchanged.
//!
//! `AttachedExecutable` is concrete over the in-crate tracee (through
//! [`AttachTracee`]), not generic over any [`Tracee`]; a later change, with other
//! tracees, would revisit that. It never kills, reaps or detaches the
//! host: the caller owns its lifetime.
//!
//! The patch site and the syscall errno decoding live in
//! `crate::inject` and are re-exported here, beside the crate's
//! `ArenaPlacement`. [`inject_syscall`] stays here as a test-seams
//! adapter with its earlier signature, over
//! `crate::inject::inject_syscall`, and [`attach_refusal`] gives its
//! rule for an injection's error.

pub use crate::ArenaPlacement;
use crate::exec::{BudgetStop, Outcome, RunError};
use crate::inject::InjectError;
pub use crate::inject::{PatchSite, syscall_errno};
use crate::o1::ChildInfo;
use crate::refuse::Refuse;
use crate::remote::{GuestAction, RemoteChildInfo, RemoteExecutable, SignalRegistry};
use crate::state::{GuestState, JitData};
use crate::tracee::{AttachTracee, Errno, Tracee};
use crate::types::{CountProfile, RegionFacts};

fn seam(operation: &'static str) -> impl FnOnce(Errno) -> Refuse {
    move |Errno(errno)| Refuse::RemoteSubstrate { operation, errno }
}

/// The attach path's injection: `crate::inject::inject_syscall`, with
/// the earlier `Result<u64, Refuse>` signature. `Ok(rax)` passes
/// through unchanged; a refusal becomes [`attach_refusal`]'s. Test
/// seams only, like this whole module.
pub fn inject_syscall<T: Tracee>(
    tracee: &T,
    site: &PatchSite,
    nr: u64,
    args: [u64; 6],
) -> Result<u64, Refuse> {
    crate::inject::inject_syscall(tracee, site, nr, args).map_err(attach_refusal)
}

/// The attach path's refusal for an injection's error (the
/// integration tests' arena placement uses it too):
/// - a refusal that left the site restored returns its own refusal;
/// - a refusal that did NOT leave the site restored returns
///   `Refuse::RemoteSubstrate` "attach inject: the site bytes were not
///   restored", whatever its own refusal was, so the unrestored state
///   is never hidden behind another name.
pub fn attach_refusal(e: InjectError) -> Refuse {
    if e.restored {
        e.refusal
    } else {
        Refuse::RemoteSubstrate {
            operation: "attach inject: the site bytes were not restored",
            errno: 0,
        }
    }
}

/// A budgeted (or plain) direct-block executable over an attached
/// host: the remote engine, run in a process the caller traces and
/// owns, with an arena the caller placed.
pub struct AttachedExecutable {
    inner: RemoteExecutable,
    arena: ArenaPlacement,
    region: RegionFacts,
    entry: u64,
    profile: CountProfile,
}

impl AttachedExecutable {
    /// Build the executable AFTER the arena exists. It refuses by name
    /// on a bad placement or if `region.base` is not the host's
    /// `base`. It reads the signal-action mirror itself: for each
    /// signal 1..=64, `rt_sigaction(sig, NULL, scratch, 8)` through
    /// [`inject_syscall`], with `scratch` the JitData scratch in the
    /// placed data region, then the four words handler, flags,
    /// restorer and mask read back. No action is assumed default.
    pub fn new(
        tracee: AttachTracee,
        site: &PatchSite,
        arena: ArenaPlacement,
        host: &ChildInfo,
        region: RegionFacts,
        entry: u64,
        profile: CountProfile,
    ) -> Result<Self, Refuse> {
        arena.check()?;
        if region.base != host.base {
            return Err(Refuse::Unrelocatable {
                src_pc: entry,
                reason: "attach region base does not match the host's fixture mapping",
            });
        }
        let scratch = arena.data_addr + core::mem::offset_of!(JitData, scratch) as u64;
        let mut actions = [GuestAction::default(); 65];
        for (sig, slot) in actions.iter_mut().enumerate().skip(1) {
            let rax = inject_syscall(
                &tracee,
                site,
                libc::SYS_rt_sigaction as u64,
                [sig as u64, 0, scratch, 8, 0, 0],
            )?;
            if rax != 0 {
                return Err(Refuse::RemoteSubstrate {
                    operation: "attach: rt_sigaction query",
                    errno: syscall_errno(rax).unwrap_or(0),
                });
            }
            let mut words = [0u8; 32];
            tracee
                .read_mem(scratch, &mut words)
                .map_err(seam("attach: read an rt_sigaction answer"))?;
            let w = |i: usize| u64::from_le_bytes(words[i * 8..i * 8 + 8].try_into().unwrap());
            *slot = GuestAction {
                handler: w(0),
                flags: w(1),
                restorer: w(2),
                sa_mask: w(3),
            };
        }
        let info = RemoteChildInfo {
            base: host.base,
            stack_top: host.stack_top,
            data: host.data,
            dst: host.dst,
            src: host.src,
            arena_base: arena.code_base,
            mailbox: 0,
        };
        let inner = RemoteExecutable::attach_inner(tracee.0, info, actions)?;
        Ok(AttachedExecutable {
            inner,
            arena,
            region,
            entry,
            profile,
        })
    }

    /// The placement this executable runs in.
    pub fn arena(&self) -> ArenaPlacement {
        self.arena
    }

    /// Translate for the placed arena and install it, UNBUDGETED (the
    /// W2 positive control): `prepare_attached` with `rcb_budget`
    /// false. One-shot.
    pub fn prepare(&mut self) -> Result<(), Refuse> {
        self.inner
            .prepare_attached(&self.region, self.entry, self.profile, false)
    }

    /// As [`AttachedExecutable::prepare`], with the remaining-RCB
    /// budget check in every branch credit stub; such an executable
    /// runs only through [`AttachedExecutable::run_budgeted`].
    pub fn prepare_budgeted(&mut self) -> Result<(), Refuse> {
        self.inner
            .prepare_attached(&self.region, self.entry, self.profile, true)
    }

    /// The initial state as the remote engine builds it: RSP = the
    /// host's stack top, RFLAGS = 0x202, RIP = the host's base.
    pub fn initial_state(&self) -> GuestState {
        self.inner.initial_state()
    }

    /// The remote engine's unbudgeted run, unchanged.
    pub fn run(&mut self, state: GuestState, return_sentinel: u64) -> Result<Outcome, RunError> {
        self.inner.run(state, return_sentinel)
    }

    /// The remote engine's budgeted run, unchanged.
    pub fn run_budgeted(
        &mut self,
        state: GuestState,
        return_sentinel: u64,
        target: u64,
    ) -> Result<BudgetStop, RunError> {
        self.inner.run_budgeted(state, return_sentinel, target)
    }

    /// `PTRACE_SINGLESTEP` requests since the last budget run started
    /// (the W2 witness), from the remote engine's own counter.
    pub fn single_steps_for_test(&self) -> u64 {
        self.inner.single_steps_for_test()
    }

    /// Original instructions run to a planted int3 since the last
    /// budget run started (the other half of the sum W2 judges), from
    /// the remote engine's own counter.
    pub fn breakpoint_steps_for_test(&self) -> u64 {
        self.inner.breakpoint_steps_for_test()
    }

    /// Read host memory (the harness's read-back).
    pub fn read_mem(&self, addr: u64, buf: &mut [u8]) -> bool {
        self.inner.read_mem(addr, buf)
    }

    /// The queried signal-action mirror, for the harness's comparison
    /// with the host's `/proc` `SigCgt` and `SigIgn` before any
    /// stretch.
    pub fn registry(&self) -> &SignalRegistry {
        self.inner.registry()
    }
}

#[cfg(test)]
mod tests {
    //! Refusing cases for the attach driver's own guards: each
    //! `ArenaPlacement::check` refusal by its exact name and the exact
    //! layout accepted, the two refusals `AttachedExecutable::new` makes
    //! before any ptrace request, and the injection adapter's two arms
    //! (#5c). No host is spawned or traced. (The `syscall_errno` cases
    //! moved to `inject::tests` with their code.)

    use super::*;

    use crate::exec::CODE_CAP;
    use crate::tracee::{PtraceTracee, ScriptedTracee};
    use crate::types::Generation;

    /// A pid no process can have (Linux caps pid_max at 2^22). If a
    /// guard in `AttachedExecutable::new` is removed, the call reaches
    /// the injection, which refuses before any request of the tracee:
    /// the zeroed site's `orig_rax` is not -1. No process is touched.
    const NO_PID: i32 = i32::MAX;

    const CODE: u64 = 0x7000_0000_0000;
    const DATA: u64 = CODE + CODE_CAP as u64;
    const JD: usize = core::mem::size_of::<JitData>();

    const SHORT_CODE: Refuse = Refuse::Arch {
        what: "attach arena: code region shorter than CODE_CAP",
    };
    const NOT_AT_CAP: Refuse = Refuse::Arch {
        what: "attach arena: data region does not follow the code at CODE_CAP",
    };
    const SHORT_DATA: Refuse = Refuse::Arch {
        what: "attach arena: data region shorter than JitData",
    };

    fn placement(code_len: usize, data_addr: u64, data_len: usize) -> ArenaPlacement {
        ArenaPlacement {
            code_base: CODE,
            code_len,
            data_addr,
            data_len,
        }
    }

    #[test]
    fn check_accepts_the_exact_placement() {
        assert_eq!(placement(CODE_CAP, DATA, JD).check(), Ok(()));
    }

    #[test]
    fn check_refuses_short_code() {
        assert_eq!(placement(CODE_CAP - 1, DATA, JD).check(), Err(SHORT_CODE));
    }

    #[test]
    fn check_refuses_data_not_at_code_cap() {
        assert_eq!(placement(CODE_CAP, DATA - 1, JD).check(), Err(NOT_AT_CAP));
        assert_eq!(placement(CODE_CAP, DATA + 1, JD).check(), Err(NOT_AT_CAP));
    }

    #[test]
    fn check_refuses_short_data() {
        assert_eq!(placement(CODE_CAP, DATA, JD - 1).check(), Err(SHORT_DATA));
    }

    fn site() -> PatchSite {
        PatchSite {
            rip: 0,
            orig: [0; 3],
            // SAFETY: user_regs_struct holds only integers, so all-zero is valid.
            regs: unsafe { core::mem::zeroed() },
        }
    }

    fn new_with(arena: ArenaPlacement, region_base: u64) -> Option<Refuse> {
        let host = ChildInfo {
            base: 0x0010_0000,
            ..ChildInfo::default()
        };
        let region = RegionFacts {
            base: region_base,
            bytes: vec![0x90],
            generation: Generation(1),
            immutable_private: true,
        };
        AttachedExecutable::new(
            AttachTracee(PtraceTracee::new(NO_PID)),
            &site(),
            arena,
            &host,
            region,
            region_base,
            CountProfile::Branches,
        )
        .err()
    }

    #[test]
    fn new_refuses_a_bad_arena_before_any_ptrace() {
        let bad = placement(CODE_CAP - 1, DATA, JD);
        assert_eq!(new_with(bad, 0x0010_0000), Some(SHORT_CODE));
    }

    #[test]
    fn new_refuses_a_region_base_mismatch_before_any_ptrace() {
        let mismatch = Refuse::Unrelocatable {
            src_pc: 0x0020_0000,
            reason: "attach region base does not match the host's fixture mapping",
        };
        let exact = placement(CODE_CAP, DATA, JD);
        assert_eq!(new_with(exact, 0x0020_0000), Some(mismatch));
    }

    /// #5c: the adapter never hides an unrestored site. On #4's script
    /// (a tracee that refuses every request, so the patch write and the
    /// restore write both fail) it returns its own named refusal. On a
    /// refusal that left the site restored (a number outside the closed
    /// set) it returns that refusal itself.
    #[test]
    fn adapter_refuses_by_name_when_the_site_is_not_restored() {
        let mut regs = site().regs;
        regs.orig_rax = u64::MAX;
        let signal_stop = PatchSite { regs, ..site() };
        let tracee = ScriptedTracee::refusing(libc::ENOSYS);
        assert_eq!(
            inject_syscall(&tracee, &signal_stop, libc::SYS_mmap as u64, [0; 6]),
            Err(Refuse::RemoteSubstrate {
                operation: "attach inject: the site bytes were not restored",
                errno: 0,
            }),
            "ASSERT[#5c:unrestored] an unrestored site must give the adapter's own refusal"
        );
        let tracee = ScriptedTracee::refusing(libc::ENOSYS);
        assert_eq!(
            inject_syscall(&tracee, &signal_stop, libc::SYS_kill as u64, [0; 6]),
            Err(Refuse::RemoteSubstrate {
                operation: "inject: syscall number outside the closed set",
                errno: 0,
            }),
            "ASSERT[#5c:restored] a restored refusal must pass through unchanged"
        );
    }
}
