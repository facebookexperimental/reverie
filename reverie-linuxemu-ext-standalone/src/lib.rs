/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The LinuxEmu standalone extension: the syscall handlers a run
//! needs when no tool is there to decide those calls.
//!
//! LinuxEmu's core leaves a set of calls unanswered because a tool
//! decides them on every backend, and it keeps no second copy of
//! those answers. This crate is where a standalone composition gets
//! them instead. Its handlers read core-owned state through the
//! narrow extension context, so a standalone answer can't drift
//! from what the core itself enforces, and a composition whose tool
//! decides the calls never links this crate at all.
//!
//! It answers `getpgrp` and the identity calls: who the guest is,
//! which groups it carries, and the changes Linux would refuse or
//! apply as no-ops. Limits and topology follow once the core state
//! they read exists; until then a standalone run records those calls
//! as unimplemented rather than answering them with invented values.
//! `seccomp` will never live here, because the core refuses it in
//! every composition.

#![cfg(target_arch = "x86_64")]
#![forbid(unsafe_code)]

use std::any::Any;
use std::sync::Arc;

use reverie_linuxemu::credentials::LauncherIdentity;
use reverie_linuxemu::credentials::LauncherIdentityError;
use reverie_linuxemu::credentials::ResourceLimit;
use reverie_linuxemu::extension::Errno;
use reverie_linuxemu::extension::ExtensionClone;
use reverie_linuxemu::extension::ExtensionCtx;
use reverie_linuxemu::extension::ExtensionOutcome;
use reverie_linuxemu::extension::ExtensionRegistrationError;
use reverie_linuxemu::extension::ExtensionSlotId;
use reverie_linuxemu::extension::ExtensionState;
use reverie_linuxemu::extension::ExtensionTable;
use reverie_linuxemu::extension::ExtensionTableBuilder;
use reverie_linuxemu::extension::UnsupportedOperation;
use reverie_linuxemu::extension::UnsupportedRefusal;

/// This extension keeps no per-task state yet: every answer it gives
/// comes from core state the context exposes, which is the point of
/// the seam. A handler that needs private state of its own, such as
/// a `membarrier` registration bit, is what would change this.
#[derive(Debug)]
struct StandaloneState;

impl ExtensionState for StandaloneState {
    fn on_clone(&self, _clone: ExtensionClone) -> Box<dyn ExtensionState> {
        Box::new(StandaloneState)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

fn factory() -> Box<dyn ExtensionState> {
    Box::new(StandaloneState)
}

/// `getpgrp(2)`: the calling task's process-group id. Linux defines
/// no error for this call, and the core's pgid is the same group its
/// group signals find, so there's nothing to refuse.
fn getpgrp(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    ExtensionOutcome::Handled(i64::from(ctx.pgid()))
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review the standalone identity calls against the
// measured native runs, capable and incapable.

const CAP_SETGID: u64 = 1 << 6;
const CAP_SETUID: u64 = 1 << 7;

fn handled(value: i64) -> ExtensionOutcome {
    ExtensionOutcome::Handled(value)
}

fn errno(error: libc::c_int) -> ExtensionOutcome {
    handled(-i64::from(error))
}

/// A change Linux would really make. The core ends a standalone run
/// on this name, since nobody else collects it.
fn refused(diagnostic: &'static str) -> ExtensionOutcome {
    ExtensionOutcome::Refused(UnsupportedRefusal::new(
        UnsupportedOperation::Credentials,
        Errno::ENOSYS,
        diagnostic,
    ))
}

/// The identity a handler here was registered under. Registration
/// only succeeds on a standalone builder, and that builder requires
/// one, so this can't be absent.
fn identity<'a>(ctx: &'a ExtensionCtx<'_>) -> &'a LauncherIdentity {
    ctx.identity()
        .expect("standalone handlers have an identity")
}

fn getuid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    handled(i64::from(identity(ctx).uid()))
}

fn getgid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    handled(i64::from(identity(ctx).gid()))
}

/// Three stores in Linux's order, so a bad pointer leaves the earlier
/// ones in place and never reaches the later ones.
fn getres(ctx: &mut ExtensionCtx<'_>, id: u32) -> ExtensionOutcome {
    for address in &ctx.args()[..3] {
        if ctx.copy_to_user(*address, &id.to_ne_bytes()).is_err() {
            return errno(libc::EFAULT);
        }
    }
    handled(0)
}

fn getresuid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let id = identity(ctx).uid();
    getres(ctx, id)
}

fn getresgid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let id = identity(ctx).gid();
    getres(ctx, id)
}

/// One setter's decision. `wanted` holds the IDs the call named, with
/// -1 already removed where it means "leave it"; -1 reaching here is
/// a call Linux itself refuses.
fn settle(
    ctx: &ExtensionCtx<'_>,
    current: u32,
    capability: u64,
    wanted: &[u32],
    diagnostic: &'static str,
) -> ExtensionOutcome {
    if wanted.iter().all(|id| *id == current) {
        return handled(0);
    }
    if ctx.effective_capabilities() & capability == 0 {
        errno(libc::EPERM)
    } else {
        refused(diagnostic)
    }
}

fn named(args: &[u64], count: usize) -> Vec<u32> {
    args[..count]
        .iter()
        .map(|arg| *arg as u32)
        .filter(|id| *id != u32::MAX)
        .collect()
}

/// `setuid` and `setgid` don't take -1 as "leave it"; Linux gives
/// EINVAL for it whoever asks.
fn set_one(
    ctx: &mut ExtensionCtx<'_>,
    current: u32,
    capability: u64,
    diagnostic: &'static str,
) -> ExtensionOutcome {
    let wanted = ctx.args()[0] as u32;
    if wanted == u32::MAX {
        return errno(libc::EINVAL);
    }
    settle(ctx, current, capability, &[wanted], diagnostic)
}

fn setuid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let current = identity(ctx).uid();
    set_one(
        ctx,
        current,
        CAP_SETUID,
        "setuid would change the guest's user ID",
    )
}

fn setgid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let current = identity(ctx).gid();
    set_one(
        ctx,
        current,
        CAP_SETGID,
        "setgid would change the guest's group ID",
    )
}

macro_rules! setters {
    ($($name:ident, $id:ident, $cap:expr, $count:expr, $why:expr);* $(;)?) => {
        $(fn $name(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
            let current = identity(ctx).$id();
            let wanted = named(&ctx.args(), $count);
            settle(ctx, current, $cap, &wanted, $why)
        })*
    };
}

setters! {
    setreuid, uid, CAP_SETUID, 2, "setreuid would change the guest's user ID";
    setregid, gid, CAP_SETGID, 2, "setregid would change the guest's group ID";
    setresuid, uid, CAP_SETUID, 3, "setresuid would change the guest's user ID";
    setresgid, gid, CAP_SETGID, 3, "setresgid would change the guest's group ID";
}

/// Linux never reports an error here: an unprivileged caller simply
/// gets its current ID back, which is also how programs ask. A
/// capable change is real, though, so it's refused by name.
fn setfs(
    ctx: &mut ExtensionCtx<'_>,
    current: u32,
    capability: u64,
    diagnostic: &'static str,
) -> ExtensionOutcome {
    let wanted = ctx.args()[0] as u32;
    if wanted == u32::MAX || wanted == current || ctx.effective_capabilities() & capability == 0 {
        handled(i64::from(current))
    } else {
        refused(diagnostic)
    }
}

fn setfsuid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let current = identity(ctx).uid();
    setfs(
        ctx,
        current,
        CAP_SETUID,
        "setfsuid would change the guest's filesystem user ID",
    )
}

fn setfsgid(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let current = identity(ctx).gid();
    setfs(
        ctx,
        current,
        CAP_SETGID,
        "setfsgid would change the guest's filesystem group ID",
    )
}

/// `setgroups(2)` in Linux's order: permission first, then the count,
/// then the entries one by one, so whichever of a bad entry and an
/// unreadable one comes first decides the errno. The same groups in
/// any order change nothing, because Linux sorts them; a duplicate
/// is a change, because Linux keeps both copies.
fn setgroups(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    if ctx.effective_capabilities() & CAP_SETGID == 0 {
        return errno(libc::EPERM);
    }
    let count = ctx.args()[0] as i32;
    if !(0..=65_536).contains(&count) {
        return errno(libc::EINVAL);
    }
    let mut wanted = Vec::with_capacity(count as usize);
    for index in 0..count as u64 {
        let mut bytes = [0; 4];
        let Some(address) = ctx.args()[1].checked_add(index * 4) else {
            return errno(libc::EFAULT);
        };
        if ctx.read_exact(address, &mut bytes).is_err() {
            return errno(libc::EFAULT);
        }
        let group = u32::from_ne_bytes(bytes);
        if group == u32::MAX {
            return errno(libc::EINVAL);
        }
        wanted.push(group);
    }
    let mut current = identity(ctx).groups().to_vec();
    wanted.sort_unstable();
    current.sort_unstable();
    if wanted == current {
        handled(0)
    } else {
        refused("setgroups would change the guest's supplementary groups")
    }
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review standalone resource limits, especially the
// stack's layout number and the limits nothing enforces yet.

const CAP_SYS_RESOURCE: u64 = 1 << 24;

fn read_limit(ctx: &ExtensionCtx<'_>, address: u64) -> Option<ResourceLimit> {
    let mut bytes = [0; 16];
    ctx.read_exact(address, &mut bytes).ok()?;
    Some(ResourceLimit {
        current: u64::from_ne_bytes(bytes[..8].try_into().ok()?),
        maximum: u64::from_ne_bytes(bytes[8..].try_into().ok()?),
    })
}

fn write_limit(ctx: &ExtensionCtx<'_>, address: u64, limit: ResourceLimit) -> bool {
    let mut bytes = limit.current.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&limit.maximum.to_ne_bytes());
    ctx.copy_to_user(address, &bytes).is_ok()
}

/// One limit change in Linux's order: the resource, then the new
/// limit's own shape, then permission to raise the hard one. A limit
/// state doesn't carry refuses a real change rather than storing
/// decoration, and AS and DATA are among those until the memory
/// accounting settles.
fn change_limit(
    ctx: &mut ExtensionCtx<'_>,
    resource: i32,
    wanted: ResourceLimit,
) -> Result<ResourceLimit, ExtensionOutcome> {
    let mut limits = ctx
        .resource_limits()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let Some(previous) = limits.get(resource) else {
        return Err(errno(libc::EINVAL));
    };
    if wanted.current > wanted.maximum {
        return Err(errno(libc::EINVAL));
    }
    if wanted == previous {
        return Ok(previous);
    }
    if resource == libc::RLIMIT_NOFILE as i32 && wanted.maximum > 1 << 20 {
        return Err(errno(libc::EPERM));
    }
    if wanted.maximum > previous.maximum && ctx.effective_capabilities() & CAP_SYS_RESOURCE == 0 {
        return Err(errno(libc::EPERM));
    }
    if limits.set(resource, wanted) {
        Ok(previous)
    } else {
        // Linux would really make this change, so a bare errno would
        // be a lie and the run's refusal list would never see it.
        Err(ExtensionOutcome::Refused(UnsupportedRefusal::new(
            UnsupportedOperation::ResourceLimits,
            Errno::ENOSYS,
            "a resource limit nothing enforces or the host can't back would change",
        )))
    }
}

fn prlimit64(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let pid = ctx.args()[0] as i32;
    let resource = ctx.args()[1] as i32;
    // Linux looks the ID up as a task, so any thread of this process
    // names the same limits.
    if pid != 0 && ctx.task_tgid(pid) != Some(ctx.pid()) {
        if ctx.task_tgid(pid).is_none() {
            return errno(libc::ESRCH);
        }
        // Another process of the run shares this identity, so Linux
        // would allow it. The core keeps no table of other processes'
        // limits yet, and that gap shouldn't read as ESRCH.
        return ExtensionOutcome::Refused(UnsupportedRefusal::new(
            UnsupportedOperation::ResourceLimits,
            Errno::ENOSYS,
            "another process's resource limits aren't kept yet",
        ));
    }
    let previous = if ctx.args()[2] != 0 {
        let Some(wanted) = read_limit(ctx, ctx.args()[2]) else {
            return errno(libc::EFAULT);
        };
        match change_limit(ctx, resource, wanted) {
            Ok(previous) => previous,
            Err(outcome) => return outcome,
        }
    } else {
        let limits = ctx
            .resource_limits()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(previous) = limits.get(resource) else {
            return errno(libc::EINVAL);
        };
        previous
    };
    if ctx.args()[3] != 0 && !write_limit(ctx, ctx.args()[3], previous) {
        return errno(libc::EFAULT);
    }
    handled(0)
}

fn getrlimit(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let limits = ctx
        .resource_limits()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let Some(limit) = limits.get(ctx.args()[0] as i32) else {
        return errno(libc::EINVAL);
    };
    drop(limits);
    if write_limit(ctx, ctx.args()[1], limit) {
        handled(0)
    } else {
        errno(libc::EFAULT)
    }
}

fn setrlimit(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let Some(wanted) = read_limit(ctx, ctx.args()[1]) else {
        return errno(libc::EFAULT);
    };
    match change_limit(ctx, ctx.args()[0] as i32, wanted) {
        Ok(_) => handled(0),
        Err(outcome) => outcome,
    }
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review standalone affinity and getcpu.

/// `sched_getaffinity(2)` for the configured machine. The return is
/// the bytes written, which callers check. Every task of the run
/// shares the mask, since nothing here can narrow one yet, and a
/// number nobody holds is ESRCH. `sched_setaffinity` stays refused by
/// name rather than storing a mask the scheduler wouldn't honour.
fn sched_getaffinity(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let cpus = ctx.machine().cpus;
    let needed = (cpus as usize).div_ceil(8).next_multiple_of(8);
    // Linux checks the length before the pid, takes an unsigned
    // int, and wants whole words.
    let length = ctx.args()[1] as u32 as usize;
    if length < needed || !length.is_multiple_of(8) {
        return errno(libc::EINVAL);
    }
    let pid = ctx.args()[0] as i32;
    if pid != 0 && !ctx.knows_task(pid) {
        return errno(libc::ESRCH);
    }
    let mut mask = vec![0; needed];
    for cpu in 0..cpus as usize {
        mask[cpu / 8] |= 1 << (cpu % 8);
    }
    if ctx.copy_to_user(ctx.args()[2], &mask).is_err() {
        return errno(libc::EFAULT);
    }
    handled(needed as i64)
}

/// `getcpu(2)`: CPU 0 on node 0, rather than wherever the supervisor
/// happened to run.
fn getcpu(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    for address in &ctx.args()[..2] {
        if *address != 0 && ctx.copy_to_user(*address, &0_u32.to_ne_bytes()).is_err() {
            return errno(libc::EFAULT);
        }
    }
    handled(0)
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review standalone CPU accounting and sysinfo.

fn timeval(nanos: u64) -> [i64; 2] {
    [
        (nanos / 1_000_000_000) as i64,
        (nanos % 1_000_000_000 / 1000) as i64,
    ]
}

fn write_words(ctx: &ExtensionCtx<'_>, address: u64, words: &[i64], size: usize) -> bool {
    let mut bytes = vec![0; size];
    for (i, word) in words.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&word.to_ne_bytes());
    }
    ctx.copy_to_user(address, &bytes).is_ok()
}

/// `getrusage(2)`. Faults, swaps and context switches stay zero,
/// because LinuxEmu doesn't know them and plausible numbers would be
/// worse than none. Children's resident peak is zero too: the core
/// moves a reaped child's CPU total, not its high-water mark, and
/// reporting this process's peak for its children would be a lie a
/// guest can catch.
fn getrusage(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let (thread, process, children) = ctx.cpu_totals();
    let total = match ctx.args()[0] as i32 {
        libc::RUSAGE_SELF => process,
        libc::RUSAGE_CHILDREN => children,
        libc::RUSAGE_THREAD => thread,
        _ => return errno(libc::EINVAL),
    };
    let (u, s) = (timeval(total.0), timeval(total.1));
    let peak = if ctx.args()[0] as i32 == libc::RUSAGE_CHILDREN {
        0
    } else {
        (ctx.peak_rss() / 1024) as i64
    };
    if write_words(ctx, ctx.args()[1], &[u[0], u[1], s[0], s[1], peak], 144) {
        handled(0)
    } else {
        errno(libc::EFAULT)
    }
}

/// `times(2)` from the same counter, in the ticks the auxiliary
/// vector promises.
fn times(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let (_, process, children) = ctx.cpu_totals();
    let tick = |n: u64| (n / 10_000_000) as i64;
    if ctx.args()[0] != 0
        && !write_words(
            ctx,
            ctx.args()[0],
            &[
                tick(process.0),
                tick(process.1),
                tick(children.0),
                tick(children.1),
            ],
            32,
        )
    {
        return errno(libc::EFAULT);
    }
    handled(tick(ctx.clock_nanos()))
}

/// `sysinfo(2)` from the run's one machine description. The procfs
/// tables aren't claims yet, so the agreement with `/proc/meminfo`
/// is by construction rather than tested. All of the memory reads
/// free and there's no swap, which is a named simplification: the
/// core doesn't account guest pages against the machine yet. The
/// load averages are a fixed 1.0 for the same reason: nothing here
/// measures run-queue history, and a build may size from them, so
/// they shouldn't pretend to move.
fn sysinfo(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    let memory = ctx.machine().memory as i64;
    let mut words = [0i64; 14];
    words[0] = ctx.clock_nanos().div_ceil(1_000_000_000) as i64;
    words[1] = 1 << 16;
    words[2] = 1 << 16;
    words[3] = 1 << 16;
    words[4] = memory;
    words[5] = memory;
    let mut bytes = vec![0; 112];
    for (i, w) in words.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_ne_bytes());
    }
    bytes[80..82].copy_from_slice(
        &u16::try_from(ctx.processes())
            .unwrap_or(u16::MAX)
            .to_ne_bytes(),
    );
    bytes[104..108].copy_from_slice(&1_u32.to_ne_bytes());
    if ctx.copy_to_user(ctx.args()[0], &bytes).is_ok() {
        handled(0)
    } else {
        errno(libc::EFAULT)
    }
}

/// Registers the standalone handlers on `builder` and returns their
/// slot. The builder has to be a standalone one, since these are
/// exactly the calls a tool decides where a tool runs; a tool-hosted
/// builder refuses the first handler by name, and that refusal
/// propagates.
pub fn register(
    builder: &mut ExtensionTableBuilder,
) -> Result<ExtensionSlotId, ExtensionRegistrationError> {
    let slot = builder.register_extension("standalone", factory);
    builder.register_syscall(slot, libc::SYS_getpgrp as u64, getpgrp)?;
    for (number, handler) in [
        (
            libc::SYS_getuid,
            getuid as fn(&mut ExtensionCtx<'_>) -> ExtensionOutcome,
        ),
        (libc::SYS_geteuid, getuid),
        (libc::SYS_getgid, getgid),
        (libc::SYS_getegid, getgid),
        (libc::SYS_getresuid, getresuid),
        (libc::SYS_getresgid, getresgid),
        (libc::SYS_setuid, setuid),
        (libc::SYS_setgid, setgid),
        (libc::SYS_setreuid, setreuid),
        (libc::SYS_setregid, setregid),
        (libc::SYS_setresuid, setresuid),
        (libc::SYS_setresgid, setresgid),
        (libc::SYS_setfsuid, setfsuid),
        (libc::SYS_setfsgid, setfsgid),
        (libc::SYS_setgroups, setgroups),
        (libc::SYS_prlimit64, prlimit64),
        (libc::SYS_getrlimit, getrlimit),
        (libc::SYS_setrlimit, setrlimit),
        (libc::SYS_sched_getaffinity, sched_getaffinity),
        (libc::SYS_getcpu, getcpu),
        (libc::SYS_getrusage, getrusage),
        (libc::SYS_times, times),
        (libc::SYS_sysinfo, sysinfo),
    ] {
        builder.register_syscall(slot, number as u64, handler)?;
    }
    Ok(slot)
}

/// The standalone composition table carrying only this extension.
/// A composition that also wants the procfs claims registers both
/// extensions on one standalone builder instead. A duplicate-free
/// constant registration cannot fail; a panic here is a coding
/// error in this crate, not a guest condition.
pub fn extension_table(identity: Arc<LauncherIdentity>) -> Arc<ExtensionTable> {
    let mut builder = ExtensionTableBuilder::standalone(identity);
    register(&mut builder).expect("constant standalone registration is valid");
    Arc::new(builder.build())
}

/// The usual way in: this thread's identity, admitted, in a table
/// carrying only this extension. Another composition may call
/// [`LauncherIdentity::read`] itself and gets the same checks.
pub fn launcher_table() -> Result<Arc<ExtensionTable>, LauncherIdentityError> {
    Ok(extension_table(LauncherIdentity::read()?))
}

#[cfg(test)]
mod tests {
    use reverie_linuxemu::extension::CompositionMode;

    use super::*;

    #[test]
    fn extension_table_is_standalone_and_registers_once() {
        let table = extension_table(LauncherIdentity::for_test(4321, 8765, &[1111, 2222]));
        assert_eq!(table.mode(), CompositionMode::Standalone);
        assert_eq!(table.names().collect::<Vec<_>>(), ["standalone"]);
        assert!(!table.is_empty());

        let mut builder = ExtensionTableBuilder::standalone(LauncherIdentity::for_test(
            4321,
            8765,
            &[1111, 2222],
        ));
        register(&mut builder).expect("first registration succeeds");
        assert!(
            matches!(
                register(&mut builder),
                Err(ExtensionRegistrationError::DuplicateSyscall { number })
                    if number == libc::SYS_getpgrp as u64
            ),
            "a second registration must refuse on the duplicate handler"
        );
    }
}
