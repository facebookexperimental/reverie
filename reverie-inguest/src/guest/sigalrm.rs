/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Signal phase 1, the runtime's half: the guest's virtual SIGALRM action and
//! signal mask (dev-hermit
//! `ai_docs/transient/liteinst-inguest-signal-handlers-design-20261007.md`,
//! sections 3, 5 and 6; step I3b).
//!
//! While a guest SIGALRM handler is installed ("handled"), the guest never
//! sees the physical state:
//! - the physical SIGALRM action is the runtime's trampoline, returning
//!   through the runtime's restorer; the guest's action is virtual, and is
//!   what queries return;
//! - the physical mask always blocks SIGALRM, so no physical SIGALRM reaches
//!   guest code outside a delivery the runtime prepared; the guest's mask is
//!   virtual: physical = (virtual ∪ {SIGALRM}) minus the reserved signals;
//! - `rt_sigpending` hides the physical SIGALRM (the scheduler's ledger, not
//!   the kernel, holds a handled process's pending SIGALRM; Detcore adds it).
//!
//! The guest's alternate signal stack is virtual on the host's Tool
//! routes, whether handlers are admitted or not, because the physical one
//! is the runtime's own: a set must not reach the kernel and a query must
//! not read it back. Routes outside Tool mode stay outside that claim, as
//! they were before: the native entry bypasses this host's guards by
//! design, the shared passthrough dispatcher forwards a query, and
//! LiteInst's own non-Tool process_syscall forwards compat, strace and
//! passthrough calls with no sigaltstack guard at all, so a set there can
//! still move the runtime's stack. Linux's state
//! machine decides the call here (`sigaltstack`), a delivery frame saves
//! the stack as the thread holds it, and an edited `uc_stack` goes back
//! through the same validator on return. What phase 1 still can't do is
//! run a handler on that stack, so `SA_ONSTACK` beside a stack that would
//! actually be used is EPERM, in either order. A watched exec is a known
//! deviation beside this: Linux clears the address and size and keeps the
//! raw flags, `SS_ONSTACK`, `SS_DISABLE` and `SS_AUTODISARM` alike, which
//! a later `{0, 0, 0}` request exposes as ENOMEM. The re-bootstrapped
//! successor starts with fresh runtime state instead, so no exec-left
//! state is reachable here. Carrying the flags through the watcher is its
//! own change.
//!
//! The SIGALRM state is per process. Phase 1's in-guest processes have one
//! thread (a non-fork clone is refused there), so the process's virtual
//! mask is that thread's; a fork child inherits all of it with the memory.
//! A stack belongs to a thread, which is also what Linux says, and thread
//! admission exists in the host even where a Tool doesn't enable it, so
//! stacks are keyed by tid.
//!
//! The SIGALRM calls run inside the guest call's own turn, from the call
//! Detcore forwards. A stack call can arrive on any admitted thread, so
//! the registry carries its own lock; the trampoline takes it briefly on
//! either side of the handler, never across guest code.

use core::sync::atomic::AtomicBool;
use core::sync::atomic::AtomicI32;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;

use reverie_signal::altstack::DISABLED_ALTSTACK;
use reverie_signal::altstack::GuestStack;
use reverie_signal::altstack::INITIAL_ALTSTACK;
use reverie_signal::altstack::SS_AUTODISARM;
use reverie_signal::altstack::reported_altstack;
use reverie_signal::altstack::validate_altstack_update;

use crate::guest::restorer;
use crate::guest::support::KernelSigaction;
use crate::signal::SA_RESTORER;
use crate::signal::raw_sigaction;
use crate::signal::raw_sigprocmask;
use crate::sync::SpinMutex;
use crate::trap::raw_syscall6;

const SIGSET_SIZE: u64 = core::mem::size_of::<u64>() as u64;

/// SIGALRM's bit in a kernel signal set.
pub const SIGALRM_BIT: u64 = 1 << (libc::SIGALRM - 1);

/// Linux never blocks these; every mask the runtime records drops them.
const UNBLOCKABLE: u64 = (1 << (libc::SIGKILL - 1)) | (1 << (libc::SIGSTOP - 1));

/// The kernel's `SA_EXPOSE_TAGBITS` (part of `UAPI_SA_FLAGS` on every
/// architecture; the libc crate does not export it).
const SA_EXPOSE_TAGBITS: u32 = 0x0000_0800;

/// The action flags Linux keeps (`UAPI_SA_FLAGS` with x86-64's
/// `SA_RESTORER`); it clears every other bit of a new action, so a guest can
/// probe for an unsupported flag. Built from unsigned values: `SA_RESETHAND`
/// is negative as a C `int`.
pub const UAPI_SA_FLAGS: u64 = (libc::SA_NOCLDSTOP as u32
    | libc::SA_NOCLDWAIT as u32
    | libc::SA_SIGINFO as u32
    | libc::SA_ONSTACK as u32
    | libc::SA_RESTART as u32
    | libc::SA_NODEFER as u32
    | libc::SA_RESETHAND as u32
    | SA_EXPOSE_TAGBITS
    | SA_RESTORER as u32) as u64;

/// The flags phase 1 refuses on a SIGALRM handler.
const REFUSED_SA_FLAGS: u64 = (libc::SA_RESETHAND as u32 | libc::SA_NODEFER as u32) as u64;

/// The exit status when the runtime cannot undo a half-made change to the
/// physical SIGALRM state (a guest seccomp filter refused the undo), or a
/// guest call's frame shows physical signal state the runtime did not set
/// ([`check_entry_frame`]).
pub const SIGNAL_STATE_LOST_STATUS: i32 = 116;

/// The exit status when a SIGALRM reaches the trampoline without a delivery
/// the runtime prepared.
pub const UNPREPARED_SIGALRM_STATUS: i32 = 117;

static ADMITTED: AtomicBool = AtomicBool::new(false);
static HANDLED: AtomicBool = AtomicBool::new(false);

/// Admit guest SIGALRM handlers in this process (the backend decides, once,
/// at initialization: phase 1's Tool mode with site patching off). A fork
/// child inherits the decision.
pub fn set_admitted(admitted: bool) {
    ADMITTED.store(admitted, Ordering::Release);
}

/// Whether guest SIGALRM handlers are admitted in this process.
pub fn admitted() -> bool {
    ADMITTED.load(Ordering::Acquire)
}

/// Held by every unit test that changes this process's admission or
/// depends on it, since tests share the process.
#[cfg(test)]
pub(crate) static ADMISSION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn lock_admission_for_test() -> std::sync::MutexGuard<'static, ()> {
    ADMISSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The process's seccomp filter count once the runtime's own filter is in
/// place; 0 until recorded.
static FILTER_BASELINE: AtomicU64 = AtomicU64::new(0);

/// Record the process's seccomp filter count right after the runtime
/// installed its own filter. While handlers are admitted the guest cannot add
/// a filter (the runtime refuses it), and a handler is admitted only while
/// the count still equals this: so no guest filter can fabricate the result
/// of the runtime's own signal calls (a `SECCOMP_RET_ERRNO` of 0 reports
/// success without running the call).
pub fn record_filter_baseline() -> std::io::Result<()> {
    let count = unsafe { seccomp_filter_count() }
        .ok_or_else(|| std::io::Error::other("cannot read Seccomp_filters"))?;
    FILTER_BASELINE.store(count, Ordering::Release);
    Ok(())
}

/// Parse a `/proc/self/status` `Seccomp_filters:` line.
pub fn seccomp_filters_line(line: &[u8]) -> Option<u64> {
    let rest = line.strip_prefix(b"Seccomp_filters:")?;
    let digits: Vec<u8> = rest
        .iter()
        .copied()
        .skip_while(|byte| *byte == b' ' || *byte == b'\t')
        .take_while(u8::is_ascii_digit)
        .collect();
    core::str::from_utf8(&digits).ok()?.parse().ok()
}

/// Whether any of this process's memory has a protection key other than 0
/// (a `ProtectionKey:` line of `/proc/self/smaps`); `None` if it cannot be
/// read. Signal phase 1 admits handlers only where every buffer has key 0,
/// whose rights the runtime applies itself ([`GuestRights`]).
///
/// # Safety
///
/// Issues raw syscalls through the trusted gate.
pub unsafe fn protection_keys_in_use() -> Option<bool> {
    unsafe { protection_keys_in_use_in(c"/proc/self/smaps") }
}

/// [`protection_keys_in_use`] over the smaps-format file at `path`: `None`
/// unless the whole file was read.
unsafe fn protection_keys_in_use_in(path: &core::ffi::CStr) -> Option<bool> {
    let scan = unsafe {
        crate::guest::support::scan_proc_lines_checked(path, |line| {
            let rest = line.strip_prefix(b"ProtectionKey:")?;
            let key = core::str::from_utf8(rest)
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()?;
            (key != 0).then_some(())
        })
    };
    scan.ok().map(|found| found.is_some())
}

/// This process's seccomp filter count, from `/proc/self/status`.
///
/// # Safety
///
/// Issues raw syscalls through the trusted gate.
pub unsafe fn seccomp_filter_count() -> Option<u64> {
    unsafe { crate::guest::support::scan_proc_lines(c"/proc/self/status", seccomp_filters_line) }
}

/// Whether the process still has only the filters it had when the runtime
/// recorded its baseline.
fn filters_are_the_runtimes() -> bool {
    let baseline = FILTER_BASELINE.load(Ordering::Acquire);
    baseline != 0 && unsafe { seccomp_filter_count() } == Some(baseline)
}

/// Whether `rt_sigaction(args)` installs a SIGALRM action this module
/// decides: the runtime's guards must let it through to [`intercept`].
pub fn decides_action(number: i64, args: [u64; 6]) -> bool {
    // Linux reads the signal argument as a C int.
    number == libc::SYS_rt_sigaction && args[0] as i32 == libc::SIGALRM && admitted()
}
static VIRTUAL_HANDLER: AtomicU64 = AtomicU64::new(0);
static VIRTUAL_FLAGS: AtomicU64 = AtomicU64::new(0);
static VIRTUAL_RESTORER: AtomicU64 = AtomicU64::new(0);
static VIRTUAL_ACTION_MASK: AtomicU64 = AtomicU64::new(0);
static VIRTUAL_MASK: AtomicU64 = AtomicU64::new(0);

/// Whether a guest SIGALRM handler is installed in this process.
pub fn handled() -> bool {
    HANDLED.load(Ordering::Acquire)
}

/// The guest's virtual signal mask; meaningful while [`handled`].
pub fn virtual_mask() -> u64 {
    VIRTUAL_MASK.load(Ordering::Acquire)
}

fn virtual_action() -> KernelSigaction {
    KernelSigaction {
        handler: VIRTUAL_HANDLER.load(Ordering::Acquire),
        flags: VIRTUAL_FLAGS.load(Ordering::Acquire),
        restorer: VIRTUAL_RESTORER.load(Ordering::Acquire),
        mask: VIRTUAL_ACTION_MASK.load(Ordering::Acquire),
    }
}

fn set_virtual_action(action: &KernelSigaction) {
    VIRTUAL_HANDLER.store(action.handler, Ordering::Release);
    VIRTUAL_FLAGS.store(action.flags, Ordering::Release);
    VIRTUAL_RESTORER.store(action.restorer, Ordering::Release);
    VIRTUAL_ACTION_MASK.store(action.mask, Ordering::Release);
}

/// The physical mask for a virtual mask while SIGALRM is handled (`handled`
/// true) or not, without the runtime's reserved signals.
pub fn physical_mask(virtual_mask: u64, handled: bool, reserved: u64) -> u64 {
    let alarm = if handled { SIGALRM_BIT } else { 0 };
    ((virtual_mask | alarm) & !reserved) & !UNBLOCKABLE
}

/// The physical action for an admitted guest SIGALRM action: the trampoline,
/// `SA_SIGINFO`, the runtime's restorer, the guest's `SA_RESTART` only, and
/// a mask of the guest's `sa_mask` plus SIGALRM, without the reserved
/// signals. `SA_ONSTACK` is never set: a handler beside a guest stack that would
/// actually be used is refused, so there's never a stack for it to mean.
pub fn physical_action(guest: &KernelSigaction, trampoline: u64, reserved: u64) -> KernelSigaction {
    KernelSigaction {
        handler: trampoline,
        flags: (libc::SA_SIGINFO | SA_RESTORER) as u64 | (guest.flags & libc::SA_RESTART as u64),
        restorer: crate::signal::signal_restorer(),
        mask: physical_mask(guest.mask, true, reserved),
    }
}

/// Why phase 1 refuses a guest SIGALRM handler, before anything changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerRefusal {
    /// `SA_RESETHAND` or `SA_NODEFER`.
    UnsupportedFlags,
    /// No `SA_RESTORER`, or a restorer that is not glibc's `__restore_rt`.
    Restorer,
}

/// Phase 1's checks on a new guest SIGALRM handler's own fields (design
/// section 6, step 2); `restorer_accepted` decides the restorer.
pub fn handler_refusal(
    action: &KernelSigaction,
    restorer_accepted: impl FnOnce(u64) -> bool,
) -> Option<HandlerRefusal> {
    if action.flags & REFUSED_SA_FLAGS != 0 {
        return Some(HandlerRefusal::UnsupportedFlags);
    }
    if action.flags & SA_RESTORER as u64 == 0 || !restorer_accepted(action.restorer) {
        return Some(HandlerRefusal::Restorer);
    }
    None
}

/// The next virtual mask for `rt_sigprocmask(how, set)`, or EINVAL for an
/// unknown `how`. SIGKILL and SIGSTOP are dropped, as Linux drops them.
pub fn next_mask(current: u64, how: i32, set: u64) -> Result<u64, i32> {
    let next = match how {
        libc::SIG_BLOCK => current | set,
        libc::SIG_UNBLOCK => current & !set,
        libc::SIG_SETMASK => set,
        _ => return Err(libc::EINVAL),
    };
    Ok(next & !UNBLOCKABLE)
}

fn self_tid() -> Result<i64, i32> {
    let tid = unsafe { raw_syscall6(libc::SYS_gettid, [0; 6]) };
    if tid < 0 { Err(-tid as i32) } else { Ok(tid) }
}

/// Copy `len` bytes from `from` to `to`, both in this address space, through
/// `process_vm_writev`, so an unreadable or unwritable guest address fails
/// with EFAULT instead of faulting the runtime.
pub(crate) fn copy_within_process(from: u64, to: u64, len: usize) -> Result<(), i32> {
    let tid = self_tid()?;
    let source = libc::iovec {
        iov_base: from as usize as *mut libc::c_void,
        iov_len: len,
    };
    let destination = libc::iovec {
        iov_base: to as usize as *mut libc::c_void,
        iov_len: len,
    };
    let copied = unsafe {
        raw_syscall6(
            libc::SYS_process_vm_writev,
            [
                tid as u64,
                (&raw const source) as u64,
                1,
                (&raw const destination) as u64,
                1,
                0,
            ],
        )
    };
    if copied == len as i64 {
        Ok(())
    } else if copied >= 0 || copied == -i64::from(libc::EFAULT) {
        Err(libc::EFAULT)
    } else {
        Err(-copied as i32)
    }
}

/// The guest's protection-key rights for a call, from the PKRU its trap
/// saved (`None`: no saved value, so no key is enforced: the processor has
/// no protection keys enabled, or the call did not arrive through a trap,
/// where the calling thread's own rights apply to the kernel's copies), and
/// the arguments of the guest's original call.
///
/// A process that admits handlers has no protection key but key 0: it
/// allocates none (`pkey_alloc` is refused from initialization) and gets no
/// implicit execute-only key (an execute-only mapping is refused). So Linux
/// would answer EFAULT for any copy that the guest's rights for key 0 deny.
/// The runtime's copies run with every key open (the fallback path's
/// rights), so they apply key 0's bits themselves, to the guest's own
/// buffers only: an address that is one of the original call's arguments.
/// A buffer a Tool supplies (its own scratch for a private call) keeps the
/// caller's rights: access-disable refuses every copy, write-disable refuses a
/// copy out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuestRights {
    /// The guest's saved PKRU.
    pub pkru: Option<u32>,
    /// The arguments of the guest's original call.
    pub original_args: [u64; 6],
}

impl GuestRights {
    fn applies(self, address: u64) -> bool {
        address != 0 && self.original_args.contains(&address)
    }

    fn may_read(self, address: u64) -> bool {
        !self.applies(address) || self.pkru.is_none_or(|pkru| pkru & 1 == 0)
    }

    pub(crate) fn may_write(self, address: u64) -> bool {
        !self.applies(address) || self.pkru.is_none_or(|pkru| pkru & 0b11 == 0)
    }
}

/// Whether the call reads a guest buffer, one of the original call's own,
/// that the guest's key-0 rights deny: Linux fails such a call with EFAULT
/// before it changes anything. This covers the calls a Tool forwards to read
/// a guest's set or action (Detcore's validation probes) as well as the
/// virtualized ones.
pub fn original_input_denied(rights: GuestRights, number: i64, args: [u64; 6]) -> bool {
    // Linux checks the set size (EINVAL) before it copies anything in.
    admitted()
        && matches!(number, libc::SYS_rt_sigaction | libc::SYS_rt_sigprocmask)
        && args[3] == SIGSET_SIZE
        && !rights.may_read(args[1])
}

pub(crate) fn read_guest<T: Default>(rights: GuestRights, address: u64) -> Result<T, i32> {
    if !rights.may_read(address) {
        return Err(libc::EFAULT);
    }
    let mut value = T::default();
    copy_within_process(address, (&raw mut value) as u64, core::mem::size_of::<T>())?;
    Ok(value)
}

pub(crate) fn write_guest<T>(rights: GuestRights, address: u64, value: &T) -> Result<(), i32> {
    if !rights.may_write(address) {
        return Err(libc::EFAULT);
    }
    copy_within_process(
        (value as *const T) as u64,
        address,
        core::mem::size_of::<T>(),
    )
}

fn physical_sigalrm_pending() -> Result<bool, i32> {
    let mut pending = 0_u64;
    let result = unsafe {
        raw_syscall6(
            libc::SYS_rt_sigpending,
            [(&raw mut pending) as u64, SIGSET_SIZE, 0, 0, 0, 0],
        )
    };
    if result < 0 {
        Err(-result as i32)
    } else {
        Ok(pending & SIGALRM_BIT != 0)
    }
}

/// The guest's physical mask: the kernel's, or, while the runtime delivers
/// signals itself (`runtime_mask`), the one the running continuation saved
/// and installs at its completion, since the kernel's is then the runtime's.
fn current_physical_mask() -> Result<u64, i32> {
    if super::runtime_mask::delivers_signals() {
        return Ok(super::continuation::saved_guest_mask()
            .unwrap_or_else(|| super::runtime_mask::refuse(super::runtime_mask::NO_SAVED_MASK)));
    }
    let mut mask = 0_u64;
    unsafe { raw_sigprocmask(libc::SIG_BLOCK, None, Some(&mut mask)) }?;
    Ok(mask)
}

fn install_physical_mask(virtual_mask: u64, handled: bool, reserved: u64) -> Result<(), i32> {
    let physical = physical_mask(virtual_mask, handled, reserved);
    if super::runtime_mask::delivers_signals() {
        // The completion installs it (`continuation::complete`); nothing
        // reaches the kernel's mask, which is the runtime's meanwhile.
        if !super::continuation::set_saved_guest_mask(physical) {
            super::runtime_mask::refuse(super::runtime_mask::NO_SAVED_MASK);
        }
        return Ok(());
    }
    unsafe { raw_sigprocmask(libc::SIG_SETMASK, Some(&physical), None) }?;
    // Read it back into a sentinel: a call that reported success without
    // running (a seccomp filter's errno of 0) leaves the sentinel.
    let mut installed = !physical;
    unsafe { raw_sigprocmask(libc::SIG_BLOCK, None, Some(&mut installed)) }?;
    if installed != physical {
        lose_signal_state();
    }
    Ok(())
}

/// Install `action` as the physical SIGALRM action and read it back into a
/// sentinel; a mismatch (a call that reported success without running) ends
/// the process, since the physical state is then unknown.
fn install_physical_action(action: &KernelSigaction) -> Result<(), i32> {
    unsafe { raw_sigaction(libc::SIGALRM, Some(action), None) }?;
    let mut installed = KernelSigaction {
        handler: !action.handler,
        flags: !action.flags,
        restorer: !action.restorer,
        mask: !action.mask,
    };
    unsafe { raw_sigaction(libc::SIGALRM, None, Some(&mut installed)) }?;
    if installed != *action {
        lose_signal_state();
    }
    Ok(())
}

/// What the runtime needs from its backend to decide a guest call.
pub struct Policy {
    /// Signals the runtime keeps unblocked for itself.
    pub reserved: u64,
    /// The guest's protection-key rights for this call.
    pub rights: GuestRights,
    /// The calling thread, whose stack a `sigaltstack` decides.
    pub tid: i32,
    /// The stack pointer the guest had at the call, where a saved context
    /// names one. The EPERM rule and the report both need the guest's, not
    /// the runtime's; `None` counts as off-stack, as Reverie's Linux model
    /// treats a missing context.
    pub stack_pointer: Option<u64>,
}

/// Decide a guest signal call Detcore forwards. `Some(result)` is the call's
/// result (a value or a negated errno) and the call must not be forwarded;
/// `None` forwards it as before.
///
/// # Safety
///
/// Changes process-wide signal state through raw syscalls; call only from
/// the runtime's forwarding of a guest call.
pub unsafe fn intercept(policy: &Policy, number: i64, args: [u64; 6]) -> Option<i64> {
    let result = match number {
        libc::SYS_rt_sigaction if decides_action(number, args) => {
            if args[3] != SIGSET_SIZE {
                return None;
            }
            sigaction(policy, args)
        }
        libc::SYS_rt_sigprocmask if handled() => {
            if args[3] != SIGSET_SIZE {
                return None;
            }
            sigprocmask(policy, args)
        }
        libc::SYS_rt_sigpending if handled() => sigpending(policy, args),
        // Total on this host's Tool routes, admitted or not: the guards
        // no longer refuse a set, so nothing downstream stops a physical
        // forward. Every call that reaches here gets its answer here.
        libc::SYS_sigaltstack => sigaltstack(policy, args),
        _ => return None,
    };
    Some(match result {
        Ok(value) => value,
        Err(errno) => -i64::from(errno),
    })
}

fn sigaction(policy: &Policy, args: [u64; 6]) -> Result<i64, i32> {
    let was_handled = handled();
    let new = if args[1] == 0 {
        None
    } else {
        Some(read_guest::<KernelSigaction>(policy.rights, args[1])?)
    };
    let old = match new {
        None if !was_handled => {
            // A query of an unhandled SIGALRM is the kernel's.
            let mut old = KernelSigaction::default();
            unsafe { raw_sigaction(libc::SIGALRM, None, Some(&mut old)) }?;
            old
        }
        None => virtual_action(),
        Some(new) => change_action(policy, new, was_handled)?,
    };
    if args[2] != 0 {
        // After the change, as Linux copies the old action out last.
        write_guest(policy.rights, args[2], &old)?;
    }
    Ok(0)
}

// Off x86-64 the to-handler path refuses early (below), leaving the
// physical-install tail unreachable and its locals unused on that target.
#[cfg_attr(not(target_arch = "x86_64"), allow(unreachable_code, unused_variables))]
fn change_action(
    policy: &Policy,
    mut new: KernelSigaction,
    was_handled: bool,
) -> Result<KernelSigaction, i32> {
    let mut old_physical = KernelSigaction::default();
    unsafe { raw_sigaction(libc::SIGALRM, None, Some(&mut old_physical)) }?;
    let old = if was_handled {
        virtual_action()
    } else {
        old_physical
    };
    new.flags &= UAPI_SA_FLAGS;
    new.mask &= !UNBLOCKABLE;
    let to_handler = new.handler != libc::SIG_DFL as u64 && new.handler != libc::SIG_IGN as u64;
    // Every change below is transactional: nothing the guest can see, and no
    // runtime state, changes unless every physical step succeeded. A step can
    // fail if a guest seccomp filter refuses the runtime's own call.
    if !to_handler {
        // Detcore refuses a change to SIG_DFL while an entry is pending; an
        // entry that becomes ignored is discarded by the scheduler.
        install_physical_action(&new)?;
        if was_handled {
            if let Err(error) = install_physical_mask(virtual_mask(), false, policy.reserved) {
                restore_physical_action(&old_physical);
                return Err(error);
            }
            // Under the stack lock, so a sibling's set sees the handler
            // either installed or gone, never a half-published action.
            let _pending = GUEST_STACK_LOCK.lock();
            HANDLED.store(false, Ordering::Release);
        }
        return Ok(old);
    }
    // Phase 1 accepted SA_ONSTACK and stripped it while no guest stack
    // could exist. One can now, so a handler beside a stack that would
    // actually be used is EPERM before anything changes; a query and a
    // change to SIG_DFL or SIG_IGN don't come here.
    let Some(mut reservation) = reserve_onstack(new.flags) else {
        return Err(libc::EPERM);
    };
    if handler_refusal(&new, |address| unsafe {
        restorer::glibc_restorer_accepted(address)
    })
    .is_some()
        || !restorer::can_protect_restorer(new.restorer)
        || !filters_are_the_runtimes()
    {
        return Err(libc::EPERM);
    }
    let next_mask = if was_handled {
        virtual_mask()
    } else {
        // Installation preflight: no physical SIGALRM may be stranded
        // behind the handler.
        if physical_sigalrm_pending()? {
            return Err(libc::EPERM);
        }
        current_physical_mask()? & !UNBLOCKABLE
    };
    // The physical delivery trampoline edits an x86-64 frame; until an
    // aarch64 frame implementation exists, installing a guest SIGALRM
    // handler there is refused rather than approximated.
    #[cfg(not(target_arch = "x86_64"))]
    {
        return Err(libc::EOPNOTSUPP);
    }
    // With the paused guest clock, the trampoline is entered through the
    // prefix that pauses the counter first: the queued instance arrives as a
    // completion returns to guest code, with the counter already resumed.
    #[cfg(target_arch = "x86_64")]
    let trampoline = if crate::trap::paused_clock() {
        reverie_inguest_paused_sigalrm_trampoline as *const () as u64
    } else {
        sigalrm_trampoline as *const () as u64
    };
    #[cfg(not(target_arch = "x86_64"))]
    let trampoline = 0_u64;
    let physical = physical_action(&new, trampoline, policy.reserved);
    install_physical_action(&physical)?;
    if let Err(error) = install_physical_mask(next_mask, true, policy.reserved) {
        restore_physical_action(&old_physical);
        return Err(error);
    }
    if !restorer::protect_restorer(new.restorer) {
        // can_protect_restorer said there was room, and nothing else runs.
        lose_signal_state();
    }
    {
        // Publish under the stack lock and hand the reservation over to
        // the installed handler in the same step, so no sibling set can
        // slip between the two.
        let mut pending = GUEST_STACK_LOCK.lock();
        VIRTUAL_MASK.store(next_mask, Ordering::Release);
        set_virtual_action(&new);
        RESERVED.store(policy.reserved, Ordering::Release);
        HANDLED.store(true, Ordering::Release);
        if reservation.active {
            pending.onstack -= 1;
            reservation.active = false;
        }
    }
    Ok(old)
}

/// Put back the physical SIGALRM action a failed change replaced, or end the
/// process if even that is refused.
fn restore_physical_action(old: &KernelSigaction) {
    if unsafe { raw_sigaction(libc::SIGALRM, Some(old), None) }.is_err() {
        lose_signal_state();
    }
}

/// Drops a virtual SIGALRM handler in a `CLONE_CLEAR_SIGHAND` child,
/// whose physical actions the caller resets beside this. The kernel
/// would give that child the default action, so the virtual handler and
/// the extra blocking it carried have to go too: a child that kept them
/// would answer a query with a handler Linux removed, and a SIGALRM it
/// should die by would stay blocked. One thread runs here and no guest
/// code has run yet, so the stack lock a sibling may have held at the
/// fork isn't taken. A mask that can't be installed ends the process,
/// as any other lost signal state does.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn forget_virtual_handler_in_clone_child() {
    if !handled() {
        return;
    }
    if install_physical_mask(virtual_mask(), false, RESERVED.load(Ordering::Acquire)).is_err() {
        lose_signal_state();
    }
    set_virtual_action(&KernelSigaction::default());
    HANDLED.store(false, Ordering::Release);
}

fn lose_signal_state() -> ! {
    const MESSAGE: &[u8] = b"reverie-inguest: the runtime could not undo a failed change to the \
physical SIGALRM state; the process ends\n";
    unsafe {
        let _ = raw_syscall6(
            libc::SYS_write,
            [
                libc::STDERR_FILENO as u64,
                MESSAGE.as_ptr() as u64,
                MESSAGE.len() as u64,
                0,
                0,
                0,
            ],
        );
        crate::guest::support::exit_now(SIGNAL_STATE_LOST_STATUS)
    }
}

fn sigprocmask(policy: &Policy, args: [u64; 6]) -> Result<i64, i32> {
    let old = virtual_mask();
    if args[1] != 0 {
        let set = read_guest::<u64>(policy.rights, args[1])?;
        let next = next_mask(old, args[0] as i32, set)?;
        if super::runtime_mask::delivers_signals() {
            // As for any change of the saved mask: the ignored instances
            // that arrived while the runtime ran, outside the guest's mask.
            super::runtime_mask::discard_ignored_outside(
                physical_mask(old, true, policy.reserved),
                policy.reserved,
            );
        }
        install_physical_mask(next, true, policy.reserved)?;
        VIRTUAL_MASK.store(next, Ordering::Release);
    }
    if args[2] != 0 {
        write_guest(policy.rights, args[2], &old)?;
    }
    Ok(0)
}

fn sigpending(policy: &Policy, args: [u64; 6]) -> Result<i64, i32> {
    // Linux accepts any size up to its set's and copies that many bytes; a
    // size of 0 copies nothing and never touches the destination.
    let size = args[1];
    if size > SIGSET_SIZE {
        return Err(libc::EINVAL);
    }
    let mut pending = 0_u64;
    let result = unsafe {
        raw_syscall6(
            libc::SYS_rt_sigpending,
            [(&raw mut pending) as u64, SIGSET_SIZE, 0, 0, 0, 0],
        )
    };
    if result < 0 {
        return Err(-result as i32);
    }
    // Linux reports pending ∩ blocked; the guest's blocked set is virtual.
    let visible = pending & !SIGALRM_BIT & virtual_mask();
    if size != 0 {
        if !policy.rights.may_write(args[0]) {
            return Err(libc::EFAULT);
        }
        // The set is little-endian: its first `size` bytes are the prefix.
        copy_within_process((&raw const visible) as u64, args[0], size as usize)?;
    }
    Ok(0)
}

/// One thread's guest stack, or a free slot while `tid` is 0.
struct GuestStackSlot {
    tid: AtomicI32,
    flags: AtomicI32,
    sp: AtomicU64,
    size: AtomicU64,
}

/// Every thread's guest stack. A fixed table of atomics, because the
/// trampoline reaches it in signal context and a fork child has to read
/// the forking thread's entry out of a copy a sibling may have been
/// mutating: nothing allocates, and no entry is ever traversed through a
/// container a dead thread left mid-operation. Only a thread's own acts
/// write its entry, so that entry is stable at any fork instant, and a
/// slot a sibling was claiming still reads as free because the tid is
/// stored last. The bound is generous beside any thread count this
/// runtime admits in practice, and every caller fails closed past it
/// rather than sharing or losing a stack quietly.
static GUEST_STACKS: [GuestStackSlot; 16384] = [const {
    GuestStackSlot {
        tid: AtomicI32::new(0),
        flags: AtomicI32::new(0),
        sp: AtomicU64::new(0),
        size: AtomicU64::new(0),
    }
}; 16384];

/// What the registry's lock holds beside the table itself.
#[derive(Clone, Copy, Default)]
struct GuestStackPending {
    /// `SA_ONSTACK` handler installs in flight.
    onstack: u64,
    /// Thread births that have reserved a slot and not yet claimed it.
    births: u64,
}

/// The registry's lock. Live threads take it for every registry read and
/// write, briefly and never across guest code or a copy of guest memory,
/// so an entry can't be read half-written and the `SA_ONSTACK` and
/// capacity invariants below have one serialization point. A fork child
/// force-releases it, as the host's registries do.
static GUEST_STACK_LOCK: SpinMutex<GuestStackPending> = SpinMutex::new(GuestStackPending {
    onstack: 0,
    births: 0,
});

fn guest_stack_locked(tid: i32) -> Option<GuestStack> {
    GUEST_STACKS
        .iter()
        .find(|slot| tid != 0 && slot.tid.load(Ordering::Acquire) == tid)
        .map(|slot| GuestStack {
            sp: slot.sp.load(Ordering::Acquire),
            flags: slot.flags.load(Ordering::Acquire),
            size: slot.size.load(Ordering::Acquire),
        })
}

fn store_guest_stack_locked(
    pending: GuestStackPending,
    tid: i32,
    stack: Option<GuestStack>,
) -> Result<(), i32> {
    let held = GUEST_STACKS
        .iter()
        .find(|slot| tid != 0 && slot.tid.load(Ordering::Acquire) == tid);
    let Some(stack) = stack else {
        if let Some(slot) = held {
            slot.tid.store(0, Ordering::Release);
        }
        return Ok(());
    };
    let slot = match held {
        Some(slot) => slot,
        None => {
            // A birth in flight has already been promised its slot, so a
            // new claim here can't take the last one out from under it.
            let used = GUEST_STACKS
                .iter()
                .filter(|slot| slot.tid.load(Ordering::Acquire) != 0)
                .count() as u64;
            if used + pending.births >= GUEST_STACKS.len() as u64 {
                return Err(libc::ENOMEM);
            }
            GUEST_STACKS
                .iter()
                .find(|slot| slot.tid.load(Ordering::Acquire) == 0)
                .ok_or(libc::ENOMEM)?
        }
    };
    slot.sp.store(stack.sp, Ordering::Release);
    slot.flags.store(stack.flags, Ordering::Release);
    slot.size.store(stack.size, Ordering::Release);
    // Last, so a slot copied mid-claim by a fork still reads as free.
    slot.tid.store(tid, Ordering::Release);
    Ok(())
}

#[cfg(test)]
fn guest_stack(tid: i32) -> Option<GuestStack> {
    let _pending = GUEST_STACK_LOCK.lock();
    guest_stack_locked(tid)
}

#[cfg(any(feature = "coordinator-rpc", test))]
fn store_guest_stack(tid: i32, stack: Option<GuestStack>) -> Result<(), i32> {
    let pending = GUEST_STACK_LOCK.lock();
    store_guest_stack_locked(*pending, tid, stack)
}

/// Whether an `SA_ONSTACK` handler is installed or being installed, so no
/// thread's stack may become usable: the physical handler is the
/// trampoline and it can't run the guest's handler on the guest's stack,
/// so accepting either half beside the other would silently deliver on
/// the wrong stack. `pending` is the lock's own count, read under it.
fn onstack_in_force(pending: GuestStackPending) -> bool {
    pending.onstack != 0 || (handled() && virtual_action().flags & libc::SA_ONSTACK as u64 != 0)
}

/// A live `SA_ONSTACK` reservation ([`onstack_in_force`]), released on
/// drop unless the install published the handler first.
struct OnstackReservation {
    active: bool,
}

impl Drop for OnstackReservation {
    fn drop(&mut self) {
        if self.active {
            GUEST_STACK_LOCK.lock().onstack -= 1;
        }
    }
}

/// Admit a handler with `flags`, or `None` where it asks for `SA_ONSTACK`
/// and some thread's virtual stack would actually be used. Any thread's,
/// not only the caller's: the action is the process's, and a delivery to
/// the thread holding the stack would have to run on it. The reservation
/// covers the install itself, whose physical steps run without the lock,
/// so a sibling can't install a stack between this check and the
/// publication.
fn reserve_onstack(flags: u64) -> Option<OnstackReservation> {
    // Where delivery doesn't exist the install is EOPNOTSUPP a few steps
    // later, and a stack shouldn't turn that answer into EPERM.
    if cfg!(not(target_arch = "x86_64")) || flags & libc::SA_ONSTACK as u64 == 0 {
        return Some(OnstackReservation { active: false });
    }
    let mut pending = GUEST_STACK_LOCK.lock();
    let usable = GUEST_STACKS.iter().any(|slot| {
        slot.tid.load(Ordering::Acquire) != 0 && slot.size.load(Ordering::Acquire) != 0
    });
    if usable {
        return None;
    }
    pending.onstack += 1;
    Some(OnstackReservation { active: true })
}

/// Drop an exiting thread's stack, so a reused tid inherits nothing.
#[cfg(any(feature = "coordinator-rpc", test))]
pub(crate) fn drop_guest_stack(tid: i32) {
    let _ = store_guest_stack(tid, None);
}

/// A slot promised to a thread birth, released on drop unless the
/// newborn claims it first.
#[cfg(feature = "coordinator-rpc")]
pub(crate) struct GuestStackBirthReservation {
    active: bool,
}

#[cfg(feature = "coordinator-rpc")]
impl GuestStackBirthReservation {
    /// Hand the slot over to the newborn, which claims it in
    /// [`reset_guest_stack_for_birth`].
    pub(crate) fn hand_over(mut self) {
        self.active = false;
    }
}

#[cfg(feature = "coordinator-rpc")]
impl Drop for GuestStackBirthReservation {
    fn drop(&mut self) {
        if self.active {
            GUEST_STACK_LOCK.lock().births -= 1;
        }
    }
}

/// Promise a newborn its slot before the physical clone, or `None` where
/// the registry has none left. The host refuses that clone by name, which
/// is the only honest place for the bound: a guest can choose to reach
/// it, so it mustn't be a death in the newborn. A stack set can't take a
/// promised slot in the meantime.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn reserve_guest_stack_for_birth() -> Option<GuestStackBirthReservation> {
    let mut pending = GUEST_STACK_LOCK.lock();
    let used = GUEST_STACKS
        .iter()
        .filter(|slot| slot.tid.load(Ordering::Acquire) != 0)
        .count() as u64;
    if used + pending.births >= GUEST_STACKS.len() as u64 {
        return None;
    }
    pending.births += 1;
    Some(GuestStackBirthReservation { active: true })
}

/// Start a newborn thread from `sas_ss_reset`, as Linux's `for_clone_thread`
/// leaves it: disabled, not the raw initial state, so a query reports
/// `SS_DISABLE` and a `{0, 0, 0}` request is ENOMEM. This claims the slot
/// [`reserve_guest_stack_for_birth`] promised before the clone, in the
/// same step that releases the promise, so it can't find the registry
/// full. A caller that didn't reserve first gets no such guarantee.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn reset_guest_stack_for_birth(tid: i32) {
    let mut pending = GUEST_STACK_LOCK.lock();
    pending.births = pending.births.saturating_sub(1);
    let _ = store_guest_stack_locked(*pending, tid, Some(DISABLED_ALTSTACK));
}

/// In a fork child, keep only the forking thread's stack, exactly as held
/// and under the child's new tid; sibling threads don't survive, and
/// neither do their stacks or an install one of them had in flight.
///
/// The copied lock may have been held at the fork instant, so it's
/// force-released first, on the same contract as the host's registries:
/// the forking thread is the only one here and it holds no guard. The data
/// needs no leak-replace beside that, unlike a hash map copied
/// mid-rehash. Every slot is atomics, only a thread's own acts write its
/// entry, and a claim stores its tid last, so the forking thread's entry
/// is stable and everything else is discarded without being trusted.
#[cfg(feature = "coordinator-rpc")]
pub(crate) fn reinit_guest_stack_after_fork(
    child: &super::host::ForkChild,
    parent_tid: i32,
    child_tid: i32,
) {
    crate::r#unsafe::force_unlock_after_fork(child, &GUEST_STACK_LOCK);
    let mut pending = GUEST_STACK_LOCK.lock();
    *pending = GuestStackPending::default();
    let held = guest_stack_locked(parent_tid);
    for slot in &GUEST_STACKS {
        slot.tid.store(0, Ordering::Release);
    }
    if held.is_some() {
        // The table was just emptied, so a slot exists.
        let _ = store_guest_stack_locked(*pending, child_tid, held);
    }
}

/// The `uc_stack` a delivery frame saves, taken before the guest handler
/// runs: the stack as the thread holds it, stored flags included and
/// never a computed `SS_ONSTACK`, or the raw initial state. Every
/// delivery then disarms an `SS_AUTODISARM` stack, whichever stack the
/// handler runs on, as Linux's `signal_delivered` does; the frame has
/// already saved what it was.
#[cfg(any(target_arch = "x86_64", test))]
fn take_delivery_stack(tid: i32) -> GuestStack {
    let _pending = GUEST_STACK_LOCK.lock();
    let held = guest_stack_locked(tid);
    if held.is_some_and(|stack| stack.flags & SS_AUTODISARM != 0) {
        // The thread holds the slot being written.
        let _ = store_guest_stack_locked(*_pending, tid, Some(DISABLED_ALTSTACK));
    }
    held.unwrap_or(INITIAL_ALTSTACK)
}

/// Put a frame's `uc_stack` back through the validator on return, with
/// the restorer's stack pointer, as Linux's `restore_altstack` does. A
/// failure is ignored while the return itself works, so a handler can't
/// replace an active stack through its ucontext and an invalid edit
/// costs it nothing else. An unedited autodisarm frame re-arms the stack
/// the delivery disarmed, which is also Linux's answer. The one edit
/// refused besides Linux's is a stack that would be used beside an
/// `SA_ONSTACK` handler ([`onstack_in_force`]).
#[cfg(any(target_arch = "x86_64", test))]
fn restore_delivery_stack(tid: i32, frame: GuestStack, restorer_stack_pointer: u64) {
    let pending = GUEST_STACK_LOCK.lock();
    let Ok(next) =
        validate_altstack_update(guest_stack_locked(tid), Some(restorer_stack_pointer), frame)
    else {
        return;
    };
    if next.is_some_and(GuestStack::would_be_used) && onstack_in_force(*pending) {
        return;
    }
    // A thread with no slot in a full registry loses the edit the way it
    // would lose the call, with no other effect on the return.
    let _ = store_guest_stack_locked(*pending, tid, next);
}

/// A disabled `stack_t` as Linux writes it: `ss_sp` 0, `ss_flags`
/// `SS_DISABLE`, the four padding bytes zero, `ss_size` 0.
pub fn disabled_stack_bytes() -> [u8; 24] {
    DISABLED_ALTSTACK.encode()
}

/// The guest's `sigaltstack` on the host's Tool routes, decided here in
/// full and never forwarded from them:
/// the physical stack is the runtime's own, so a set must not reach the
/// kernel and a query must not read it back.
///
/// Linux's copy order is the call's: the request is copied in first, so a
/// bad pointer is EFAULT before any rule about its contents, and the old
/// stack is copied out last, after the change, so a bad old-stack pointer
/// is EFAULT with the change already made. The one refusal besides
/// Linux's is a stack that would be used beside an `SA_ONSTACK` handler
/// ([`onstack_in_force`]), decided after Linux's own rules so an invalid
/// request still gets Linux's error.
///
/// The copies apply key 0's rights ([`GuestRights`]) only while handlers
/// are admitted, which is the only state where no other key exists.
/// Outside it they run with the calling thread's current rights, as the
/// host's stripped signal mask does, and they share that path's deviation:
/// at an installed hook those are the guest's rights, so a buffer whose
/// key the guest denies fails with EFAULT as on Linux, while on the
/// SIGSYS fallback path the runtime has opened every key and the same
/// call is accepted.
fn sigaltstack(policy: &Policy, args: [u64; 6]) -> Result<i64, i32> {
    let rights = if admitted() {
        policy.rights
    } else {
        GuestRights::default()
    };
    let requested = if args[0] == 0 {
        None
    } else {
        Some(GuestStack::decode(read_guest::<[u8; 24]>(rights, args[0])?))
    };
    let previous = {
        let pending = GUEST_STACK_LOCK.lock();
        let previous = guest_stack_locked(policy.tid);
        if let Some(requested) = requested {
            let next = validate_altstack_update(previous, policy.stack_pointer, requested)?;
            if next.is_some_and(GuestStack::would_be_used) && onstack_in_force(*pending) {
                return Err(libc::EPERM);
            }
            store_guest_stack_locked(*pending, policy.tid, next)?;
        }
        previous
    };
    if args[1] != 0 {
        write_guest(
            rights,
            args[1],
            &reported_altstack(previous, policy.stack_pointer).encode(),
        )?;
    }
    Ok(0)
}

// Signal phase 1, step I4: delivery (design section 4, "The commit" steps 4
// to 8, and "The trampoline").

static PREPARED: AtomicBool = AtomicBool::new(false);
static PREPARED_NONCE: AtomicU64 = AtomicU64::new(0);
// Selected Tool metadata belongs to the same one-use activation as the action
// and masks. It is distinct from the private SI_QUEUE nonce packet below.
static PREPARED_SIGINFO: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static PREPARED_HANDLER: AtomicU64 = AtomicU64::new(0);
static PREPARED_FLAGS: AtomicU64 = AtomicU64::new(0);
static PREPARED_ACTION_MASK: AtomicU64 = AtomicU64::new(0);
static PREPARED_SAVED_MASK: AtomicU64 = AtomicU64::new(0);
static PREPARED_ACTIVATION_BASE: AtomicU64 = AtomicU64::new(0);
/// Only [`prepare_delivery`] draws a nonce.
#[cfg(feature = "coordinator-rpc")]
static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);
/// The mask the next completion marker installs in its fresh frame (the
/// delivery window), while `WINDOW_OPEN`.
static WINDOW_MASK: AtomicU64 = AtomicU64::new(0);
static WINDOW_OPEN: AtomicBool = AtomicBool::new(false);

/// `SI_QUEUE` from Linux's siginfo codes, used only by the private transport.
const SI_QUEUE: i32 = -1;

/// The window mask for a thread whose virtual mask is `virtual_mask`: the
/// physical mask without SIGALRM, so the queued instance is delivered as soon
/// as the completion marker's frame returns.
pub fn window_mask(virtual_mask: u64, reserved: u64) -> u64 {
    physical_mask(virtual_mask, true, reserved) & !SIGALRM_BIT
}

/// The guest's mask while its handler runs, as Linux computes it without
/// `SA_NODEFER`: the activation base, the action's mask, and SIGALRM.
pub fn activation_mask(base: u64, action_mask: u64) -> u64 {
    (base | action_mask | SIGALRM_BIT) & !UNBLOCKABLE
}

/// Prepare one SIGALRM delivery at the current syscall's completion (design
/// section 4, steps 4 to 7): retain the selected event's full siginfo alongside
/// the virtual action and masks, check that
/// no physical SIGALRM is pending, queue the runtime's own instance (blocked
/// by the physical mask, so only queued), and open the window the completion
/// marker installs. EINVAL when no guest handler is installed or a delivery is
/// already prepared; EIO when the instance cannot be made (the caller must
/// then record a loss: the ledger entry is already taken).
///
/// # Safety
///
/// Only from a guest call's own turn, in a fallback dispatch whose completion
/// marker will follow. The event must be an already-selected SIGALRM for this
/// receiver; target selection remains the caller's responsibility.
// Behind coordinator-rpc, the feature that brings in the `reverie` crate whose
// `SignalEvent` it takes; its only caller, the coordinator host, is behind it
// too.
#[cfg(feature = "coordinator-rpc")]
pub unsafe fn prepare_delivery(event: reverie::SignalEvent, reserved: u64) -> Result<(), i32> {
    if !handled() || PREPARED.load(Ordering::Acquire) || WINDOW_OPEN.load(Ordering::Acquire) {
        return Err(libc::EINVAL);
    }
    if physical_sigalrm_pending()? {
        return Err(libc::EIO);
    }
    let action = virtual_action();
    let current = virtual_mask();
    let nonce = NEXT_NONCE.fetch_add(1, Ordering::AcqRel);
    PREPARED_HANDLER.store(action.handler, Ordering::Release);
    PREPARED_FLAGS.store(action.flags, Ordering::Release);
    PREPARED_ACTION_MASK.store(action.mask, Ordering::Release);
    PREPARED_SAVED_MASK.store(current, Ordering::Release);
    PREPARED_ACTIVATION_BASE.store(current, Ordering::Release);
    PREPARED_NONCE.store(nonce, Ordering::Release);
    // All admission checks precede this write: a rejected replacement must
    // leave the already prepared event untouched. PREPARED publishes all words.
    let selected = event.siginfo();
    for (slot, bytes) in PREPARED_SIGINFO.iter().zip(selected.as_chunks::<8>().0) {
        slot.store(u64::from_ne_bytes(*bytes), Ordering::Relaxed);
    }
    let pid = unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) };
    let uid = unsafe { raw_syscall6(libc::SYS_getuid, [0; 6]) };
    let mut info = [0_u8; 128];
    info[0..4].copy_from_slice(&libc::SIGALRM.to_ne_bytes());
    info[8..12].copy_from_slice(&SI_QUEUE.to_ne_bytes());
    info[16..20].copy_from_slice(&(pid as i32).to_ne_bytes());
    info[20..24].copy_from_slice(&(uid as u32).to_ne_bytes());
    info[24..32].copy_from_slice(&nonce.to_ne_bytes());
    PREPARED.store(true, Ordering::Release);
    let queued = unsafe {
        raw_syscall6(
            libc::SYS_rt_sigqueueinfo,
            [
                pid as u64,
                libc::SIGALRM as u64,
                info.as_ptr() as u64,
                0,
                0,
                0,
            ],
        )
    };
    if queued < 0 {
        PREPARED.store(false, Ordering::Release);
        return Err(libc::EIO);
    }
    WINDOW_MASK.store(window_mask(current, reserved), Ordering::Release);
    WINDOW_OPEN.store(true, Ordering::Release);
    Ok(())
}

/// The runtime's own alternate stack, recorded at admission: `ss_sp`,
/// `ss_flags` and `ss_size`.
static RUNTIME_STACK_POINTER: AtomicU64 = AtomicU64::new(0);
static RUNTIME_STACK_FLAGS: AtomicU64 = AtomicU64::new(0);
static RUNTIME_STACK_SIZE: AtomicU64 = AtomicU64::new(0);
static RUNTIME_STACK_RECORDED: AtomicBool = AtomicBool::new(false);

/// Record the thread's physical alternate stack, the runtime's own, once the
/// runtime is installed. The guest's stack is virtual from then on, so a
/// guest call's frame must always show this one.
pub fn record_runtime_stack() -> std::io::Result<()> {
    let mut stack = [0_u8; 24];
    let result = unsafe {
        raw_syscall6(
            libc::SYS_sigaltstack,
            [0, stack.as_mut_ptr() as u64, 0, 0, 0, 0],
        )
    };
    if result < 0 {
        return Err(std::io::Error::from_raw_os_error(-result as i32));
    }
    let (pointer, flags, size) = stack_fields(&stack);
    RUNTIME_STACK_POINTER.store(pointer, Ordering::Release);
    RUNTIME_STACK_FLAGS.store(flags, Ordering::Release);
    RUNTIME_STACK_SIZE.store(size, Ordering::Release);
    RUNTIME_STACK_RECORDED.store(true, Ordering::Release);
    Ok(())
}

/// A `stack_t` image's `ss_sp`, `ss_flags` and `ss_size`, without its
/// padding (the kernel writes the fields, not the padding).
fn stack_fields(stack: &[u8; 24]) -> (u64, u64, u64) {
    let pointer = u64::from_ne_bytes(stack[0..8].try_into().unwrap());
    let flags = u64::from(u32::from_ne_bytes(stack[8..12].try_into().unwrap()));
    let size = u64::from_ne_bytes(stack[16..24].try_into().unwrap());
    (pointer, flags, size)
}

/// The frame invariant (design section 3), from a guest call's entry frame
/// in a process with SIGALRM handled: its `uc_sigmask` is the physical mask
/// derived from the virtual state, and its `uc_stack` is the runtime's own
/// alternate stack.
pub fn entry_frame_matches(mask: u64, stack: &[u8; 24]) -> bool {
    let reserved = RESERVED.load(Ordering::Acquire);
    RUNTIME_STACK_RECORDED.load(Ordering::Acquire)
        && mask == physical_mask(virtual_mask(), true, reserved)
        && stack_fields(stack)
            == (
                RUNTIME_STACK_POINTER.load(Ordering::Acquire),
                RUNTIME_STACK_FLAGS.load(Ordering::Acquire),
                RUNTIME_STACK_SIZE.load(Ordering::Acquire),
            )
}

/// Check the frame invariant at a guest call's entry; on a mismatch the
/// physical signal state was changed by a path the runtime does not own, and
/// the process ends before the call can commit a delivery.
pub fn check_entry_frame(mask: u64, stack: [u8; 24]) {
    if entry_frame_matches(mask, &stack) {
        return;
    }
    const MESSAGE: &[u8] = b"reverie-inguest: a guest call's frame shows a signal mask or \
alternate stack the runtime did not set; the process ends\n";
    unsafe {
        let _ = raw_syscall6(
            libc::SYS_write,
            [
                libc::STDERR_FILENO as u64,
                MESSAGE.as_ptr() as u64,
                MESSAGE.len() as u64,
                0,
                0,
                0,
            ],
        );
        crate::guest::support::exit_now(SIGNAL_STATE_LOST_STATUS)
    }
}

/// Set by [`prepare_delivery_before_syscall`]: the current fallback syscall
/// is not run, and its continuation resumes at the `syscall` instruction.
static ENTRY_DELIVERY: AtomicBool = AtomicBool::new(false);

/// [`prepare_delivery`] from a syscall's entry (the I4 addendum's point c):
/// the delivery happens before the syscall, which then starts from the
/// beginning once the handler returns.
///
/// # Safety
///
/// As [`prepare_delivery`]; the caller must not run the syscall.
#[cfg(feature = "coordinator-rpc")]
pub unsafe fn prepare_delivery_before_syscall(
    event: reverie::SignalEvent,
    reserved: u64,
) -> Result<(), i32> {
    unsafe { prepare_delivery(event, reserved) }?;
    ENTRY_DELIVERY.store(true, Ordering::Release);
    Ok(())
}

/// Whether the syscall whose callback just returned is to start again from
/// its `syscall` instruction (its entry delivery was prepared), taken once.
pub fn take_entry_delivery() -> bool {
    ENTRY_DELIVERY.swap(false, Ordering::AcqRel)
}

/// The mask the guest's handler runs under when the prepared delivery's
/// window is open (the completion has not taken it yet): the window mask,
/// plus the physical action's mask and SIGALRM, as the kernel blocks them
/// when it delivers the queued instance (`physical_action`, `window_mask`),
/// which is the activation mask's physical form. `None` while no window is
/// open.
pub fn open_window_handler_mask() -> Option<u64> {
    WINDOW_OPEN.load(Ordering::Acquire).then(|| {
        let activation = activation_mask(
            PREPARED_ACTIVATION_BASE.load(Ordering::Acquire),
            PREPARED_ACTION_MASK.load(Ordering::Acquire),
        );
        physical_mask(activation, true, RESERVED.load(Ordering::Acquire))
    })
}

/// The delivery window for the completion marker's fresh frame, taken once.
pub fn take_window() -> Option<u64> {
    WINDOW_OPEN
        .swap(false, Ordering::AcqRel)
        .then(|| WINDOW_MASK.load(Ordering::Acquire))
}

/// Offsets in Linux's x86-64 `ucontext_t` prefix.
#[cfg(target_arch = "x86_64")]
const UC_STACK_OFFSET: usize = 16;
#[cfg(target_arch = "x86_64")]
const UC_SIGMASK_OFFSET: usize = 296;
/// `uc_mcontext.gregs[REG_OLDMASK]` (Linux's `sigcontext.oldmask`): the
/// kernel stores the first word of the pre-delivery mask there too.
#[cfg(target_arch = "x86_64")]
const UC_OLDMASK_OFFSET: usize = 40 + 8 * libc::REG_OLDMASK as usize;

#[cfg(target_arch = "x86_64")]
// Calls the guest's SIGALRM handler (rcx) with the trampoline's three
// arguments (rdi, rsi, rdx; Linux passes all three whatever SA_SIGINFO says),
// and on its return restores the rights in r8d before any memory write when
// r9 is nonzero (OSPKE). A handler may deny writes to key 0, this very stack
// included, with WRPKRU and return: Linux's restorer writes no memory before
// rt_sigreturn restores the frame's PKRU, so the runtime must not either.
// The pops only read.
core::arch::global_asm!(
    r#"
    .text
    .p2align 4
    .global reverie_inguest_sigalrm_call_handler
    .type reverie_inguest_sigalrm_call_handler, @function
    .hidden reverie_inguest_sigalrm_call_handler
reverie_inguest_sigalrm_call_handler:
    push rbx
    push r12
    push r13
    mov ebx, r8d
    mov r12, r9
    call rcx
    test r12, r12
    jz 1f
    mov eax, ebx
    xor ecx, ecx
    xor edx, edx
    wrpkru
    lfence
1:
    pop r13
    pop r12
    pop rbx
    ret
    .size reverie_inguest_sigalrm_call_handler, .-reverie_inguest_sigalrm_call_handler
"#
);

#[cfg(target_arch = "x86_64")]
// The paused guest clock's form of the call above: the guest's handler is
// guest code, so the runtime's counter is resumed
// (`ioctl(PAUSED_CLOCK_FD, PERF_EVENT_IOC_ENABLE, 0)` through the trusted
// gate) immediately before `call` and paused immediately after it returns,
// with no conditional branch in between on either side. The handler's two
// pointer arguments are kept in this frame's own slots, written before the
// handler runs and only read after it returns, as the pops read, so nothing
// is written under whatever rights the handler left until they are restored
// exactly as above. The pause loads the descriptor word afresh, a read of
// runtime data like those: a `dup2`, `dup3` or `F_DUPFD` the handler makes
// onto the counter's number moves the counter and the word with it
// (`clock::relocate_rcb_counter`), and the old number is then the guest's.
core::arch::global_asm!(
    r#"
    .text
    .p2align 4
    .global reverie_inguest_sigalrm_call_handler_paused
    .type reverie_inguest_sigalrm_call_handler_paused, @function
    .hidden reverie_inguest_sigalrm_call_handler_paused
reverie_inguest_sigalrm_call_handler_paused:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov [rsp], rsi
    mov [rsp + 8], rdx
    mov eax, dword ptr [rip + {fd}]
    mov ebx, r8d
    mov r13, r9
    mov r14, rcx
    mov r15, rdi
    mov edi, eax
    mov esi, {resume}
    xor edx, edx
    mov eax, {ioctl}
    lea r12, [rip + .Lreverie_inguest_sigalrm_resume_check]
    lea r10, [rip + .Lreverie_inguest_sigalrm_resume_do]
    lea r11, [rip + .Lreverie_inguest_sigalrm_resumed]
    cmp edi, -1
    cmove r10, r11
    jmp r10
.Lreverie_inguest_sigalrm_resume_do:
    endbr64
    jmp reverie_inguest_paused_gate
.Lreverie_inguest_sigalrm_resume_check:
    endbr64
    lea r10, [rip + .Lreverie_inguest_sigalrm_resumed]
    lea r11, [rip + reverie_inguest_paused_clock_boundary_failed]
    test rax, rax
    cmovne r10, r11
    jmp r10
.Lreverie_inguest_sigalrm_resumed:
    endbr64
    mov rdi, r15
    mov rsi, [rsp]
    mov rdx, [rsp + 8]
    call r14
    // Restore the rights before touching runtime data: the handler may have
    // denied key 0 with WRPKRU, descriptor word included. CMOVNE selects
    // without a conditional branch, so the counter still counts only the
    // handler.
    lea rax, [rip + .Lreverie_inguest_sigalrm_pause]
    lea rcx, [rip + .Lreverie_inguest_sigalrm_rights]
    test r13, r13
    cmovne rax, rcx
    jmp rax
.Lreverie_inguest_sigalrm_rights:
    endbr64
    mov eax, ebx
    xor ecx, ecx
    xor edx, edx
    wrpkru
    lfence
.Lreverie_inguest_sigalrm_pause:
    endbr64
    mov edi, dword ptr [rip + {fd}]
    mov esi, {pause}
    xor edx, edx
    mov eax, {ioctl}
    lea r12, [rip + .Lreverie_inguest_sigalrm_pause_check]
    lea r10, [rip + .Lreverie_inguest_sigalrm_pause_do]
    lea r11, [rip + .Lreverie_inguest_sigalrm_paused]
    cmp edi, -1
    cmove r10, r11
    jmp r10
.Lreverie_inguest_sigalrm_pause_do:
    endbr64
    jmp reverie_inguest_paused_gate
.Lreverie_inguest_sigalrm_pause_check:
    endbr64
    lea r10, [rip + .Lreverie_inguest_sigalrm_paused]
    lea r11, [rip + reverie_inguest_paused_clock_boundary_failed]
    test rax, rax
    cmovne r10, r11
    jmp r10
.Lreverie_inguest_sigalrm_paused:
    endbr64
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
    .size reverie_inguest_sigalrm_call_handler_paused, .-reverie_inguest_sigalrm_call_handler_paused
"#,
    fd = sym crate::trap::PAUSED_CLOCK_FD,
    ioctl = const libc::SYS_ioctl,
    resume = const crate::trap::PERF_EVENT_IOC_ENABLE,
    pause = const crate::trap::PERF_EVENT_IOC_DISABLE,
);

// The physical SIGALRM entry with the paused guest clock: pauses the counter
// before any conditional branch, then enters the trampoline.
#[cfg(target_arch = "x86_64")]
crate::trap::paused_clock_entry!(
    "reverie_inguest_paused_sigalrm_trampoline",
    sigalrm_trampoline
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn reverie_inguest_sigalrm_call_handler(
        signal: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
        handler: u64,
        rights: u32,
        ospke: u64,
    );
    fn reverie_inguest_sigalrm_call_handler_paused(
        signal: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
        handler: u64,
        rights: u32,
        ospke: u64,
    );
    fn reverie_inguest_paused_sigalrm_trampoline(
        signal: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    );
}

/// The current PKRU; only with OSPKE.
#[cfg(target_arch = "x86_64")]
fn read_pkru() -> u32 {
    let rights: u32;
    unsafe {
        core::arch::asm!(
            "rdpkru",
            in("ecx") 0_u32,
            out("eax") rights,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        )
    };
    rights
}

/// The physical SIGALRM handler while a guest handler is installed.
///
/// It runs only the delivery the runtime prepared: the instance must carry
/// `SI_QUEUE`, this process's pid and the prepared nonce, or the process
/// ends before any guest code runs. It then shows the guest Linux's view:
/// the Tool-selected full siginfo, the saved-return mask in `uc_sigmask`, the
/// guest's own alternate stack in `uc_stack`, and the activation mask as its
/// virtual mask; every delivery disarms an autodisarm stack after the frame
/// has saved it. It calls the guest's handler, and on its return takes
/// `uc_sigmask` (which the guest may have edited) as the virtual mask, puts
/// `uc_stack` back through Linux's validator, restores the physical mask and the
/// runtime's own alternate stack back in the frame, and returns through the
/// runtime's restorer. The frame's saved PKRU is never touched, so
/// rt_sigreturn restores it (or the guest's edit of it) as Linux would.
#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn sigalrm_trampoline(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) {
    let prepared = PREPARED.swap(false, Ordering::AcqRel);
    let nonce = PREPARED_NONCE.load(Ordering::Acquire);
    let pid = unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) } as i32;
    let authentic = prepared
        && signal == libc::SIGALRM
        && !info.is_null()
        && !context.is_null()
        && unsafe {
            let bytes = info.cast::<u8>();
            bytes.add(8).cast::<i32>().read_unaligned() == SI_QUEUE
                && bytes.add(16).cast::<i32>().read_unaligned() == pid
                && bytes.add(24).cast::<u64>().read_unaligned() == nonce
        };
    if !authentic {
        unsafe { sigalrm_unprepared() }
    }
    // Move the snapshot into this activation before any guest code runs: a
    // nested delivery prepares its own.
    let handler = PREPARED_HANDLER.load(Ordering::Acquire);
    let flags = PREPARED_FLAGS.load(Ordering::Acquire);
    let action_mask = PREPARED_ACTION_MASK.load(Ordering::Acquire);
    let saved = PREPARED_SAVED_MASK.load(Ordering::Acquire);
    let base = PREPARED_ACTIVATION_BASE.load(Ordering::Acquire);
    let mut selected = [0_u8; 128];
    for (bytes, slot) in selected
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(&PREPARED_SIGINFO)
    {
        bytes.copy_from_slice(&slot.load(Ordering::Relaxed).to_ne_bytes());
    }
    // The rights the kernel entered this handler with; restored when the
    // guest's handler returns.
    let ospke = crate::trap::pkru_present();
    let rights = if ospke { read_pkru() } else { 0 };
    let context = context.cast::<u8>();
    unsafe {
        // Authentication consumed the private transport. Expose only the
        // already selected metadata, including its original signal code.
        core::ptr::copy_nonoverlapping(selected.as_ptr(), info.cast::<u8>(), selected.len());
    }
    let runtime_stack =
        unsafe { core::ptr::read_unaligned(context.add(UC_STACK_OFFSET).cast::<[u8; 24]>()) };
    // Taken out before the handler and put back afterwards, exactly as the
    // prepared delivery moved into this activation above: no lock is held
    // across guest code.
    let tid = crate::r#unsafe::current_tid();
    let guest_stack = take_delivery_stack(tid);
    let physical_oldmask = unsafe {
        context
            .add(UC_OLDMASK_OFFSET)
            .cast::<u64>()
            .read_unaligned()
    };
    unsafe {
        context
            .add(UC_SIGMASK_OFFSET)
            .cast::<u64>()
            .write_unaligned(saved);
        // Linux also stores the saved mask in sigcontext.oldmask.
        context
            .add(UC_OLDMASK_OFFSET)
            .cast::<u64>()
            .write_unaligned(saved);
        core::ptr::write_unaligned(
            context.add(UC_STACK_OFFSET).cast::<[u8; 24]>(),
            guest_stack.encode(),
        );
    }
    VIRTUAL_MASK.store(activation_mask(base, action_mask), Ordering::Release);
    if flags & libc::SA_SIGINFO as u64 == 0 {
        // Linux copies siginfo to the frame only for SA_SIGINFO.
        unsafe { core::ptr::write_bytes(info.cast::<u8>(), 0, 128) };
    }
    let call = if crate::trap::paused_clock() {
        reverie_inguest_sigalrm_call_handler_paused
    } else {
        reverie_inguest_sigalrm_call_handler
    };
    unsafe {
        call(
            libc::SIGALRM,
            info,
            context.cast(),
            handler,
            rights,
            u64::from(ospke),
        )
    };
    let edited = unsafe {
        context
            .add(UC_SIGMASK_OFFSET)
            .cast::<u64>()
            .read_unaligned()
    };
    let stack =
        unsafe { core::ptr::read_unaligned(context.add(UC_STACK_OFFSET).cast::<[u8; 24]>()) };
    // By its fields: Linux ignores the padding after ss_flags. The kernel
    // returns through the restorer with its stack pointer at the ucontext,
    // so the context itself is the pointer restore_altstack judges from.
    restore_delivery_stack(tid, GuestStack::decode(stack), context as u64);
    let next = edited & !UNBLOCKABLE;
    VIRTUAL_MASK.store(next, Ordering::Release);
    let reserved = RESERVED.load(Ordering::Acquire);
    unsafe {
        context
            .add(UC_SIGMASK_OFFSET)
            .cast::<u64>()
            .write_unaligned(physical_mask(next, handled(), reserved));
        core::ptr::write_unaligned(
            context.add(UC_STACK_OFFSET).cast::<[u8; 24]>(),
            runtime_stack,
        );
        // rt_sigreturn ignores oldmask; put back what the kernel wrote.
        context
            .add(UC_OLDMASK_OFFSET)
            .cast::<u64>()
            .write_unaligned(physical_oldmask);
        // The frame returns to the guest code the delivery interrupted.
        crate::r#unsafe::resume_guest_counting_info(info);
    }
}

/// The runtime's reserved signals, recorded at admission for the trampoline,
/// which runs outside any guest call.
static RESERVED: AtomicU64 = AtomicU64::new(0);

/// A SIGALRM the runtime did not prepare: the process ends before any guest
/// code runs.
unsafe fn sigalrm_unprepared() -> ! {
    const MESSAGE: &[u8] = b"reverie-inguest: a SIGALRM the runtime did not prepare reached the \
guest's handler; the process ends\n";
    unsafe {
        let _ = raw_syscall6(
            libc::SYS_write,
            [
                libc::STDERR_FILENO as u64,
                MESSAGE.as_ptr() as u64,
                MESSAGE.len() as u64,
                0,
                0,
                0,
            ],
        );
        crate::guest::support::exit_now(UNPREPARED_SIGALRM_STATUS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGSYS_BIT: u64 = 1 << (libc::SIGSYS - 1);

    #[test]
    fn the_physical_mask_always_blocks_sigalrm_while_handled() {
        let usr1 = 1 << (libc::SIGUSR1 - 1);
        assert_eq!(physical_mask(usr1, true, SIGSYS_BIT), usr1 | SIGALRM_BIT);
        assert_eq!(physical_mask(usr1, false, SIGSYS_BIT), usr1);
        assert_eq!(
            physical_mask(usr1 | SIGALRM_BIT, false, SIGSYS_BIT),
            usr1 | SIGALRM_BIT
        );
        assert_eq!(
            physical_mask(u64::MAX, true, SIGSYS_BIT),
            !SIGSYS_BIT & !UNBLOCKABLE
        );
    }

    #[test]
    fn the_physical_action_is_the_trampoline_with_only_sa_restart_kept() {
        let guest = KernelSigaction {
            handler: 0x1000,
            flags: (libc::SA_RESTART | libc::SA_ONSTACK | libc::SA_SIGINFO) as u64
                | SA_RESTORER as u64,
            restorer: 0x2000,
            mask: (1 << (libc::SIGUSR2 - 1)) | SIGSYS_BIT,
        };
        let physical = physical_action(&guest, 0x3000, SIGSYS_BIT);
        assert_eq!(physical.handler, 0x3000);
        assert_eq!(physical.restorer, crate::signal::signal_restorer());
        assert_eq!(
            physical.flags,
            (libc::SA_SIGINFO | SA_RESTORER | libc::SA_RESTART) as u64
        );
        assert_eq!(physical.mask, (1 << (libc::SIGUSR2 - 1)) | SIGALRM_BIT);
        let plain = KernelSigaction {
            flags: SA_RESTORER as u64,
            ..guest
        };
        assert_eq!(
            physical_action(&plain, 0x3000, SIGSYS_BIT).flags,
            (libc::SA_SIGINFO | SA_RESTORER) as u64
        );
    }

    #[test]
    fn handler_refusals_follow_design_section_six() {
        let base = KernelSigaction {
            handler: 0x1000,
            flags: SA_RESTORER as u64,
            restorer: 0x2000,
            mask: 0,
        };
        assert_eq!(handler_refusal(&base, |_| true), None);
        assert_eq!(
            handler_refusal(&base, |_| false),
            Some(HandlerRefusal::Restorer)
        );
        let no_restorer = KernelSigaction { flags: 0, ..base };
        assert_eq!(
            handler_refusal(&no_restorer, |_| true),
            Some(HandlerRefusal::Restorer)
        );
        for flag in [libc::SA_RESETHAND, libc::SA_NODEFER] {
            let flagged = KernelSigaction {
                flags: base.flags | flag as u64,
                ..base
            };
            assert_eq!(
                handler_refusal(&flagged, |_| true),
                Some(HandlerRefusal::UnsupportedFlags)
            );
        }
        let restart = KernelSigaction {
            flags: base.flags | (libc::SA_RESTART | libc::SA_SIGINFO | libc::SA_ONSTACK) as u64,
            ..base
        };
        assert_eq!(handler_refusal(&restart, |_| true), None);
    }

    #[test]
    fn flag_masks_are_built_without_sign_extension() {
        // SA_RESETHAND | SA_NODEFER, as the kernel's unsigned flags.
        assert_eq!(REFUSED_SA_FLAGS, 0xc000_0000);
        assert_eq!(UAPI_SA_FLAGS, 0xdc00_0807);
        // SA_UNSUPPORTED and every high bit are cleared.
        assert_eq!(UAPI_SA_FLAGS & 0x400, 0);
        assert_eq!(UAPI_SA_FLAGS >> 32, 0);
        // High flag bits are not mistaken for refused flags.
        let high = KernelSigaction {
            handler: 0x1000,
            flags: 0xffff_ffff_0000_0000 | SA_RESTORER as u64,
            restorer: 0x2000,
            mask: 0,
        };
        assert_eq!(handler_refusal(&high, |_| true), None);
    }

    #[test]
    fn the_signal_argument_is_a_c_int() {
        let _admission = lock_admission_for_test();
        set_admitted(true);
        let alias = [0x1_0000_0000 | libc::SIGALRM as u64, 0, 0, 8, 0, 0];
        assert!(decides_action(libc::SYS_rt_sigaction, alias));
        assert!(!decides_action(
            libc::SYS_rt_sigaction,
            [libc::SIGUSR1 as u64, 0, 0, 8, 0, 0]
        ));
        set_admitted(false);
        assert!(!decides_action(libc::SYS_rt_sigaction, alias));
    }

    #[test]
    fn the_disabled_stack_is_linuxs_byte_image() {
        let bytes = disabled_stack_bytes();
        assert_eq!(core::mem::size_of::<libc::stack_t>(), bytes.len());
        assert_eq!(core::mem::offset_of!(libc::stack_t, ss_flags), 8);
        assert_eq!(core::mem::offset_of!(libc::stack_t, ss_size), 16);
        assert_eq!(&bytes[8..12], &libc::SS_DISABLE.to_ne_bytes());
        assert!(bytes[..8].iter().chain(&bytes[12..]).all(|byte| *byte == 0));
    }

    #[test]
    fn key_zero_rights_apply_to_the_guests_own_buffers_only() {
        let _admission = lock_admission_for_test();
        let original = [0, 0x5000, 0x6000, 8, 0, 0];
        let rights = |pkru| GuestRights {
            pkru,
            original_args: original,
        };
        let none = rights(None);
        assert!(none.may_read(0x5000) && none.may_write(0x6000));
        let open = rights(Some(0x5555_5554));
        assert!(open.may_read(0x5000) && open.may_write(0x6000));
        let write_disabled = rights(Some(0b10));
        assert!(write_disabled.may_read(0x5000) && !write_disabled.may_write(0x6000));
        let access_disabled = rights(Some(0b01));
        assert!(!access_disabled.may_read(0x5000) && !access_disabled.may_write(0x6000));
        // A Tool's own scratch keeps the caller's rights; so does NULL.
        assert!(access_disabled.may_read(0x7000) && access_disabled.may_write(0x7000));
        assert!(access_disabled.may_read(0));
        assert_eq!(
            read_guest::<u64>(access_disabled, 0x5000),
            Err(libc::EFAULT)
        );
        let value = 7_u64;
        let local = (&raw const value) as u64;
        let local_original = GuestRights {
            pkru: Some(0b10),
            original_args: [0, 0, local, 0, 0, 0],
        };
        assert_eq!(
            write_guest(local_original, local, &value),
            Err(libc::EFAULT)
        );
        set_admitted(true);
        assert!(original_input_denied(
            access_disabled,
            libc::SYS_rt_sigaction,
            [libc::SIGKILL as u64, 0x5000, 0, 8, 0, 0]
        ));
        assert!(!original_input_denied(
            access_disabled,
            libc::SYS_rt_sigaction,
            [libc::SIGKILL as u64, 0x7000, 0, 8, 0, 0]
        ));
        assert!(!original_input_denied(
            write_disabled,
            libc::SYS_rt_sigprocmask,
            [0, 0x5000, 0, 8, 0, 0]
        ));
        // A size other than 8 is Linux's EINVAL first: the copy never happens.
        for number in [libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask] {
            assert!(original_input_denied(
                access_disabled,
                number,
                [libc::SIGKILL as u64, 0x5000, 0, 8, 0, 0]
            ));
            for size in [0, 4, 16] {
                assert!(!original_input_denied(
                    access_disabled,
                    number,
                    [libc::SIGKILL as u64, 0x5000, 0, size, 0, 0]
                ));
            }
        }
        set_admitted(false);
        assert!(!original_input_denied(
            access_disabled,
            libc::SYS_rt_sigaction,
            [libc::SIGKILL as u64, 0x5000, 0, 8, 0, 0]
        ));
    }

    /// The key inventory answers only after reading the whole file: a file
    /// that cannot be opened gives no answer (admission is then refused); a
    /// key other than 0 anywhere is found; all zeros is "none in use".
    #[test]
    fn the_protection_key_inventory_needs_the_whole_file() {
        let directory = std::env::temp_dir().join(format!("sigalrm-pkeys-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let write = |name: &str, text: &str| {
            let path = directory.join(name);
            std::fs::write(&path, text).unwrap();
            std::ffi::CString::new(path.into_os_string().into_encoded_bytes()).unwrap()
        };
        let zeros = write(
            "zeros",
            "7f00-7f01 r-xp 0 00:00 0\nProtectionKey:         0\n",
        );
        let keyed = write(
            "keyed",
            "7f00-7f01 r-xp 0 00:00 0\nProtectionKey:         0\n7f02-7f03 rw-p 0 00:00 0\nProtectionKey:         1\n",
        );
        assert_eq!(unsafe { protection_keys_in_use_in(&zeros) }, Some(false));
        assert_eq!(unsafe { protection_keys_in_use_in(&keyed) }, Some(true));
        assert_eq!(
            unsafe { protection_keys_in_use_in(c"/nonexistent/sigalrm/smaps") },
            None
        );
        // A directory opens but cannot be read: no answer either.
        let dir = std::ffi::CString::new(directory.clone().into_os_string().into_encoded_bytes())
            .unwrap();
        assert_eq!(unsafe { protection_keys_in_use_in(&dir) }, None);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn seccomp_filter_lines_are_parsed() {
        assert_eq!(seccomp_filters_line(b"Seccomp_filters:\t1"), Some(1));
        assert_eq!(seccomp_filters_line(b"Seccomp_filters:\t12"), Some(12));
        assert_eq!(seccomp_filters_line(b"Seccomp:\t2"), None);
    }

    #[test]
    fn a_stack_image_is_compared_by_its_fields_not_its_padding() {
        let mut stack = [0_u8; 24];
        stack[0..8].copy_from_slice(&0x7000_u64.to_ne_bytes());
        stack[8..12].copy_from_slice(&2_u32.to_ne_bytes());
        stack[16..24].copy_from_slice(&0x1_0000_u64.to_ne_bytes());
        let mut padded = stack;
        padded[12..16].copy_from_slice(&[0xff; 4]);
        assert_eq!(stack_fields(&stack), (0x7000, 2, 0x1_0000));
        assert_eq!(stack_fields(&padded), stack_fields(&stack));
        let mut other = stack;
        other[18] = 0;
        assert_ne!(stack_fields(&other), stack_fields(&stack));
    }

    #[test]
    fn mask_changes_follow_linux() {
        let usr1 = 1 << (libc::SIGUSR1 - 1);
        let kill = 1 << (libc::SIGKILL - 1);
        assert_eq!(next_mask(0, libc::SIG_BLOCK, usr1 | kill), Ok(usr1));
        assert_eq!(
            next_mask(usr1 | SIGALRM_BIT, libc::SIG_UNBLOCK, usr1),
            Ok(SIGALRM_BIT)
        );
        assert_eq!(
            next_mask(usr1, libc::SIG_SETMASK, SIGALRM_BIT),
            Ok(SIGALRM_BIT)
        );
        assert_eq!(next_mask(usr1, 7, 0), Err(libc::EINVAL));
    }
    // The guest alternate stack. Every test here holds the admission lock:
    // the registry, admission and the virtual action are process state, and
    // unit tests share the process.

    const MIN_STACK: u64 = libc::MINSIGSTKSZ as u64;

    fn altstack(sp: u64, flags: i32, size: u64) -> GuestStack {
        GuestStack { sp, flags, size }
    }

    fn stack_policy(tid: i32, stack_pointer: Option<u64>) -> Policy {
        Policy {
            reserved: 0,
            rights: GuestRights::default(),
            tid,
            stack_pointer,
        }
    }

    /// One `sigaltstack` call through [`intercept`]: its result and the 24
    /// bytes it wrote for the old stack (all ones where it wrote none).
    fn sigaltstack_call(
        tid: i32,
        stack_pointer: Option<u64>,
        requested: Option<GuestStack>,
    ) -> (i64, [u8; 24]) {
        let image = requested.map(GuestStack::encode);
        let mut old = [0xff_u8; 24];
        let args = [
            image
                .as_ref()
                .map_or(0, |bytes| (bytes as *const [u8; 24]) as u64),
            (&raw mut old) as u64,
            0,
            0,
            0,
            0,
        ];
        let result = unsafe {
            intercept(
                &stack_policy(tid, stack_pointer),
                libc::SYS_sigaltstack,
                args,
            )
        };
        (result.expect("sigaltstack is always decided here"), old)
    }

    #[test]
    fn altstack_updates_follow_linuxs_order() {
        let _admission = lock_admission_for_test();
        let enabled = altstack(0x8000, 0, MIN_STACK);
        let autodisarm = altstack(0x8000, SS_AUTODISARM, MIN_STACK);
        let after_exec = altstack(0, SS_AUTODISARM, 0);
        let off = Some(0x4000);
        // On the stack, EPERM beats every rule about the request itself:
        // a bad mode, a tiny size and even the stack already held, whose
        // no-change return comes later in Linux's order.
        for requested in [
            altstack(0x8000, 0x1234, 1),
            altstack(0, libc::SS_DISABLE, 0),
            enabled,
        ] {
            assert_eq!(
                validate_altstack_update(Some(enabled), Some(enabled.sp + 1), requested),
                Err(libc::EPERM),
                "{requested:?}"
            );
        }
        // A bad mode beats ENOMEM, and SS_AUTODISARM doesn't launder one.
        for flags in [
            libc::SS_ONSTACK | libc::SS_DISABLE,
            4,
            0x1234,
            libc::SS_ONSTACK | libc::SS_DISABLE | SS_AUTODISARM,
        ] {
            assert_eq!(
                validate_altstack_update(None, off, altstack(0x8000, flags, 1)),
                Err(libc::EINVAL),
                "{flags:#x}"
            );
        }
        // A request equal to the stack held changes nothing, before the
        // size check: the raw initial state, and the stack an exec leaves.
        assert_eq!(
            validate_altstack_update(None, off, INITIAL_ALTSTACK),
            Ok(None)
        );
        assert_eq!(
            validate_altstack_update(Some(after_exec), off, after_exec),
            Ok(Some(after_exec))
        );
        // The same {0, 0, 0} after an explicit disable is ENOMEM: the raw
        // flags differ, so no no-change return applies.
        assert_eq!(
            validate_altstack_update(Some(DISABLED_ALTSTACK), off, INITIAL_ALTSTACK),
            Err(libc::ENOMEM)
        );
        // SS_DISABLE ignores the address and a tiny size, and keeps the
        // flags as given, so SS_DISABLE | SS_AUTODISARM stays
        // distinguishable from having no stack.
        assert_eq!(
            validate_altstack_update(Some(enabled), off, altstack(0x8000, libc::SS_DISABLE, 1)),
            Ok(Some(DISABLED_ALTSTACK))
        );
        assert_eq!(
            validate_altstack_update(
                Some(enabled),
                off,
                altstack(0x8000, libc::SS_DISABLE | SS_AUTODISARM, 1)
            ),
            Ok(Some(altstack(0, libc::SS_DISABLE | SS_AUTODISARM, 0)))
        );
        // SS_ONSTACK and SS_AUTODISARM are stored as given.
        for requested in [altstack(0x8000, libc::SS_ONSTACK, MIN_STACK), autodisarm] {
            assert_eq!(
                validate_altstack_update(None, off, requested),
                Ok(Some(requested))
            );
        }
        // No stack pointer (a call with no saved context) is off-stack.
        assert_eq!(
            validate_altstack_update(Some(enabled), None, DISABLED_ALTSTACK),
            Ok(Some(DISABLED_ALTSTACK))
        );
    }

    #[test]
    fn altstack_boundaries_are_linuxs() {
        let _admission = lock_admission_for_test();
        let enabled = altstack(0x8000, 0, MIN_STACK);
        let top = enabled.sp + enabled.size;
        // (base, top]: the base isn't on the stack, the exact top is, and
        // one past it isn't. An armed autodisarm stack is off-stack
        // wherever the caller runs.
        assert!(!enabled.contains(enabled.sp));
        assert!(enabled.contains(enabled.sp + 1));
        assert!(enabled.contains(top));
        assert!(!enabled.contains(top + 1));
        let armed = altstack(enabled.sp, SS_AUTODISARM, MIN_STACK);
        assert!(!armed.contains(enabled.sp + 1) && !armed.contains(top));
        assert!(!DISABLED_ALTSTACK.contains(1));
        // The boundaries decide EPERM, not only the predicate.
        for (pointer, expected) in [
            (enabled.sp, Ok(Some(DISABLED_ALTSTACK))),
            (top, Err(libc::EPERM)),
            (top + 1, Ok(Some(DISABLED_ALTSTACK))),
        ] {
            assert_eq!(
                validate_altstack_update(Some(enabled), Some(pointer), DISABLED_ALTSTACK),
                expected,
                "{pointer:#x}"
            );
        }
        // One byte below MINSIGSTKSZ fails; the size itself passes.
        assert_eq!(
            validate_altstack_update(None, Some(0x4000), altstack(0x8000, 0, MIN_STACK - 1)),
            Err(libc::ENOMEM)
        );
        assert_eq!(
            validate_altstack_update(None, Some(0x4000), enabled),
            Ok(Some(enabled))
        );
        // Linux stores an overflowing descriptor without adding sp and
        // size, and membership still works by subtraction.
        let overflowing = altstack(u64::MAX - 8, 0, MIN_STACK);
        assert_eq!(
            validate_altstack_update(None, Some(0x4000), overflowing),
            Ok(Some(overflowing))
        );
        assert!(overflowing.contains(u64::MAX));
        assert!(!overflowing.contains(u64::MAX - 8));
        // The image round-trips, padding zero, whatever the flags.
        let mut bytes = overflowing.encode();
        assert_eq!(&bytes[12..16], &[0; 4]);
        bytes[12..16].copy_from_slice(&[0xff; 4]);
        assert_eq!(GuestStack::decode(bytes), overflowing);
    }

    #[test]
    fn altstack_reports_are_linuxs_byte_images() {
        let _admission = lock_admission_for_test();
        let enabled = altstack(0x8000, 0, MIN_STACK);
        let cases = [
            // No stack reports disabled, whatever the raw flags.
            (None, Some(0x4000), DISABLED_ALTSTACK),
            // Disabled with autodisarm reports both.
            (
                Some(altstack(0, libc::SS_DISABLE | SS_AUTODISARM, 0)),
                Some(0x4000),
                altstack(0, libc::SS_DISABLE | SS_AUTODISARM, 0),
            ),
            // No size after an exec is disabled, with the stored autodisarm.
            (
                Some(altstack(0, SS_AUTODISARM, 0)),
                Some(0x4000),
                altstack(0, libc::SS_DISABLE | SS_AUTODISARM, 0),
            ),
            (Some(altstack(0, 0, 0)), Some(0x4000), DISABLED_ALTSTACK),
            // On the stack, and ordinary. A stored SS_ONSTACK doesn't make
            // an off-stack caller report one.
            (
                Some(enabled),
                Some(enabled.sp + enabled.size),
                altstack(enabled.sp, libc::SS_ONSTACK, MIN_STACK),
            ),
            (Some(enabled), Some(0x4000), enabled),
            (
                Some(altstack(enabled.sp, libc::SS_ONSTACK, MIN_STACK)),
                Some(0x4000),
                enabled,
            ),
            // An armed autodisarm stack is off-stack in the report too.
            (
                Some(altstack(enabled.sp, SS_AUTODISARM, MIN_STACK)),
                Some(enabled.sp + 1),
                altstack(enabled.sp, SS_AUTODISARM, MIN_STACK),
            ),
        ];
        for (held, pointer, expected) in cases {
            let bytes = reported_altstack(held, pointer).encode();
            assert_eq!(bytes, expected.encode(), "{held:?} at {pointer:?}");
            assert_eq!(&bytes[12..16], &[0; 4], "padding is zero");
        }
        assert_eq!(disabled_stack_bytes(), DISABLED_ALTSTACK.encode());
    }

    #[test]
    fn the_sigaltstack_call_is_total_and_keeps_linuxs_copy_order() {
        let _admission = lock_admission_for_test();
        set_admitted(false);
        let tid = 2_100_001;
        drop_guest_stack(tid);
        let enabled = altstack(0x80_0000, 0, MIN_STACK);
        // A set in a process that admits no handlers works: that's the
        // widening, and the query then shows the guest's stack, never the
        // runtime's own.
        let (result, old) = sigaltstack_call(tid, Some(0x4000), Some(enabled));
        assert_eq!(result, 0);
        assert_eq!(old, disabled_stack_bytes());
        let (result, old) = sigaltstack_call(tid, Some(0x4000), None);
        assert_eq!(result, 0);
        assert_eq!(GuestStack::decode(old), enabled);
        // A bad request pointer is EFAULT with nothing changed, before any
        // rule about contents nobody could read.
        let result = unsafe {
            intercept(
                &stack_policy(tid, Some(enabled.sp + 1)),
                libc::SYS_sigaltstack,
                [8, 0, 0, 0, 0, 0],
            )
        };
        assert_eq!(result, Some(-i64::from(libc::EFAULT)));
        assert_eq!(guest_stack(tid), Some(enabled));
        // A bad old-stack pointer is EFAULT with the change already made,
        // as Linux copies the old stack out last.
        let image = DISABLED_ALTSTACK.encode();
        let result = unsafe {
            intercept(
                &stack_policy(tid, Some(0x4000)),
                libc::SYS_sigaltstack,
                [(&raw const image) as u64, 8, 0, 0, 0, 0],
            )
        };
        assert_eq!(result, Some(-i64::from(libc::EFAULT)));
        assert_eq!(guest_stack(tid), Some(DISABLED_ALTSTACK));
        // Both pointers null succeeds and changes nothing.
        let result = unsafe {
            intercept(
                &stack_policy(tid, Some(0x4000)),
                libc::SYS_sigaltstack,
                [0; 6],
            )
        };
        assert_eq!(result, Some(0));
        assert_eq!(guest_stack(tid), Some(DISABLED_ALTSTACK));
        // A refused update copies nothing out: Linux returns the error
        // before reporting the old stack.
        let (result, old) = sigaltstack_call(tid, Some(0x4000), Some(altstack(0x8000, 0, 1)));
        assert_eq!(result, -i64::from(libc::ENOMEM));
        assert_eq!(old, [0xff; 24]);
        drop_guest_stack(tid);
    }

    #[test]
    fn key_zero_rights_scope_the_altstack_copies_to_admitted_processes() {
        let _admission = lock_admission_for_test();
        let tid = 2_100_002;
        drop_guest_stack(tid);
        let enabled = altstack(0x80_0000, 0, MIN_STACK);
        let image = enabled.encode();
        let mut old = [0xff_u8; 24];
        let args = [(&raw const image) as u64, (&raw mut old) as u64, 0, 0, 0, 0];
        // Key 0 access-disabled in the guest's saved PKRU, for the call's
        // own buffers.
        let policy = Policy {
            reserved: 0,
            rights: GuestRights {
                pkru: Some(0b01),
                original_args: args,
            },
            tid,
            stack_pointer: Some(0x4000),
        };
        // Admitted, where no key but 0 exists, the runtime applies key 0's
        // bits itself.
        set_admitted(true);
        let admitted_result = unsafe { intercept(&policy, libc::SYS_sigaltstack, args) };
        // Not admitted, the copies run with the calling thread's current
        // rights, as the stripped mask's precedent does: a readable key-1
        // buffer must not be refused for key 0's bits.
        set_admitted(false);
        let plain_result = unsafe { intercept(&policy, libc::SYS_sigaltstack, args) };
        assert_eq!(admitted_result, Some(-i64::from(libc::EFAULT)));
        assert_eq!(plain_result, Some(0));
        assert_eq!(guest_stack(tid), Some(enabled));
        drop_guest_stack(tid);
    }

    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn altstacks_belong_to_threads_and_follow_the_lifecycle() {
        // Isolated: this test clears or fills the whole registry, which
        // a concurrent thread-birth test also claims slots in.
        crate::run_isolated(
            crate::isolated_name!(altstacks_belong_to_threads_and_follow_the_lifecycle),
            altstacks_belong_to_threads_and_follow_the_lifecycle_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn altstacks_belong_to_threads_and_follow_the_lifecycle_isolated() {
        let _admission = lock_admission_for_test();
        set_admitted(false);
        let (one, two, child) = (2_100_011, 2_100_012, 2_100_013);
        for tid in [one, two, child] {
            drop_guest_stack(tid);
        }
        let first = altstack(0x80_0000, 0, MIN_STACK);
        let second = altstack(0x90_0000, SS_AUTODISARM, MIN_STACK);
        assert_eq!(sigaltstack_call(one, None, Some(first)).0, 0);
        assert_eq!(sigaltstack_call(two, None, Some(second)).0, 0);
        // Two tids don't see each other's stacks.
        assert_eq!(
            GuestStack::decode(sigaltstack_call(one, None, None).1),
            first
        );
        assert_eq!(
            GuestStack::decode(sigaltstack_call(two, None, None).1),
            second
        );
        // A birth starts from sas_ss_reset, not the raw initial state: it
        // reports disabled and {0, 0, 0} is ENOMEM, as on Linux (measured
        // natively). A reused tid keeps nothing of its predecessor.
        reset_guest_stack_for_birth(two);
        assert_eq!(guest_stack(two), Some(DISABLED_ALTSTACK));
        assert_eq!(
            sigaltstack_call(two, None, Some(INITIAL_ALTSTACK)).0,
            -i64::from(libc::ENOMEM)
        );
        // An exit drops one and leaves the rest.
        drop_guest_stack(two);
        assert_eq!(guest_stack(two), None);
        assert_eq!(guest_stack(one), Some(first));
        // A fork child keeps only the forking thread's stack, under the
        // child's new tid and exactly as held; siblings don't survive.
        assert_eq!(sigaltstack_call(two, None, Some(second)).0, 0);
        reinit_guest_stack_after_fork(
            &crate::guest::host::ForkChild::for_isolated_test(),
            one,
            child,
        );
        assert_eq!(guest_stack(child), Some(first));
        assert_eq!(guest_stack(one), None);
        assert_eq!(guest_stack(two), None);
        // Forking again from a thread with no stack leaves none.
        reinit_guest_stack_after_fork(
            &crate::guest::host::ForkChild::for_isolated_test(),
            two,
            one,
        );
        assert_eq!(guest_stack(one), None);
        assert_eq!(guest_stack(child), None);
    }

    #[cfg(feature = "coordinator-rpc")]
    #[test]
    fn a_full_altstack_registry_fails_closed() {
        // Isolated: this test clears or fills the whole registry, which
        // a concurrent thread-birth test also claims slots in.
        crate::run_isolated(
            crate::isolated_name!(a_full_altstack_registry_fails_closed),
            a_full_altstack_registry_fails_closed_isolated,
        );
    }

    #[cfg(feature = "coordinator-rpc")]
    fn a_full_altstack_registry_fails_closed_isolated() {
        let _admission = lock_admission_for_test();
        set_admitted(false);
        // Start from empty, whatever an earlier test left.
        reinit_guest_stack_after_fork(
            &crate::guest::host::ForkChild::for_isolated_test(),
            2_100_099,
            2_100_098,
        );
        let base = 3_000_000;
        for index in 0..GUEST_STACKS.len() as i32 {
            reset_guest_stack_for_birth(base + index);
        }
        // No birth can reserve a slot, which is where the host refuses
        // the clone by name, and a set for a new thread is ENOMEM rather
        // than a silent success or another thread's stack. Threads that
        // hold slots keep working.
        let extra = base + GUEST_STACKS.len() as i32;
        assert!(reserve_guest_stack_for_birth().is_none());
        assert_eq!(
            sigaltstack_call(extra, None, Some(altstack(0x80_0000, 0, MIN_STACK))).0,
            -i64::from(libc::ENOMEM)
        );
        assert_eq!(sigaltstack_call(base, None, None).0, 0);
        // A promised slot isn't a free one: with one slot left and a birth
        // in flight, a stack set for a new thread can't take it, and the
        // newborn still claims it.
        drop_guest_stack(base);
        let reservation = reserve_guest_stack_for_birth().unwrap();
        assert_eq!(
            sigaltstack_call(extra, None, Some(altstack(0x80_0000, 0, MIN_STACK))).0,
            -i64::from(libc::ENOMEM)
        );
        reservation.hand_over();
        reset_guest_stack_for_birth(extra);
        assert_eq!(guest_stack(extra), Some(DISABLED_ALTSTACK));
        reinit_guest_stack_after_fork(
            &crate::guest::host::ForkChild::for_isolated_test(),
            2_100_099,
            2_100_098,
        );
    }

    #[test]
    fn sa_onstack_and_a_usable_virtual_stack_never_coexist() {
        // Isolated: this test clears or fills the whole registry, which
        // a concurrent thread-birth test also claims slots in.
        crate::run_isolated(
            crate::isolated_name!(sa_onstack_and_a_usable_virtual_stack_never_coexist),
            sa_onstack_and_a_usable_virtual_stack_never_coexist_isolated,
        );
    }

    fn sa_onstack_and_a_usable_virtual_stack_never_coexist_isolated() {
        let _admission = lock_admission_for_test();
        let tid = 2_100_021;
        let other = 2_100_022;
        for each in [tid, other] {
            drop_guest_stack(each);
        }
        let enabled = altstack(0x80_0000, 0, MIN_STACK);
        set_admitted(true);
        let mut results = Vec::new();
        // Any thread's usable stack refuses the handler, because a
        // delivery to that thread would have to run on it. The refusal
        // comes before the restorer and filter checks, so a bare action
        // still gets exactly this answer.
        assert_eq!(sigaltstack_call(other, None, Some(enabled)).0, 0);
        let onstack = KernelSigaction {
            handler: 0x4000,
            flags: (libc::SA_ONSTACK | SA_RESTORER) as u64,
            restorer: 0,
            mask: 0,
        };
        results.push(unsafe {
            intercept(
                &stack_policy(tid, None),
                libc::SYS_rt_sigaction,
                [
                    libc::SIGALRM as u64,
                    (&raw const onstack) as u64,
                    0,
                    SIGSET_SIZE,
                    0,
                    0,
                ],
            )
        });
        results.push(Some(i64::from(handled())));
        // A query doesn't take the refusal.
        let mut queried = KernelSigaction::default();
        results.push(unsafe {
            intercept(
                &stack_policy(tid, None),
                libc::SYS_rt_sigaction,
                [
                    libc::SIGALRM as u64,
                    0,
                    (&raw mut queried) as u64,
                    SIGSET_SIZE,
                    0,
                    0,
                ],
            )
        });
        // No usable stack (none, disabled, or no size) reserves cleanly;
        // the installed-guest test proves the handler then installs.
        drop_guest_stack(other);
        for held in [
            None,
            Some(DISABLED_ALTSTACK),
            Some(altstack(0, SS_AUTODISARM, 0)),
        ] {
            if let Some(stack) = held {
                store_guest_stack(other, Some(stack)).unwrap();
            }
            results.push(Some(i64::from(
                reserve_onstack(libc::SA_ONSTACK as u64).is_some(),
            )));
            drop_guest_stack(other);
        }
        // While a reservation is live a set that would make a stack
        // usable is EPERM and changes nothing, and disabling and querying
        // stay Linux's. The installed-handler half of the same check is
        // the delivery guest's, since a handler can't really be installed
        // in a unit-test process other tests share.
        let reservation = reserve_onstack(libc::SA_ONSTACK as u64).unwrap();
        results.push(Some(sigaltstack_call(tid, None, Some(enabled)).0));
        results.push(Some(sigaltstack_call(tid, None, Some(DISABLED_ALTSTACK)).0));
        results.push(Some(sigaltstack_call(tid, None, None).0));
        drop(reservation);
        set_admitted(false);
        assert_eq!(
            results,
            [
                Some(-i64::from(libc::EPERM)),
                Some(0),
                Some(0),
                Some(1),
                Some(1),
                Some(1),
                Some(-i64::from(libc::EPERM)),
                Some(0),
                Some(0),
            ]
        );
        assert_eq!(guest_stack(tid), Some(DISABLED_ALTSTACK));
        drop_guest_stack(tid);
    }

    #[test]
    fn delivery_saves_disarms_and_restores_the_guest_stack() {
        let _admission = lock_admission_for_test();
        let tid = 2_100_031;
        drop_guest_stack(tid);
        let enabled = altstack(0x80_0000, 0, MIN_STACK);
        let armed = altstack(enabled.sp, SS_AUTODISARM, MIN_STACK);
        let restorer = 0x4000;
        // A thread that never touched its stack saves the raw initial
        // state in the frame, {0, 0, 0}, not a disabled stack (measured
        // natively); an unedited return changes nothing.
        assert_eq!(take_delivery_stack(tid), INITIAL_ALTSTACK);
        restore_delivery_stack(tid, INITIAL_ALTSTACK, restorer);
        assert_eq!(guest_stack(tid), None);
        // An ordinary stack saves as held and stays.
        assert_eq!(sigaltstack_call(tid, None, Some(enabled)).0, 0);
        assert_eq!(take_delivery_stack(tid), enabled);
        assert_eq!(guest_stack(tid), Some(enabled));
        restore_delivery_stack(tid, enabled, restorer);
        assert_eq!(guest_stack(tid), Some(enabled));
        // Every delivery disarms an autodisarm stack after the frame has
        // saved it, and the unedited frame then re-arms it on return, as
        // Linux's restore_altstack does (measured natively).
        assert_eq!(sigaltstack_call(tid, None, Some(armed)).0, 0);
        assert_eq!(take_delivery_stack(tid), armed);
        assert_eq!(guest_stack(tid), Some(DISABLED_ALTSTACK));
        restore_delivery_stack(tid, armed, restorer);
        assert_eq!(guest_stack(tid), Some(armed));
        // A handler's edited stack goes through the validator: a valid
        // one installs, an invalid one and one that would replace an
        // active stack are ignored while the return itself works.
        let edited = altstack(0x90_0000, 0, MIN_STACK);
        assert_eq!(take_delivery_stack(tid), armed);
        restore_delivery_stack(tid, edited, restorer);
        assert_eq!(guest_stack(tid), Some(edited));
        assert_eq!(take_delivery_stack(tid), edited);
        restore_delivery_stack(tid, altstack(0x8000, 0x1234, MIN_STACK), restorer);
        assert_eq!(guest_stack(tid), Some(edited));
        restore_delivery_stack(tid, enabled, edited.sp + 1);
        assert_eq!(
            guest_stack(tid),
            Some(edited),
            "a restorer running on the stack can't replace it"
        );
        drop_guest_stack(tid);
    }
}
