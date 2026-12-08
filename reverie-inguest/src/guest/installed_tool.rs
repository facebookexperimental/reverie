/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The process's one installed in-guest Tool and its coordinator connection.
//!
//! Backends retain interception, installation admission and runtime activation.
//! This owner publishes the existing ToolHost and shares the saved-register
//! entry bridge used by patched jumps and the signal continuation.
//!
//! Exactly one Tool may be installed per process image: a second
//! publication is refused with [`ToolAlreadyInstalled`]. This is a stated
//! contract, not an accidental limit (dh-o9mww). In-place replacement would
//! have to quiesce every dispatch (no epoch or drain exists), re-install
//! frontends armed for the old Tool's subscriptions (some state, such as
//! seccomp, is install-once), migrate per-thread `ThreadState`s typed by the
//! old Tool (no migration contract exists), and re-admit the guest to its
//! coordinator under a new `CoordinatorRpc<G>` — strictly more machinery
//! than replacing the image. The supported replacement vehicle is therefore
//! exec: a new image whose Tool, config and state are admitted afresh
//! through InitialImage / successor admission before its first syscall.

use std::io;
use std::sync::OnceLock;

use reverie::Tool;

use super::context::RegisterContext;
use super::event::InstructionEventKind;
use super::event::SyscallEvent;
#[cfg(feature = "exec-private-init")]
use super::exec_private::InitialImageAbortGuard;
#[cfg(feature = "exec-private-init")]
use super::exec_private::InitialImageControl;
use super::host::HostRuntime;
use super::host::ToolHost;
use super::rpc::CoordinatorRpc;
use crate::trap::raw_syscall6;

trait ToolHandler: Send + Sync {
    unsafe fn dispatch(&self, event: &mut SyscallEvent);
    unsafe fn dispatch_instruction(
        &self,
        kind: InstructionEventKind,
        context: &mut RegisterContext,
    );
    /// Only the paused clock's timer (`rcb-clock`) dispatches here.
    #[cfg(feature = "rcb-clock")]
    unsafe fn dispatch_timer(&self, context: &mut RegisterContext);
    fn rpc(&self) -> &dyn std::any::Any;
    fn relocate_coordinator(&self, from: libc::c_int) -> io::Result<libc::c_int>;
    #[cfg(feature = "exec-private-successor")]
    fn run_successor_post_exec(
        &self,
        entry: &mut super::exec_private::ImageGuestEntry,
        control: &super::exec_private::SuccessorImageControl,
    ) -> io::Result<()>;
    #[cfg(feature = "exec-private-init")]
    unsafe fn bind_initial_image(&self, control: &InitialImageControl) -> io::Result<()>;
    #[cfg(feature = "exec-private-init")]
    fn initialize_initial_image_lifecycle(&self, control: &InitialImageControl) -> io::Result<()>;
    #[cfg(feature = "exec-private-init")]
    fn initialize_mapped_successor_lifecycle(
        &self,
        control: &InitialImageControl,
        entry: &super::exec_private::MappedSuccessorEntry,
    ) -> io::Result<()>;
}

impl<T: Tool + 'static, R: HostRuntime> ToolHandler for ToolHost<T, R> {
    unsafe fn dispatch(&self, event: &mut SyscallEvent) {
        // SAFETY: the shared entry retains ToolHost's actual interception,
        // unique context, guest rights and memory-invariant requirements.
        unsafe { ToolHost::dispatch(self, event) };
    }

    unsafe fn dispatch_instruction(
        &self,
        kind: InstructionEventKind,
        context: &mut RegisterContext,
    ) {
        // SAFETY: the caller supplies this guest instruction's real, unique
        // saved context under the existing native/accounting/callback guards.
        unsafe { ToolHost::dispatch_instruction(self, kind, context) };
    }

    #[cfg(feature = "rcb-clock")]
    unsafe fn dispatch_timer(&self, context: &mut RegisterContext) {
        // SAFETY: the caller supplies the interrupted guest's real, unique
        // saved context under the existing accounting/callback guards.
        unsafe { ToolHost::dispatch_timer(self, context) };
    }

    fn rpc(&self) -> &dyn std::any::Any {
        ToolHost::rpc(self)
    }

    fn relocate_coordinator(&self, from: libc::c_int) -> io::Result<libc::c_int> {
        ToolHost::rpc(self).relocate(from)
    }

    #[cfg(feature = "exec-private-successor")]
    fn run_successor_post_exec(
        &self,
        entry: &mut super::exec_private::ImageGuestEntry,
        control: &super::exec_private::SuccessorImageControl,
    ) -> io::Result<()> {
        ToolHost::run_post_exec_before_loader(self, entry, control)
    }

    #[cfg(feature = "exec-private-init")]
    unsafe fn bind_initial_image(&self, control: &InitialImageControl) -> io::Result<()> {
        // SAFETY: only the private publication entry calls this after storing
        // this stable Box, with the same authenticated client/control lineage.
        unsafe { ToolHost::bind_initial_image_control(self, control) }
    }

    #[cfg(feature = "exec-private-init")]
    fn initialize_initial_image_lifecycle(&self, control: &InitialImageControl) -> io::Result<()> {
        ToolHost::initialize_initial_image_lifecycle(self, control)
    }

    #[cfg(feature = "exec-private-init")]
    fn initialize_mapped_successor_lifecycle(
        &self,
        control: &InitialImageControl,
        entry: &super::exec_private::MappedSuccessorEntry,
    ) -> io::Result<()> {
        ToolHost::initialize_mapped_successor_lifecycle(self, control, entry)
    }
}

/// Refusal of a second Tool installation in one process.
///
/// Returned, wrapped in an [`io::Error`] of kind
/// [`io::ErrorKind::AlreadyExists`], by `publish_tool` and
/// `publish_initial_tool` when a Tool is already installed. (A duplicate
/// successor publication does not return this: it terminates through the
/// native owner, exit 127, rather than dropping the rejected host.) Match
/// it with
/// `error.get_ref().and_then(|e| e.downcast_ref::<ToolAlreadyInstalled>())`.
/// The first installed Tool is retained and keeps dispatching; see the
/// module documentation for why replacement is refused by contract and why
/// exec / successor admission is the replacement vehicle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ToolAlreadyInstalled;

impl std::fmt::Display for ToolAlreadyInstalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "ToolAlreadyInstalled: a Reverie Tool is already installed in this \
             process; in-place replacement is refused by contract (replace the \
             image via exec / successor admission instead)",
        )
    }
}

impl std::error::Error for ToolAlreadyInstalled {}

static HANDLER: OnceLock<Box<dyn ToolHandler>> = OnceLock::new();

fn publish_handler(handler: Box<dyn ToolHandler>) -> io::Result<()> {
    HANDLER
        .set(handler)
        .map_err(|_| io::Error::new(io::ErrorKind::AlreadyExists, ToolAlreadyInstalled))
}

fn publish<T: Tool + 'static, R: HostRuntime>(host: ToolHost<T, R>) -> io::Result<()> {
    publish_handler(Box::new(host))
}

/// Publish this process's prepared ToolHost, retaining it at one stable address.
///
/// A duplicate drops the rejected host and retains the first installed host.
/// This neither admits installation nor activates any interception frontend.
///
/// # Safety
/// The caller must have completed the actual allocator preflight and applicable
/// backend setup on the genuine initializing guest thread, before application
/// threads, dispatch or controller activation. Tool, root pid, subscriptions,
/// config and the one live CoordinatorRpc must describe that same guest.
/// Tool memory effects must preserve Rust's memory invariants. Retain the
/// caller's existing installation guard through subsequent activation/errors.
/// An authenticated InitialImage must use publish_initial_tool instead.
pub unsafe fn publish_tool<T: Tool + 'static, R: HostRuntime>(
    host: ToolHost<T, R>,
) -> io::Result<()> {
    publish(host)
}

/// Publish and privately bind the authenticated InitialImage's stable host.
///
/// # Safety
/// All publish_tool premises apply. The same consumed authenticated live client
/// must be in this host. control and fatal must belong to that exact exclusive
/// native image, on its initializing thread and private Tool FS/stack/phase,
/// before controller installation. fatal must be the actual live armed owner
/// retained by the installer across this call, subsequent activation and errors.
/// A borrow witnesses lifetime, not authentication; no typed value alone
/// establishes these premises. Neither owner may be replaced or finished here.
#[cfg(feature = "exec-private-init")]
pub unsafe fn publish_initial_tool<T: Tool + 'static, R: HostRuntime>(
    host: ToolHost<T, R>,
    control: &InitialImageControl,
    _fatal: &InitialImageAbortGuard,
) -> io::Result<()> {
    publish(host)?;
    let handler = HANDLER
        .get()
        .ok_or_else(|| io::Error::other("InitialImage installed handler is absent"))?;
    // SAFETY: publication has stored the stable host; the caller establishes
    // the same genuine live client/control/fatal lineage and native context.
    unsafe { handler.bind_initial_image(control) }
}

/// Publish and restore the selected mapped successor on the one
/// stable owner. This binds the mapped frontend control, then
/// attaches the exact decoded root state as pending; it calls
/// no Tool startup or post-exec callback.
///
/// # Safety
/// All `publish_initial_tool` premises apply. The selected Tool
/// and state must have been decoded from the same admitted
/// carrier's exact delivered config/state for this mapped
/// image. The caller retains the actual fatal owner across
/// publication, frontend installation, selected lifecycle, and
/// finish. A digest or typed value alone is not admission proof.
#[cfg(feature = "exec-private-init")]
pub unsafe fn publish_mapped_successor_tool<T: Tool + 'static, R: HostRuntime>(
    host: ToolHost<T, R>,
    state: T::ThreadState,
    control: &InitialImageControl,
    _fatal: &InitialImageAbortGuard,
) -> io::Result<()> {
    let host = Box::new(host);
    let stable_host = core::ptr::from_ref(&*host);
    if let Err(unpublished) = HANDLER.set(host) {
        drop(unpublished);
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            ToolAlreadyInstalled,
        ));
    }
    // SAFETY: successful one-time Box publication retains this allocation.
    let host = unsafe { &*stable_host };
    unsafe {
        host.bind_initial_image_control(control)?;
        host.restore_mapped_successor_state(state, control)
    }
}

/// Run the installed mapped successor's restored-root lifecycle
/// with the native successor's callback order: post-exec only,
/// then publish that same state for dispatch. It calls neither
/// `on_initial_image_attached`, `init_thread_state`, nor
/// `handle_thread_start`. Only the callback order and
/// published state are parity; the mapped-successor guest
/// additionally provides guarded injection and the verified
/// mapped resume registers/PKRU under its selected-restore
/// permit.
///
/// # Safety
/// All `initialize_initial_image_lifecycle` premises apply,
/// and the selected state must already be attached as pending
/// by `publish_mapped_successor_tool` for this same control and
/// installed host. The caller retains the live fatal owner
/// across the call; an error permanently refuses this image.
#[cfg(feature = "exec-private-init")]
pub unsafe fn initialize_mapped_successor_lifecycle(
    control: &InitialImageControl,
    _fatal: &InitialImageAbortGuard,
    entry: &super::exec_private::MappedSuccessorEntry,
) -> io::Result<()> {
    let handler = HANDLER
        .get()
        .ok_or_else(|| io::Error::other("mapped successor Tool is not installed"))?;
    handler.initialize_mapped_successor_lifecycle(control, entry)
}

/// Run the installed InitialImage Tool's existing eager lifecycle.
///
/// # Safety
/// control and fatal must be borrowed from the same actual live affine installed
/// owner whose host was published and bound by publish_initial_tool. Existing
/// DETLOG/shared-OFD setup and genuine frontend installation must be complete.
/// Stay on that exclusive initializing thread/Tool FS/stack before guest
/// execution or finish, preserving Tool guest-memory invariants. fatal remains
/// armed throughout; an error must not disarm, replace or finish either owner.
/// This lookup creates no authorization, frontend, event, frame or client.
#[cfg(feature = "exec-private-init")]
pub unsafe fn initialize_initial_image_lifecycle(
    control: &InitialImageControl,
    _fatal: &InitialImageAbortGuard,
) -> io::Result<()> {
    let handler = HANDLER
        .get()
        .ok_or_else(|| io::Error::other("InitialImage Tool is not installed"))?;
    handler.initialize_initial_image_lifecycle(control)
}

/// Publish and restore the actual admitted successor on the one stable owner.
///
/// # Safety
/// All publish_tool premises apply. The same redeemed client, decoded Tool and
/// prepared thread state must belong to control's authentic watched native exec.
/// The installer must retain its actual fatal owner and exclusive Tool FS/stack
/// interval through publication, frontend, post_exec and completion. No Guest,
/// observer or handler work may run; a typed control is not admission proof.
#[cfg(feature = "exec-private-successor")]
pub unsafe fn publish_successor_tool<T: Tool + 'static, R: HostRuntime>(
    host: ToolHost<T, R>,
    state: T::ThreadState,
    control: &super::exec_private::SuccessorImageControl,
) -> io::Result<()> {
    let host = Box::new(host);
    let stable_host = core::ptr::from_ref(&*host);
    if let Err(unpublished) = HANDLER.set(host) {
        // The genuine native owner must terminate before generic rejected-host
        // teardown; never drop it or resume Guest after duplicate publication.
        let _retained = core::mem::ManuallyDrop::new(unpublished);
        unsafe { super::exec_private::initialization_failed(core::ptr::null_mut()) };
    }
    // SAFETY: the successful one Box publication retains this exact allocation.
    let host = unsafe { &*stable_host };
    unsafe {
        host.bind_successor_image_control(control)?;
        host.restore_prepared_exec_state(state, control)
    }
}

/// Run the restored Tool's real post_exec through the one installed owner.
///
/// # Safety
/// This is the same genuine successor/fatal/entry lineage published above,
/// before loader/Guest entry, with actual kernel/frontend and thread ownership.
/// It is not a synthetic frame or a pre-activation dispatch API.
#[cfg(feature = "exec-private-successor")]
pub unsafe fn run_successor_post_exec(
    entry: &mut super::exec_private::ImageGuestEntry,
    control: &super::exec_private::SuccessorImageControl,
) -> io::Result<()> {
    HANDLER
        .get()
        .ok_or_else(|| io::Error::other("successor Tool is not installed"))?
        .run_successor_post_exec(entry, control)
}

/// Finish through the actual installed RPC owner and one completion closure.
///
/// # Safety
/// The caller retains this authentic affine successor and its fatal ownership,
/// excludes Guest/observer work, and supplies the genuine typed completion
/// exchange and resource handoff. All SuccessorImageControl::finish premises
/// apply. Local matching values or a boolean are not a received host ACK.
#[cfg(feature = "exec-private-successor")]
pub unsafe fn finish_successor_image<G: reverie::GlobalTool + 'static>(
    control: &super::exec_private::SuccessorImageControl,
    complete: impl FnOnce(
        &CoordinatorRpc<G>,
        super::exec_private::SuccessorBinding,
    ) -> io::Result<super::exec_private::SuccessorBinding>,
) -> io::Result<()> {
    let rpc = HANDLER
        .get()
        .ok_or_else(|| io::Error::other("successor Tool is not installed"))?
        .rpc()
        .downcast_ref::<CoordinatorRpc<G>>()
        .ok_or_else(|| io::Error::other("successor installed RPC type differs"))?;
    unsafe { control.finish(|binding| complete(rpc, binding)) }
}

/// Dispatch an actual intercepted syscall to this process's installed Tool.
///
/// # Safety
/// With an installed handler, this must be the genuine intercepted guest-thread
/// trap/hook/continuation path. event must carry its actual six operands and
/// guest rights; context must be zero or its unique live RegisterContext, never
/// retained or concurrently accessed. The installed Tool must instrument that
/// guest and its effects must preserve Rust's memory invariants. The caller
/// retains all existing RCB accounting, callback guards, native transfers,
/// pre-Tool protections/refusals and completion handling. Lookup supplies none
/// of this provenance and must not be used for pre-activation dispatch.
pub unsafe fn dispatch(event: &mut SyscallEvent) {
    match HANDLER.get() {
        // SAFETY: the caller satisfies the actual ToolHost dispatch contract.
        Some(handler) => {
            #[cfg(all(feature = "loader-private-runtime", target_env = "musl"))]
            // SAFETY: this is the actual stable installed Tool boundary; the
            // scoped borrow additionally requires the real Running continuation.
            let _scope = unsafe {
                super::continuation::enter_mapped_callback(
                    event.context as *mut RegisterContext,
                    (handler.as_ref() as *const dyn ToolHandler).cast::<()>() as usize,
                )
            };
            unsafe { handler.dispatch(event) };
        }
        None => event.result = -i64::from(libc::ENOSYS),
    }
}

/// Dispatch this guest's actual intercepted instruction to its installed Tool.
///
/// # Safety
/// The caller must supply that intercepted instruction's unique live saved
/// RegisterContext on the genuine guest thread with the correct installed Tool,
/// real guest rights and unchanged native/accounting/callback guards. Tool
/// effects must preserve Rust's memory invariants; no competing access or
/// retention is allowed. This is not a pre-activation or synthetic-frame API.
pub unsafe fn dispatch_instruction(kind: InstructionEventKind, context: &mut RegisterContext) {
    let handler = instruction_handler();
    #[cfg(all(feature = "loader-private-runtime", target_env = "musl"))]
    // SAFETY: the actual stable installed Tool and unique live context.
    let _scope = unsafe {
        super::continuation::enter_mapped_callback(
            core::ptr::from_mut(context),
            (handler as *const dyn ToolHandler).cast::<()>() as usize,
        )
    };
    // SAFETY: the caller establishes this instruction's actual provenance.
    unsafe { handler.dispatch_instruction(kind, context) };
}

/// Run an intercepted instruction from its actual saved register context.
///
/// Both a patched jump and the signal continuation use this entry. It retains
/// the same RCB/callback extent and native instruction bypass for nested Tool
/// work; completion and instruction-pointer advancement stay with the caller.
///
/// # Safety
/// The caller must be on the genuine intercepted guest thread, after runtime
/// activation, with the correct installed Tool and instruction subscriptions.
/// `context` must be its unique live saved frame with the actual guest rights,
/// used by nobody else until return. The caller retains the required Tool
/// stack/TLS and native-transfer invariants; effects must preserve Rust memory
/// invariants. A synthetic frame or callback guard supplies no entry authority.
#[cfg(feature = "rcb-clock")]
pub unsafe fn dispatch_saved_instruction(
    context: *mut RegisterContext,
    kind: InstructionEventKind,
) {
    use super::clock::enter_rcb_handler;
    use super::clock::leave_rcb_handler;
    use super::instruction::execute_native_instruction;
    use super::instruction::set_instruction_native;
    use super::support::ToolCallbackGuard;
    use super::support::emit_in_guest_stage;
    use super::support::exit_now;
    use super::support::tool_callback_active;

    if context.is_null() || enter_rcb_handler().is_err() {
        unsafe { exit_now(122) };
    }
    let context = unsafe { &mut *context };
    if unsafe { set_instruction_native(kind, true) }.is_err() {
        unsafe { exit_now(122) };
    }
    // A previously patched instruction still jumps here while native faulting
    // is enabled. Re-entering the Tool would deadlock on its already-held lock,
    // so execute the instruction at a private, never-patched site instead.
    if tool_callback_active() {
        emit_in_guest_stage(match kind {
            InstructionEventKind::Cpuid => b"nested-instruction-native-cpuid",
            InstructionEventKind::Rdtsc => b"nested-instruction-native-rdtsc",
            InstructionEventKind::Rdtscp => b"nested-instruction-native-rdtscp",
        });
        unsafe { execute_native_instruction(kind, context) };
        if unsafe { set_instruction_native(kind, false) }.is_err() || leave_rcb_handler().is_err() {
            unsafe { exit_now(122) };
        }
        return;
    }
    {
        let _tool_callback = ToolCallbackGuard::enter();
        unsafe { dispatch_instruction(kind, context) };
    }
    if unsafe { set_instruction_native(kind, false) }.is_err() || leave_rcb_handler().is_err() {
        unsafe { exit_now(122) };
    }
}

/// Run the Tool's timer callback (`Tool::handle_timer_event`) for an expired
/// timer, from the interrupted guest's saved register context, which the
/// continuation entered from the timer kick's frame. The context resumes
/// unchanged after the callback unless the Tool changes it.
///
/// # Safety
/// The caller must be on the genuine interrupted guest thread, after runtime
/// activation, with the installed Tool, and `context` must be its unique live
/// saved frame, used by nobody else until return (the continuation's timer
/// handler, registered with `continuation::register_timer_handler`).
#[cfg(feature = "rcb-clock")]
pub unsafe fn dispatch_saved_timer(context: *mut RegisterContext) {
    use super::clock::enter_rcb_handler;
    use super::clock::leave_rcb_handler;
    use super::support::ToolCallbackGuard;
    use super::support::exit_now;

    // The callback's extent: entering it also cancels the expired timer
    // (`clock::enter_rcb_handler`), which the Tool may arm again.
    if context.is_null() || enter_rcb_handler().is_err() {
        unsafe { exit_now(122) };
    }
    let context = unsafe { &mut *context };
    {
        let _tool_callback = ToolCallbackGuard::enter();
        // SAFETY: the caller's provenance: the genuine interrupted context.
        unsafe { instruction_handler().dispatch_timer(context) };
    }
    if leave_rcb_handler().is_err() {
        unsafe { exit_now(122) };
    }
}

/// Dispatch an intercepted syscall and write its result into the saved frame.
///
/// This is the common ordinary-context entry for patched jumps and the signal
/// continuation. It owns event construction, accounting, callback scope and
/// register/PKRU writeback, not installation, site accounting or completion.
/// `process` retains the existing entry's protections and Tool/mode dispatch;
/// its normal mapping observation remains inside that callback. The separate
/// mapping observer runs only through the nested-Tool forwarding path.
///
/// # Safety
/// The caller must supply the genuine intercepted guest thread's unique live
/// `context`, after runtime activation on the required Tool stack/TLS. `number`
/// and `dispatch` must describe that actual entry; `guest_pkru`, when present,
/// must belong to its genuine interrupted state, never an older signal frame.
/// `process` and both observers must belong to this installed runtime, preserve
/// its existing protections and Rust memory invariants, and retain no event or
/// frame reference. `process` receives a unique live `SyscallEvent` pointer,
/// cast to `c_void`, and must perform the synchronous original dispatch;
/// observers must not dispatch or manufacture callback authority. The caller
/// retains native-transfer and completion ownership. This entry's guards do not
/// authenticate arbitrary pointers or authorize pre-activation dispatch.
#[cfg(feature = "rcb-clock")]
pub unsafe fn dispatch_saved_syscall(
    context: *mut RegisterContext,
    number: Option<i64>,
    dispatch: super::event::SyscallDispatch,
    guest_pkru: Option<&mut Option<u32>>,
    process: unsafe extern "C" fn(*mut core::ffi::c_void),
    observe_nested_mapping: fn(&SyscallEvent),
    observe_fallback: Option<fn(&SyscallEvent)>,
) {
    use super::clock::enter_rcb_handler;
    use super::clock::leave_rcb_handler;
    use super::event::SyscallDispatch;
    use super::isa::Isa;
    use super::isa::NativeIsa;
    use super::support::ToolCallbackGuard;
    use super::support::exit_now;
    use super::support::tool_callback_active;
    use super::trap_dispatch::forward_nested_tool_syscall;

    const UNSET_RESULT: i64 = i64::MIN;
    if context.is_null() {
        unsafe {
            exit_now(122);
        }
    }
    if enter_rcb_handler().is_err() {
        unsafe { exit_now(122) };
    }
    // SAFETY: the intercepted entry supplies its unique mutable saved frame.
    let context_pointer = context as usize;
    let context = unsafe { &mut *context };
    let mut event = SyscallEvent {
        number: number.unwrap_or_else(|| NativeIsa::syscall_number(context)),
        args: NativeIsa::syscall_args(context),
        instruction_pointer: NativeIsa::instruction_pointer(context),
        result: UNSET_RESULT,
        context: context_pointer,
        dispatch,
        // Fallback supplies its owned genuine entry. Installed hooks still
        // need independent provenance; never borrow a stale signal's rights.
        guest_pkru: guest_pkru.as_ref().and_then(|value| **value),
        unsupported_refusal: None,
    };
    if matches!(dispatch, SyscallDispatch::Fallback)
        && let Some(observe) = observe_fallback
    {
        // The RCB boundary already excludes Tool work. This observer sees
        // the actual entry; it cannot create or retain a dispatch.
        observe(&event);
    }
    // A site patched for another syscall (glibc's `syscall()` wrapper) can
    // carry the guest's own `rt_sigreturn` here without a trap; refuse it as
    // the SIGSYS handler does a trapped one.
    if crate::trap::is_rt_sigreturn(event.number) && crate::trap::signal_return_restricted() {
        unsafe { crate::trap::refuse_guest_signal_return() };
    }
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(PR-133): Review guarded installed-hook bypass for Tool-internal syscalls.
    if tool_callback_active() {
        // SAFETY: a genuine hook entry made while a Tool callback is active on
        // this thread: the callback's own syscall, which may run natively.
        unsafe { forward_nested_tool_syscall(&mut event, observe_nested_mapping) };
        NativeIsa::finish_syscall(context, event.result);
        if let Some(output) = guest_pkru {
            *output = event.guest_pkru;
        }
        if leave_rcb_handler().is_err() {
            unsafe { exit_now(122) };
        }
        return;
    }
    {
        let _tool_callback = ToolCallbackGuard::enter();
        // SAFETY: this unique local event remains live until the synchronous
        // C-ABI callback returns. Preserve its existing abort-on-unwind boundary;
        // the callback retains neither this pointer nor the saved frame.
        unsafe { process((&raw mut event).cast::<core::ffi::c_void>()) };
    }
    if event.result == UNSET_RESULT {
        event.result = -i64::from(libc::ENOSYS);
    }
    NativeIsa::finish_syscall(context, event.result);
    if let Some(output) = guest_pkru {
        *output = event.guest_pkru;
    }
    if leave_rcb_handler().is_err() {
        unsafe { exit_now(122) };
    }
}

/// Moves the installed Tool's coordinator connection off `from`
/// (`CoordinatorRpc::relocate`) and returns its new number. Fails with EBADF
/// when no Tool is installed or `from` is not its connection's number.
pub(crate) fn relocate_coordinator(from: libc::c_int) -> io::Result<libc::c_int> {
    HANDLER
        .get()
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
        .relocate_coordinator(from)
}

fn instruction_handler() -> &'static dyn ToolHandler {
    match HANDLER.get() {
        Some(handler) => handler.as_ref(),
        None => fatal(126),
    }
}

/// Sends `request` to the coordinator's global state and waits for its
/// response, from the installed Tool's own synchronous code running inside a
/// Tool callback but outside the callback's own `send_rpc`: for example from
/// a synchronous method a callback calls, where no [`reverie::Guest`] is at
/// hand. Inside a callback the runtime's own syscalls are not intercepted.
/// Guest code outside a callback cannot use this: its syscalls on the
/// coordinator connection are guest syscalls, which the runtime refuses. It uses the process's one existing
/// coordinator connection, so it reconnects after a fork exactly as callbacks
/// do, and it adds no descriptor.
///
/// Fails, without sending, when no Tool is installed in this process, when
/// `G` is not the installed Tool's global state, or when another request of
/// this process is in flight on the connection (re-entry, which waiting would
/// deadlock). It also fails, with ESRCH, while the running callback has
/// staged an injection that ends the guest (an exit, or a SIGKILL of the
/// guest itself) and goes on regardless, as every effect of such a callback
/// is refused; the exit callbacks that follow can use it.
pub fn blocking_global_rpc<G: reverie::GlobalTool + 'static>(
    request: G::Request,
) -> io::Result<G::Response> {
    let request = match super::native_rpc::dispatch_global::<G>(request) {
        super::native_rpc::NativeGlobalDispatch::Handled(result) => return result,
        super::native_rpc::NativeGlobalDispatch::Absent(request) => request,
    };
    if super::host::callback_ending_staged() {
        return Err(io::Error::from_raw_os_error(libc::ESRCH));
    }
    let handler = HANDLER
        .get()
        .ok_or_else(|| io::Error::other("no in-guest Tool is installed in this process"))?;
    let rpc = handler
        .rpc()
        .downcast_ref::<CoordinatorRpc<G>>()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the requested global state is not the installed Tool's",
            )
        })?;
    rpc.send_blocking_unless_in_flight(request).map_err(|_| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "another coordinator request of this process is in flight",
        )
    })
}

fn fatal(status: i32) -> ! {
    unsafe {
        let _ = raw_syscall6(libc::SYS_exit_group, [status as u64, 0, 0, 0, 0, 0]);
    }
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct UninstalledGlobal;

    #[reverie::global_tool]
    impl reverie::GlobalTool for UninstalledGlobal {
        type Request = ();
        type Response = ();
        type Config = ();

        async fn receive_rpc(&self, _from: reverie::Tid, _request: ()) {
            panic!("missing-handler lookup cannot send");
        }
    }

    #[test]
    fn missing_handler_rpc_keeps_the_error_without_a_new_connection() {
        assert!(HANDLER.get().is_none());
        let error = blocking_global_rpc::<UninstalledGlobal>(()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(
            error.to_string(),
            "no in-guest Tool is installed in this process"
        );
    }

    #[test]
    fn missing_instruction_owner_terminates_without_a_fabricated_frame() {
        assert!(HANDLER.get().is_none());
        // A missing-owner lookup component control, not native admission or
        // dispatch. The actual instruction entry calls this same private lookup.
        // No ToolHost, syscall event, register frame or frontend is fabricated.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            let _ = std::panic::catch_unwind(|| {
                let _ = instruction_handler();
            });
            unsafe { libc::_exit(95) };
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut status = 0;
        loop {
            let waited = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            assert!(waited == 0 || waited == child);
            if waited == child {
                break;
            }
            if std::time::Instant::now() >= deadline {
                unsafe { libc::kill(child, libc::SIGKILL) };
                assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
                panic!("missing-owner terminal gate did not finish within five seconds");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 126);
    }

    #[test]
    fn second_install_refuses_tool_already_installed_first_keeps_dispatching() {
        // HANDLER is process-global and install-once, so the scenario runs
        // in a fork child that owns isolated publication state (same pattern
        // as the missing-owner test above). The child reports via exit code:
        // 0 = refusal typed and first handler still dispatched.
        static DISPATCHED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        struct CountingHandler(i64);
        impl ToolHandler for CountingHandler {
            unsafe fn dispatch(&self, event: &mut SyscallEvent) {
                DISPATCHED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                event.result = self.0;
            }
            unsafe fn dispatch_instruction(
                &self,
                _kind: InstructionEventKind,
                _context: &mut RegisterContext,
            ) {
                unreachable!("counting handler receives no instruction events");
            }
            #[cfg(feature = "rcb-clock")]
            unsafe fn dispatch_timer(&self, _context: &mut RegisterContext) {
                unreachable!("counting handler receives no timer events");
            }
            fn rpc(&self) -> &dyn std::any::Any {
                &()
            }
            fn relocate_coordinator(&self, _from: libc::c_int) -> io::Result<libc::c_int> {
                Err(io::Error::from_raw_os_error(libc::EBADF))
            }
            #[cfg(feature = "exec-private-successor")]
            fn run_successor_post_exec(
                &self,
                _entry: &mut super::super::exec_private::ImageGuestEntry,
                _control: &super::super::exec_private::SuccessorImageControl,
            ) -> io::Result<()> {
                unreachable!("counting handler runs no successor post-exec");
            }
            #[cfg(feature = "exec-private-init")]
            unsafe fn bind_initial_image(
                &self,
                _control: &super::super::exec_private::InitialImageControl,
            ) -> io::Result<()> {
                unreachable!("counting handler binds no initial image");
            }
            #[cfg(feature = "exec-private-init")]
            fn initialize_initial_image_lifecycle(
                &self,
                _control: &super::super::exec_private::InitialImageControl,
            ) -> io::Result<()> {
                unreachable!("counting handler runs no initial-image lifecycle");
            }
            #[cfg(feature = "exec-private-init")]
            fn initialize_mapped_successor_lifecycle(
                &self,
                _control: &super::super::exec_private::InitialImageControl,
                _entry: &super::super::exec_private::MappedSuccessorEntry,
            ) -> io::Result<()> {
                unreachable!("counting handler runs no mapped successor lifecycle");
            }
        }
        assert!(HANDLER.get().is_none());
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            let ok = std::panic::catch_unwind(|| {
                publish_handler(Box::new(CountingHandler(41))).unwrap();
                // The second handler is distinguishable: it would answer 42.
                let error = publish_handler(Box::new(CountingHandler(42))).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
                let typed = error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<ToolAlreadyInstalled>());
                assert_eq!(typed, Some(&ToolAlreadyInstalled));
                let mut event = SyscallEvent {
                    number: 0,
                    args: [0; 6],
                    instruction_pointer: 0,
                    result: -1,
                    context: 0,
                    dispatch: super::super::event::SyscallDispatch::InstalledHook,
                    guest_pkru: None,
                    unsupported_refusal: None,
                };
                // SAFETY: in this fork child the counting handler is the one
                // installed handler and the event is a plain value it only
                // writes `result` on; no guest state is fabricated.
                unsafe { dispatch(&mut event) };
                assert_eq!(event.result, 41);
                assert_eq!(DISPATCHED.load(std::sync::atomic::Ordering::SeqCst), 1);
            });
            unsafe { libc::_exit(if ok.is_ok() { 0 } else { 125 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }
}
