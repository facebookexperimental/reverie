/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The shared typed installation of a Reverie Tool in this guest.
//!
//! [`install_tool_with`] connects to the coordinator, publishes the Tool on
//! the shared [`ToolHost`], and activates the shared runtime: the SIGSYS
//! dispatcher over [`RuntimeSeam`], the instruction-fault bridge, the
//! runtime's seccomp filter, and SIGALRM admission. A [`PatchHost`] supplies
//! what differs between backends: its patcher and the steps that prepare it,
//! its runtime services, and its runtime option selectors. [`TrapHost`] has no
//! patcher: every trapped syscall runs through the fallback continuation, the
//! vDSO gets the trapping stubs, and CPUID/RDTSC are emulated, with no
//! liteinst code in the process.
//!
//! The order of the steps below is the shared installation order every
//! host runs; a step a host does not need is a no-op. Fixed gates publish
//! only after instruction-faulting admission (the guard exists from
//! `preflight` on), before any kernel-visible signal action or filter that
//! can return. The one action installed earlier is the installation's SIGSYS
//! reporter (`trap::inherited_filter::InstallReporter`), which never
//! returns: a filter the process inherited is admitted beneath the runtime's,
//! and the reporter names one that traps a syscall the installation makes.

use std::io;
use std::path::Path;
use std::sync::OnceLock;

use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Pid;
use reverie::Tool;
use reverie::ToolConfiguration;

use crate::exec_attach_abi::ExecAttachNotice;
use crate::guest::context::RegisterContext;
use crate::guest::continuation;
use crate::guest::event::InstructionEventKind;
use crate::guest::event::SyscallDispatch;
use crate::guest::event::SyscallEvent;
use crate::guest::host::HostRuntime;
use crate::guest::host::ToolHost;
use crate::guest::installed_tool;
use crate::guest::instruction::InstructionSubscriptions;
use crate::guest::isa::Isa;
use crate::guest::isa::NativeIsa;
use crate::guest::rpc::CoordinatorRpc;
use crate::guest::runtime_seam::PatcherRef;
use crate::guest::runtime_seam::RuntimeSeam;
use crate::guest::runtime_seam::install_instruction_handler;
use crate::guest::runtime_seam::observe_registered_mapping;
use crate::guest::runtime_seam::process_tool_syscall_callback;
use crate::guest::runtime_seam::registered_patcher;
use crate::guest::tool_region::BackingDecision;
use crate::guest::tool_region::BackingHost;
use crate::guest::tool_region::StackBacking;
use crate::guest::tool_region::ToolRegion;
use crate::guest::tool_region::native_continuation_backing;
use crate::guest::trap_dispatch::InGuestDispatcher;
use crate::lifecycle::InProcessSeccomp;
use crate::lifecycle::RuntimeConfig;
use crate::stats::GuestStatsHooks;
use crate::trap::inherited_filter::InstallReporter;
use crate::trap::raw_syscall6;

/// A backend's part in [`install_tool_with`]: its patcher, the steps that
/// prepare it, its runtime services and its option selectors, called on the
/// installing thread before application threads start. The steps from
/// [`Self::preflight`] to [`Self::runtime_config`] run once each, in the order
/// listed; [`Self::patcher`] and [`Self::runtime`] are asked when needed.
///
/// # Safety
///
/// [`Self::patcher`] must keep the [`crate::guest::patcher::Patcher`]
/// contract. Every step runs before the runtime is active and must not run
/// guest code or install a seccomp filter. No step before fixed-gate
/// publication (through [`Self::prepare_entries`]) may install a
/// kernel-visible signal action or publish a reachable patched site: every
/// runtime action that can return, and the filter, must select the
/// published page. A signal
/// handler a later step installs (such as LiteInst's SIGTRAP guard router)
/// must use the runtime's raw signal operations and return through its
/// private restorer.
pub unsafe trait PatchHost {
    /// The runtime services the Tool host uses.
    type Runtime: HostRuntime;

    /// The patcher the runtime asks about sites, mappings and accounting.
    fn patcher(&self) -> &'static PatcherRef;

    /// Before anything is connected or published, with Tool-heap allocation
    /// selected: checks the backend's own allocation preconditions.
    fn preflight(&self) -> io::Result<()> {
        Ok(())
    }

    /// Registers the fallback continuation's handlers and prepares this
    /// thread's continuation. The default registers the shared handlers,
    /// which run a continued syscall through
    /// [`process_tool_syscall_callback`].
    fn initialize_continuation(&self) -> io::Result<()> {
        initialize_shared_continuation()
    }

    /// The stack backing the seccomp controller's continuation
    /// stacks use. The default reserves the ToolRegion; a host
    /// without ToolRegion arenas may select the legacy anonymous
    /// backing where the ToolRegion layout is refused.
    fn stack_backing(&self) -> io::Result<StackBacking> {
        Ok(StackBacking::ToolRegion(ToolRegion::reserve()?))
    }

    /// After the coordinator and statistics are connected and before the
    /// guest clock starts: prepares the patcher's hook entries.
    fn prepare_entries(&self) -> io::Result<()> {
        Ok(())
    }

    /// Whether syscall sites (and the vDSO) are patched. With `false` the
    /// vDSO gets the trapping stubs, so its fast paths reach the Tool through
    /// the fallback continuation.
    fn site_patching(&self) -> io::Result<bool> {
        Ok(false)
    }

    /// Test-only: whether private per-thread Tool TLS admission is
    /// requested for this install. Compiled only under the
    /// `test-thread-admission` feature, which production private-static
    /// builds never enable (refused by the production producer).
    #[cfg(feature = "test-thread-admission")]
    fn thread_admission(&self) -> io::Result<bool> {
        Ok(false)
    }

    /// Whether lifecycle stages go to the diagnostic stream.
    fn stage_stream(&self) -> io::Result<bool>;

    /// Whether the guest may create processes.
    fn process_forks_allowed(&self) -> io::Result<bool>;

    /// Whether guest SIGALRM handlers are requested (signal phase 1).
    fn sigalrm_handlers(&self) -> io::Result<bool>;

    /// After the Tool is published, before SIGALRM admission: records the
    /// selected patching mode in the patcher.
    fn select(&self, _site_patching: bool) {}

    /// After the runtime's Tool region is reserved, before the instruction
    /// handler: prepares the patcher (and hooks the vDSO's syscall sites, when
    /// site patching is on).
    fn prepare_patcher(&self, _vdso_sites: &[reverie::vdso::VdsoSyscallSite]) -> io::Result<()> {
        Ok(())
    }

    /// This host's settings in its own encoding, for the runtime of an image
    /// this process executes, which finds them in
    /// [`SuccessorRecord::selectors`](crate::bootstrap::SuccessorRecord) and
    /// must take them from there: its environment is the guest's to choose.
    /// Asked once, after [`Self::preflight`].
    fn successor_selectors(&self) -> Vec<u8> {
        Vec::new()
    }

    /// The runtime's signal configuration.
    fn runtime_config(&self) -> io::Result<RuntimeConfig>;

    /// The runtime services for this process's Tool host.
    fn runtime(&self, stats: GuestStatsHooks) -> Self::Runtime;
}

/// Installs a concrete Reverie Tool in this guest, connected to its
/// coordinator at `coordinator`, on the shared runtime with `host`'s patcher.
/// With `remove_coordinator_environment`, the legacy coordinator variable
/// ([`crate::bootstrap::COORDINATOR_ENV`]) is removed from the environment.
///
/// # Safety
///
/// Installs process-global signal, seccomp and instrumentation state. Call
/// once, before application threads start. A seccomp filter the process
/// inherited may already be active (`trap::inherited_filter`). On `Err` the caller must not resume the guest: a failed coordinator
/// connection can leave a descriptor open and unrecorded
/// ([`place_runtime_fd_and`](crate::guest::protect::place_runtime_fd_and)).
pub unsafe fn install_tool_with<T, H>(
    coordinator: &Path,
    remove_coordinator_environment: bool,
    host: H,
) -> io::Result<()>
where
    T: Tool + 'static,
    H: PatchHost,
{
    // SAFETY: identity preserves the caller's runtime and every installation
    // precondition. Existing consumers retain their original concrete host.
    unsafe {
        install_tool_with_runtime::<T, H, H::Runtime, _>(
            coordinator,
            remove_coordinator_environment,
            host,
            core::convert::identity,
        )
    }
}

/// Install a Tool after projecting the mechanism's runtime services into one
/// caller-owned concrete runtime type.
///
/// Different entry mechanisms can share the same `ToolHost<T, R>` and Guest
/// instantiations in a single linked runtime. The projection runs once, inside
/// the private allocation scope, before the host is published. It must preserve
/// the mechanism's services; it grants no image or callback authority.
///
/// # Safety
///
/// All [`install_tool_with`] preconditions apply. `project` must retain the
/// actual runtime services and their image lifetime, including fork rebinding,
/// signal control, clock and statistics behavior. Rust objects supplied here
/// remain within one linked build; this is not a dynamic-library ABI.
/// On `Err` the caller must not resume the guest: a failed coordinator
/// connection can leave a descriptor open and unrecorded
/// ([`place_runtime_fd_and`](crate::guest::protect::place_runtime_fd_and)).
pub unsafe fn install_tool_with_runtime<T, H, R, F>(
    coordinator: &Path,
    remove_coordinator_environment: bool,
    host: H,
    project: F,
) -> io::Result<()>
where
    T: Tool + 'static,
    H: PatchHost,
    R: HostRuntime,
    F: FnOnce(H::Runtime) -> R,
{
    // Existing callers keep lazy state construction and all original ordering.
    unsafe {
        install_tool_with_runtime_impl::<T, H, R, F>(
            coordinator,
            remove_coordinator_environment,
            host,
            project,
            None,
        )
    }
}

/// A one-use ordinary root-state initializer. This is not an initial-image or
/// successor permit: the consumer must authenticate any opaque handoff itself.
/// The normal thread-start and post-exec callbacks still run on the first event.
pub type OrdinaryRootInitializer<T> = fn(
    &<<T as Tool>::GlobalState as GlobalTool>::Config,
    Pid,
    &mut <T as Tool>::ThreadState,
) -> io::Result<()>;

/// Install a projected runtime with an authenticated ordinary root-state handoff.
///
/// After the normal config handshake and Tool construction, `initialize` runs
/// on the normally initialized root, before host publication or activation. It
/// receives no RPC client and cannot manufacture coordinator readiness. Its
/// error aborts installation; no freshly seeded replacement is published.
/// Inherited fork state and all private installers retain their existing paths.
///
/// # Safety
/// All [`install_tool_with_runtime`] preconditions apply. The caller owns the
/// initializer's payload/schema/config/image checks and may change only its
/// declared state fields. This does not authorize private phase callbacks.
/// On `Err` the caller must not resume the guest: a failed coordinator
/// connection can leave a descriptor open and unrecorded
/// ([`place_runtime_fd_and`](crate::guest::protect::place_runtime_fd_and)).
pub unsafe fn install_tool_with_runtime_and_root_initializer<T, H, R, F>(
    coordinator: &Path,
    remove_coordinator_environment: bool,
    host: H,
    project: F,
    initialize: OrdinaryRootInitializer<T>,
) -> io::Result<()>
where
    T: Tool + 'static,
    H: PatchHost,
    R: HostRuntime,
    F: FnOnce(H::Runtime) -> R,
{
    unsafe {
        install_tool_with_runtime_impl::<T, H, R, F>(
            coordinator,
            remove_coordinator_environment,
            host,
            project,
            Some(initialize),
        )
    }
}

unsafe fn install_tool_with_runtime_impl<T, H, R, F>(
    coordinator: &Path,
    remove_coordinator_environment: bool,
    host: H,
    project: F,
    initialize: Option<OrdinaryRootInitializer<T>>,
) -> io::Result<()>
where
    T: Tool + 'static,
    H: PatchHost,
    R: HostRuntime,
    F: FnOnce(H::Runtime) -> R,
{
    // Everything installation allocates lives in the runtime's private Tool
    // heap, never in the guest's own malloc heap; see LiteInst's installer.
    let _private_allocations = crate::guest::alloc::enter_dispatch();
    // A successor image (attach-around-exec) adopts, first, the gate page its
    // launcher mapped, the answer page after it, and the filter it inherited:
    // until then its own calls trap, and the exec window's handler forwards
    // them.
    #[cfg(all(feature = "fixed-syscall-gates", target_arch = "x86_64"))]
    let adopted_successor = match crate::bootstrap::bootstrap_successor() {
        Some(record) => {
            // The installing thread, first in installation, under the exec
            // window's handler. An image that can't adopt them ends here: it
            // already runs under the run's filter, without the runtime that
            // answers what the filter traps, so no caller may run it on.
            if let Err(error) = crate::trap::adopt_successor_gates(record) {
                end_failed_installation(
                    b"reverie-inguest: a new image couldn't adopt the syscall gates its launcher \
                      mapped, so the process ends: ",
                    &crate::guest::support::describe_io_error(&error),
                );
            }
            true
        }
        None => false,
    };
    #[cfg(not(all(feature = "fixed-syscall-gates", target_arch = "x86_64")))]
    let adopted_successor = false;
    // Until the runtime's own SIGSYS handler comes with its filter, a seccomp
    // SIGSYS can come only from a filter the process inherited, trapping a
    // syscall this installation makes; the reporter names it and ends the
    // process. Any other inherited filter is admitted: the runtime's filter
    // stacks on it (`trap::inherited_filter`). In a process where an earlier
    // installation already installed the runtime's filter, its handler stays.
    //
    // An adopted successor image keeps the exec window's handler instead:
    // the lineage filter it inherited traps every call outside the published
    // gate, and installation makes such calls (libc's socket and connect for
    // the coordinator connection, a Tool's own inline syscalls, LiteInst's
    // arena setup), which the window forwards through the native gate until
    // the runtime's own SIGSYS action replaces it (`trap::rearm_exec_window`).
    // The window forwards only the run's own filter's traps; see below, where
    // it is installed again.
    let reporter = if adopted_successor || crate::seccomp::runtime_filter_installed() {
        None
    } else {
        Some(InstallReporter::arm()?)
    };
    // From here the launcher takes a successor's death for a failed start.
    let preflight = if adopted_successor {
        crate::guest::host::exec_route::announce(ExecAttachNotice::Started)
            .and_then(|()| host.preflight())
    } else {
        host.preflight()?;
        Ok(())
    };
    // The guard exists from here on: in a process whose page an earlier
    // install already published, every later failure must still terminate
    // through it, and each reports its reason (`reported`). In a fresh
    // process it is inert until publication below. A successor image's page is
    // published already, so its preflight failure ends through it too.
    let mut fixed_install = FixedGateInstallation::default();
    fixed_install.reported(preflight)?;
    fixed_install.reported(host.initialize_continuation())?;
    // The raw syscall, not libc's interposable getpid. It runs here, while
    // the reporter can still name a filter that traps it, rather than after
    // the connect and clock setup.
    let pid = Pid::from_raw(unsafe { raw_syscall6(libc::SYS_getpid, [0; 6]) } as i32);
    let rpc = fixed_install.reported(CoordinatorRpc::<T::GlobalState>::connect_placed(
        coordinator,
        crate::guest::protect::replace_coordinator_fd,
        |fd| match &reporter {
            Some(armed) => crate::guest::protect::place_runtime_fd_reported(fd, armed),
            None => crate::guest::protect::place_runtime_fd(fd),
        },
    ))?;
    // The coordinator supplies the actual typed configuration. Admit this
    // concrete Tool before selecting subscriptions, constructing it or
    // publishing its runtime; Config flags cannot substitute for its role.
    fixed_install.reported(T::facility_admission(rpc.config()).map_err(io::Error::other))?;
    // The exec route, where the launcher armed it (or the successor record
    // names it).
    crate::guest::host::exec_route::arm(coordinator, host.successor_selectors());
    fixed_install.reported(crate::guest::protect::reserve_coordinator_fd(rpc.raw_fd()))?;
    let stats = if let Some(stats_coordinator) = crate::bootstrap::bootstrap_stats_coordinator() {
        fixed_install.reported(crate::stats::initialize_guest_stats(stats_coordinator))?
    } else if let Some(stats_coordinator) =
        std::env::var_os(crate::bootstrap::STATS_COORDINATOR_ENV)
    {
        let stats = fixed_install.reported(crate::stats::initialize_guest_stats(Path::new(
            &stats_coordinator,
        )))?;
        // SAFETY: tool installation runs before application-created threads.
        unsafe { std::env::remove_var(crate::bootstrap::STATS_COORDINATOR_ENV) };
        stats
    } else {
        GuestStatsHooks::DISABLED
    };
    // Complete the patcher's entries before the guest counter starts, so
    // their setup is not charged to guest progress.
    fixed_install.reported(host.prepare_entries())?;
    fixed_install.reported(crate::guest::clock::initialize_rcb_clock())?;
    let configuration = ToolConfiguration::<T>::select(rpc.shared_config());
    let exact_clock = configuration.exact_guest_clock();
    let subscriptions = configuration.subscriptions();
    // Read once, inside select() above: this query's contract is one
    // evaluation when the runtime starts in a process, so consume the
    // retained answer instead of asking the tool again.
    let delivers = configuration
        .requirements()
        .queries
        .in_guest_signal_delivery;
    let instruction_subscriptions = InstructionSubscriptions {
        cpuid: subscriptions.has_cpuid(),
        rdtsc: subscriptions.has_rdtsc(),
    };
    fixed_install.reported(crate::guest::instruction::preflight_instruction_faulting(
        instruction_subscriptions,
    ))?;
    // Only an exact-clock request moves this query earlier; every other
    // install keeps today's order exactly.
    let early_patching = if exact_clock {
        Some(fixed_install.reported(host.site_patching())?)
    } else {
        None
    };
    let site_patching = early_patching.unwrap_or(false);
    // A Tool that asked for exact deltas gets them or a refusal by name.
    // Decide and bind before the fixed page is published, so the refusal
    // returns to the caller in a fresh process, for the same reason faulting
    // admission runs here. Both refusals still go through `reported`: in a
    // process whose page an earlier install published, the guard ends the
    // process, and it names this reason as it does.
    if exact_clock && !paused_clock_route(site_patching, delivers) {
        return fixed_install.reported(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the exact guest clock needs the paused route: x86-64, site patching off, and no signal-delivery gate or private route",
        )));
    }
    let paused = exact_clock && crate::guest::clock::pause_rcb_clock_for_installation();
    if exact_clock && !paused {
        return fixed_install.reported(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the exact guest clock couldn't bind a paused counter (no usable PMU, or an inherited seccomp filter whose ioctl answers can't be trusted)",
        )));
    }
    // Publish fixed gates only after faulting admission, so an Unsupported
    // refusal in a fresh process returns by name to the caller. Still before
    // signal-state preparation, Tool publication and every runtime signal
    // action that can return or filter, which must select this page. A
    // filter the process inherited stays beneath: the runtime's filter,
    // installed over it, admits only this page's gates, and on a call the
    // runtime forwards the inherited filter's verdict is the one the guest
    // gets without the runtime.
    #[cfg(feature = "fixed-syscall-gates")]
    fixed_install.reported(unsafe { crate::trap::prepare_fixed_gates() })?;
    // The query an exact-clock request already made above isn't made again.
    let site_patching = match early_patching {
        Some(patching) => patching,
        None => fixed_install.reported(host.site_patching())?,
    };
    let vdso_sites = fixed_install.reported(
        NativeIsa::patch_current_vdso(subscriptions, site_patching)
            .map_err(|error| io::Error::other(crate::guest::host::describe_reverie_error(&error))),
    )?;
    let _signal_state = fixed_install.reported(
        crate::guest::signal::prepare_guest_signal_state(instruction_subscriptions),
    )?;
    // That reset the reporter with every other inherited handler and blocked
    // every signal until installation ends: install it again and let SIGSYS
    // through, as the mask restored at the end does.
    if let Some(reporter) = &reporter {
        fixed_install.reported(reporter.rearm())?;
    }
    // The same reset removed the exec window's action from an adopted
    // successor and blocked SIGSYS: install it again and let SIGSYS through,
    // so the window keeps forwarding this installation's calls outside the
    // gate until the runtime's own SIGSYS action.
    //
    // Which filter trapped a call matters. Forwarding alone would not keep a
    // filter the guest stacked before its exec in force: the forwarded call
    // ends by SIGSYS only if that filter also traps it at the native gate. A
    // filter keyed on the instruction pointer can allow the gate's address;
    // then the forwarded call completes, the installation can succeed where
    // the reporter refuses, and the guest's later calls, which the runtime
    // makes at its gate, escape that filter's TRAP rule: a wrong outcome, not
    // only a lost diagnostic. So the window forwards a trap only when it
    // carries the run's own data (`seccomp::RUN_TRAP_TAG`). Linux delivers the
    // data of the newest filter that traps a call, so a filter newer than the
    // run's shows its own data, and the window ends the image on its terminal
    // path (`WINDOW_REASON_FOREIGN_TRAP` in `trap/fixed_gates.rs`). Where a
    // fresh launch's reporter names the filter that traps, the window's
    // terminal path is a death by SIGSYS that the image's output does not name
    // itself. The limits of the data's test (a filter with the same
    // 16-bit data, a filter older than the run's) are on
    // `seccomp::RUN_TRAP_TAG`.
    //
    // Filters can still come into being here (`WINDOW_REASON_FILTER_INSTALL`).
    // Under an undeclared answer page the window forwards a filter install:
    // before adoption, one Linux installs ends at adoption's filter count
    // check, by name; after it, at the second count, taken with the runtime's
    // own SIGSYS action in place (`lifecycle`), by name too.
    // Under a declared answer page the window answers the install instead of
    // making it. A filter installed by a call made at a gate's address is
    // never seen (a named gap), and the x32 forms of prctl and seccomp answer
    // ENOSYS.
    //
    // Supported boundary for a filter other than the run's: for a guest call
    // the runtime forwards unchanged, a filter that does not read the
    // instruction pointer decides at the gate as at the call (KILL at the
    // call, ERRNO exactly, TRAP as death by SIGSYS; USER_NOTIF, TRACE and LOG
    // see the gate's address and the handler's context). Enforced: a forwarded
    // install whose program reads the instruction pointer is refused in steady
    // state; a declared window answers instead of installing; an undeclared
    // window install ends the installation at one of the two counts, as above;
    // a newer filter's trap of a guest call
    // is never dispatched (`trap::inherited_filter`) nor forwarded by the
    // window.
    #[cfg(all(feature = "fixed-syscall-gates", target_arch = "x86_64"))]
    if adopted_successor {
        // Right after the guest signal state was prepared, before any later
        // installation call.
        fixed_install.reported(crate::trap::rearm_exec_window())?;
    }
    let syscall_subscriptions = subscriptions.iter_syscalls().collect();
    if remove_coordinator_environment {
        // SAFETY: tool installation runs before application-created threads.
        unsafe { std::env::remove_var(crate::bootstrap::COORDINATOR_ENV) };
    }
    let tool = configuration.new_process(pid);
    let mut tool_host = ToolHost::<T, R>::with_configuration(
        tool,
        rpc,
        pid,
        configuration,
        syscall_subscriptions,
        project(host.runtime(stats)),
    );
    #[cfg(all(feature = "test-thread-admission", feature = "exec-private-init"))]
    crate::guest::exec_private::tool_tls_slots::note_thread_admission_requested(
        fixed_install.reported(host.thread_admission())?,
    );
    if let Some(initialize) = initialize {
        fixed_install.reported(tool_host.prepare_ordinary_root_state(initialize))?;
    }
    if delivers && site_patching {
        // A patched site reaches the Tool without the fallback continuation,
        // which keeps the guest's mask apart from the runtime's.
        return fixed_install.reported(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "in-guest signal delivery refuses a runtime with site patching on",
        )));
    }
    if paused {
        // The counter was paused before publication; installation resumes
        // it as its last act, so the guest clock starts at a fixed offset.
        // Chosen before any runtime signal action or filter exists.
        #[cfg(target_arch = "x86_64")]
        crate::trap::select_paused_clock();
    }
    // SAFETY: the one installing thread publishes the one host, before any
    // dispatch or controller activation.
    fixed_install.reported(unsafe { installed_tool::publish_tool(tool_host) })?;
    // The Tool's signal-delivery predicate, read once for this process image,
    // before any runtime signal action exists: with it the runtime runs under
    // its own mask and keeps the guest's apart (`runtime_mask`). A fork child
    // inherits the decision with the rest of the process's memory.
    // SAFETY: once, on the installing thread, before the actions below.
    unsafe {
        crate::guest::runtime_mask::enable(
            delivers,
            crate::guest::runtime_mask::reserved_for(
                instruction_subscriptions.cpuid || instruction_subscriptions.rdtsc,
                crate::guest::signal::routed_signal(),
            ),
        )
    };
    let result = activate_runtime(
        &host,
        stats,
        instruction_subscriptions,
        site_patching,
        &vdso_sites,
    );
    // An adopted successor's answer page goes once the runtime's own SIGSYS
    // action (`crate::install`, in activate_runtime) replaced the exec
    // window's, which alone reads it.
    #[cfg(all(feature = "fixed-syscall-gates", target_arch = "x86_64"))]
    if adopted_successor && result.is_ok() {
        crate::trap::release_successor_answer_page();
    }
    // A guard router reserves its signal from the guest, which the runtime
    // mask does not leave out, so the gate refuses it.
    let result = result.and_then(|()| {
        if delivers && crate::guest::signal::routed_signal() != 0 {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "in-guest signal delivery refuses a runtime with a signal routing handler",
            ))
        } else if paused && crate::guest::signal::routed_signal() != 0 {
            // A routing handler's entry does not pause the counter, so the
            // clock would count the runtime's branches inside it.
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the paused guest clock refuses a runtime with a signal routing handler",
            ))
        } else {
            Ok(())
        }
    });
    // The launcher stops watching a successor image's start here.
    let result = result.and_then(|()| {
        if adopted_successor {
            crate::guest::host::exec_route::announce(ExecAttachNotice::Adopted)
        } else {
            Ok(())
        }
    });
    let result = fixed_install.reported(result);
    fixed_install.complete = result.is_ok();
    if paused && result.is_ok() {
        // Installation's own state goes first, so as little runtime code as
        // possible runs after the counter resumes. What still runs before the
        // guest's own code is counted as the guest's: this function's
        // epilogue, its callers' returns, and the caller's code after
        // installation (a constructor's tail, then the byte-pinned
        // constructor entry's return, `tool_region_constructor.rs`). This is
        // the last point every installer reaches; the constructor entry and
        // bodies are pinned by layout elsewhere, so the start is not moved
        // into them. The lifecycle tests require that offset to be the same
        // in every run (`paused_guest_clock_starts_at_the_same_count_in_every_run`).
        drop(fixed_install);
        drop(reporter);
        drop(vdso_sites);
        drop(_signal_state);
        drop(_private_allocations);
        #[cfg(target_arch = "x86_64")]
        crate::r#unsafe::start_paused_clock();
    }
    result
}

/// Whether installation runs the paused guest clock
/// (`crate::trap::paused_clock`): on x86-64; where fixed gates are compiled,
/// once they are published (the stubs' gate and the restorer every runtime
/// action then names, `trap::FIXED_PAUSED_SIGNAL_RESTORER_ENTRY`, are on the
/// page); site patching off (no patched site jumps between guest code and the
/// runtime outside a signal frame) and without the signal-delivery gate
/// (which delivers guest signals to guest handlers through frames the runtime
/// does not mark). Thread admission is off on these routes, and a thread
/// birth refuses under the paused clock (`trap::thread_clone`). Every other
/// route keeps the sampled clock, which subtracts each callback's branches.
#[cfg(feature = "exec-private-init")]
fn private_route() -> bool {
    crate::guest::exec_private::active()
}
#[cfg(not(feature = "exec-private-init"))]
fn private_route() -> bool {
    false
}

fn paused_clock_route(site_patching: bool, delivers: bool) -> bool {
    // Decided before publication; selection still waits until the page the
    // stubs name actually exists.
    cfg!(target_arch = "x86_64")
        && !site_patching
        && !delivers
        // The private routes install their own SIGSEGV and restorer, neither
        // of which pauses or resumes, so they keep the sampled clock.
        && !private_route()
}

/// The runtime's activation once the Tool is published: option selection,
/// SIGALRM admission, the patcher's preparation, the instruction handler, the
/// dispatcher and filter, and instruction faulting.
fn activate_runtime(
    host: &impl PatchHost,
    stats: GuestStatsHooks,
    instructions: InstructionSubscriptions,
    site_patching: bool,
    vdso_sites: &[reverie::vdso::VdsoSyscallSite],
) -> io::Result<()> {
    crate::guest::support::set_stage_stream(host.stage_stream()?);
    crate::guest::protect::set_process_forks_allowed(host.process_forks_allowed()?);
    let sigalrm_handlers = host.sigalrm_handlers()?;
    debug_assert!(site_patching || vdso_sites.is_empty());
    host.select(site_patching);
    // Design section 6: phase 1 runs handlers in fallback-only processes. A
    // seccomp filter inherited from before the runtime could make the
    // runtime's own signal calls report success without running; with
    // handlers admitted the guest cannot add one later (see
    // record_filter_baseline). So admit handlers only in a process with none
    // but the runtime's own, which a successor image inherits, and only in
    // one whose memory all has protection key 0.
    let admitted = sigalrm_handlers
        && !site_patching
        && crate::seccomp::no_foreign_filter_before_install()
        && unsafe { crate::guest::sigalrm::protection_keys_in_use() } == Some(false);
    if admitted {
        // In ordinary context, before any guest call: the restorer check
        // compares against this.
        crate::guest::restorer::record_libc_identity()?;
    }
    crate::guest::sigalrm::set_admitted(admitted);
    #[cfg(feature = "fixed-syscall-gates")]
    if !crate::trap::fixed_gates_published() {
        return Err(io::Error::other(
            "FullTool fixed syscall gates are not prepared",
        ));
    }
    // Reserve before any instruction, guard or SIGSYS handler is installed.
    let controller = InProcessSeccomp::with_stack_backing(host.stack_backing()?);
    host.prepare_patcher(vdso_sites)?;
    let config = host.runtime_config()?;
    let patcher = host.patcher();
    // SAFETY: installation runs before application threads; the patcher keeps
    // the Patcher contract (PatchHost's safety promise).
    unsafe { install_instruction_handler(patcher, instructions, config.use_alt_stack) }?;
    // SAFETY: as above; the seam's site questions go to the same patcher.
    let dispatcher =
        Box::new(unsafe { InGuestDispatcher::new(RuntimeSeam::new(patcher.0, stats)) });
    // Tripwire: the installed-callback pool's stacks are Tool-region leases
    // whose guards are sized for the 4096-byte layout page. Nothing may
    // publish it on aarch64 before that layout is page-size-generic.
    #[cfg(target_arch = "aarch64")]
    if crate::guest::installed_stack::published() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "installed-callback pool published on aarch64 before a page-size-generic layout",
        ));
    }
    // SAFETY: once, before application threads start.
    unsafe { crate::install(dispatcher, &controller, &config)? };
    crate::guest::instruction::enable_instruction_faulting(instructions)?;
    if admitted {
        // Once the runtime's own filter is in place: see
        // record_filter_baseline.
        crate::guest::sigalrm::record_filter_baseline()?;
        // And its alternate stack: see check_entry_frame.
        crate::guest::sigalrm::record_runtime_stack()?;
    }
    Ok(())
}

/// A published fixed gate cannot be rolled back while an installed action or
/// filter can still name it. A failed install must not resume guest code:
/// once the page is published, a failure ends the process here, after its
/// reason ([`Self::reported`]) goes to standard error through a write that
/// never waits (`trap::inherited_filter::report_terminal_reason`), since
/// standard error may be a full blocking pipe. Without published fixed gates
/// it does nothing.
#[derive(Default)]
struct FixedGateInstallation {
    complete: bool,
    reason: Option<String>,
}

impl FixedGateInstallation {
    /// `result`, unchanged; its error, if any, is the reason a published
    /// installation reports as it ends.
    fn reported<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if let Err(error) = &result {
            self.reason = Some(crate::guest::support::describe_io_error(error));
        }
        result
    }
}

impl Drop for FixedGateInstallation {
    fn drop(&mut self) {
        if !self.complete && crate::trap::fixed_gates_published() {
            let reason = self
                .reason
                .as_deref()
                .unwrap_or("installation did not complete");
            end_failed_installation(
                b"reverie-inguest: installation failed after the fixed syscall gates were \
                  published, so the process ends: ",
                reason,
            );
        }
    }
}

/// Ends this process, whose installation failed where no guest code may run on:
/// `what` and `reason` go to standard error, and `reason` to the launcher of a
/// successor image, which ends the run with it. An image a launcher started has
/// none to tell. A launcher that can't be reached learns of the failure from
/// the death itself.
fn end_failed_installation(what: &[u8], reason: &str) -> ! {
    crate::guest::host::exec_route::announce_failure(reason);
    let mut line = crate::guest::support::StackLine::new();
    line.push_bytes(what);
    line.push_bytes(reason.as_bytes());
    line.push_bytes(b"\n");
    // SAFETY: the line is this frame's, and exit_group reads no memory. If
    // neither call ends the process, the trap does.
    unsafe {
        crate::trap::inherited_filter::report_terminal_reason(line.as_bytes());
        raw_syscall6(
            libc::SYS_exit_group,
            [
                crate::trap::inherited_filter::TERMINAL_STATUS as u64,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        crate::arch::trap_unreachable();
    }
}

/// The shared continuation's one registration of its handlers, kept so that
/// a retried installation reuses it while a registration by another backend
/// is still refused.
static SHARED_REGISTRATION: OnceLock<Result<(), io::ErrorKind>> = OnceLock::new();

/// Registers the shared continuation handlers (once per process) and prepares
/// this thread's continuation: a continued syscall runs through
/// [`process_tool_syscall_callback`] with the registered patcher's mapping
/// observation, and a continued instruction through the installed Tool.
pub fn initialize_shared_continuation() -> io::Result<()> {
    let region = ToolRegion::reserve()?;
    // SAFETY: this one cache always denotes these same handlers, which use
    // the continuation's genuine saved register block and interrupted PKRU
    // synchronously, as the shared entry requires.
    unsafe {
        continuation::initialize_registered(
            &SHARED_REGISTRATION,
            continuation::ContinuationHandlers {
                syscall: continue_syscall,
                instruction: continue_instruction,
            },
            StackBacking::ToolRegion(region),
        )
    }
}

unsafe fn continue_syscall(context: *mut RegisterContext, pkru: &mut Option<u32>) {
    // SAFETY: the continuation passes its genuine saved frame and the guest's
    // interrupted PKRU; the callbacks are this runtime's own.
    unsafe {
        installed_tool::dispatch_saved_syscall(
            context,
            None,
            SyscallDispatch::Fallback,
            Some(pkru),
            process_tool_syscall_callback,
            observe_registered_mapping,
            None,
        )
    };
}

unsafe fn continue_instruction(context: *mut RegisterContext, kind: InstructionEventKind) {
    // SAFETY: as for continue_syscall.
    unsafe { installed_tool::dispatch_saved_instruction(context, kind) };
}

/// The runtime options of a [`TrapHost`] installation.
#[derive(Clone, Copy, Debug)]
pub struct TrapOptions {
    /// Lifecycle stages go to the diagnostic stream.
    pub stage_stream: bool,
    /// The guest may create processes.
    pub process_forks_allowed: bool,
    /// Guest SIGALRM handlers are requested (signal phase 1).
    pub sigalrm_handlers: bool,
    /// An external exec watcher is armed for this process (see
    /// `HostRuntime::exec_watch_armed`): guest exec forwards to the
    /// kernel instead of being refused. Only arm this when the
    /// launcher actually seized the process under a supervisor that
    /// re-bootstraps successors — including in fork children, which
    /// inherit this gate but are not yet followed by the in-tree
    /// single-leader supervisor.
    pub exec_watch: bool,
    /// The runtime's signal configuration.
    pub config: RuntimeConfig,
}

impl Default for TrapOptions {
    /// LiteInst's defaults when none of its option variables is set.
    fn default() -> Self {
        Self {
            stage_stream: false,
            process_forks_allowed: true,
            sigalrm_handlers: false,
            exec_watch: false,
            config: RuntimeConfig {
                restrict_signal_return: true,
                ..RuntimeConfig::default()
            },
        }
    }
}

/// The host with no patcher: every trapped syscall runs through the fallback
/// continuation, the vDSO gets the trapping stubs, and CPUID/RDTSC are
/// emulated through the continuation.
///
/// It has no allocator preflight. LiteInst's refuses (`EOPNOTSUPP`) a global
/// allocator that does not own the runtime's dispatch-scoped allocations, so
/// installation state could land in the guest's own heap and move its
/// layout between runs. A caller of `TrapHost` must select such an allocator
/// itself; Hermit's trap artifact gets this check when it moves onto
/// `TrapHost` (in-guest layering step 3).
pub struct TrapHost {
    options: TrapOptions,
}

impl TrapHost {
    /// A host with these runtime options.
    pub fn new(options: TrapOptions) -> Self {
        Self { options }
    }
}

static TRAP_PATCHER: PatcherRef = PatcherRef(&crate::guest::patcher::NoPatcher);

// SAFETY: NoPatcher declines everything, and no step below runs guest code or
// installs a handler or filter.
unsafe impl PatchHost for TrapHost {
    type Runtime = TrapRuntime;

    fn patcher(&self) -> &'static PatcherRef {
        &TRAP_PATCHER
    }

    fn initialize_continuation(&self) -> io::Result<()> {
        // The shared continuation stacks on the ToolRegion, whose
        // version-one layout is expressed in 4096-byte pages and
        // refuses other page sizes by name, and whose fixed-arena entry
        // exists on x86-64 only. TrapHost has no patcher and no
        // ToolRegion arenas, so wherever the region is unusable its
        // continuation runs on the legacy anonymous stack instead; the
        // patching backends keep the refusal until the layout itself is
        // page-size-generic (see `continuation_backing`).
        if native_continuation_backing(BackingHost::Trap)? != BackingDecision::Legacy {
            return initialize_shared_continuation();
        }
        // SAFETY: the shared handlers below are this module's own
        // continuation callbacks, bound to this same registration
        // cache for the process lifetime, as in
        // initialize_shared_continuation.
        unsafe {
            continuation::initialize_registered(
                &SHARED_REGISTRATION,
                continuation::ContinuationHandlers {
                    syscall: continue_syscall,
                    instruction: continue_instruction,
                },
                StackBacking::Legacy,
            )
        }
    }

    fn stack_backing(&self) -> io::Result<StackBacking> {
        native_continuation_backing(BackingHost::Trap)?.stack_backing()
    }

    fn stage_stream(&self) -> io::Result<bool> {
        Ok(self.options.stage_stream)
    }

    fn process_forks_allowed(&self) -> io::Result<bool> {
        Ok(self.options.process_forks_allowed)
    }

    fn sigalrm_handlers(&self) -> io::Result<bool> {
        Ok(self.options.sigalrm_handlers)
    }

    fn runtime_config(&self) -> io::Result<RuntimeConfig> {
        Ok(self.options.config)
    }

    fn runtime(&self, stats: GuestStatsHooks) -> TrapRuntime {
        TrapRuntime {
            stats,
            exec_watch: self.options.exec_watch,
        }
    }
}

/// The shared runtime's services for a Tool host with no patcher.
pub struct TrapRuntime {
    stats: GuestStatsHooks,
    exec_watch: bool,
}

impl HostRuntime for TrapRuntime {
    fn fork_child_rebind(&self) {
        continuation::rebind_fork_child();
    }

    fn emit_stage(&self, stage: &[u8]) {
        crate::guest::support::emit_in_guest_stage(stage);
    }

    fn fork_child_reset(&self, event: &SyscallEvent) {
        self.stats.reset_after_fork();
        // The child's first event entered through the fallback continuation
        // or a trap; with no patcher there is no hook to account.
        if let SyscallDispatch::Fallback = event.dispatch {
            let patcher = registered_patcher();
            patcher.record_fallback(event.number);
            self.stats
                .record_path(crate::stats::LiteinstDispatchPath::InGuestSigsys);
            self.stats
                .record_inherited_entry(crate::stats::InheritedEntry::Sigsys);
            if self.stats.is_enabled() {
                self.stats
                    .record_path(patcher.fallback_path(event.instruction_pointer));
            }
        }
    }

    fn cpuid_interception_enabled(&self) -> bool {
        crate::guest::instruction::cpuid_interception_enabled()
    }

    fn exit_process_stats(&self, tid: Pid) -> io::Result<()> {
        if self.stats.is_enabled() {
            self.stats.submit(tid, 0, Vec::new())
        } else {
            Ok(())
        }
    }

    fn read_clock(&self) -> io::Result<u64> {
        crate::guest::clock::read_guest_rcb_clock()
    }

    fn signal_action_supported(&self, number: i64, args: [u64; 6]) -> bool {
        crate::guest::signal::signal_action_supported(number, args)
    }

    fn reserved_signal_mask(&self) -> u64 {
        crate::guest::signal::reserved_signal_mask()
    }

    fn exec_watch_armed(&self) -> bool {
        self.exec_watch
    }
}

// aarch64 only: elsewhere this module would hold no test.
#[cfg(all(test, target_arch = "aarch64"))]
mod trap_host_backing_tests {
    use super::*;

    // Red twin: on aarch64 TrapHost takes the legacy stack at any page size
    // and never reserves the Tool region, whose fixed-arena entry does not
    // exist there. It discriminates at 4 KiB pages, where the Tool-region
    // path failed with EOPNOTSUPP; at 64 KiB TrapHost already took the
    // legacy stack.
    #[test]
    fn trap_host_stack_backing_on_aarch64_avoids_tool_region() {
        assert_eq!(
            native_continuation_backing(BackingHost::Trap).unwrap(),
            BackingDecision::Legacy
        );
        let host = TrapHost::new(TrapOptions::default());
        assert!(matches!(
            host.stack_backing().unwrap(),
            StackBacking::Legacy
        ));
    }
}
