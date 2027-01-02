/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Reverie is a user space system-call interception framework for Linux. It can
//! be used to intercept, modify, or elide a syscall before the kernel executes
//! it.
//!
//! Reverie is the instrumentation layer for [Hermit](https://hermetic-infra.org).
//! For the command-line interface, see [`hermit-run`](https://crates.io/crates/hermit-run).
//! For background, see [Hermit: Deterministic Linux for Controlled Testing and Software Bug-finding](https://developers.facebook.com/blog/post/2022/11/22/hermit-deterministic-linux-testing/).
//!
//! Reverie consists of a family of crates:
//!  - `reverie` (this one): Primarily provides the [`Tool`] trait interface
//!    that Reverie tools must implement to intercept syscalls. It also defines
//!    the [`Backend`] trait, which is the contract a *backend* implementation
//!    must satisfy in order to run an arbitrary tool.
//!  - `reverie-ptrace`: The backend that uses ptrace to intercept syscalls.
//!    This is currently the only non-experimental backend and is the reference
//!    implementation of the [`Backend`] contract. In the future, we may have a
//!    backend that uses binary rewriting to intercept syscalls within the guest
//!    process.
//!  - `reverie-syscalls`: Provides typed syscalls, which provide safer and more
//!    ergonomic access to the arguments of a syscall. Also provides pretty
//!    printing of syscalls and their arguments.
//!
//! The rest of the `reverie-*` crates are used in service to the above crates.
//!
//! # Tools and backends
//!
//! There are two sides to every Reverie program:
//!  - A [`Tool`] decides *what* to do when the guest hits a trappable event.
//!    This is what most users write; see the [`Tool`] trait for the full
//!    handler API.
//!  - A [`Backend`] decides *how* those events are trapped and how the tool is
//!    run against a live guest process tree (spawning, syscall interception,
//!    hosting global state, teardown). `reverie-ptrace` is the reference
//!    backend; the [`Backend`] trait spells out exactly what any alternative
//!    backend must provide.
//!
//! The [`provider`](mod@provider) module defines the interface of the Linux
//! syscall provider beneath a backend's `Guest::inject`: the
//! [`provider::LinuxProvider`] trait and the memory interfaces it uses. Today
//! the KVM backend, whose syscall executor is the provider, and the ptrace and
//! in-guest backends, whose provider is the host kernel, implement and call
//! it; see the module documentation.
//!
//! For examples of usage, please see the [`reverie-examples`][] folder.
//!
//! See also [`README.md`][] for a high-level overview of Reverie.
//!
//! [`reverie-examples`]: https://github.com/facebookexperimental/reverie/tree/main/reverie-examples
//! [`README.md`]: https://github.com/facebookexperimental/reverie

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
#![cfg(target_os = "linux")]

mod auxv;
mod backend;
pub mod backend_stats;
mod backtrace;
mod capabilities;
/// Where Cargo puts a unit's output, in both build-directory layouts.
#[doc(hidden)]
pub mod cargo_layout;
mod connection_identity;
mod dispatch_stats;
mod error;
mod facts;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub mod glibc_symbol;
mod guest;
/// Shared in-process retired-branch counter mechanics.
pub mod in_guest_rcb;
mod inherited_input;
/// Shared Linux perf event mechanics; no tracer or timer policy.
pub mod perf;
pub mod pidfd_self;
#[cfg(target_arch = "x86_64")]
pub mod pmu;
/// Process-wide PMU configuration shared by counters and precise timers.
pub mod pmu_config;
/// The pages a backend owns in a guest, and the guest calls that can touch them.
pub mod private_pages;
pub mod probes;
pub use in_guest_rcb::InGuestRcbCounter;
pub use perf::is_perf_supported;
pub use pidfd_self::PidfdSelfSpelling;
mod mapping_capture;
pub mod native_syscall;
mod process_signal_control;
pub mod provider;
mod rdtsc;
mod regs;
/// Nonserialized ownership for private input and physical native attempts.
pub mod reserved_input;
pub mod selection;
mod signal;
mod signal_delivery;
mod signal_observation;
mod stack;
mod subscription;
pub mod task_ids;
mod timer;
mod tool;
mod tool_configuration;
pub mod tool_outcome;
mod tool_process;
mod unsupported;
mod user_address;
pub mod vdso;
mod watchpoint;

pub use auxv::*;
pub use backend::*;
pub use backend_stats::*;
pub use backtrace::*;
pub use capabilities::*;
pub use connection_identity::ConnectionIdentity;
pub use dispatch_stats::*;
pub use error::*;
pub use facts::*;
pub use guest::*;
pub use inherited_input::*;
pub use mapping_capture::*;
pub use process::ExitStatus;
pub use process::Pid;
pub use rdtsc::*;
pub use regs::RegDisplay;
pub use regs::RegDisplayOptions;
pub use reverie_process as process;
pub use selection::*;
pub use signal::*;
pub use signal_delivery::*;
pub use signal_observation::*;
pub use stack::*;
pub use subscription::*;
pub use timer::*;
pub use tool::*;
pub use tool_configuration::ToolConfiguration;
pub use tool_outcome::*;
pub use tool_process::ToolProcess;
pub use unsupported::*;
pub use user_address::UserAddressLimit;
pub use user_address::X86_64_FOUR_LEVEL_USER_ADDRESS_LIMIT;
pub use watchpoint::*;

/// The identifier for a specific thread, corresponding to the output of gettid.
/// In many cases, Linux blurs the Pid/Tid distinction, but Reverie should
/// consistently use TIDs when referring to threads, and Pids when referring to
/// shared address spaces that (typically) correspond to processes.
///
/// This type is currently equivalent to [`Pid`], but relying on that equivalence
/// is deprecated. `Tid` may be a distinct newtype in the future.
pub type Tid = Pid;

/// Required for `impl Tool for MyTool` blocks.
///
/// NOTE: This is just an alias for `async_trait` for now, but may be extended in
/// the future to do more things (like derive syscall subscriptions).
pub use async_trait::async_trait as tool;
/// Required for `impl GlobalTool for MyGlobalTool` blocks.
///
/// NOTE: This is just an alias for `async_trait` for now, but may be extended in
/// the future to do more things (like deriving Request/Response types from
/// method names).
pub use async_trait::async_trait as global_tool;
/// Required for `impl Backend for MyBackend` blocks.
///
/// NOTE: This is just an alias for `async_trait` for now, but may be extended in
/// the future.
pub use async_trait::async_trait as backend;
/// Required for `impl LinuxProvider for MyProvider` blocks, because
/// [`provider::LinuxProvider::execute`] is an `async` trait method.
///
/// NOTE: This is just an alias for `async_trait` for now, as `tool` and
/// `backend` are. The module of the same name, [`provider`](mod@provider),
/// defines the trait.
pub use async_trait::async_trait as provider;
// Reexport nix Signal type.
pub use nix::sys::signal::Signal;
/// CPUID result.
pub use raw_cpuid::CpuIdResult;
/// Linux syscall restart mapping for caught-signal returns.
pub use reverie_signal::restart as signal_restart;
/// typed syscalls.
pub use reverie_syscalls as syscalls;

/// `Never` type is a stopgap for the unstable `!` type (i.e., the never type).
pub type Never = never_say_never::Never;

// Run-owned process signal control; no borrowed Guest is retained.
pub use process_signal_control::*;
