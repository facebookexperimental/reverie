/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Reserving a host signal that the KVM backend uses for itself (SIGSTKFLT for
//! timer kicks, signal 64 for entry control): what a reservation may do with
//! the disposition it finds on the signal.
//!
//! The rule is reverie-process's ([`reverie::process::host_signal`]): the
//! default action is free; an ignore is taken over, because an exec carries an
//! ignore across but never a handler, so an ignore names no owner in this
//! process (a runner that starts its commands with `&` from a non-interactive
//! shell, for example, leaves some signals ignored); a handler is someone
//! else's in this process, and the reservation is refused with `EBUSY`. This
//! module reports a takeover once, by the rule's audit line, through this
//! backend's log.
//!
//! This concerns the host signal in the embedding process only. What a guest
//! inherits is a separate model.
//!
//! Two host signals take a thread back from the guest it runs: entry control's
//! and the run loop's worker interrupt. [`install_handler`] installs the
//! handlers of both, so that a processor whose guests run in this process can
//! put code of its own in front of them ([`set_front`]).

use std::io;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU32;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering;

use reverie::process::host_signal::TakeoverAudit;

pub use crate::r#unsafe::Handler;
use crate::r#unsafe::current_handler;
use crate::r#unsafe::set_handler;

/// How many reservations took a host signal over from an ignore, for tests.
#[cfg(any(test, feature = "test-support"))]
static TAKEOVERS: AtomicU32 = AtomicU32::new(0);

/// Whether a reservation may take the host signal named `name`, which has the
/// disposition `disposition` (a `sigaction` `sa_sigaction` value) now:
/// `Ok` for the default action, and for an ignore after one audit line;
/// `Err(EBUSY)` for a handler.
pub fn host_signal_reservable(name: &str, disposition: usize) -> Result<(), i32> {
    if reverie::process::host_signal::takeover(disposition)? {
        tracing::warn!("{}", TakeoverAudit(name));
        #[cfg(any(test, feature = "test-support"))]
        TAKEOVERS.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

/// How many reservations in this process have taken a host signal over from
/// an ignore, and so wrote the audit line.
#[cfg(any(test, feature = "test-support"))]
pub fn takeovers() -> u32 {
    TAKEOVERS.load(Ordering::Relaxed)
}

/// Installs a [`Handler`] for a signal, with these `sigaction` flags and
/// behind other code. Returns the address the kernel calls.
pub type Front = fn(libc::c_int, Handler, libc::c_int) -> io::Result<usize>;

/// One handler that [`install_handler`] installed.
struct Installed {
    signal: libc::c_int,
    handler: Handler,
    flags: libc::c_int,
    /// What the kernel was given. It isn't taken from `handler` again, since
    /// another function may have been folded into that one.
    address: usize,
}

struct Handlers {
    front: Option<Front>,
    installed: Vec<Installed>,
}

static HANDLERS: Mutex<Handlers> = Mutex::new(Handlers {
    front: None,
    installed: Vec::new(),
});

fn handlers() -> MutexGuard<'static, Handlers> {
    // No change of it can be left half done by a panic.
    HANDLERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Makes `handler` the action of `signal`, with these `sigaction` flags.
pub fn install_handler(
    signal: libc::c_int,
    handler: Handler,
    flags: libc::c_int,
) -> io::Result<()> {
    let mut handlers = handlers();
    let address = handlers.front.unwrap_or(set_handler)(signal, handler, flags)?;
    handlers.installed.retain(|other| other.signal != signal);
    handlers.installed.push(Installed {
        signal,
        handler,
        flags,
        address,
    });
    Ok(())
}

/// Whether the kernel still calls what [`install_handler`] gave it for
/// `signal`.
pub fn handler_in_place(signal: libc::c_int) -> io::Result<bool> {
    let handlers = handlers();
    let current = current_handler(signal)?;
    Ok(handlers
        .installed
        .iter()
        .any(|installed| installed.signal == signal && installed.address == current))
}

/// Lets `front` install every handler from now on, and those installed before
/// as well. A signal that arrives while a guest runs in this process finds the
/// guest's thread pointer in place, so the code that handles it can't start in
/// Rust.
pub fn set_front(front: Front) -> io::Result<()> {
    let mut handlers = handlers();
    for installed in &mut handlers.installed {
        installed.address = front(installed.signal, installed.handler, installed.flags)?;
    }
    handlers.front = Some(front);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn handler(_: i32) {}

    /// Two functions that do the same may get one address.
    extern "C" fn other_handler(signal: i32) {
        std::hint::black_box(signal);
    }

    // SAFETY: neither touches anything but its argument.
    const HANDLER: Handler = unsafe { Handler::new(handler) };
    // SAFETY: as above.
    const OTHER_HANDLER: Handler = unsafe { Handler::new(other_handler) };

    /// A front as an in-process processor has one: another function is what
    /// the kernel calls, and the handler is what it was asked to install.
    fn front(signal: libc::c_int, asked: Handler, flags: libc::c_int) -> io::Result<usize> {
        assert_eq!(
            asked.function() as *const () as usize,
            handler as *const () as usize
        );
        set_handler(signal, OTHER_HANDLER, flags | libc::SA_ONSTACK)
    }

    /// What the kernel does for `signal` now: the address it calls, and the
    /// flags this crate's callers choose.
    fn action(signal: libc::c_int) -> (usize, libc::c_int) {
        // SAFETY: a null new action only reads the current one.
        unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut current), 0);
            (
                current.sa_sigaction,
                current.sa_flags & (libc::SA_RESTART | libc::SA_ONSTACK),
            )
        }
    }

    /// The front is for the whole process, so this runs in one of its own.
    #[test]
    fn a_front_also_takes_the_handlers_installed_before_it() {
        const CHILD: &str = "REVERIE_KVM_SIGNAL_FRONT_CHILD";
        const NAME: &str =
            "host_signal::tests::a_front_also_takes_the_handlers_installed_before_it";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }
        let (early, late) = (libc::SIGUSR1, libc::SIGUSR2);
        let (direct, behind) = (
            handler as *const () as usize,
            other_handler as *const () as usize,
        );
        install_handler(early, HANDLER, libc::SA_RESTART).unwrap();
        assert_eq!(action(early), (direct, libc::SA_RESTART));
        assert!(handler_in_place(early).unwrap());
        assert!(!handler_in_place(late).unwrap(), "nothing was installed");

        set_front(front).unwrap();
        install_handler(late, HANDLER, 0).unwrap();
        assert_eq!(action(early), (behind, libc::SA_RESTART | libc::SA_ONSTACK));
        assert_eq!(action(late), (behind, libc::SA_ONSTACK));
        assert!(handler_in_place(early).unwrap() && handler_in_place(late).unwrap());

        set_handler(late, HANDLER, 0).unwrap();
        assert!(!handler_in_place(late).unwrap(), "someone else changed it");
    }

    #[test]
    fn the_rule() {
        let before = takeovers();
        assert_eq!(host_signal_reservable("SIGTEST", libc::SIG_DFL), Ok(()));
        assert_eq!(takeovers(), before, "the default action is no takeover");
        assert_eq!(host_signal_reservable("SIGTEST", libc::SIG_IGN), Ok(()));
        assert_eq!(takeovers(), before + 1, "an ignore is taken over, once");
        assert_eq!(
            host_signal_reservable("SIGTEST", handler as *const () as usize),
            Err(libc::EBUSY)
        );
        assert_eq!(takeovers(), before + 1, "a handler is refused, not taken");
    }
}
