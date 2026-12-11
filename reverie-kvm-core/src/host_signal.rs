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

#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU32;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering;

use reverie::process::host_signal::TakeoverAudit;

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

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn handler(_: i32) {}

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
