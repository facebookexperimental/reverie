/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The one rule for a signal that this process takes for its own use: what it
//! may do with the disposition it finds on that signal.
//!
//! The default action is free. An ignore is taken over: an exec carries an
//! ignore across but never a handler, so an ignore names no owner in this
//! process (a runner that starts its commands with `&` from a non-interactive
//! shell, for example, leaves some signals ignored). Taking one over is
//! reported once, by an audit line ([`TakeoverAudit`]) that the caller writes
//! to its own log. A handler is someone else's in this process, and is refused
//! with `EBUSY`.
//!
//! This concerns the signal in this process only. A program this process
//! starts still gets the launcher's ignore back
//! ([`crate::launcher_signals`]). The rule is architecture-neutral.

use std::fmt;

/// The rule, for a signal with the disposition `disposition` (a `sigaction`
/// `sa_sigaction` value) now: `Ok(false)` for the default action, which is
/// free; `Ok(true)` for an ignore, which may be taken over with one audit line
/// ([`TakeoverAudit`]); `Err(EBUSY)` for a handler.
pub fn takeover(disposition: usize) -> Result<bool, i32> {
    if disposition == libc::SIG_DFL {
        return Ok(false);
    }
    if disposition == libc::SIG_IGN {
        return Ok(true);
    }
    Err(libc::EBUSY)
}

/// The one audit line for the signal named by the string, taken over from an
/// ignore: "taking over host signal NAME (inherited disposition SIG_IGN)". The
/// caller writes it to its own log.
#[derive(Debug, Clone, Copy)]
pub struct TakeoverAudit<'a>(
    /// The signal's name, as the line gives it.
    pub &'a str,
);

impl fmt::Display for TakeoverAudit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "taking over host signal {} (inherited disposition SIG_IGN)",
            self.0
        )
    }
}

/// Takes `signal` back to its default action for this process's own use when
/// its launcher left it ignored, by the rule ([`takeover`]). An ignored
/// SIGCHLD, for one, reaps every child automatically and fails every wait for
/// them with `ECHILD`. Returns whether it took the signal over, so that the
/// caller writes the audit line ([`TakeoverAudit`]) once its log is set up,
/// which can be later. A handler is refused with `EBUSY` and left in place.
pub fn take_over_inherited_ignore(signal: i32) -> Result<bool, i32> {
    let errno = || {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL)
    };
    let mut current = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: a query: no new action, and the old one is written to storage
    // of the right type.
    if unsafe { libc::sigaction(signal, std::ptr::null(), current.as_mut_ptr()) } != 0 {
        return Err(errno());
    }
    // SAFETY: the successful query initialized it.
    let current = unsafe { current.assume_init() };
    if !takeover(current.sa_sigaction)? {
        return Ok(false);
    }
    // SAFETY: an all-zero `sigaction` is a valid value: SIG_DFL, no flags and
    // an empty mask.
    let default: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: installs the default action, no handler code.
    if unsafe { libc::sigaction(signal, &default, std::ptr::null_mut()) } != 0 {
        return Err(errno());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher_signals;
    use crate::launcher_signals::tests::bit;
    use crate::launcher_signals::tests::in_fresh_process;

    extern "C" fn handler(_: i32) {}

    #[test]
    fn the_rule() {
        assert_eq!(takeover(libc::SIG_DFL), Ok(false));
        assert_eq!(takeover(libc::SIG_IGN), Ok(true));
        assert_eq!(takeover(handler as *const () as usize), Err(libc::EBUSY));
        assert_eq!(
            TakeoverAudit("SIGCHLD").to_string(),
            "taking over host signal SIGCHLD (inherited disposition SIG_IGN)"
        );
    }

    /// Taking an inherited SIGCHLD over, in a fresh process whose launcher
    /// ignored it and left SIGPIPE at its default: the takeover happens once,
    /// SIGCHLD is then at its default, and the signals whose disposition
    /// differs from the launcher's are exactly SIGCHLD and SIGPIPE (which
    /// Rust's runtime ignores). Those are what a program this process starts
    /// gets back. A handler is refused and stays.
    #[test]
    fn taking_over_an_inherited_sigchld_leaves_exactly_sigchld_and_sigpipe_differing() {
        if in_fresh_process(
            "host_signal::tests::taking_over_an_inherited_sigchld_leaves_exactly_sigchld_and_sigpipe_differing",
            &[libc::SIGCHLD],
            &[],
        ) {
            return;
        }
        assert_ne!(
            launcher_signals::launcher_ignored_signals().unwrap() & bit(libc::SIGCHLD),
            0
        );
        assert_eq!(take_over_inherited_ignore(libc::SIGCHLD), Ok(true));
        assert_eq!(take_over_inherited_ignore(libc::SIGCHLD), Ok(false));
        assert_eq!(
            launcher_signals::signals_differing_from_launcher(),
            Ok(bit(libc::SIGCHLD) | bit(libc::SIGPIPE))
        );
        let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: a query into storage of the right type.
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) },
            0
        );
        // SAFETY: the successful query initialized it.
        assert_eq!(unsafe { action.assume_init() }.sa_sigaction, libc::SIG_DFL);
        // SAFETY: installs a handler that does nothing, in this fresh process.
        unsafe { libc::signal(libc::SIGUSR2, handler as *const () as libc::sighandler_t) };
        assert_eq!(take_over_inherited_ignore(libc::SIGUSR2), Err(libc::EBUSY));
        // SAFETY: a query into storage of the right type.
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGUSR2, std::ptr::null(), action.as_mut_ptr()) },
            0
        );
        // SAFETY: the successful query initialized it.
        assert_eq!(
            unsafe { action.assume_init() }.sa_sigaction,
            handler as *const () as usize
        );
    }
}
