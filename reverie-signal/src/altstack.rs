/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Linux's alternate signal stack rules, shared by every backend.
//!
//! The Linux model and the in-guest runtime both decide `sigaltstack`
//! through this module, so the semantics live in one Hermit-independent
//! place while each backend keeps only its own mechanism: where the
//! per-thread state sits, and how guest memory is copied. This module is
//! architecture-independent and needs no frame machinery, which is why
//! the x86-64 frame builder sits behind the crate's `frame` feature.

/// Linux's `SS_AUTODISARM`, which the libc crate doesn't export.
pub const SS_AUTODISARM: i32 = i32::MIN;

/// The kernel `stack_t` a guest thread holds, as Linux's task holds it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuestStack {
    pub sp: u64,
    pub flags: i32,
    pub size: u64,
}

impl GuestStack {
    /// The kernel `stack_t` size.
    pub const SIZE: usize = 24;

    pub fn decode(bytes: [u8; 24]) -> Self {
        Self {
            sp: u64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
            flags: i32::from_ne_bytes(bytes[8..12].try_into().unwrap()),
            size: u64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
        }
    }

    /// The 24 bytes Linux writes, padding zero.
    pub fn encode(self) -> [u8; 24] {
        let mut bytes = [0_u8; 24];
        bytes[0..8].copy_from_slice(&self.sp.to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.flags.to_ne_bytes());
        bytes[16..24].copy_from_slice(&self.size.to_ne_bytes());
        bytes
    }

    /// Whether `stack_pointer` runs on this stack, as Linux's `on_sig_stack`
    /// decides it: neither disabled nor armed for autodisarm, above the
    /// base, and within the size by subtraction. The exact top counts, the
    /// base doesn't, and an overflowing descriptor still works.
    pub fn contains(self, stack_pointer: u64) -> bool {
        self.flags & (libc::SS_DISABLE | SS_AUTODISARM) == 0
            && stack_pointer > self.sp
            && stack_pointer - self.sp <= self.size
    }

    /// Whether a delivery would actually switch to this stack for an
    /// `SA_ONSTACK` handler. A stack with no size is disabled whatever its
    /// flags, as Linux's `sas_ss_flags` reports it; any stack with a size
    /// can be switched to from some stack pointer, an armed autodisarm
    /// one included, since that stack counts as off-stack everywhere.
    pub fn would_be_used(self) -> bool {
        self.size != 0
    }
}

/// The stack a task starts with: no address, no flags and no size. A
/// report still calls it `SS_DISABLE`, but a request for `{0, 0, 0}` itself
/// succeeds by the no-change return, and a frame saves it raw. `None` in
/// the registry is only this state.
pub const INITIAL_ALTSTACK: GuestStack = GuestStack {
    sp: 0,
    flags: 0,
    size: 0,
};

/// The stack `sas_ss_reset` leaves, and an explicit `SS_DISABLE` stores.
pub const DISABLED_ALTSTACK: GuestStack = GuestStack {
    sp: 0,
    flags: libc::SS_DISABLE,
    size: 0,
};

/// The stack a thread holds after asking for `requested`, as Linux's
/// `do_sigaltstack` (kernel/signal.c) decides it, in its order: EPERM while
/// `stack_pointer` runs on the current stack; EINVAL unless the mode, the
/// flags without `SS_AUTODISARM`, is 0, `SS_ONSTACK` or `SS_DISABLE`; no
/// change for a request equal to the stack held; for `SS_DISABLE`, no
/// address and size and the flags as given; otherwise ENOMEM below
/// `MINSIGSTKSZ` bytes, else the request as given, flags and an overflowing
/// descriptor included. The in-guest runtime
/// and the Linux model share this one copy.
pub fn validate_altstack_update(
    current: Option<GuestStack>,
    stack_pointer: Option<u64>,
    requested: GuestStack,
) -> Result<Option<GuestStack>, i32> {
    if current.is_some_and(|stack| {
        stack_pointer.is_some_and(|stack_pointer| stack.contains(stack_pointer))
    }) {
        return Err(libc::EPERM);
    }
    let mode = requested.flags & !SS_AUTODISARM;
    if mode != 0 && mode != libc::SS_ONSTACK && mode != libc::SS_DISABLE {
        return Err(libc::EINVAL);
    }
    if requested == current.unwrap_or(INITIAL_ALTSTACK) {
        return Ok(current);
    }
    if mode == libc::SS_DISABLE {
        // Stored as given, SS_DISABLE included. Collapsing it into the
        // initial state would make a later {0, 0, 0} request succeed by
        // the no-change return above, where Linux answers ENOMEM.
        return Ok(Some(GuestStack {
            sp: 0,
            size: 0,
            ..requested
        }));
    }
    if requested.size < libc::MINSIGSTKSZ as u64 {
        return Err(libc::ENOMEM);
    }
    Ok(Some(requested))
}

/// What `sigaltstack` reports for `current`, as Linux's `sas_ss_flags`
/// decides it rather than from the stored flags: `SS_DISABLE` for a stack
/// with no size, the initial state and the one an exec leaves included,
/// `SS_ONSTACK` while the caller runs on it, and 0 otherwise, each with the
/// stored `SS_AUTODISARM`.
pub fn reported_altstack(current: Option<GuestStack>, stack_pointer: Option<u64>) -> GuestStack {
    let Some(mut stack) = current else {
        return DISABLED_ALTSTACK;
    };
    let on_stack = stack_pointer.is_some_and(|stack_pointer| stack.contains(stack_pointer));
    let status = if stack.size == 0 {
        libc::SS_DISABLE
    } else if on_stack {
        libc::SS_ONSTACK
    } else {
        0
    };
    stack.flags = status | (stack.flags & SS_AUTODISARM);
    stack
}
