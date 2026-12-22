/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The crate's unsafe operations. Each sits behind a safe API whose soundness
//! is argued here, so that the rest of the crate stays under
//! `#![deny(unsafe_code)]`.

use std::arch::x86_64::_fxsave64;

use crate::frame::LEGACY_FPSTATE_SIZE;

const _: () = assert!(
    LEGACY_FPSTATE_SIZE == 512,
    "FXSAVE64 uses a 512-byte save area"
);

/// One x86-64 FXSAVE image, holding this CPU's x87 and SSE state. The bytes
/// are private, so the only way to fill them is [`FxsaveImage::save`].
#[repr(C, align(16))]
pub(crate) struct FxsaveImage([u8; LEGACY_FPSTATE_SIZE]);

impl FxsaveImage {
    /// This CPU's x87 and SSE state, saved with FXSAVE64. Sound for every
    /// caller: it takes no input, and the destination is a fresh image.
    pub(crate) fn save() -> Self {
        let mut image = Self([0; LEGACY_FPSTATE_SIZE]);
        // SAFETY: `_fxsave64` stores into a 512-byte save area at a
        // 16-byte-aligned address and needs the FXSR feature. `image.0` is
        // exactly 512 bytes (the assertion above), `repr(C, align(16))` puts
        // it at offset 0 of a 16-byte-aligned value, and FXSR is part of the
        // x86-64 baseline, so every CPU this crate builds for has it. The
        // instruction does not write bytes 464-511 of the area (they are
        // left for software), and may leave other reserved bytes as they
        // were; the image starts zero-filled, so every byte `bytes()`
        // returns is initialized whatever the instruction leaves untouched.
        unsafe { _fxsave64(image.0.as_mut_ptr()) };
        image
    }

    /// The saved image's bytes.
    pub(crate) fn bytes(&self) -> &[u8; LEGACY_FPSTATE_SIZE] {
        &self.0
    }
}
