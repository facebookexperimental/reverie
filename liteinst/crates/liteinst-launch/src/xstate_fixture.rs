/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! One real record for the converted xstate sites' unit tests: the two
//! images of a control-state compare captured on an Azure runner (Intel
//! Xeon 8573C, XCR0 0xe7). They differ only in XSTATE_BV bit 0 (02 vs 03),
//! with x87 at its initial configuration in both. The rows are the same
//! file liteinst's own equality tests read.
//!
//! Packaging limit: this test-only module includes a file OUTSIDE this
//! crate (the root crate's src/trampoline). That is safe while CI packages
//! only the root crate. If liteinst-launch is ever published, copy the
//! fixture into this crate first, or its packaged unit tests will not build.

const COPY7: &str = include_str!("../../../src/trampoline/xstate_semantic_eq_copy7.txt");

/// The record's two images, decoded from its `img.<a|b>.<offset>` rows.
pub(crate) fn copy7_images() -> (Vec<u8>, Vec<u8>) {
    (image("a"), image("b"))
}

/// `image` with a nonzero XCOMP_BV (a format the equality cannot model).
pub(crate) fn with_xcomp(image: &[u8]) -> Vec<u8> {
    let mut bytes = image.to_vec();
    bytes[520..528].copy_from_slice(&((1_u64 << 63) | 0b11).to_le_bytes());
    bytes
}

/// `image` with FCW set to `fcw` (x87 no longer at its initial value).
pub(crate) fn with_fcw(image: &[u8], fcw: u16) -> Vec<u8> {
    let mut bytes = image.to_vec();
    bytes[0..2].copy_from_slice(&fcw.to_le_bytes());
    bytes
}

fn image(which: &str) -> Vec<u8> {
    let prefix = format!("img.{which}.");
    let mut image = Vec::new();
    for line in COPY7.lines() {
        let (_, field) = line.split_once(' ').expect("record line has a field");
        let Some(row) = field.strip_prefix(&prefix) else {
            continue;
        };
        let (offset, hex) = row.split_once('=').expect("row is offset=hex");
        assert_eq!(usize::from_str_radix(offset, 16).unwrap(), image.len());
        assert_eq!(hex.len(), 64);
        for pair in hex.as_bytes().chunks(2) {
            let text = core::str::from_utf8(pair).unwrap();
            image.push(u8::from_str_radix(text, 16).unwrap());
        }
    }
    assert_eq!(image.len(), 2688);
    image
}
