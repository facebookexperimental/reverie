/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The canonical xstate equality (`semantic_eq_with`): a real captured
//! record, the required refusals, the cases the previous (wider) rule
//! accepted, and the exact-reason and extent-boundary cases.

use super::SavedExtendedStateLayout;
use super::XstateSemanticEq;
use super::XstateSemanticEq::{Different, Equal, NotComparable};
use super::semantic_eq_with;

/// One real record: the two images of a control-state compare captured
/// on an Azure runner (Intel Xeon 8573C, XCR0 0xe7), rows copied verbatim
/// from its CI log. They differ only in XSTATE_BV bit 0 (02 vs 03), with
/// x87 at its initial configuration in both.
const COPY7: &str = include_str!("xstate_semantic_eq_copy7.txt");

/// That host's CPUID 0xD extents, as its CI job printed them: AVX
/// 576/256, opmask 1088/64, ZMM_Hi256 1152/512, Hi16_ZMM 1664/1024.
const COPY7_HOST: [(u32, usize, usize); 4] = [
    (2, 576, 832),
    (5, 1088, 1152),
    (6, 1152, 1664),
    (7, 1664, 2688),
];

/// A synthetic layout holding every allowlisted extended component.
const SYNTHETIC: [(u32, usize, usize); 9] = [
    (2, 576, 832),
    (3, 832, 896),
    (4, 896, 960),
    (5, 960, 1024),
    (6, 1024, 1280),
    (7, 1280, 1792),
    (9, 1792, 1800),
    (17, 1800, 1864),
    (18, 1864, 10056),
];

/// Decodes image `which` ("a" or "b") from the record's rows.
fn copy7_image(which: &str) -> Vec<u8> {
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
    image
}

/// The equality on copy 7's host layout.
fn eq7(a: &[u8], b: &[u8]) -> XstateSemanticEq {
    semantic_eq_with(a, b, 0xe7, &COPY7_HOST)
}

/// The equality on the synthetic layout, every component supported.
fn eq_syn(a: &[u8], b: &[u8]) -> XstateSemanticEq {
    let supported = SYNTHETIC
        .iter()
        .fold(0b11, |mask, &(bit, _, _)| mask | (1_u64 << bit));
    semantic_eq_with(a, b, supported, &SYNTHETIC)
}

/// x87 and XMM at their initial configuration, MXCSR 1F80H, the given
/// XSTATE_BV, every other byte zero.
fn image(len: usize, bv: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    bytes[0..2].copy_from_slice(&[0x7f, 0x03]);
    bytes[24..28].copy_from_slice(&0x1f80_u32.to_le_bytes());
    set_bv(&mut bytes, bv);
    bytes
}

fn set_bv(bytes: &mut [u8], bv: u64) {
    bytes[512..520].copy_from_slice(&bv.to_le_bytes());
}

fn set_fcw(bytes: &mut [u8], fcw: u16) {
    bytes[0..2].copy_from_slice(&fcw.to_le_bytes());
}

fn differing_offsets(a: &[u8], b: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    for (index, (x, y)) in a.iter().zip(b).enumerate() {
        if x != y {
            offsets.push(index);
        }
    }
    offsets
}

#[test]
fn semantic_eq_copy7_real_record_is_equal() {
    let a = copy7_image("a");
    let b = copy7_image("b");
    assert_eq!((a.len(), b.len()), (2688, 2688));
    assert_eq!(differing_offsets(&a, &b), [512]);
    assert_eq!((a[512], b[512]), (0x02, 0x03));
    assert_eq!(eq7(&a, &b), Equal);
    assert_eq!(eq7(&b, &a), Equal);
    // Only bits 0 and 1 are claimed, so the public path needs no extended
    // descriptor and gives the same verdict on any XSAVE host.
    let public = SavedExtendedStateLayout::xstate_semantic_eq(&a, &b);
    assert_eq!(public, Equal);
}

#[test]
fn semantic_eq_refuses_real_difference_with_bit_set_in_both() {
    let b = copy7_image("b");
    assert_eq!(b[512] & 0b11, 0b11);
    let mut fcw = b.clone();
    set_fcw(&mut fcw, 0x027f);
    assert_eq!(eq7(&b, &fcw), Different);
    let mut xmm = b.clone();
    xmm[160] = 0x01;
    assert_eq!(eq7(&b, &xmm), Different);
}

#[test]
fn semantic_eq_differing_bit_requires_init_component() {
    // Bit 0 differs while x87 is NOT at its initial configuration.
    let mut a = copy7_image("a");
    let mut b = copy7_image("b");
    set_fcw(&mut a, 0x027f);
    set_fcw(&mut b, 0x027f);
    assert_eq!(eq7(&a, &b), Different);
    // Bit 2 differs; the AVX extent is equal and nonzero in both.
    let mut set = copy7_image("a");
    set_bv(&mut set, 0b110);
    set[600] = 0x11;
    let mut clear = set.clone();
    set_bv(&mut clear, 0b010);
    assert_eq!(eq7(&set, &clear), Different);
    assert_eq!(eq7(&clear, &set), Different);
}

#[test]
fn semantic_eq_sse_bit_difference_requires_mxcsr_init() {
    // Bit 1 differs, bit 2 is set, XMM and the AVX extent are zero.
    let mut set = copy7_image("a");
    set_bv(&mut set, 0b110);
    let mut clear = set.clone();
    set_bv(&mut clear, 0b100);
    assert_eq!(eq7(&set, &clear), Equal);
    // A legal MXCSR other than 1F80H: the compacted XRSTOR and XRSTORS
    // would restore 1F80H from the bit-1-clear image in compacted form.
    set[24..28].copy_from_slice(&0x1f00_u32.to_le_bytes());
    clear[24..28].copy_from_slice(&0x1f00_u32.to_le_bytes());
    assert_eq!(eq7(&set, &clear), Different);
    assert_eq!(eq7(&clear, &set), Different);
}

#[test]
fn semantic_eq_sse_bit_difference_requires_xmm_init() {
    // Bit 1 differs and MXCSR is 1F80H, as in the Equal case above, but
    // XMM0 holds the SAME nonzero byte in both images. Clause 2 passes,
    // so only the XMM half of the SSE init check can refuse: XRSTOR from
    // the bit-1-clear image would zero XMM0-15.
    let mut set = copy7_image("a");
    set_bv(&mut set, 0b110);
    set[160] = 0x01;
    let mut clear = set.clone();
    set_bv(&mut clear, 0b100);
    assert_eq!(set[24..28], 0x1f80_u32.to_le_bytes());
    assert_eq!(differing_offsets(&set, &clear), [512]);
    assert_eq!(eq7(&set, &clear), Different);
    assert_eq!(eq7(&clear, &set), Different);
}

#[test]
fn semantic_eq_clear_both_component_bytes_compared() {
    let a = copy7_image("a");
    assert_eq!(a[512] & 0b101, 0);
    // AVX (bit 2) clear in both: a differing byte in its area.
    let mut avx = a.clone();
    avx[600] = 0x01;
    assert_eq!(eq7(&a, &avx), Different);
    // x87 (bit 0) clear in both: a differing FCW.
    let mut x87 = a.clone();
    set_fcw(&mut x87, 0x027f);
    assert_eq!(eq7(&a, &x87), Different);
}

#[test]
fn semantic_eq_one_sided_init_check_refused() {
    // A has bit 0 clear and non-init x87 bytes; B has bit 0 set and x87
    // at its initial configuration.
    let mut a = copy7_image("a");
    set_fcw(&mut a, 0x027f);
    let b = copy7_image("b");
    assert_eq!(eq7(&a, &b), Different);
    assert_eq!(eq7(&b, &a), Different);
}

#[test]
fn semantic_eq_gap_bytes_compared() {
    // 832..1088 lies between AVX and opmask on copy 7's host.
    let a = copy7_image("a");
    let mut gap = a.clone();
    gap[900] = 0x01;
    assert_eq!(eq7(&a, &gap), Different);
}

#[test]
fn semantic_eq_xcomp_header_only_flip_not_comparable() {
    let mut a = image(576, 0b11);
    a[520..528].copy_from_slice(&((1_u64 << 63) | 0b11).to_le_bytes());
    let mut b = a.clone();
    set_bv(&mut b, 0b10);
    let reason = NotComparable("nonzero XCOMP_BV");
    assert_eq!(semantic_eq_with(&a, &b, 0b11, &[]), reason);
}

#[test]
fn semantic_eq_length_guard() {
    let a = image(576, 0b11);
    let mut b = a.clone();
    b.extend_from_slice(&[0u8; 64]);
    // Asserted first: without the length check this pair reads only
    // indices 0..576 and returns Equal, a verdict rather than a panic.
    assert_eq!(semantic_eq_with(&a, &b, 0b11, &[]), Different);
    assert_eq!(semantic_eq_with(&b, &a, 0b11, &[]), Different);
}

#[test]
fn semantic_eq_unreviewed_component_reason() {
    // Bit 8 is outside the reviewed allowlist. Through the public path it
    // would be refused earlier, as an unknown (non-user) component.
    let supported = 0b11 | (1_u64 << 8);
    let set = image(640, 0b11 | (1 << 8));
    let clear = image(640, 0b11);
    let verdict = semantic_eq_with(&set, &clear, supported, &[(8, 576, 640)]);
    assert_eq!(verdict, NotComparable("unreviewed xstate component"));
    // The same shape with an allowlisted bit is Equal, so the refusal
    // above is the allowlist's alone.
    let set = image(640, 0b11 | (1 << 2));
    let control = semantic_eq_with(&set, &clear, 0b111, &[(2, 576, 640)]);
    assert_eq!(control, Equal);
}

#[test]
fn semantic_eq_unknown_component_reason() {
    let unknown = image(576, 1_u64 << 40);
    let clear = image(576, 0);
    let reason = NotComparable("unknown xstate component");
    assert_eq!(semantic_eq_with(&unknown, &clear, 0b11, &[]), reason);
}

#[test]
fn semantic_eq_set_both_payload_edges() {
    for &(bit, offset, end) in &SYNTHETIC {
        let set = image(10056, 0b11 | (1_u64 << bit));
        for edge in [offset, end - 1] {
            let mut other = set.clone();
            other[edge] = 0x01;
            assert_eq!(eq_syn(&set, &other), Different, "bit {bit} byte {edge}");
        }
    }
}

#[test]
fn semantic_eq_missing_descriptor_reason() {
    // Raw-identical, bit 2 set in BOTH, no descriptor: without this
    // refusal the verdict would be Equal (equal bytes, no differing bit).
    let set = image(832, 0b111);
    let reason = NotComparable("unmodelled xstate component extent");
    assert_eq!(semantic_eq_with(&set, &set, 0b111, &[]), reason);
}

#[test]
fn semantic_eq_init_check_extent_bounds() {
    // Identical bytes, one nonzero byte at the extent's first or last
    // byte, and only that component's bit differs: clause 2 passes, so
    // only the init check over the whole extent can refuse.
    for &(bit, offset, end) in &SYNTHETIC {
        for edge in [offset, end - 1] {
            let mut set = image(10056, 0b11 | (1_u64 << bit));
            set[edge] = 0x01;
            let mut clear = set.clone();
            set_bv(&mut clear, 0b11);
            assert_eq!(eq_syn(&set, &clear), Different, "bit {bit} byte {edge}");
            assert_eq!(eq_syn(&clear, &set), Different, "bit {bit} byte {edge}");
        }
    }
}

#[test]
fn semantic_eq_pkru_linux_default_not_init() {
    // Linux's default PKRU, 55555554H, is not PKRU's initial value (0).
    let mut set = image(10056, 0b11 | (1 << 9));
    set[1792..1796].copy_from_slice(&0x5555_5554_u32.to_le_bytes());
    let mut clear = set.clone();
    set_bv(&mut clear, 0b11);
    assert_eq!(eq_syn(&set, &clear), Different);
    let zero = image(10056, 0b11);
    assert_eq!(eq_syn(&set, &zero), Different);
}
