/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Public, pure layout checks: no tracee, mapping, PMU or child process.

use liteinst_jit::exec::CODE_CAP;
use liteinst_jit::state::JitData;
use liteinst_jit::{ArenaPlacement, Refuse};

const PAGE: u64 = 4096;
const CODE: u64 = 0x7000_0000_0000;
const DATA: u64 = CODE + CODE_CAP as u64;
const JD: usize = core::mem::size_of::<JitData>();

fn refuses(result: Result<ArenaPlacement, Refuse>, what: &'static str) {
    assert_eq!(result, Err(Refuse::Arch { what }));
}

#[test]
fn caller_placement_accepts_minimum_and_larger_data_extents() {
    // JD is deliberately not page-rounded, as in the pre-existing attach test.
    for data_len in [JD, JD + 1, CODE_CAP] {
        let placement = ArenaPlacement::new(CODE, CODE_CAP, DATA, data_len).unwrap();
        assert_eq!(placement.code_base(), CODE);
        assert_eq!(placement.code_len(), CODE_CAP);
        assert_eq!(placement.data_addr(), DATA);
        assert_eq!(placement.data_len(), data_len);
    }
}

#[test]
fn caller_placement_refuses_short_code() {
    for code_len in [0, CODE_CAP - 1] {
        refuses(
            ArenaPlacement::new(CODE, code_len, DATA, JD),
            "attach arena: code region shorter than CODE_CAP",
        );
    }
}

#[test]
fn caller_placement_refuses_nonadjacent_data() {
    for data_addr in [DATA - 1, DATA + 1, DATA + PAGE] {
        refuses(
            ArenaPlacement::new(CODE, CODE_CAP, data_addr, JD),
            "attach arena: data region does not follow the code at CODE_CAP",
        );
    }
}

#[test]
fn caller_placement_refuses_short_data() {
    for data_len in [0, JD - 1] {
        refuses(
            ArenaPlacement::new(CODE, CODE_CAP, DATA, data_len),
            "attach arena: data region shorter than JitData",
        );
    }
}

#[test]
fn caller_placement_refuses_unaligned_base_with_adjacent_data() {
    for offset in [1, 2, 16, PAGE / 2, PAGE - 1] {
        refuses(
            ArenaPlacement::new(CODE + offset, CODE_CAP, DATA + offset, JD),
            "attach arena: code base is not page-aligned",
        );
    }
}

#[test]
fn caller_placement_refuses_overlapping_extents() {
    for code_len in [CODE_CAP + 1, CODE_CAP + PAGE as usize] {
        refuses(
            ArenaPlacement::new(CODE, code_len, DATA, JD),
            "attach arena: code and data extents overlap",
        );
    }
}

#[test]
fn caller_placement_refuses_overflow_of_the_fixed_data_offset() {
    let code = !(PAGE - 1);
    refuses(
        ArenaPlacement::new(code, CODE_CAP, 0, JD),
        "attach arena: code address plus CODE_CAP overflows",
    );
}

#[test]
fn caller_placement_refuses_overflow_of_each_extent() {
    refuses(
        ArenaPlacement::new(CODE, usize::MAX, DATA, JD),
        "attach arena: code extent overflows",
    );
    refuses(
        ArenaPlacement::new(CODE, CODE_CAP, DATA, usize::MAX),
        "attach arena: data extent overflows",
    );
}

#[test]
fn caller_placement_accepts_the_last_representable_exclusive_end() {
    let code = (u64::MAX - CODE_CAP as u64 - JD as u64) & !(PAGE - 1);
    let data = code + CODE_CAP as u64;
    let len = (u64::MAX - data) as usize;
    let placement = ArenaPlacement::new(code, CODE_CAP, data, len).unwrap();
    assert_eq!(
        placement.data_addr() + placement.data_len() as u64,
        u64::MAX
    );
    refuses(
        ArenaPlacement::new(code, CODE_CAP, data, len + 1),
        "attach arena: data extent overflows",
    );
}

#[test]
fn caller_placement_describes_addresses_without_claiming_a_live_mapping() {
    // In particular, do not infer this target's virtual-address width from
    // this host. These are integer descriptors, not dereferenced addresses.
    let code = 1_u64 << 55;
    assert!(ArenaPlacement::new(code, CODE_CAP, code + CODE_CAP as u64, JD).is_ok());
}

#[test]
fn caller_placement_matches_wide_arithmetic_at_domain_boundaries() {
    let bases = [
        0,
        PAGE - 1,
        PAGE,
        CODE,
        CODE + PAGE / 2,
        (1_u64 << 47) - PAGE,
        1_u64 << 55,
        u64::MAX - CODE_CAP as u64,
        !(PAGE - 1),
    ];
    for base in bases {
        for code_len in [0, CODE_CAP - 1, CODE_CAP, CODE_CAP + 1, usize::MAX] {
            for data in [
                0,
                base.wrapping_add(CODE_CAP as u64 - 1),
                base.wrapping_add(CODE_CAP as u64),
                base.wrapping_add(CODE_CAP as u64 + 1),
                u64::MAX,
            ] {
                for data_len in [0, JD - 1, JD, JD + 1, CODE_CAP, usize::MAX] {
                    // Independent closed form in a wider integer domain:
                    // nonoverlap + fixed adjacency force exact code capacity.
                    let expected = base.is_multiple_of(PAGE)
                        && code_len == CODE_CAP
                        && u128::from(data) == u128::from(base) + CODE_CAP as u128
                        && data_len >= JD
                        && u128::from(data) + data_len as u128 <= u128::from(u64::MAX);
                    assert_eq!(
                        ArenaPlacement::new(base, code_len, data, data_len).is_ok(),
                        expected,
                        "base={base:#x} code_len={code_len} data={data:#x} data_len={data_len}",
                    );
                }
            }
        }
    }
}
