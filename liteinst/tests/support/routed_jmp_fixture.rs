/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Frozen before implementation/execution. Only this new fixture uses capacity six.
use super::*;
pub const SOURCE: u64 = 0x401000;
pub const B: u64 = 0x401bbe;
pub const L: u64 = 0x401bfe;
pub const U: u64 = 0x401c00;
pub const F: u64 = 0x401c02;
pub const E: u64 = 0x401c05;
pub const T: u64 = 0x401c45;
pub const CALLER: u64 = 0x4017fb;
pub const TERMINAL: u64 = 0x401800;
pub const PRIOR_IMAGE: u64 = 0x06500000;
pub const UPPER_IMAGE: u64 = 0x5f2300;
pub const LOWER_IMAGE: u64 = 0x073c0600;
pub const IMAGE_PAGES: [u64; 3] = [0x06500000, 0x5f2000, 0x073c0000];
pub const NULL_HOOK: u64 = 0x480000;
pub const RECORD_HOOK: u64 = 0x481000;
pub const JOURNAL: u64 = 0x482000;

/// Refuses by name unless every frozen fixture page is free in this process.
///
/// The geometry above is deliberately frozen: displacements, generated images
/// and journal bytes all refer to these absolute pages. The test binary must
/// therefore be position-independent, and this check proves that requirement
/// against the actual loaded layout instead of assuming it. Owner::new runs
/// it before its first mapping. Another thread could still map a later page
/// after the snapshot, and then the no-replace mapping itself refuses.
pub fn require_fixture_pages_free() {
    let maps = std::fs::read_to_string("/proc/self/maps")
        .expect("routed-jump fixture layout unavailable: cannot read process maps");
    require_fixture_pages_free_in(&maps);
}

pub fn require_fixture_pages_free_in(maps: &str) {
    let occupied: Vec<(u64, u64)> = maps
        .lines()
        .map(|line| {
            let range = line
                .split_whitespace()
                .next()
                .expect("routed-jump fixture layout unavailable: malformed maps line");
            let (start, end) = range
                .split_once('-')
                .expect("routed-jump fixture layout unavailable: malformed maps range");
            (
                u64::from_str_radix(start, 16)
                    .expect("routed-jump fixture layout unavailable: malformed maps start"),
                u64::from_str_radix(end, 16)
                    .expect("routed-jump fixture layout unavailable: malformed maps end"),
            )
        })
        .collect();
    for page in [SOURCE, NULL_HOOK, RECORD_HOOK, JOURNAL]
        .into_iter()
        .chain(IMAGE_PAGES)
    {
        assert!(
            !occupied
                .iter()
                .any(|&(start, end)| page < end && start < page + 4096),
            "routed-jump fixture page {page:#x} is occupied in this layout; \
             the test binary must not load over the frozen fixture pages"
        );
    }
}
pub const SEEDS: [u64; 2] = [0x1234567887654320, 0xfedcba9801234567];
pub const FUNCTION: &[u8] = &[
    0x49, 0x83, 0xc5, 0x1, 0xeb, 0x33, 0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0x66, 0xf,
    0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0x66, 0xf,
    0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0xf, 0x1f,
    0x40, 0x0, 0x74, 0xb, 0x49, 0x81, 0xfd, 0x0, 0x0, 0x1, 0x0, 0x76, 0xbe, 0xeb, 0x43, 0x4c, 0x89,
    0xe7, 0x41, 0xbf, 0x11, 0x0, 0x0, 0x0, 0xc3, 0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0,
    0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0,
    0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0,
    0x66, 0xf, 0x1f, 0x84, 0x0, 0x0, 0x0, 0x0, 0x0, 0xf, 0x1f, 0x0, 0x41, 0xbf, 0x22, 0x0, 0x0,
    0x0, 0xc3,
];
pub const HEADS: &[u64] = &[
    0x401bbe, 0x401bc2, 0x401bc4, 0x401bcd, 0x401bd6, 0x401bdf, 0x401be8, 0x401bf1, 0x401bf5,
    0x401bf7, 0x401bfe, 0x401c00, 0x401c02, 0x401c05, 0x401c0b, 0x401c0c, 0x401c15, 0x401c1e,
    0x401c27, 0x401c30, 0x401c39, 0x401c42, 0x401c45, 0x401c4b,
];
pub const NULL_BYTES: &[u8] = &[
    0x48, 0x83, 0xc0, 0x1, 0x66, 0xf, 0xef, 0xc0, 0xdb, 0xe3, 0xc3,
];
pub const RECORD_BYTES: &[u8] = &[
    0x48, 0xb8, 0x0, 0x20, 0x48, 0x0, 0x0, 0x0, 0x0, 0x0, 0x48, 0x8b, 0x8, 0x48, 0x83, 0xf9, 0x6,
    0x73, 0x16, 0x48, 0x8b, 0x17, 0x48, 0xc1, 0xe1, 0x4, 0x48, 0x89, 0x54, 0x8, 0x10, 0x48, 0x89,
    0x54, 0x8, 0x18, 0x48, 0xff, 0x0, 0xeb, 0x8, 0x48, 0xc7, 0x40, 0x8, 0x1, 0x0, 0x0, 0x0, 0x48,
    0x83, 0xc0, 0x1, 0x66, 0xf, 0xef, 0xc0, 0xdb, 0xe3, 0xc3,
];
#[derive(Clone, Copy)]
pub struct Row {
    pub name: &'static str,
    pub entry: u64,
    pub flags: u64,
    pub r13: u64,
    pub hooks: &'static [u64],
    pub deliveries: &'static [u64],
    pub visits: &'static [u64],
    pub caller: [u8; 5],
    pub resume: bool,
}
pub const ROWS: [Row; 31] = [
    Row {
        name: "L_flags_00",
        entry: 0x401bfe,
        flags: 0,
        r13: 65536,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[0x401bfe, 0x401c00, 0x401c45, 0x401c4b, 0x401800],
        caller: [0xe8, 0xfe, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "L_flags_01",
        entry: 0x401bfe,
        flags: 64,
        r13: 65536,
        hooks: &[0x401bfe, 0x401bbe, 0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bfe, 0x401bbe, 0x401bc2, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b,
            0x401800,
        ],
        caller: [0xe8, 0xfe, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "L_flags_10",
        entry: 0x401bfe,
        flags: 1,
        r13: 65536,
        hooks: &[0x401bfe, 0x401bbe, 0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bfe, 0x401bbe, 0x401bc2, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b,
            0x401800,
        ],
        caller: [0xe8, 0xfe, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "L_flags_11",
        entry: 0x401bfe,
        flags: 65,
        r13: 65536,
        hooks: &[0x401bfe, 0x401bbe, 0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bfe, 0x401bbe, 0x401bc2, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b,
            0x401800,
        ],
        caller: [0xe8, 0xfe, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "direct_U",
        entry: 0x401c00,
        flags: 0,
        r13: 65536,
        hooks: &[0x401c00],
        deliveries: &[],
        visits: &[0x401c00, 0x401c45, 0x401c4b, 0x401800],
        caller: [0xe8, 0x0, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "direct_F",
        entry: 0x401c02,
        flags: 0,
        r13: 65536,
        hooks: &[],
        deliveries: &[0x401c02],
        visits: &[0x401c02, 0x401c05, 0x401c0b, 0x401800],
        caller: [0xe8, 0x2, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "earlier_JE_taken",
        entry: 0x401bf5,
        flags: 64,
        r13: 65536,
        hooks: &[],
        deliveries: &[0x401c02],
        visits: &[0x401bf5, 0x401c02, 0x401c05, 0x401c0b, 0x401800],
        caller: [0xe8, 0xf5, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "earlier_JE_untaken",
        entry: 0x401bf5,
        flags: 0,
        r13: 65536,
        hooks: &[0x401bfe, 0x401bbe, 0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bf5, 0x401bf7, 0x401bfe, 0x401bbe, 0x401bc2, 0x401bf7, 0x401bfe, 0x401c00,
            0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xf5, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "C_0_backward_iterations",
        entry: 0x401bf7,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b, 0x401800],
        caller: [0xe8, 0xf7, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "C_1_backward_iterations",
        entry: 0x401bf7,
        flags: 0,
        r13: 65536,
        hooks: &[0x401bfe, 0x401bbe, 0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bf7, 0x401bfe, 0x401bbe, 0x401bc2, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45,
            0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xf7, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "C_2_backward_iterations",
        entry: 0x401bf7,
        flags: 0,
        r13: 65535,
        hooks: &[0x401bfe, 0x401bbe, 0x401bfe, 0x401bbe, 0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bf7, 0x401bfe, 0x401bbe, 0x401bc2, 0x401bf7, 0x401bfe, 0x401bbe, 0x401bc2,
            0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xf7, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "direct_B",
        entry: 0x401bbe,
        flags: 0,
        r13: 65536,
        hooks: &[0x401bbe, 0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bbe, 0x401bc2, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xbe, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "direct_E",
        entry: 0x401c05,
        flags: 0,
        r13: 65536,
        hooks: &[],
        deliveries: &[],
        visits: &[0x401c05, 0x401c0b, 0x401800],
        caller: [0xe8, 0x5, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "direct_T",
        entry: 0x401c45,
        flags: 0,
        r13: 65536,
        hooks: &[],
        deliveries: &[],
        visits: &[0x401c45, 0x401c4b, 0x401800],
        caller: [0xe8, 0x45, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "saved_resume_F",
        entry: 0x401c02,
        flags: 0,
        r13: 65536,
        hooks: &[],
        deliveries: &[0x401c02],
        visits: &[0x401c02, 0x401c05, 0x401c0b, 0x401800],
        caller: [0xe8, 0x2, 0x4, 0x0, 0x0],
        resume: true,
    },
    Row {
        name: "additional_head_401bc2",
        entry: 0x401bc2,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[0x401bc2],
        visits: &[
            0x401bc2, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xc2, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401bc4",
        entry: 0x401bc4,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bc4, 0x401bcd, 0x401bd6, 0x401bdf, 0x401be8, 0x401bf1, 0x401bf5, 0x401bf7,
            0x401bfe, 0x401c00, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xc4, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401bcd",
        entry: 0x401bcd,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bcd, 0x401bd6, 0x401bdf, 0x401be8, 0x401bf1, 0x401bf5, 0x401bf7, 0x401bfe,
            0x401c00, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xcd, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401bd6",
        entry: 0x401bd6,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bd6, 0x401bdf, 0x401be8, 0x401bf1, 0x401bf5, 0x401bf7, 0x401bfe, 0x401c00,
            0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xd6, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401bdf",
        entry: 0x401bdf,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bdf, 0x401be8, 0x401bf1, 0x401bf5, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45,
            0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xdf, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401be8",
        entry: 0x401be8,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401be8, 0x401bf1, 0x401bf5, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b,
            0x401800,
        ],
        caller: [0xe8, 0xe8, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401bf1",
        entry: 0x401bf1,
        flags: 0,
        r13: 65537,
        hooks: &[0x401bfe, 0x401c00],
        deliveries: &[],
        visits: &[
            0x401bf1, 0x401bf5, 0x401bf7, 0x401bfe, 0x401c00, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xf1, 0x3, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c0b",
        entry: 0x401c0b,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[0x401c0b, 0x401800],
        caller: [0xe8, 0xb, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c0c",
        entry: 0x401c0c,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[
            0x401c0c, 0x401c15, 0x401c1e, 0x401c27, 0x401c30, 0x401c39, 0x401c42, 0x401c45,
            0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0xc, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c15",
        entry: 0x401c15,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[
            0x401c15, 0x401c1e, 0x401c27, 0x401c30, 0x401c39, 0x401c42, 0x401c45, 0x401c4b,
            0x401800,
        ],
        caller: [0xe8, 0x15, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c1e",
        entry: 0x401c1e,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[
            0x401c1e, 0x401c27, 0x401c30, 0x401c39, 0x401c42, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0x1e, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c27",
        entry: 0x401c27,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[
            0x401c27, 0x401c30, 0x401c39, 0x401c42, 0x401c45, 0x401c4b, 0x401800,
        ],
        caller: [0xe8, 0x27, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c30",
        entry: 0x401c30,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[0x401c30, 0x401c39, 0x401c42, 0x401c45, 0x401c4b, 0x401800],
        caller: [0xe8, 0x30, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c39",
        entry: 0x401c39,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[0x401c39, 0x401c42, 0x401c45, 0x401c4b, 0x401800],
        caller: [0xe8, 0x39, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c42",
        entry: 0x401c42,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[0x401c42, 0x401c45, 0x401c4b, 0x401800],
        caller: [0xe8, 0x42, 0x4, 0x0, 0x0],
        resume: false,
    },
    Row {
        name: "additional_head_401c4b",
        entry: 0x401c4b,
        flags: 0,
        r13: 65537,
        hooks: &[],
        deliveries: &[],
        visits: &[0x401c4b, 0x401800],
        caller: [0xe8, 0x4b, 0x4, 0x0, 0x0],
        resume: false,
    },
];
pub fn source_page(row: Row) -> Vec<u8> {
    let mut bytes = vec![0xcc; PAGE];
    bytes[(B - SOURCE) as usize..(B - SOURCE) as usize + FUNCTION.len()].copy_from_slice(FUNCTION);
    bytes[(CALLER - SOURCE) as usize..(CALLER - SOURCE) as usize + 5].copy_from_slice(&row.caller);
    bytes
}
pub fn identity() -> CodeIdentity {
    CodeIdentity {
        source: SourceIdentity([0x72; 32]),
        mapping: 1,
        generation: 1,
    }
}
pub fn range(start: u64, len: usize) -> AddressRange {
    AddressRange::new(start, len).unwrap()
}
pub fn refused(f: impl FnOnce()) {
    // This helper runs only in one exact-name isolated test child. No other
    // test body or hook installer runs concurrently. Forward unrelated-thread
    // panics; silence only the negative whose unwind this thread expects.
    let owner = std::thread::current().id();
    let previous = std::sync::Arc::new(std::panic::take_hook());
    let forward = std::sync::Arc::clone(&previous);
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() != owner {
            forward(info);
        }
    }));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    // Restore after catch_unwind, when this thread is no longer panicking:
    // set_hook/take_hook are forbidden during unwinding, so a Drop guard would
    // be unsafe for that purpose. All negative work is inside the catch above.
    // Taking/dropping the installed wrapper removes its sole extra Arc owner;
    // any other-thread hook invocation has completed before it can be removed.
    let installed = std::panic::take_hook();
    drop(installed);
    let previous = std::sync::Arc::try_unwrap(previous)
        .unwrap_or_else(|_| panic!("expected-panic hook retained unexpectedly"));
    std::panic::set_hook(previous);
    assert!(result.is_err(), "required mutant was accepted");
}

#[cfg(test)]
mod fixture_layout_tests {
    use super::*;

    #[test]
    fn an_occupied_fixture_page_refuses_by_name() {
        // A non-PIE binary's text over SOURCE, plus ranges that merely touch
        // fixture pages at their edges and must not count as collisions.
        let free = "003ff000-00401000 r-xp 0\n00402000-00480000 r-xp 0\n";
        require_fixture_pages_free_in(free);
        let occupied = "003e4000-00490000 r-xp 0\n";
        let panic =
            std::panic::catch_unwind(|| require_fixture_pages_free_in(occupied));
        let message = *panic.unwrap_err().downcast::<String>().unwrap();
        assert!(
            message.contains(&format!("fixture page {SOURCE:#x} is occupied")),
            "{message}"
        );
        eprintln!("occupied fixture refusal: {message}");
    }
}
