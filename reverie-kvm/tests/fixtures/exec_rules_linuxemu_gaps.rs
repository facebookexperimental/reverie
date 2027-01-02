/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The exec rules (`exec_rules.rs`) that LinuxEmu doesn't keep yet. It does the
//! whole exec for KVM and for the fused backend, so their tests share this
//! list. A processor that needs a list of its own has a fault of its own.

use super::exec_rules::Gap;

const TIMERS: &str = "the executor has no interval or POSIX timers";
const DEATH_SIGNAL: &str = "the executor refuses PR_SET_PDEATHSIG for this process, by name";
const SHARED_PENDING: &str =
    "a process with two threads gets no process-wide signal: nothing picks the thread yet";
const WORKER: &str = "an exec by a thread that isn't the first is refused, by name";

pub const GAPS: &[Gap] = &[
    Gap {
        rule: "set-up-pending-process",
        answer: "-38",
        why: SHARED_PENDING,
    },
    Gap {
        rule: "before-pending",
        answer: "16384",
        why: SHARED_PENDING,
    },
    Gap {
        rule: "after-pending",
        answer: "16384",
        why: SHARED_PENDING,
    },
    Gap {
        rule: "set-up-death-signal",
        answer: "-38",
        why: DEATH_SIGNAL,
    },
    Gap {
        rule: "before-death-signal",
        answer: "0",
        why: DEATH_SIGNAL,
    },
    Gap {
        rule: "after-death-signal",
        answer: "0",
        why: DEATH_SIGNAL,
    },
    Gap {
        rule: "set-up-itimer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "before-itimer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "after-itimer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "set-up-posix-timer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "before-posix-timer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "after-posix-timer",
        answer: "-38",
        why: TIMERS,
    },
    Gap {
        rule: "worker-exec",
        answer: "-38",
        why: WORKER,
    },
    Gap {
        rule: "worker-tid",
        answer: "0",
        why: WORKER,
    },
];
