/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Optional physical notification perturbation, independent of Tool clocks.

use std::ffi::OsString;
use std::sync::OnceLock;

const INVALID_SEED: &str = "compute-region-retained-poll-seed-invalid";

fn parse_seed(value: Option<OsString>) -> Result<Option<u64>, &'static str> {
    value
        .map(|value| {
            let text = value.into_string().map_err(|_| INVALID_SEED)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(INVALID_SEED);
            }
            text.parse().map_err(|_| INVALID_SEED)
        })
        .transpose()
}

/// Per-task diagnostic state. Forked/new threads start independent sequences;
/// an exec in the same TracedTask preserves its sequence and draw ordinal.
pub(in crate::task) struct PhysicalPollSplitter {
    state: u64,
    draws: u64,
}

impl PhysicalPollSplitter {
    pub(super) fn from_environment() -> Result<Option<Self>, &'static str> {
        static SEED: OnceLock<Result<Option<u64>, &'static str>> = OnceLock::new();
        (*SEED.get_or_init(|| parse_seed(std::env::var_os("REVERIE_RETAINED_POLL_SEED"))))
            .map(|seed| seed.map(Self::new))
    }

    fn new(seed: u64) -> Self {
        Self {
            state: seed,
            draws: 0,
        }
    }

    /// One draw for a new retained request, never an internal timer rearm.
    /// The wrapping arithmetic belongs solely to SplitMix64, not a counter
    /// or clock. Seed zero is an enabled, independent sequence too.
    pub(super) fn split(&mut self, requested: u64) -> Result<(u64, u64), &'static str> {
        if requested == 0 {
            return Err("compute-region-retained-poll-zero-request");
        }
        self.draws = self
            .draws
            .checked_add(1)
            .ok_or("compute-region-retained-poll-draw-exhausted")?;
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^= value >> 31;
        // Leave a substantial interval before the Tool's requested horizon;
        // the actual PMU stop can still arrive arbitrarily late.
        let selected = 1 + value % (requested / 2).max(1);
        Ok((selected, self.draws))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_parsing_distinguishes_absence_zero_and_invalid_input() {
        assert_eq!(parse_seed(None), Ok(None));
        assert_eq!(parse_seed(Some("0".into())), Ok(Some(0)));
        assert_eq!(
            parse_seed(Some(u64::MAX.to_string().into())),
            Ok(Some(u64::MAX))
        );
        for value in ["", "-1", "+1", " 1", "1 ", "x", "18446744073709551616"] {
            assert_eq!(parse_seed(Some(value.into())), Err(INVALID_SEED));
        }
    }

    #[test]
    fn task_sequences_choose_positive_reproducible_subpolls() {
        let mut a = PhysicalPollSplitter::new(0);
        let mut b = PhysicalPollSplitter::new(0);
        let mut c = PhysicalPollSplitter::new(1);
        let mut different = false;
        for (index, requested) in [1, 2, 3, 100, 200_000, u64::MAX].into_iter().enumerate() {
            let split = a.split(requested).unwrap();
            assert_eq!(split, b.split(requested).unwrap());
            different |= split != c.split(requested).unwrap();
            assert!(split.0 > 0 && split.0 <= requested);
            if requested > 1 {
                assert!(split.0 < requested, "seed zero must actually split");
            }
            assert_eq!(split.1, index as u64 + 1);
        }
        assert!(different, "distinct seeds must exercise distinct sequences");
        assert_eq!(a.split(0), Err("compute-region-retained-poll-zero-request"));
    }
}
