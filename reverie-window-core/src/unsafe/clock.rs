/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The retired conditional branches of one guest thread.
//!
//! The counter runs only between the assembly borders in [`super::trap`]:
//! entry enables it as its last act, and the signal entry disables it before
//! anything else it can. A raw read at those borders isn't exact under load,
//! because the kernel switches the counter out and back in around preemption
//! and signal delivery, so the count comes from the descriptor while the
//! event is disabled.

use std::os::fd::RawFd;

use crate::Error;
use crate::Result;

/// Conditional branches of ours that the counter sees on the way out: the two
/// that find the lane, and the one that asks whether a counter is there.
pub(crate) const BORDER_BRANCHES: u64 = 3;

/// One guest thread's counter, on the host thread that last ran it.
pub struct BranchClock {
    event: Option<reverie::perf::PerfCounter>,
    thread: i32,
    total: u64,
    at_entry: u64,
}

impl BranchClock {
    pub fn new() -> Result<Self> {
        let mut clock = Self {
            event: None,
            thread: 0,
            total: 0,
            at_entry: 0,
        };
        clock.before_entry()?;
        Ok(clock)
    }

    /// Prepares the counter for an entry on this thread, and gives its
    /// descriptor for the lane. A guest that moves host threads gets a fresh
    /// event there, since an event counts the thread that opened it.
    pub fn before_entry(&mut self) -> Result<RawFd> {
        let thread = super::push::host_tid();
        if self.event.is_none() || self.thread != thread {
            let event = open()?;
            let at_entry = read(event.raw_fd())?;
            self.event = Some(event);
            self.thread = thread;
            self.at_entry = at_entry;
        }
        Ok(self.event.as_ref().expect("opened").raw_fd())
    }

    /// Adds what the entry that just ended ran.
    pub fn after_entry(&mut self) -> Result<()> {
        let now = self.read()?;
        let at_entry = self.at_entry;
        self.at_entry = now;
        self.total += now.checked_sub(at_entry + BORDER_BRANCHES).ok_or_else(|| {
            Error::Unsupported(
                "a branch counter that didn't count an entry it was enabled for".into(),
            )
        })?;
        Ok(())
    }

    pub fn branches(&self) -> u64 {
        self.total
    }

    fn read(&self) -> Result<u64> {
        read(self.event.as_ref().expect("opened").raw_fd())
    }
}

fn read(fd: RawFd) -> Result<u64> {
    let mut value = 0u64;
    // SAFETY: the descriptor is this clock's perf event, and the buffer
    // is eight live bytes.
    let read = loop {
        let read = unsafe { libc::read(fd, (&raw mut value).cast(), 8) };
        if read >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break read;
        }
    };
    if read == 0 {
        return Err(Error::Unsupported(
            "a guest's branch counter lost its place on the PMU".into(),
        ));
    }
    if read != 8 {
        return Err(Error::last("reading a guest's branch counter"));
    }
    Ok(value)
}

fn open() -> Result<reverie::perf::PerfCounter> {
    let config = reverie::pmu_config::try_get_pmu_config()
        .ok_or_else(|| Error::Unsupported("this CPU has no PMU profile".into()))?;
    let mut builder = reverie::perf::Builder::new(0, -1);
    builder.event(config.rcb_event());
    builder
        .create()
        .map_err(|error| Error::Unsupported(format!("branch counter: {error:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_that_moves_host_threads_starts_from_its_fresh_event() {
        let Ok(mut clock) = BranchClock::new() else {
            reverie::cargo_layout::report_skip("no PMU for the branch clock migration test");
            return;
        };
        clock.at_entry = 999_999;
        clock.total = 7;
        let clock = std::thread::spawn(move || {
            let mut clock = clock;
            clock.before_entry().expect("fresh event");
            clock
        })
        .join()
        .expect("thread");
        assert_eq!(clock.at_entry, 0, "the fresh event's own starting value");
        assert_eq!(clock.total, 7);
    }
}
