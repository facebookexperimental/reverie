/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The in-guest runtime records which file is the C library when it admits
//! guest SIGALRM handlers, during installation, inside the guest. The
//! runtime's private allocation scope redirects only Rust allocations, so
//! recording must not call anything that allocates through the C library's
//! malloc, which inside the guest is the guest's own heap. `dlopen` did, even
//! with `RTLD_NOLOAD`, on the C library's first direct open.
//!
//! The measurement runs in a cold child process, as the sibling identity
//! test's cases do: the parent re-runs this binary for exactly this test on
//! one thread with one malloc arena, so nothing else opens the C library
//! first and the harness's own bookkeeping in the parent can't land between
//! the snapshots. `mallinfo2` reports the whole process, and full-suite
//! runs twice caught 48 used bytes there; bookkeeping on another harness
//! thread is a possible cause, though nobody observed which thread
//! allocated them. The child
//! prints its marker only after the exact assertion below, and the parent
//! requires that marker exactly once beside libtest's one passing test, so
//! a child that selected nothing can't pass for one that measured.

use std::process::Command;

const CHILD: &str = "REVERIE_TEST_LIBC_IDENTITY_ALLOCATIONS_CHILD";
const TEST: &str = "recording_the_c_library_allocates_nothing_from_its_malloc";
const MARKER: &str = "libc-identity-allocations: measured once, heap unchanged";

#[test]
fn recording_the_c_library_allocates_nothing_from_its_malloc() {
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            // One malloc arena, so mallinfo2 (which reports the main arena)
            // sees allocations made on the harness's test thread too.
            .env("MALLOC_ARENA_MAX", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "child failed: {output:?}");
        assert_eq!(
            stdout.matches(MARKER).count(),
            1,
            "the child didn't run the measurement exactly once: {stdout}"
        );
        assert!(
            stdout.contains("1 passed; 0 failed; 0 ignored"),
            "the child didn't run exactly this test: {stdout}"
        );
        return;
    }
    // SAFETY: mallinfo2 only reads the allocator's statistics.
    let before = unsafe { libc::mallinfo2() };
    reverie_inguest::guest::restorer::record_libc_identity().unwrap();
    let after = unsafe { libc::mallinfo2() };
    assert_eq!(
        (after.arena, after.uordblks, after.hblkhd),
        (before.arena, before.uordblks, before.hblkhd),
        "recording the C library changed its heap"
    );
    println!("{MARKER}");
}
