/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Paths the build system hands a test, made absolute in one place.
//!
//! Cargo sets `CARGO_BIN_EXE_<name>` to an absolute path, and the launchers
//! that spawn a driver binary require one: the driver must not depend on
//! anybody's working directory, and the parent records the exact binary it
//! ran. Buck's `$(location ...)` instead expands to a path relative to the
//! project root, which is also where the test runs, so the same value
//! arrives as `buck-out/v2/...` and every cohort died on
//! `assert!(driver.is_absolute())` before it started.
//!
//! This resolves a relative build path against the working directory, which
//! is the directory the build system made it relative to. The launchers keep
//! their `is_absolute()` assertion, so a driver still only ever spawns by an
//! absolute path; nothing here accepts a relative one at spawn time.
//!
//! The helper applies only to the compile-time `CARGO_BIN_EXE_…` fallback,
//! which is the one path the build system makes relative. A manual
//! `LITEINST_*_MAIN_THREAD_DRIVER` override never passes through here, so a
//! relative value still hits the launcher's own `assert!(driver.is_absolute())`
//! and is refused exactly as it was before this helper existed.

use std::path::PathBuf;

/// The absolute form of a path from the build system. Already-absolute
/// paths come back as they arrived.
///
/// The resolution is lexical and doesn't touch the filesystem, so it names
/// the same file the relative path named, symlinked build output included,
/// and it doesn't require the file to exist: a missing driver still fails
/// at spawn, naming the absolute path that wasn't there. A path the kernel
/// reports back, such as a `/proc/<pid>/maps` entry, needs the stronger
/// `fs::canonicalize` instead, because the kernel spells it without
/// symlinks.
pub fn absolute_build_path(path: PathBuf, what: &str) -> PathBuf {
    assert!(!path.as_os_str().is_empty(), "{what} path is empty");
    let absolute = std::path::absolute(&path)
        .unwrap_or_else(|error| panic!("{what} path {}: {error}", path.display()));
    assert!(
        absolute.is_absolute(),
        "{what} path {} didn't resolve to an absolute path",
        path.display()
    );
    absolute
}
