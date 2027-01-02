/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Links the runner above every address its guests use.
//!
//! A guest runs at its own addresses in the runner's process, so nothing of
//! the runner may lie there. The kernel places a position-independent program
//! in the middle of them wherever it was linked, so the runner is a
//! fixed-address program. Its heap follows it, and its libraries and stacks
//! are always at the top of the address space.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-arg-bins=-no-pie");
    println!("cargo:rustc-link-arg-bins=-Wl,--image-base=0x7e0000000000");
}
