/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Isolated entry point for the extended eviction-chain native oracle.

#![deny(warnings)]
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code)]
#[path = "../eviction_chain_extensions.rs"]
mod fixture;
fn main() {
    fixture::isolated_main();
}
