/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Links the integration tests above every address their guests use, as
//! reverie-window's build script does for its runner.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-arg-tests=-no-pie");
    println!("cargo:rustc-link-arg-tests=-Wl,--image-base=0x7e0000000000");
}
