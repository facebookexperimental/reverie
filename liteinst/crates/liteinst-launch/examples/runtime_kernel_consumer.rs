/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Finite public-API consumer; generated inputs belong to the separate recorder.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "support/runtime_kernel_consumer.rs"]
mod platform;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> std::process::ExitCode {
    platform::main()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> std::process::ExitCode {
    eprintln!("runtime_kernel_consumer requires Linux x86-64");
    std::process::ExitCode::from(2)
}
