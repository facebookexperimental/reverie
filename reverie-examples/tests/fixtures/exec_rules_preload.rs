/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The library that the in-guest exec rules test (`../exec_rules.rs`) preloads
//! into its guest: the in-guest runtime with the test's own tool. Each image
//! that the guest executes loads it again.

#[path = "../../../reverie-kvm/tests/fixtures/exec_rules.rs"]
#[expect(
    dead_code,
    reason = "only the tool is used here; the test uses the rest"
)]
mod exec_rules;

reverie_liteinst::declare_legacy_scoped_tool_allocator!();

#[used]
#[unsafe(link_section = ".init_array")]
static INITIALIZE: unsafe extern "C" fn() = initialize;

/// Installs the tool, or ends the process: a guest that ran on without it
/// would give Linux's answers.
///
/// # Safety
///
/// Only the loader calls this, before the program has a second thread.
unsafe extern "C" fn initialize() {
    // SAFETY: as this function's.
    let installed = match unsafe { reverie_liteinst::take_preload_bootstrap() } {
        // SAFETY: as this function's.
        Ok(Some(bootstrap)) => unsafe {
            reverie_liteinst::install_tool_from_bootstrap::<exec_rules::ExecTool>(
                &bootstrap.coordinator,
            )
        },
        Ok(None) => Err(std::io::Error::other("no launcher started this program")),
        Err(error) => Err(error),
    };
    if let Err(error) = installed {
        eprintln!("exec rules preload: {error}");
        // SAFETY: ends the process.
        unsafe { libc::_exit(127) }
    }
}
