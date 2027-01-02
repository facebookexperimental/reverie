/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The LinuxEmu standalone extension: the syscall handlers a run
//! needs when no tool is there to decide those calls.
//!
//! LinuxEmu's core leaves a set of calls unanswered because a tool
//! decides them on every backend, and it keeps no second copy of
//! those answers. This crate is where a standalone composition gets
//! them instead. Its handlers read core-owned state through the
//! narrow extension context, so a standalone answer can't drift
//! from what the core itself enforces, and a composition whose tool
//! decides the calls never links this crate at all.
//!
//! One handler lives here so far, `getpgrp`. The credentials,
//! limits, and topology handlers follow once the core state they
//! read exists; until then a standalone run records those calls as
//! unimplemented rather than answering them with invented values.
//! `seccomp` will never live here, because the core refuses it in
//! every composition.

#![cfg(target_arch = "x86_64")]
#![forbid(unsafe_code)]

use std::any::Any;
use std::sync::Arc;

use reverie_linuxemu::credentials::LauncherIdentity;
use reverie_linuxemu::extension::ExtensionClone;
use reverie_linuxemu::extension::ExtensionCtx;
use reverie_linuxemu::extension::ExtensionOutcome;
use reverie_linuxemu::extension::ExtensionRegistrationError;
use reverie_linuxemu::extension::ExtensionSlotId;
use reverie_linuxemu::extension::ExtensionState;
use reverie_linuxemu::extension::ExtensionTable;
use reverie_linuxemu::extension::ExtensionTableBuilder;

/// This extension keeps no per-task state yet: every answer it gives
/// comes from core state the context exposes, which is the point of
/// the seam. A handler that needs private state of its own, such as
/// a `membarrier` registration bit, is what would change this.
#[derive(Debug)]
struct StandaloneState;

impl ExtensionState for StandaloneState {
    fn on_clone(&self, _clone: ExtensionClone) -> Box<dyn ExtensionState> {
        Box::new(StandaloneState)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

fn factory() -> Box<dyn ExtensionState> {
    Box::new(StandaloneState)
}

/// `getpgrp(2)`: the calling task's process-group id. Linux defines
/// no error for this call, and the core's pgid is the same group its
/// group signals find, so there's nothing to refuse.
fn getpgrp(ctx: &mut ExtensionCtx<'_>) -> ExtensionOutcome {
    ExtensionOutcome::Handled(i64::from(ctx.pgid()))
}

/// Registers the standalone handlers on `builder` and returns their
/// slot. The builder has to be a standalone one, since these are
/// exactly the calls a tool decides where a tool runs; a tool-hosted
/// builder refuses the first handler by name, and that refusal
/// propagates.
pub fn register(
    builder: &mut ExtensionTableBuilder,
) -> Result<ExtensionSlotId, ExtensionRegistrationError> {
    let slot = builder.register_extension("standalone", factory);
    builder.register_syscall(slot, libc::SYS_getpgrp as u64, getpgrp)?;
    Ok(slot)
}

/// The standalone composition table carrying only this extension.
/// A composition that also wants the procfs claims registers both
/// extensions on one standalone builder instead. A duplicate-free
/// constant registration cannot fail; a panic here is a coding
/// error in this crate, not a guest condition.
pub fn extension_table(identity: Arc<LauncherIdentity>) -> Arc<ExtensionTable> {
    let mut builder = ExtensionTableBuilder::standalone(identity);
    register(&mut builder).expect("constant standalone registration is valid");
    Arc::new(builder.build())
}

#[cfg(test)]
mod tests {
    use reverie_linuxemu::extension::CompositionMode;

    use super::*;

    #[test]
    fn extension_table_is_standalone_and_registers_once() {
        let table = extension_table(LauncherIdentity::for_test(4321, 8765, &[1111, 2222]));
        assert_eq!(table.mode(), CompositionMode::Standalone);
        assert_eq!(table.names().collect::<Vec<_>>(), ["standalone"]);
        assert!(!table.is_empty());

        let mut builder = ExtensionTableBuilder::standalone(LauncherIdentity::for_test(
            4321,
            8765,
            &[1111, 2222],
        ));
        register(&mut builder).expect("first registration succeeds");
        assert!(
            matches!(
                register(&mut builder),
                Err(ExtensionRegistrationError::DuplicateSyscall { number })
                    if number == libc::SYS_getpgrp as u64
            ),
            "a second registration must refuse on the duplicate handler"
        );
    }
}
