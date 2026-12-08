/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Optional boundaries around ordinary user execution. Native transport and
//! bounded controller steps do not create regions. This is not the retained
//! execution observer's custody or snapshot protocol.

use super::*;

impl<L: Tool + 'static> TracedTask<L> {
    pub(super) fn observes_compute_regions(&self) -> bool {
        L::observes_compute_regions(&self.global_state.cfg)
    }

    pub(super) async fn compute_region_ready(&mut self) -> Result<(), TraceError> {
        if !self.observes_compute_regions() || self.command_bootstrap {
            return Ok(());
        }
        if self.compute_region_running || self.in_compute_region_callback {
            return Err(self.input_failure("compute-region-ready-out-of-phase"));
        }
        if self.attached_by_gdb || self.gdbserver_start_tx.is_some() {
            return Err(self.input_failure("compute-region-debugger-unsupported"));
        }
        self.ordinary_trace_continuation()?;
        self.in_compute_region_callback = true;
        let result = self
            .process_state
            .clone()
            .handle_compute_region_ready(self)
            .await;
        self.in_compute_region_callback = false;
        if let Err(error) = result {
            self.publish_ordinary_failure("ptrace compute region ready", error);
            return Err(Errno::ECANCELED.into());
        }
        self.ordinary_trace_continuation()?;
        self.timer.finalize_requests();
        Ok(())
    }

    pub(super) fn compute_region_resumed(&mut self) {
        if self.observes_compute_regions() && !self.command_bootstrap {
            self.compute_region_running = true;
        }
    }

    pub(super) async fn compute_region_arrived(&mut self, wait: &Wait) -> Result<(), Error> {
        if !self.compute_region_running {
            return Ok(());
        }
        self.compute_region_running = false;
        if !matches!(wait, Wait::Stopped(..)) {
            return Err(self
                .input_failure("compute-region-terminal-without-stop")
                .into());
        }
        self.in_compute_region_callback = true;
        let result = self
            .process_state
            .clone()
            .handle_compute_region_arrived(self)
            .await;
        self.in_compute_region_callback = false;
        if let Err(error) = result {
            self.publish_ordinary_failure("ptrace compute region arrived", error);
            return Err(Error::RunFailed);
        }
        self.ordinary_continuation()
    }

    pub(super) async fn resume_compute_region(
        &mut self,
        task: Stopped,
    ) -> Result<Running, TraceError> {
        self.compute_region_ready().await?;
        let running = self.resume_stopped(task, None)?;
        self.compute_region_resumed();
        Ok(running)
    }
}
