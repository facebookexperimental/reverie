/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Feature-only immutable provenance of an actual retained kernel attempt.
use super::*;

impl RuntimeOwner {
    pub(in crate::linux::remote::dynamic::owner::admission::runtime) fn consumer_journal_binding(
        &self,
        index: usize,
    ) -> Option<(&RuntimeKernelIdentity, &AdmissionStop)> {
        let attempt = self.kernel_attempts.get(index)?;
        Some((attempt.identity.as_ref()?, &attempt.stop))
    }
}
