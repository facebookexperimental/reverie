/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Finite evaluation truth controls; these do not execute native application code.
#[path = "../tools/rapid-profiler/tree-work/model.rs"]
pub mod model;
#[path = "../tools/rapid-profiler/tree-work/truth.rs"]
pub mod truth;

#[path = "../tools/rapid-profiler/cache-work/truth.rs"]
pub mod leaf;
