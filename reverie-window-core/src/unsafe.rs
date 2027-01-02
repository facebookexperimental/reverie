/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Every unsafe operation of this crate, behind functions that are safe to
//! call.
//!
//! They are safe as far as guests are what the crate takes them for: programs
//! that touch nothing outside the addresses they were given, as they wouldn't
//! in a process of their own. Nothing here can hold back a guest that means to
//! write over this process.

pub(crate) mod addresses;
mod breakpoint;
pub(crate) mod clock;
pub mod push;
pub mod trap;
