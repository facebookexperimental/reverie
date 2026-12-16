/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A caller-supplied arena layout, without acquiring or operating a tracee.

use crate::exec::{CODE_CAP, PAGE};
use crate::refuse::Refuse;
use crate::state::JitData;

const _: () = assert!(CODE_CAP.is_multiple_of(PAGE));

/// The code and data extents the caller intends to use for a JIT arena.
///
/// Construction checks integer layout only. It does not map, inspect, protect,
/// read or write the target address space, inject a syscall, resume, wait,
/// detach, kill or reap. This value owns no mapping or tracee capability.
/// In particular, it does not prove that either extent is mapped or has the
/// required permissions. An engine accepting this value must independently
/// verify its live mappings before use and reverify before each run.
///
/// The engine uses exactly [`CODE_CAP`] bytes for code and places [`JitData`]
/// immediately afterward. Extents must not overlap or wrap. The code base is
/// aligned to the supported Linux x86-64 base page size; data is consequently
/// page-aligned too. Data need only cover `size_of::<JitData>()`: its declared
/// extent is not required to be page-rounded. No target virtual-address-width
/// or mapped-user-address claim is inferred from integer layout.
///
/// ```
/// use liteinst_jit::{ArenaPlacement, exec::CODE_CAP, state::JitData};
/// let code = 0x7000_0000_0000;
/// let arena = ArenaPlacement::new(
///     code, CODE_CAP, code + CODE_CAP as u64,
///     core::mem::size_of::<JitData>(),
/// ).unwrap();
/// assert_eq!(arena.code_base(), code);
/// ```
///
/// External callers cannot bypass the constructor with a struct literal:
///
/// ```compile_fail,E0451
/// use liteinst_jit::ArenaPlacement;
/// let _ = ArenaPlacement {
///     code_base: 0, code_len: 0, data_addr: 0, data_len: 0,
/// };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArenaPlacement {
    // Crate visibility preserves the attach driver's internal guard tests.
    // External callers use new; engine entry points still call check.
    pub(crate) code_base: u64,
    pub(crate) code_len: usize,
    pub(crate) data_addr: u64,
    pub(crate) data_len: usize,
}

impl ArenaPlacement {
    /// Check caller-supplied addresses and extents without any target access.
    ///
    /// Rejects short extents, a non-adjacent data address, an unaligned code
    /// base, unrepresentable exclusive ends, and overlapping code/data extents.
    /// Together these rules require `code_len == CODE_CAP`. Invalid layouts
    /// return a named [`Refuse::Arch`] and never panic on address arithmetic.
    pub fn new(
        code_base: u64,
        code_len: usize,
        data_addr: u64,
        data_len: usize,
    ) -> Result<Self, Refuse> {
        let placement = Self {
            code_base,
            code_len,
            data_addr,
            data_len,
        };
        placement.check()?;
        Ok(placement)
    }

    pub const fn code_base(&self) -> u64 {
        self.code_base
    }

    pub const fn code_len(&self) -> usize {
        self.code_len
    }

    pub const fn data_addr(&self) -> u64 {
        self.data_addr
    }

    pub const fn data_len(&self) -> usize {
        self.data_len
    }

    /// One layout validator for public construction and internal engine use.
    pub(crate) fn check(&self) -> Result<(), Refuse> {
        // Preserve the existing attach guards and their exact refusal names.
        if self.code_len < CODE_CAP {
            return Err(Refuse::Arch {
                what: "attach arena: code region shorter than CODE_CAP",
            });
        }
        let expected_data = self
            .code_base
            .checked_add(CODE_CAP as u64)
            .ok_or(Refuse::Arch {
                what: "attach arena: code address plus CODE_CAP overflows",
            })?;
        if self.data_addr != expected_data {
            return Err(Refuse::Arch {
                what: "attach arena: data region does not follow the code at CODE_CAP",
            });
        }
        if self.data_len < core::mem::size_of::<JitData>() {
            return Err(Refuse::Arch {
                what: "attach arena: data region shorter than JitData",
            });
        }
        // Code is mapped r-x and JitData rw-, and Linux mappings and protections are
        // page-granular, so an unaligned base would put the code tail and the JitData head
        // on one page, which cannot carry both protections.
        if !self.code_base.is_multiple_of(PAGE as u64) {
            return Err(Refuse::Arch {
                what: "attach arena: code base is not page-aligned",
            });
        }
        // usize -> u64 is lossless on this crate's Linux x86-64 target.
        let code_end = self
            .code_base
            .checked_add(self.code_len as u64)
            .ok_or(Refuse::Arch {
                what: "attach arena: code extent overflows",
            })?;
        self.data_addr
            .checked_add(self.data_len as u64)
            .ok_or(Refuse::Arch {
                what: "attach arena: data extent overflows",
            })?;
        // With data fixed at code_base + CODE_CAP, a code_len above CODE_CAP would declare
        // JitData's bytes, which the emitted stubs write, as r-x code.
        if code_end > self.data_addr {
            return Err(Refuse::Arch {
                what: "attach arena: code and data extents overlap",
            });
        }
        Ok(())
    }
}
