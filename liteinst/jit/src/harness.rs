/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! In-process guest setup shared by the driver and tests: fixture
//! bytes mapped RX (the admitted source region), a private guest
//! stack with a zero return sentinel, and initial state construction.

use crate::refuse::Refuse;
use crate::state::GuestState;
use crate::types::{Generation, RegionFacts};

pub const RETURN_SENTINEL: u64 = 0;
pub const REDZONE_MARKER: u64 = 0x1122_3344_5566_7788;

pub struct MappedGuest {
    code: *mut u8,
    code_len: usize,
    stack: *mut u8,
    stack_len: usize,
    /// The PROT_NONE guard pages below and above the stack: the first
    /// and the last page of the stack's own mapping.
    guards: [*mut u8; 2],
    pub base: u64,
}

impl MappedGuest {
    pub fn map(bytes: &[u8]) -> Result<MappedGuest, Refuse> {
        let page = 4096usize;
        let code_len = bytes.len().div_ceil(page) * page;
        let stack_len = 64 * 1024usize;
        let map = |len: usize| -> Result<*mut u8, Refuse> {
            // SAFETY: anonymous private mapping of `len` bytes.
            let p = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                return Err(Refuse::MappingPolicy {
                    operation: "mmap guest",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                });
            }
            #[cfg(test)]
            tests::log_map(p as u64, len);
            Ok(p.cast())
        };
        let code = map(code_len.max(page))?;
        // The stack sits between two PROT_NONE guard pages of its own
        // mapping, so neither its first byte nor its one-past-end can be
        // the edge of another mapping (such as the code region).
        let stack_map = map(stack_len + 2 * page)?;
        // SAFETY: the first and the last page of the fresh stack mapping.
        let guards = unsafe { [stack_map, stack_map.add(page + stack_len)] };
        // SAFETY: one page into the fresh mapping, past the low guard page.
        let stack = unsafe { stack_map.add(page) };
        // From here the guest owns both mappings: each early return below
        // drops it, and its Drop unmaps both. Each refusal reads errno in
        // its own expression, before that drop.
        let guest = MappedGuest {
            code,
            code_len: code_len.max(page),
            stack,
            stack_len,
            guards,
            base: code as u64,
        };
        for guard in guards {
            // SAFETY: one page inside the guest's own stack mapping.
            if unsafe { protect(guard, page, libc::PROT_NONE) } != 0 {
                return Err(Refuse::MappingPolicy {
                    operation: "mprotect guest stack guard",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                });
            }
        }
        // SAFETY: the code mapping and the stack's pages between the guards
        // are RW, with the recorded lengths.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), code, bytes.len());
            if protect(code, code_len.max(page), libc::PROT_READ | libc::PROT_EXEC) != 0 {
                return Err(Refuse::MappingPolicy {
                    operation: "mprotect guest RX",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                });
            }
            let top = stack.add(stack_len - 8);
            (top as *mut u64).write(RETURN_SENTINEL);
        }
        Ok(guest)
    }

    pub fn region(&self, bytes: &[u8], generation: Generation) -> RegionFacts {
        RegionFacts {
            base: self.base,
            bytes: bytes.to_vec(),
            generation,
            immutable_private: true,
        }
    }

    /// Plant a witness qword immediately below the initial RSP
    /// (the red-zone slot a correct entry transfer must not write).
    pub fn plant_below_rsp(&self, value: u64) {
        // SAFETY: the slot is inside the owned stack mapping.
        unsafe {
            ((self.stack_top() - 8) as *mut u64).write(value);
        }
    }

    /// Stack bytes `[top-128, top+8]` for full-state comparison.
    pub fn stack_window(&self) -> Vec<u8> {
        // SAFETY: inside the owned stack mapping.
        unsafe { core::slice::from_raw_parts((self.stack_top() - 128) as *const u8, 136).to_vec() }
    }

    pub fn stack_top(&self) -> u64 {
        (self.stack as u64) + (self.stack_len as u64) - 8
    }

    /// Per-fixture argument registers `(rdi, rsi, rdx, rax, rcx)`,
    /// shared verbatim by the JIT driver, the oracle child setup,
    /// and the tests so both engines see identical inputs.
    pub fn fixture_args(
        name: &str,
        base: u64,
        data: u64,
        dst: u64,
        src: u64,
    ) -> (u64, u64, u64, u64, u64) {
        match name {
            "sum_loop" | "branchy_even_sum" | "call_helper" => (data, 16, 0, 0, 0),
            "flags_adc" => (3, 5, 0, 10, 0),
            "rip_data" => (1, 0, 0, 0, 0),
            "rep_movsb" => (dst, src, 32, 0, 0),
            "rep_zero" => (dst, src, 0, 0, 0),
            "rep_movsw_prefix" => (dst, src, 16, 0, 0),
            "compiled_c" => (data, 16, 0, 0, 0),
            "cpuid_loop" => (0, 20_000, 0, 0, 0),
            "loop_insn" | "loopne_insn" | "loope_insn" => (0, 7, 0, 0, 0),
            "rep_stosb_ok" => (dst, 0, 32, 0, 0),
            "repne_scasb" => (src, 0, 32, 0, 0),
            "rep_lodsq" => (0, src, 0, 0, 0),
            "jrcxz" => (0, 0, 0, 0, 0),
            "syscall_write" => (0, src, 5, 0, 0),
            "fault_load" | "redzone_reentry" => (data, 0, 0, 0, 0),
            // P1b.1: an in-region target now resolves, so the
            // refusal fixtures aim outside the region (rdi = 0) and
            // indirect_call's rax names its own `ret` (base + 2).
            "indirect_jmp" => (0, 0, 0, 0, 0),
            "indirect_call" => (0, 0, 0, base + 2, 0),
            "ind_jmp_reg" | "ind_jmp_table" | "ind_jmp_known" => (0, 16, 0, 0, 0),
            "ind_call_reg" | "ind_call_mem" => (0, 16, 0, 0, 0),
            "ind_fault_mem" => (0, 1, 0x10, 0, 0),
            "ind_interior" => (0, 1, 0, 0, 0),
            "ind_jmp_out_budget" => (0, 1, 0, 0, 0),
            _ => (0, 0, 0, 0, 0),
        }
    }

    /// Initial guest state: entry at the fixture base, stack planted
    /// with the return sentinel, flags at the architectural reset
    /// value used by the oracle child as well (`0x202`).
    pub fn initial_state(&self) -> GuestState {
        GuestState {
            rsp: self.stack_top(),
            // IF set, all status bits clear: matches the oracle,
            // whose ptrace SETREGS rejects a cleared IF.
            rflags: 0x202,
            rip: self.base,
            ..GuestState::default()
        }
    }
}

/// `mprotect` for a guest's own mappings. Under test, the failure seam
/// can make the chosen call fail with the kernel's own EINVAL, by passing
/// an address one byte past the page start.
///
/// # Safety
///
/// `addr..addr + len` must lie inside one of the caller's own mappings.
unsafe fn protect(addr: *mut u8, len: usize, prot: libc::c_int) -> libc::c_int {
    #[cfg(test)]
    let addr = addr.wrapping_add(usize::from(tests::fail_this_protection()));
    // SAFETY: the caller's.
    unsafe { libc::mprotect(addr.cast(), len, prot) }
}

/// `munmap` for a guest's own mappings. Under test, an armed failure seam
/// logs each call and its rc.
///
/// # Safety
///
/// `addr..addr + len` must be a whole mapping the caller owns and no
/// longer uses.
unsafe fn unmap(addr: *mut u8, len: usize) {
    // SAFETY: the caller's.
    let _rc = unsafe { libc::munmap(addr.cast(), len) };
    #[cfg(test)]
    tests::log_unmap(addr as u64, len, _rc);
}

impl Drop for MappedGuest {
    fn drop(&mut self) {
        // SAFETY: owned mappings from `map`.
        unsafe {
            unmap(self.code, self.code_len);
            // The stack's mapping starts at its low guard page and holds
            // one guard page on each side of the stack.
            unmap(self.guards[0], self.stack_len + 2 * 4096);
        }
    }
}

/// A destination buffer whose writable tail ends exactly at a
/// PROT_NONE page, for partial-progress REP fault fixtures.
pub struct GuardedDst {
    base: *mut u8,
    pub ptr: u64,
}

impl GuardedDst {
    pub fn new() -> Result<GuardedDst, Refuse> {
        // SAFETY: two-page anonymous mapping owned by the result.
        let base = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                8192,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(Refuse::MappingPolicy {
                operation: "mmap guarded dst",
                errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            });
        }
        // SAFETY: second page of our fresh mapping.
        let rc =
            unsafe { libc::mprotect((base as *mut u8).add(4096).cast(), 4096, libc::PROT_NONE) };
        assert_eq!(rc, 0, "mprotect guard page");
        let base = base as *mut u8;
        Ok(GuardedDst {
            ptr: base as u64 + 4096 - 16,
            base,
        })
    }
    pub fn head16(&self) -> Vec<u8> {
        // SAFETY: the 16 bytes before the guard page are ours.
        unsafe { core::slice::from_raw_parts(self.ptr as *const u8, 16).to_vec() }
    }
}

impl Drop for GuardedDst {
    fn drop(&mut self) {
        // SAFETY: owned mapping from `new`.
        unsafe {
            libc::munmap(self.base.cast(), 8192);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MappedGuest, Refuse};
    use std::cell::RefCell;

    /// The failure seam's state for one thread, while armed: which
    /// protection call fails (1-based, counted from arming), and the
    /// mappings `MappedGuest` made and released.
    #[derive(Default)]
    struct Seam {
        fail_at: u32,
        calls: u32,
        mapped: Vec<(u64, usize)>,
        unmapped: Vec<(u64, usize, i32)>,
    }

    thread_local! {
        static SEAM: RefCell<Option<Seam>> = const { RefCell::new(None) };
    }

    /// Whether the protection call being made is the one the armed seam
    /// fails. Never true while the seam is not armed.
    pub(super) fn fail_this_protection() -> bool {
        SEAM.with_borrow_mut(|seam| {
            seam.as_mut().is_some_and(|seam| {
                seam.calls += 1;
                seam.calls == seam.fail_at
            })
        })
    }

    pub(super) fn log_map(addr: u64, len: usize) {
        SEAM.with_borrow_mut(|seam| {
            if let Some(seam) = seam {
                seam.mapped.push((addr, len));
            }
        });
    }

    pub(super) fn log_unmap(addr: u64, len: usize, rc: i32) {
        SEAM.with_borrow_mut(|seam| {
            if let Some(seam) = seam {
                seam.unmapped.push((addr, len, rc));
            }
        });
    }

    /// Each fallible protection call in `MappedGuest::map` (1: the low
    /// guard, 2: the high guard, 3: the code's RX), made to fail through
    /// the seam, refuses by name with the kernel's own errno and releases
    /// both mappings first: each range mmap returned is unmapped exactly
    /// once, with rc 0. The seam logs the calls themselves, because a
    /// released range may be reused by another test's thread before a
    /// maps read could see it free.
    #[test]
    fn a_refused_map_releases_both_mappings() {
        let outcomes: Vec<_> = (1..=3)
            .map(|fail_at| {
                SEAM.set(Some(Seam {
                    fail_at,
                    ..Seam::default()
                }));
                let refusal = MappedGuest::map(&[0xc3]).err();
                let seam = SEAM.take().expect("the seam stays armed through map");
                let mut mapped = seam.mapped;
                let mut unmapped: Vec<(u64, usize)> = seam
                    .unmapped
                    .iter()
                    .map(|&(addr, len, _)| (addr, len))
                    .collect();
                mapped.sort_unstable();
                unmapped.sort_unstable();
                let all_rc_zero = seam.unmapped.iter().all(|&(_, _, rc)| rc == 0);
                (
                    refusal,
                    mapped.len(),
                    unmapped.len(),
                    mapped == unmapped,
                    all_rc_zero,
                )
            })
            .collect();
        let refused = |operation| {
            Some(Refuse::MappingPolicy {
                operation,
                errno: libc::EINVAL,
            })
        };
        assert_eq!(
            outcomes,
            [
                (refused("mprotect guest stack guard"), 2, 2, true, true),
                (refused("mprotect guest stack guard"), 2, 2, true, true),
                (refused("mprotect guest RX"), 2, 2, true, true),
            ],
            "ASSERT[map-cleanup] a refused map must name its refusal with the kernel's errno and \
             unmap every range it mapped, once, with rc 0: (refusal, ranges mapped, ranges \
             unmapped, unmapped == mapped, every rc 0) for protection calls 1, 2 and 3"
        );
    }

    /// The permission field ("---p", say) of the line of this process's
    /// maps that holds `addr`, if any line does. Parsed with std alone,
    /// so this file still names no other crate module (the O1 oracle's
    /// module-closure check reads it).
    fn perms_at(maps: &str, addr: u64) -> Option<&str> {
        maps.lines().find_map(|line| {
            let (range, rest) = line.split_once(' ').expect("a maps line has a range");
            let (start, end) = range.split_once('-').expect("a maps range has a dash");
            let hex = |s: &str| u64::from_str_radix(s, 16).expect("a maps address is hex");
            let perms = rest.split(' ').next().expect("a maps line has perms");
            (hex(start) <= addr && addr < hex(end)).then_some(perms)
        })
    }

    /// The pages at the guest stack's two edges, the page just below its
    /// first byte and the page holding `stack_top() + 8`, are exactly the
    /// guard pages `MappedGuest::map` recorded, and this process's maps
    /// show each as "---p" (no access). The pages checked come from the
    /// harness's own record, never from whatever lies next to the stack,
    /// so a harness that makes no guard pages fails here.
    #[test]
    fn guest_stack_has_a_guard_page_on_each_side() {
        let guest = MappedGuest::map(&[0xc3]).expect("map a one-byte guest");
        let [low, high] = guest.guards.map(|guard| guard as u64);
        assert_eq!(
            (low, high),
            (guest.stack as u64 - 4096, guest.stack_top() + 8),
            "ASSERT[stack-guard:edges] the recorded guard pages must be the page below the \
             stack's first byte and the page holding stack_top() + 8"
        );
        let maps = std::fs::read_to_string("/proc/self/maps").expect("read this process's maps");
        assert_eq!(
            (perms_at(&maps, low), perms_at(&maps, high)),
            (Some("---p"), Some("---p")),
            "ASSERT[stack-guard:prot] the recorded guard pages ({low:#x}, {high:#x}) must each \
             be mapped with no access"
        );
    }
}
