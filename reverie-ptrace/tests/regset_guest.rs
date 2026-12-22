/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `Guest::get_regset`/`set_regset` at a real syscall stop, against the
//! register invariants the cached `regs`/`set_regs` path maintains:
//!
//! 1. `NT_X86_XSTATE` and `NT_PRFPREG` lengths read through `Guest`.
//! 2. `set_regs(A)` then `get_regset(NT_PRSTATUS)` returns A's image.
//! 3. `set_regset(NT_PRSTATUS, B)` then `regs() == B`, and the guest
//!    observes B's `rsi` after the syscall resumes.
//! 4. `EINVAL` passes through for a non-multiple length and an unknown
//!    type.
//! 5. One case through `into_guest()`: the forwarding wrapper must not
//!    answer `ENOSYS` over a backend that implements the call.
//!
//! Cases 1 and 4 are regression guards: they already pass on the head
//! that introduced the raw API. Cases 2, 3 and 5 fail there (stale or
//! lost cached writes, `ENOSYS` through the wrapper) and pass once the
//! raw path honours the register cache and the wrappers forward.
//!
//! The guest encodes its own observation in its exit status: 0 when
//! `rsi` holds the value case 3 wrote and the result is its pid, 42
//! when `rsi` is not that value, 43 when the result is not its pid.

#![cfg(target_arch = "x86_64")]

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use reverie::Error;
use reverie::ExitStatus;
use reverie::Guest;
use reverie::Subscription;
use reverie::Tool;
use reverie::syscalls::Syscall;
use reverie::syscalls::Sysno;
use serde::Deserialize;
use serde::Serialize;

/// Bitmask of cases that held in the callback (bits 1..=5).
static CASES: AtomicUsize = AtomicUsize::new(0);

fn mark(case: usize, held: bool) {
    if held {
        CASES.fetch_or(1 << case, Ordering::SeqCst);
    }
}

/// The byte image of a `user_regs_struct` as `NT_PRSTATUS` carries it.
fn prstatus_bytes(regs: &libc::user_regs_struct) -> [u8; 216] {
    let mut bytes = [0u8; 216];
    // SAFETY: `user_regs_struct` is a plain 216-byte register image on
    // x86_64; copying its bytes out is the regset wire form.
    unsafe {
        std::ptr::copy_nonoverlapping(
            regs as *const libc::user_regs_struct as *const u8,
            bytes.as_mut_ptr(),
            216,
        );
    }
    bytes
}

/// The register image a 216-byte `NT_PRSTATUS` reply carries.
fn prstatus_regs(bytes: &[u8]) -> libc::user_regs_struct {
    assert_eq!(bytes.len(), 216);
    // SAFETY: 216 bytes is exactly one x86_64 `user_regs_struct`.
    unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const libc::user_regs_struct) }
}

#[derive(Default, Serialize, Deserialize)]
struct ChildThread;

#[derive(Default, Serialize, Deserialize)]
struct WrapThread(ChildThread);

impl AsRef<ChildThread> for WrapThread {
    fn as_ref(&self) -> &ChildThread {
        &self.0
    }
}

impl AsMut<ChildThread> for WrapThread {
    fn as_mut(&mut self) -> &mut ChildThread {
        &mut self.0
    }
}

#[derive(Default)]
struct ChildTool;

#[reverie::tool]
impl Tool for ChildTool {
    type GlobalState = ();
    type ThreadState = ChildThread;
}

/// Case 5 through a child-tool view of the same guest.
async fn child_case<G: Guest<ChildTool>>(guest: &mut G) -> Result<usize, Error> {
    let mut buf = [0u8; 256];
    guest.get_regset(libc::NT_PRSTATUS as u32, &mut buf).await
}

#[derive(Default)]
struct RegsetTool(ChildTool);

impl AsMut<ChildTool> for RegsetTool {
    fn as_mut(&mut self) -> &mut ChildTool {
        &mut self.0
    }
}

#[reverie::tool]
impl Tool for RegsetTool {
    type GlobalState = ();
    type ThreadState = WrapThread;

    fn subscriptions(_config: &()) -> Subscription {
        [Sysno::getpid].into_iter().collect()
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        if CASES.load(Ordering::SeqCst) != 0 {
            return guest.inject(call).await.map_err(Error::Errno);
        }

        // Case 1 (regression guard): FP/XSTATE lengths.
        let mut xstate = vec![0u8; 16384];
        let xlen = guest.get_regset(0x202, &mut xstate).await;
        let mut fp = vec![0u8; 4096];
        let flen = guest.get_regset(libc::NT_PRFPREG as u32, &mut fp).await;
        mark(
            1,
            matches!(xlen, Ok(n) if n > 0 && n % 8 == 0) && matches!(flen, Ok(512)),
        );

        // Case 2: a cached set_regs write is what raw PRSTATUS reads.
        let mut a = guest.regs().await;
        a.rbx = 0xA5A5;
        guest.set_regs(a).await?;
        let mut img = [0u8; 216];
        let read = guest.get_regset(libc::NT_PRSTATUS as u32, &mut img).await;
        mark(
            2,
            matches!(read, Ok(216)) && prstatus_regs(&img).rbx == 0xA5A5,
        );

        // Case 3: a raw PRSTATUS write is what regs() and the guest see.
        let mut b = guest.regs().await;
        b.rbx = 0x5A5A;
        b.rsi = 0x2222;
        let image = prstatus_bytes(&b);
        let wrote = guest.set_regset(libc::NT_PRSTATUS as u32, &image).await;
        mark(
            3,
            matches!(wrote, Ok(216)) && guest.regs().await.rbx == 0x5A5A,
        );

        // Case 4 (regression guard): kernel EINVAL stands.
        let mut short = [0u8; 7];
        let bad_len = guest.get_regset(libc::NT_PRSTATUS as u32, &mut short).await;
        let bad_type = guest.set_regset(0x9999, &image).await;
        mark(
            4,
            matches!(bad_len, Err(Error::Errno(reverie::Errno::EINVAL)))
                && matches!(bad_type, Err(Error::Errno(reverie::Errno::EINVAL))),
        );

        // Case 5: through into_guest(), the wrapper forwards.
        mark(
            5,
            matches!(child_case(&mut guest.into_guest()).await, Ok(216)),
        );

        // A nonzero mask even when every case failed, so a second
        // getpid does not rerun the cases.
        CASES.fetch_or(1, Ordering::SeqCst);
        guest.inject(call).await.map_err(Error::Errno)
    }
}

#[test]
fn regset_guest_cases() {
    let (output, _) = reverie_ptrace::testing::test_fn::<RegsetTool, _>(|| {
        // SAFETY: a raw getpid with rsi preset; the syscall preserves
        // rsi, so the value read back is the one the register write
        // left there.
        let (result, rsi): (i64, u64) = unsafe {
            let result: i64;
            let rsi: u64;
            std::arch::asm!(
                "syscall",
                inlateout("rax") libc::SYS_getpid => result,
                inlateout("rsi") 0x1111_u64 => rsi,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
            (result, rsi)
        };
        if result != i64::from(std::process::id()) {
            std::process::exit(43);
        }
        if rsi != 0x2222 {
            std::process::exit(42);
        }
    })
    .unwrap();
    match output.status {
        ExitStatus::Exited(0) => {}
        other => panic!(
            "guest must observe case 3's rsi and its pid (42 = stale rsi, 43 = wrong result), got {other:?}"
        ),
    }
    assert_eq!(
        CASES.load(Ordering::SeqCst),
        0b111110 | 1,
        "cases 1-5 must all hold (bit n = case n)"
    );
}
