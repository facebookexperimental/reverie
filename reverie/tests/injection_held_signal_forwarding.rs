/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `Guest::injection_held_signal` through both Guest wrappers reaches the
//! wrapped guest's own evidence, not the trait's `Unknown` default.

use reverie::Error;
use reverie::FactError;
use reverie::GlobalRPC;
use reverie::Guest;
use reverie::IntoGuest;
use reverie::NativeOperationGuest;
use reverie::Never;
use reverie::Pid;
use reverie::Stack;
use reverie::TimerSchedule;
use reverie::Tool;
use reverie::syscalls::Addr;
use reverie::syscalls::AddrMut;
use reverie::syscalls::Errno;
use reverie::syscalls::LocalMemory;
use reverie::syscalls::SyscallInfo;

#[derive(Default)]
struct TestStack;

#[derive(Default)]
struct TestStackGuard;

impl Drop for TestStackGuard {
    fn drop(&mut self) {}
}

impl Stack for TestStack {
    type StackGuard = TestStackGuard;

    fn size(&self) -> usize {
        0
    }

    fn capacity(&self) -> usize {
        0
    }

    fn push<'stack, T>(&mut self, _value: T) -> Addr<'stack, T> {
        panic!("test stack is never used")
    }

    fn reserve<'stack, T>(&mut self) -> AddrMut<'stack, T> {
        panic!("test stack is never used")
    }

    fn commit(self) -> Result<Self::StackGuard, Errno> {
        Ok(TestStackGuard)
    }
}

/// A thread state that is its own view (`AsRef` and `AsMut` of itself), as
/// `IntoGuest` asks of the state of the Tool it adapts.
type State = Vec<u8>;

/// A Tool that is its own view, as `IntoGuest` asks of the Tool it adapts.
#[derive(Default)]
struct OverlapTool;

impl AsMut<OverlapTool> for OverlapTool {
    fn as_mut(&mut self) -> &mut OverlapTool {
        self
    }
}

#[reverie::tool]
impl Tool for OverlapTool {
    type GlobalState = ();
    type ThreadState = State;
}

/// A guest that does not provide its list of mappings but answers whether
/// one overlaps a range: true for every range that is not empty.
#[derive(Default)]
struct AnsweringGuest {
    thread_state: State,
}

#[reverie::tool]
impl GlobalRPC<()> for AnsweringGuest {
    async fn send_rpc(&self, _message: ()) {}

    fn config(&self) -> &() {
        &()
    }
}

#[reverie::tool]
impl Guest<OverlapTool> for AnsweringGuest {
    type Memory = LocalMemory;
    type Stack = TestStack;

    fn tid(&self) -> Pid {
        Pid::from_raw(2)
    }

    fn pid(&self) -> Pid {
        Pid::from_raw(2)
    }

    fn ppid(&self) -> Option<Pid> {
        None
    }

    // A test fake with no backend runtime.
    fn is_backend_runtime_bootstrap(&self) -> bool {
        false
    }

    fn memory(&self) -> Self::Memory {
        LocalMemory::new()
    }

    fn thread_state_mut(&mut self) -> &mut State {
        &mut self.thread_state
    }

    fn thread_state(&self) -> &State {
        &self.thread_state
    }

    async fn regs(&mut self) -> libc::user_regs_struct {
        // SAFETY: all-zero general registers are sufficient for this
        // callback-only test.
        unsafe { std::mem::zeroed() }
    }

    async fn stack(&mut self) -> Self::Stack {
        TestStack
    }

    async fn daemonize(&mut self) {}

    async fn inject<S: SyscallInfo>(&mut self, _syscall: S) -> Result<i64, Errno> {
        Err(Errno::ENOSYS)
    }

    async fn tail_inject<S: SyscallInfo>(&mut self, _syscall: S) -> Never {
        panic!("test guest cannot tail-inject")
    }

    fn set_timer(&mut self, _sched: TimerSchedule) -> Result<(), Error> {
        Ok(())
    }

    fn set_timer_precise(&mut self, _sched: TimerSchedule) -> Result<(), Error> {
        Ok(())
    }

    fn read_clock(&mut self) -> Result<u64, Error> {
        Ok(0)
    }

    fn memory_map_overlaps(&self, _tid: Pid, start: u64, end: u64) -> Result<bool, FactError> {
        Ok(start < end)
    }
    fn injection_held_signal(&mut self) -> reverie::InjectionHeldSignal {
        reverie::HeldInjectionSignal::new(28, 7, Some([3; reverie::SIGNAL_INFO_SIZE]), true).map_or(
            reverie::InjectionHeldSignal::None,
            reverie::InjectionHeldSignal::Held,
        )
    }

    fn held_signal_reportable(&mut self, prospective_ret: Option<i64>) -> bool {
        prospective_ret == Some(4242)
    }
}

#[test]
fn both_wrappers_forward_the_held_signal() {
    let mut guest = AnsweringGuest::default();
    let want = guest.injection_held_signal();
    assert!(
        matches!(want, reverie::InjectionHeldSignal::Held(h) if h.number()==28 && h.generation()==7 && h.backend_own())
    );
    {
        let mut wrapper = IntoGuest::<AnsweringGuest, OverlapTool>::new(&mut guest);
        assert_eq!(<IntoGuest<'_, AnsweringGuest, OverlapTool> as Guest<OverlapTool>>::injection_held_signal(&mut wrapper), want);
        assert!(<IntoGuest<'_, AnsweringGuest, OverlapTool> as Guest<
            OverlapTool,
        >>::held_signal_reportable(&mut wrapper, Some(4242)));
        assert!(!<IntoGuest<'_, AnsweringGuest, OverlapTool> as Guest<
            OverlapTool,
        >>::held_signal_reportable(&mut wrapper, None));
    }
    let mut wrapper =
        NativeOperationGuest::<AnsweringGuest, OverlapTool>::optional(&mut guest, None)
            .unwrap_or_else(|_| panic!("no operation"));
    assert_eq!(<NativeOperationGuest<'_, AnsweringGuest, OverlapTool> as Guest<OverlapTool>>::injection_held_signal(&mut wrapper), want);
    assert!(<NativeOperationGuest<'_, AnsweringGuest, OverlapTool> as Guest<OverlapTool>>::held_signal_reportable(&mut wrapper, Some(4242)));
}
