/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `Guest::exec_handoff_supported` and `Guest::set_exec_handoff`: their
//! defaults (no route: `None`, and `ENOSYS` with nothing kept), and the
//! Guest wrappers (`IntoGuest` and `NativeOperationGuest`) reaching the
//! wrapped guest's own answers. A wrapper that dropped either forward would
//! fall back to the defaults, which this test tells apart from the wrapped
//! guest's answers.

use reverie::Error;
use reverie::ExecHandoffSite;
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
struct HandoffTool;

impl AsMut<HandoffTool> for HandoffTool {
    fn as_mut(&mut self) -> &mut HandoffTool {
        self
    }
}

#[reverie::tool]
impl Tool for HandoffTool {
    type GlobalState = ();
    type ThreadState = State;
}

/// The thread ID the routed guest reports as read from its live task.
const LIVE_TID: i32 = 4242;

/// A guest with an armed exec route: it reports `LIVE_TID` and keeps the
/// last bytes it was given.
#[derive(Default)]
struct HandoffGuest {
    thread_state: State,
    kept: Option<Vec<u8>>,
}

#[reverie::tool]
impl GlobalRPC<()> for HandoffGuest {
    async fn send_rpc(&self, _message: ()) {}

    fn config(&self) -> &() {
        &()
    }
}

#[reverie::tool]
impl Guest<HandoffTool> for HandoffGuest {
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

    fn exec_handoff_supported(&self) -> Option<ExecHandoffSite> {
        Some(ExecHandoffSite::new(Pid::from_raw(LIVE_TID)))
    }

    fn set_exec_handoff(&mut self, bytes: Vec<u8>) -> Result<(), Errno> {
        self.kept = Some(bytes);
        Ok(())
    }
}

/// A guest that overrides neither method: the trait's own defaults.
#[derive(Default)]
struct DefaultGuest {
    thread_state: State,
}

#[reverie::tool]
impl GlobalRPC<()> for DefaultGuest {
    async fn send_rpc(&self, _message: ()) {}

    fn config(&self) -> &() {
        &()
    }
}

#[reverie::tool]
impl Guest<HandoffTool> for DefaultGuest {
    type Memory = LocalMemory;
    type Stack = TestStack;

    fn tid(&self) -> Pid {
        Pid::from_raw(3)
    }

    fn pid(&self) -> Pid {
        Pid::from_raw(3)
    }

    fn ppid(&self) -> Option<Pid> {
        None
    }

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
        // SAFETY: as above.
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
}

fn routed() -> HandoffGuest {
    HandoffGuest::default()
}

/// The trait's defaults: no route, and a refused handoff keeps nothing.
#[test]
fn the_defaults_offer_no_route_and_refuse_a_handoff() {
    let mut guest = DefaultGuest::default();
    assert_eq!(
        <DefaultGuest as Guest<HandoffTool>>::exec_handoff_supported(&guest),
        None
    );
    assert_eq!(
        <DefaultGuest as Guest<HandoffTool>>::set_exec_handoff(&mut guest, vec![1, 2, 3]),
        Err(Errno::ENOSYS)
    );
}

/// The routed fake differs from the defaults in both answers, so the wrapper
/// tests below can tell a forward from a default.
#[test]
fn the_routed_fake_differs_from_the_defaults() {
    let mut guest = routed();
    assert_eq!(
        <HandoffGuest as Guest<HandoffTool>>::exec_handoff_supported(&guest),
        Some(ExecHandoffSite::new(Pid::from_raw(LIVE_TID)))
    );
    assert_eq!(
        <HandoffGuest as Guest<HandoffTool>>::set_exec_handoff(&mut guest, vec![7; 4]),
        Ok(())
    );
    assert_eq!(guest.kept, Some(vec![7; 4]));
}

/// `IntoGuest` forwards both methods to the guest it adapts.
#[test]
fn into_guest_forwards_the_exec_handoff() {
    let mut guest = routed();
    {
        let mut wrapper = IntoGuest::<HandoffGuest, HandoffTool>::new(&mut guest);
        assert_eq!(
            <IntoGuest<'_, HandoffGuest, HandoffTool> as Guest<HandoffTool>>::exec_handoff_supported(
                &wrapper
            ),
            Some(ExecHandoffSite::new(Pid::from_raw(LIVE_TID)))
        );
        assert_eq!(
            <IntoGuest<'_, HandoffGuest, HandoffTool> as Guest<HandoffTool>>::set_exec_handoff(
                &mut wrapper,
                b"carried".to_vec()
            ),
            Ok(())
        );
    }
    assert_eq!(guest.kept, Some(b"carried".to_vec()));
}

/// `NativeOperationGuest`, with no operation bound, forwards both methods to
/// the guest it wraps.
#[test]
fn native_operation_guest_forwards_the_exec_handoff() {
    let mut guest = routed();
    {
        let mut wrapper =
            NativeOperationGuest::<HandoffGuest, HandoffTool>::optional(&mut guest, None)
                .unwrap_or_else(|_| panic!("a wrapper with no operation needs no support"));
        assert_eq!(
            <NativeOperationGuest<'_, HandoffGuest, HandoffTool> as Guest<HandoffTool>>::exec_handoff_supported(
                &wrapper
            ),
            Some(ExecHandoffSite::new(Pid::from_raw(LIVE_TID)))
        );
        assert_eq!(
            <NativeOperationGuest<'_, HandoffGuest, HandoffTool> as Guest<HandoffTool>>::set_exec_handoff(
                &mut wrapper,
                b"carried".to_vec()
            ),
            Ok(())
        );
    }
    assert_eq!(guest.kept, Some(b"carried".to_vec()));
}
