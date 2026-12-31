/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! `Guest::exec_handoff_supported`, `Guest::set_exec_handoff` and
//! `Guest::set_exec_filter_install_answer`: their defaults (no route: `None`,
//! and `ENOSYS` with nothing kept), and the
//! Guest wrappers (`IntoGuest` and `NativeOperationGuest`) reaching the
//! wrapped guest's own answers. A wrapper that dropped either forward would
//! fall back to the defaults, which this test tells apart from the wrapped
//! guest's answers.

use reverie::DeclaredFilterInstallAnswer;
use reverie::Error;
use reverie::ExecHandoffSite;
use reverie::FilterInstallAnswer;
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
    kept_answer: Option<FilterInstallAnswer>,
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

    fn set_exec_filter_install_answer(&mut self, answer: FilterInstallAnswer) -> Result<(), Errno> {
        self.kept_answer = Some(answer);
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

/// A declared answer nothing defaults to, so the wrapper tests tell a forward
/// from a default in the answer as well as in the result.
fn declared() -> FilterInstallAnswer {
    FilterInstallAnswer::Declared(
        DeclaredFilterInstallAnswer::new(
            0b101,
            Errno::EINVAL,
            Errno::EFAULT,
            Errno::EPERM,
            Errno::EACCES,
        )
        .expect("every errno is one Linux returns"),
    )
}

/// The trait's default refuses a filter-install answer, as it refuses bytes.
#[test]
fn the_default_refuses_a_filter_install_answer() {
    let mut guest = DefaultGuest::default();
    assert_eq!(
        <DefaultGuest as Guest<HandoffTool>>::set_exec_filter_install_answer(
            &mut guest,
            declared()
        ),
        Err(Errno::ENOSYS)
    );
    assert_eq!(
        <DefaultGuest as Guest<HandoffTool>>::set_exec_filter_install_answer(
            &mut guest,
            FilterInstallAnswer::Undeclared
        ),
        Err(Errno::ENOSYS)
    );
}

/// The routed fake keeps the answer it was given, and a second call replaces it.
#[test]
fn the_routed_fake_keeps_a_filter_install_answer() {
    let mut guest = routed();
    assert_eq!(
        <HandoffGuest as Guest<HandoffTool>>::set_exec_filter_install_answer(
            &mut guest,
            declared()
        ),
        Ok(())
    );
    assert_eq!(guest.kept_answer, Some(declared()));
    assert_eq!(
        <HandoffGuest as Guest<HandoffTool>>::set_exec_filter_install_answer(
            &mut guest,
            FilterInstallAnswer::Undeclared
        ),
        Ok(())
    );
    assert_eq!(guest.kept_answer, Some(FilterInstallAnswer::Undeclared));
}

/// `IntoGuest` forwards the filter-install answer to the guest it adapts.
#[test]
fn into_guest_forwards_the_filter_install_answer() {
    let mut guest = routed();
    {
        let mut wrapper = IntoGuest::<HandoffGuest, HandoffTool>::new(&mut guest);
        assert_eq!(
            <IntoGuest<'_, HandoffGuest, HandoffTool> as Guest<HandoffTool>>::set_exec_filter_install_answer(
                &mut wrapper,
                declared()
            ),
            Ok(())
        );
    }
    assert_eq!(guest.kept_answer, Some(declared()));
}

/// `NativeOperationGuest`, with no operation bound, forwards it too.
#[test]
fn native_operation_guest_forwards_the_filter_install_answer() {
    let mut guest = routed();
    {
        let mut wrapper =
            NativeOperationGuest::<HandoffGuest, HandoffTool>::optional(&mut guest, None)
                .unwrap_or_else(|_| panic!("a wrapper with no operation needs no support"));
        assert_eq!(
            <NativeOperationGuest<'_, HandoffGuest, HandoffTool> as Guest<HandoffTool>>::set_exec_filter_install_answer(
                &mut wrapper,
                declared()
            ),
            Ok(())
        );
    }
    assert_eq!(guest.kept_answer, Some(declared()));
}

/// `DeclaredFilterInstallAnswer::new` accepts exactly Linux's errno range, in
/// every position: 1 and 4095 pass whole, while 0 or 4096 anywhere builds
/// nothing.
#[test]
fn a_declared_answer_holds_only_linux_errnos() {
    let low = DeclaredFilterInstallAnswer::new(
        u32::MAX,
        Errno::new(1),
        Errno::new(1),
        Errno::new(1),
        Errno::new(1),
    )
    .expect("1 is Linux's first errno");
    assert_eq!(low.flags_admitted(), u32::MAX);
    assert_eq!(low.flags_errno().into_raw(), 1);
    let high = DeclaredFilterInstallAnswer::new(
        0,
        Errno::new(4095),
        Errno::new(4095),
        Errno::new(4095),
        Errno::new(4095),
    )
    .expect("4095 is Linux's last errno");
    assert_eq!(high.null_errno().into_raw(), 4095);
    assert_eq!(high.seccomp_errno().into_raw(), 4095);
    assert_eq!(high.prctl_errno().into_raw(), 4095);

    for bad in [0, 4096] {
        for position in 0..4 {
            let mut errnos = [Errno::EPERM; 4];
            errnos[position] = Errno::new(bad);
            assert_eq!(
                DeclaredFilterInstallAnswer::new(0, errnos[0], errnos[1], errnos[2], errnos[3]),
                Err(Errno::EINVAL),
                "errno {bad} in position {position}"
            );
        }
    }
}
