/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Required native attempts complete at authenticated cross-thread lifecycle
//! boundaries. Neither a cancelled callback nor a changed numeric TID proves
//! completion. These routes report EffectsComplete without recovering a result.

#![cfg(target_arch = "x86_64")]

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::Mutex;

use reverie::Errno;
use reverie::Error;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::Tid;
use reverie::Tool;
use reverie::native_syscall::NativeCompletionRequirement;
use reverie::native_syscall::NativeOperation;
use reverie::native_syscall::NativeOperationCompletion;
use reverie::native_syscall::NativeOperationObserver;
use reverie::native_syscall::NativeSyscallCall;
use reverie::native_syscall::NativeSyscallEvent;
use reverie::native_syscall::NativeSyscallFacts;
use reverie::native_syscall::NativeSyscallObserver;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use serde::Deserialize;
use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
enum Case {
    #[default]
    Exec,
    Exit,
}
#[derive(Default)]
struct State {
    target: Option<Pid>,
    group: Option<Pid>,
    completion: Option<NativeOperationCompletion>,
    events: Vec<NativeSyscallEvent>,
    call_ids: Vec<reverie::native_syscall::NativeSyscallId>,
    complete_at_event: Vec<bool>,
    post_exec: bool,
    blocked_read_seen: bool,
    sibling_exit_issued: bool,
    target_exit_complete: bool,
}
thread_local! {
    static STATE: RefCell<Arc<Mutex<State>>> = RefCell::new(Arc::default());
}
fn state() -> Arc<Mutex<State>> {
    STATE.with(|state| state.borrow().clone())
}
#[derive(Default)]
struct Global;
#[reverie::global_tool]
impl GlobalTool for Global {
    type Config = Case;
    type Request = ();
    type Response = ();
    async fn receive_rpc(&self, _: Pid, _: ()) {}
}
#[derive(Default)]
struct ProbeTool {
    case: Case,
}
struct Owner {
    state: Arc<Mutex<State>>,
    syscall: Sysno,
}
impl std::fmt::Debug for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Owner")
    }
}
impl NativeOperationObserver for Owner {
    fn observe(
        &self,
        _: &dyn NativeSyscallFacts,
        call: &NativeSyscallCall,
    ) -> Result<Option<Arc<dyn NativeSyscallObserver>>, Error> {
        assert!(call.operation_bound);
        assert_eq!(call.number, self.syscall as u64);
        Ok(Some(Arc::new(Owner {
            state: self.state.clone(),
            syscall: self.syscall,
        })))
    }
}
impl NativeSyscallObserver for Owner {
    fn observe(
        &self,
        call: &NativeSyscallCall,
        event: NativeSyscallEvent,
        _: Option<&dyn NativeSyscallFacts>,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap();
        let complete = state.completion.as_ref().unwrap().effects_complete();
        state.events.push(event);
        state.call_ids.push(call.id);
        state.complete_at_event.push(complete);
        Ok(())
    }
}
struct Close(NativeOperation);
impl Drop for Close {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[reverie::tool]
impl Tool for ProbeTool {
    type GlobalState = Global;
    type ThreadState = ();
    fn new(_: Pid, case: &Case) -> Self {
        Self { case: *case }
    }
    fn subscriptions(_: &Case) -> Subscription {
        [
            Sysno::execve,
            Sysno::read,
            Sysno::exit_group,
            Sysno::getppid,
            Sysno::getuid,
        ]
        .into_iter()
        .collect()
    }
    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        let nr = call.into_parts().0;
        if nr == Sysno::getppid {
            assert_ne!(guest.tid(), guest.pid(), "target must be a real nonleader");
            let s = state();
            let mut s = s.lock().unwrap();
            assert!(s.target.is_none());
            s.target = Some(guest.tid());
            s.group = Some(guest.pid());
            return Ok(123);
        }
        if self.case == Case::Exit && nr == Sysno::getuid {
            loop {
                let candidate = {
                    let s = state();
                    let s = s.lock().unwrap();
                    if s.events == [NativeSyscallEvent::ResumeIssued] {
                        s.target
                    } else {
                        None
                    }
                };
                if let Some(tid) = candidate {
                    let proc = std::fs::read_to_string(format!("/proc/{tid}/status"))?;
                    if proc.lines().any(|line| line.starts_with("State:\tS")) {
                        let s = state();
                        let mut s = s.lock().unwrap();
                        assert!(!s.completion.as_ref().unwrap().effects_complete());
                        s.blocked_read_seen = true;
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
            return Ok(456);
        }
        if self.case == Case::Exit && nr == Sysno::exit_group {
            let s = state();
            let mut s = s.lock().unwrap();
            assert!(s.blocked_read_seen);
            assert_eq!(Some(guest.pid()), s.group);
            assert_eq!(
                guest.tid(),
                guest.pid(),
                "the leader exits the target group"
            );
            assert_ne!(Some(guest.tid()), s.target);
            assert!(!s.sibling_exit_issued);
            assert!(!s.completion.as_ref().unwrap().effects_complete());
            s.sibling_exit_issued = true;
        }
        let target = state().lock().unwrap().target;
        if target == Some(guest.tid())
            && ((self.case == Case::Exec && nr == Sysno::execve)
                || (self.case == Case::Exit && nr == Sysno::read))
        {
            let s = state();
            let operation = NativeOperation::new_with_completion(
                Arc::new(Owner {
                    state: s.clone(),
                    syscall: nr,
                }),
                NativeCompletionRequirement::BeforeGuestResume,
            );
            assert!(
                s.lock()
                    .unwrap()
                    .completion
                    .replace(operation.completion())
                    .is_none()
            );
            let _close = Close(operation.clone());
            guest
                .tail_inject_with_native_operation(call, operation)
                .await
        } else {
            Ok(guest.inject(call).await?)
        }
    }
    async fn handle_post_exec<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Errno> {
        let s = state();
        let mut s = s.lock().unwrap();
        if let Some(completion) = &s.completion {
            assert_eq!(self.case, Case::Exec);
            assert!(
                !s.post_exec,
                "replacement-image callback occurs exactly once"
            );
            assert!(
                completion.effects_complete(),
                "old nonleader native owner completed before new image callback"
            );
            assert_eq!(Some(guest.tid()), s.group);
            assert_eq!(guest.tid(), guest.pid());
            assert_ne!(Some(guest.tid()), s.target);
            assert_eq!(
                s.events,
                [
                    NativeSyscallEvent::ResumeIssued,
                    NativeSyscallEvent::ResultUnobserved,
                    NativeSyscallEvent::EffectsComplete
                ],
                "the complete exact event sequence precedes replacement-image callbacks"
            );
            assert_eq!(s.complete_at_event, [false, false, true]);
            assert!(s.call_ids.iter().all(|id| *id == s.call_ids[0]));
            s.post_exec = true;
        }
        Ok(())
    }
    async fn on_exit_thread<G: GlobalRPC<Global>>(
        &self,
        tid: Tid,
        _: &G,
        _: (),
        _: ExitStatus,
    ) -> Result<(), Error> {
        let s = state();
        let mut s = s.lock().unwrap();
        if self.case == Case::Exit && Some(tid) == s.target {
            assert!(
                !s.target_exit_complete,
                "target exit callback occurs exactly once"
            );
            assert!(
                s.completion.as_ref().unwrap().effects_complete(),
                "required sibling tail is complete before its exit callback"
            );
            assert_eq!(
                s.events,
                [
                    NativeSyscallEvent::ResumeIssued,
                    NativeSyscallEvent::ResultUnobserved,
                    NativeSyscallEvent::EffectsComplete
                ]
            );
            assert_eq!(s.complete_at_event, [false, false, true]);
            assert!(s.call_ids.iter().all(|id| *id == s.call_ids[0]));
            s.target_exit_complete = true;
        }
        Ok(())
    }
}
fn run_case(case: Case) {
    STATE.with(|state| *state.borrow_mut() = Arc::default());
    let (output, _) = reverie_ptrace::testing::test_fn_with_config::<ProbeTool, _>(
        move || {
            match case {
                Case::Exec => {
                    let thread = std::thread::spawn(|| unsafe {
                        libc::syscall(libc::SYS_getppid);
                        let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
                        libc::execv(argv[0], argv.as_ptr());
                        libc::_exit(91);
                    });
                    thread.join().unwrap();
                    unsafe { libc::_exit(93) };
                }
                Case::Exit => unsafe {
                    let mut fds = [-1; 2];
                    assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
                    let _thread = std::thread::spawn(move || {
                        libc::syscall(libc::SYS_getppid);
                        let mut byte = 0u8;
                        libc::syscall(libc::SYS_read, fds[0], &mut byte, 1);
                        libc::_exit(92);
                    });
                    // The Tool holds this marker until the exact required read is
                    // issued and sleeping in the kernel. No writer supplies data.
                    libc::syscall(libc::SYS_getuid);
                    libc::syscall(libc::SYS_exit_group, 0);
                    libc::_exit(94);
                },
            }
        },
        case,
        true,
    )
    .expect("real traced lifecycle completes");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let state = state();
    let state = state.lock().unwrap();
    assert!(state.target.is_some());
    assert!(state.completion.as_ref().unwrap().effects_complete());
    assert_eq!(
        state.events,
        [
            NativeSyscallEvent::ResumeIssued,
            NativeSyscallEvent::ResultUnobserved,
            NativeSyscallEvent::EffectsComplete
        ]
    );
    assert_eq!(state.complete_at_event, [false, false, true]);
    assert!(state.call_ids.iter().all(|id| *id == state.call_ids[0]));
    match case {
        Case::Exec => assert!(state.post_exec),
        Case::Exit => assert!(
            state.blocked_read_seen && state.sibling_exit_issued && state.target_exit_complete
        ),
    }
}

#[test]
fn required_nonleader_exec_completes_before_replacement_image_callbacks() {
    run_case(Case::Exec);
}

#[test]
fn sibling_group_exit_completes_the_exact_required_tail_before_exit_callback() {
    run_case(Case::Exit);
}
