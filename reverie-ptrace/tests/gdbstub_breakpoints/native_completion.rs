/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Cancelling an issued injection during a real debugger step must not bypass
//! an operation's required completion by manufacturing the next debugger stop.

use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::Poll;

use reverie::GlobalTool;
use reverie::Pid;
use reverie::Subscription;
use reverie::native_syscall::*;
use tokio::sync::Notify;

use super::*;

#[derive(Debug, Default)]
struct Evidence {
    writer: Option<OwnedFd>,
    completion: Option<NativeOperationCompletion>,
    events: Vec<(NativeSyscallEvent, bool)>,
    callback_survived: bool,
}

static CURRENT: Mutex<Option<Arc<Mutex<Evidence>>>> = Mutex::new(None);
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn evidence() -> Arc<Mutex<Evidence>> {
    CURRENT.lock().unwrap().as_ref().unwrap().clone()
}

#[derive(Debug)]
struct Owner(Arc<Mutex<Evidence>>);

impl NativeOperationObserver for Owner {
    fn observe(
        &self,
        _: &dyn NativeSyscallFacts,
        call: &NativeSyscallCall,
    ) -> Result<Option<Arc<dyn NativeSyscallObserver>>, Error> {
        assert_eq!(call.number, Sysno::read as u64);
        assert_eq!(call.args[0], 0);
        assert_eq!(call.args[2], 1);
        assert!(call.operation_bound);
        Ok(Some(Arc::new(Self(self.0.clone()))))
    }
}

impl NativeSyscallObserver for Owner {
    fn observe(
        &self,
        _: &NativeSyscallCall,
        event: NativeSyscallEvent,
        _: Option<&dyn NativeSyscallFacts>,
    ) -> Result<(), Error> {
        let mut evidence = self.0.lock().unwrap();
        let complete = evidence.completion.as_ref().unwrap().effects_complete();
        evidence.events.push((event, complete));
        Ok(())
    }
}

#[derive(Default)]
struct Global;

#[reverie::global_tool]
impl GlobalTool for Global {
    type Config = ();
    type Request = ();
    type Response = ();
    async fn receive_rpc(&self, _: Pid, _: ()) {}
}

#[derive(Default)]
struct CancelInjection;

#[reverie::tool]
impl Tool for CancelInjection {
    type GlobalState = Global;
    type ThreadState = ();

    fn subscriptions(_: &()) -> Subscription {
        [Sysno::read].into_iter().collect()
    }

    async fn handle_syscall_event<G: TracedGuest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        if syscall.into_parts().1.arg0 != 0 {
            return Ok(guest.inject(syscall).await?);
        }
        let observed = evidence();
        assert!(observed.lock().unwrap().completion.is_none());
        let operation = NativeOperation::new_with_completion(
            Arc::new(Owner(observed.clone())),
            NativeCompletionRequirement::BeforeGuestResume,
        );
        observed.lock().unwrap().completion = Some(operation.completion());
        let tid = guest.tid();
        let mut pending = Box::pin(guest.inject_with_native_operation(syscall, operation.clone()));
        futures::future::poll_fn(|cx| {
            if let Poll::Ready(result) = pending.as_mut().poll(cx) {
                panic!("injection completed before cancellation: {result:?}");
            }
            if observed.lock().unwrap().events.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        // The read cannot finish while the controller owns the only writer
        // and the pipe is empty. Witness its actual blocked kernel state,
        // release one byte, then leave its result wait deliberately unpolled.
        loop {
            let status = std::fs::read_to_string(format!("/proc/{tid}/status")).unwrap();
            if status.lines().any(|line| line.starts_with("State:\tS")) {
                break;
            }
            tokio::task::yield_now().await;
        }
        let writer = observed
            .lock()
            .unwrap()
            .writer
            .as_ref()
            .unwrap()
            .as_raw_fd();
        assert_eq!(unsafe { libc::write(writer, b"x".as_ptr().cast(), 1) }, 1);
        loop {
            let status = std::fs::read_to_string(format!("/proc/{tid}/status")).unwrap();
            if status.lines().any(|line| line.starts_with("State:\tt")) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            observed.lock().unwrap().events,
            [(NativeSyscallEvent::ResumeIssued, false)]
        );
        drop(pending);
        operation.close();
        let mut observed = observed.lock().unwrap();
        assert!(!observed.completion.as_ref().unwrap().effects_complete());
        observed.callback_survived = true;
        Ok(1)
    }
}

#[tokio::test]
async fn a_cancelled_required_injection_refuses_the_debugger_step() {
    let _lock = TEST_LOCK.lock().await;
    let observed = Arc::new(Mutex::new(Evidence::default()));
    *CURRENT.lock().unwrap() = Some(observed.clone());
    let (path, addresses) = build_guest(
        "gdbstub_cancelled_read",
        &[],
        &["reverie_before_read", "reverie_read"],
    );
    let (before, syscall) = (addresses[0], addresses[1]);
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: pipe2 returned two independently owned descriptors.
    let (reader, writer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    observed.lock().unwrap().writer = Some(writer);
    let mut command = Command::new(path);
    command.stdin(reader);
    let socket = std::env::temp_dir().join(format!("nc-{}.s", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let done = Notify::new();
    let tracer = async {
        let result = TracerBuilder::<CancelInjection>::new(command)
            .gdbserver(socket.clone())
            .spawn()
            .await
            .expect("spawn the guest under the GDB server")
            .wait()
            .await;
        done.notify_one();
        result
    };
    let gdb = async {
        let mut remote = Remote::connect(&socket).await;
        remote.insert(before).await;
        let stop = remote.resume().await;
        assert!(stop.starts_with("T05swbreak:"), "{stop:?}");
        assert_eq!(stop_rip(&stop), before);
        remote.remove(before).await;
        assert_eq!(stop_rip(&remote.step().await), syscall);
        // This actual RSP step sets the debugger state used by the syscall
        // completion path. Keep the connection alive through any fatal refusal.
        let thread = remote.thread.clone();
        remote.send(&format!("vCont;s:{thread}")).await;
        tokio::select! {
            biased;
            () = done.notified() => {}
            stop = remote.recv_until_closed() => {
                if let Some(stop) = stop {
                    assert!(
                        stop.starts_with('W') || stop.starts_with('X'),
                        "unresolved required attempt produced a debugger stop: {stop:?}"
                    );
                }
                done.notified().await;
            }
        }
    };
    // CPU accounting and the tighter work budget belong to the test runner.
    let (result, ()) = tokio::time::timeout(Duration::from_secs(600), async {
        tokio::join!(tracer, gdb)
    })
    .await
    .expect("native completion debugger test wall backstop");
    let _ = std::fs::remove_file(&socket);
    let error = result
        .err()
        .expect("required completion refuses the debugger continuation");
    assert!(
        format!("{error:?}").contains("native-completion-required-before-continuation"),
        "{error:?}"
    );
    let observed = observed.lock().unwrap();
    assert!(observed.callback_survived);
    assert_eq!(
        observed.events,
        [
            (NativeSyscallEvent::ResumeIssued, false),
            (NativeSyscallEvent::ResultUnobserved, false),
            (NativeSyscallEvent::EffectsComplete, true),
        ]
    );
    assert!(observed.completion.as_ref().unwrap().effects_complete());
}
