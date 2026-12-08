/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A worker's Tool callback that is suspended when another thread's exec
//! cancels the group's workers ends then, as `HandlerOutcome::ThreadCancelled`
//! (`ExecCancellation`). Linux's `de_thread` SIGKILLs every other thread,
//! which ends whatever wait it is in, before the exec goes on; a callback
//! left suspended would keep the exec waiting for it forever. No KVM setup.

use std::sync::atomic::AtomicUsize;
use std::task::Context;

use super::*;
use crate::vm::GuestThreadGroup;

struct WakeCount(AtomicUsize);

impl futures::task::ArcWake for WakeCount {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        arc_self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Destroyed(Arc<AtomicBool>);

impl Drop for Destroyed {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A callback that never completes on its own, as one waiting for a turn
/// that only another thread's progress would bring; it counts its polls and
/// records its destruction.
fn suspended_callback(
    polls: Arc<AtomicUsize>,
    destroyed: Arc<AtomicBool>,
) -> impl Future<Output = ()> {
    let destroyed = Destroyed(destroyed);
    poll_fn(move |_| {
        let _owned = &destroyed;
        polls.fetch_add(1, Ordering::SeqCst);
        Poll::Pending
    })
}

struct Control {
    polls: Arc<AtomicUsize>,
    destroyed: Arc<AtomicBool>,
    wakes: Arc<WakeCount>,
}

impl Control {
    fn new() -> Self {
        Self {
            polls: Arc::new(AtomicUsize::new(0)),
            destroyed: Arc::new(AtomicBool::new(false)),
            wakes: Arc::new(WakeCount(AtomicUsize::new(0))),
        }
    }

    fn wakes(&self) -> usize {
        self.wakes.0.load(Ordering::SeqCst)
    }
}

fn driver<'a>(
    control: &Control,
    exec: Option<&'a ExecCancellation>,
) -> Pin<
    Box<dyn Future<Output = crate::failure::owned_future::CaughtFuture<HandlerOutcome<()>>> + 'a>,
> {
    Box::pin(drive_handler_completion_inner(
        suspended_callback(control.polls.clone(), control.destroyed.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Vec::new())),
        std::future::pending::<()>(),
        None,
        exec,
        HandlerFailureOrder::BeforeCallback,
    ))
}

#[test]
fn an_exec_cancels_a_suspended_worker_callback() {
    let group = Arc::new(GuestThreadGroup::default());
    let exec = ExecCancellation::of_group_for_test(group.clone());
    let control = Control::new();
    let mut driver = driver(&control, Some(&exec));
    let waker = futures::task::waker(control.wakes.clone());
    let mut cx = Context::from_waker(&waker);

    assert!(driver.as_mut().poll(&mut cx).is_pending());
    assert_eq!(control.polls.load(Ordering::SeqCst), 1);
    assert!(!control.destroyed.load(Ordering::SeqCst));

    group.cancel_workers_for_exec();
    assert!(
        control.wakes() > 0,
        "the exec did not wake the suspended callback's driver"
    );
    let Poll::Ready(completion) = driver.as_mut().poll(&mut cx) else {
        panic!("the exec left the worker's callback suspended");
    };
    assert!(
        matches!(completion.output, Some(HandlerOutcome::ThreadCancelled)),
        "the exec did not cancel the worker's callback"
    );
    assert!(completion.panics.is_empty());
    assert!(
        control.destroyed.load(Ordering::SeqCst),
        "the cancelled callback was not destroyed"
    );
    assert_eq!(
        control.polls.load(Ordering::SeqCst),
        1,
        "a callback the exec cancelled was polled again"
    );
}

/// A failure's or a teardown's cancellation wakes the driver but is not an
/// exec's: the callback stays suspended (those have their own paths), and
/// the driver, having replaced its fired wake, still hears a later exec.
#[test]
fn only_an_exec_cancellation_ends_a_suspended_worker_callback() {
    let group = Arc::new(GuestThreadGroup::default());
    let exec = ExecCancellation::of_group_for_test(group.clone());
    let control = Control::new();
    let mut driver = driver(&control, Some(&exec));
    let waker = futures::task::waker(control.wakes.clone());
    let mut cx = Context::from_waker(&waker);

    assert!(driver.as_mut().poll(&mut cx).is_pending());
    group.cancel_workers_for_test();
    let woken = control.wakes();
    assert!(woken > 0, "the cancellation did not wake the driver");
    assert!(driver.as_mut().poll(&mut cx).is_pending());
    assert!(!control.destroyed.load(Ordering::SeqCst));

    group.cancel_workers_for_exec();
    assert!(
        control.wakes() > woken,
        "the driver did not renew its wake after an unrelated cancellation"
    );
    let Poll::Ready(completion) = driver.as_mut().poll(&mut cx) else {
        panic!("the exec left the worker's callback suspended");
    };
    assert!(matches!(
        completion.output,
        Some(HandlerOutcome::ThreadCancelled)
    ));
    assert!(control.destroyed.load(Ordering::SeqCst));
}

/// The thread that execs is its process's own, which watches no exec
/// cancellation: the exec never cancels its own callback.
#[test]
fn an_exec_leaves_a_callback_without_exec_cancellation_alone() {
    let group = Arc::new(GuestThreadGroup::default());
    let control = Control::new();
    let mut driver = driver(&control, None);
    let waker = futures::task::waker(control.wakes.clone());
    let mut cx = Context::from_waker(&waker);

    assert!(driver.as_mut().poll(&mut cx).is_pending());
    group.cancel_workers_for_exec();
    assert!(driver.as_mut().poll(&mut cx).is_pending());
    assert!(!control.destroyed.load(Ordering::SeqCst));
}

/// A callback that begins after the exec cancelled the workers is never
/// polled: the thread died before it.
#[test]
fn a_callback_after_the_exec_is_never_polled() {
    let group = Arc::new(GuestThreadGroup::default());
    let exec = ExecCancellation::of_group_for_test(group.clone());
    group.cancel_workers_for_exec();
    let control = Control::new();
    let mut driver = driver(&control, Some(&exec));
    let waker = futures::task::waker(control.wakes.clone());
    let mut cx = Context::from_waker(&waker);

    let Poll::Ready(completion) = driver.as_mut().poll(&mut cx) else {
        panic!("a callback after the exec ran");
    };
    assert!(matches!(
        completion.output,
        Some(HandlerOutcome::ThreadCancelled)
    ));
    assert_eq!(control.polls.load(Ordering::SeqCst), 0);
    assert!(control.destroyed.load(Ordering::SeqCst));
}

/// A worker's consuming signal cleanup (a Tool's acknowledgment of a signal
/// its thread took off a pending queue, driven with
/// `HandlerFailureOrder::AfterReadyCleanup`) that is suspended when another
/// thread's exec cancels the workers ends then too, rather than keeping the
/// exec waiting; its owner refuses that ending by name
/// (`finish_signal_cleanup`).
#[test]
fn an_exec_ends_a_suspended_consuming_signal_cleanup() {
    let group = Arc::new(GuestThreadGroup::default());
    let exec = ExecCancellation::of_group_for_test(group.clone());
    let control = Control::new();
    let mut driver = Box::pin(drive_signal_cleanup(
        suspended_callback(control.polls.clone(), control.destroyed.clone()),
        Arc::new(Mutex::new(None)),
        Arc::new(Mutex::new(Vec::new())),
        std::future::pending::<()>(),
        Some(&exec),
    ));
    let waker = futures::task::waker(control.wakes.clone());
    let mut cx = Context::from_waker(&waker);

    assert!(driver.as_mut().poll(&mut cx).is_pending());
    assert_eq!(control.polls.load(Ordering::SeqCst), 1);

    group.cancel_workers_for_exec();
    assert!(
        control.wakes() > 0,
        "the exec did not wake the suspended cleanup's driver"
    );
    let Poll::Ready(completion) = driver.as_mut().poll(&mut cx) else {
        panic!("the exec left the worker parked in its signal cleanup");
    };
    assert!(
        matches!(completion.output, Some(HandlerOutcome::ThreadCancelled)),
        "the exec did not end the worker's signal cleanup"
    );
    assert!(completion.panics.is_empty());
    assert!(control.destroyed.load(Ordering::SeqCst));
}

/// A consuming cleanup is polled even after the exec, as after a failure:
/// one that completes on that poll keeps its result, since its Tool has then
/// recorded every removal and the thread dies with nothing unacknowledged.
#[test]
fn a_ready_consuming_signal_cleanup_keeps_its_result_after_an_exec() {
    let group = Arc::new(GuestThreadGroup::default());
    let exec = ExecCancellation::of_group_for_test(group.clone());
    group.cancel_workers_for_exec();
    for result in [Ok(()), Err(Error::Reverie(Errno::EFAULT.into()))] {
        let was_error = result.is_err();
        let completion = futures::executor::block_on(drive_signal_cleanup(
            std::future::ready(result),
            Arc::new(Mutex::new(None)),
            Arc::new(Mutex::new(Vec::new())),
            std::future::pending::<()>(),
            Some(&exec),
        ));
        assert!(completion.panics.is_empty());
        match completion.output {
            Some(HandlerOutcome::Returned(result)) => assert_eq!(result.is_err(), was_error),
            _ => panic!("the exec discarded a ready signal cleanup's result"),
        }
    }
}
