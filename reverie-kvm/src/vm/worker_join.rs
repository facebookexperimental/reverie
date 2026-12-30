/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! One group-owned physical joiner for interruptible Exec callbacks. A returned
//! main closure is eligible for a job, but neither it nor this helper may be
//! physically joined by the callback: both can still run TLS destructors.

use std::collections::BTreeMap;
use std::sync::Condvar;
use std::sync::MutexGuard;
use std::thread::ThreadId;

use super::*;
use crate::error::ErrorExt;

type JoinedWorker = std::thread::Result<GuestWorkerResult>;

pub(super) struct WorkerFlight {
    target: ThreadId,
    joiner: ThreadId,
}

enum HelperJob {
    Queued(GuestWorkerHandle),
    Joining,
    Ready(i32, JoinedWorker),
    Collecting,
}

#[derive(Default)]
pub(super) struct JoinLedger {
    pub(super) active: BTreeMap<i32, WorkerFlight>,
    job: Option<HelperJob>,
    handle: Option<std::thread::JoinHandle<()>>,
    launching: bool,
    ready: bool,
    exited: bool,
    stopping: bool,
    reaping: bool,
    draining: Option<ThreadId>,
    #[cfg(test)]
    forbid_wait: bool,
    // One entry per outstanding JoinOwner. Several operations may be
    // launched by the same thread and can finish in either order.
    in_flight: Vec<ThreadId>,
    abandoned: Vec<ChildThread>,
    failure: Option<Arc<Error>>,
    errors: Vec<Arc<Error>>,
    // These payloads are never dropped on the callback, helper, or join stack.
    // Final group destruction retains its existing payload-destructor limits.
    payloads: Vec<crate::failure::owned_future::PanicPayload>,
}

#[derive(Default)]
pub(super) struct WorkerJoins {
    state: Mutex<JoinLedger>,
    changed: Condvar,
    wake: Mutex<CancellationWake>,
}

// The owning leader backend must call join_workers on terminal teardown. Its
// Drop implementation does so even when an Exec future is dropped. An idle
// helper retains this ledger; Arc ownership alone is not a shutdown protocol.

impl WorkerJoins {
    pub(super) fn lock(&self) -> MutexGuard<'_, JoinLedger> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn subscribe(&self) -> GuestCancellationSubscription {
        self.wake
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .receiver
            .clone()
    }

    pub(super) fn notify(&self) {
        self.changed.notify_all();
        let previous =
            { std::mem::take(&mut *self.wake.lock().unwrap_or_else(|error| error.into_inner())) };
        let _ = previous.sender.send(());
    }

    pub(super) fn errors(&self) -> Vec<Arc<Error>> {
        self.lock().errors.clone()
    }

    /// Keep the first helper-control failure as the terminal ledger cause.
    /// Later control failures do not replace or append to it: spawn refusal,
    /// bootstrap destruction and launch rollback can describe one failure.
    /// Guest worker errors and opaque panic payloads are retained separately;
    /// this first-cause policy applies only to this helper-control ledger.
    /// A recursive drain also keeps the earlier cause: its inner call must
    /// return to avoid waiting on itself, while the same thread's outer drain
    /// still owns physical collection. The original failure remains terminal;
    /// this ledger does not promise a record of every later protocol violation.
    fn fail(state: &mut JoinLedger, error: Error) -> Arc<Error> {
        if let Some(error) = &state.failure {
            return error.clone();
        }
        let error = Arc::new(error);
        state.errors.push(error.clone());
        state.failure = Some(error.clone());
        error
    }

    fn wait<'a>(&self, state: MutexGuard<'a, JoinLedger>) -> MutexGuard<'a, JoinLedger> {
        #[cfg(test)]
        assert!(
            !state.forbid_wait,
            "unexpected wait for the originating thread"
        );
        self.changed
            .wait(state)
            .unwrap_or_else(|error| error.into_inner())
    }
}

/// Constructed before spawn, so dropping an uncalled closure after an inherited
/// child spawn-hook panic still reports that the body never became ready.
struct Bootstrap {
    joins: Arc<WorkerJoins>,
    entered: bool,
}

impl Drop for Bootstrap {
    fn drop(&mut self) {
        {
            let mut state = self.joins.lock();
            state.ready = false;
            state.exited = true;
            if !state.stopping {
                let phase = if self.entered {
                    "worker join helper"
                } else {
                    "worker join helper startup"
                };
                WorkerJoins::fail(&mut state, Error::GuestWorkerPanic.cleanup(phase));
            }
        }
        self.joins.notify();
    }
}

/// Parent-side spawn hooks can unwind before returning any handle. Originals
/// have not moved, and this transaction cannot leave a permanent Launching bit.
struct Launch<'a> {
    joins: &'a WorkerJoins,
    committed: bool,
}

impl Drop for Launch<'_> {
    fn drop(&mut self) {
        if !self.committed {
            {
                let mut state = self.joins.lock();
                state.launching = false;
                WorkerJoins::fail(
                    &mut state,
                    Error::GuestWorkerPanic.cleanup("worker join helper launch"),
                );
            }
            self.joins.notify();
        }
    }
}

fn run_helper(mut bootstrap: Bootstrap, before_ready: impl FnOnce()) {
    // Empty in production; the startup control uses this marker to prove a
    // child spawn-hook panic prevented the body from being entered.
    before_ready();
    bootstrap.entered = true;
    let joins = bootstrap.joins.clone();
    {
        let mut state = joins.lock();
        state.ready = true;
    }
    joins.notify();
    loop {
        let worker = {
            let mut state = joins.lock();
            loop {
                if matches!(state.job, Some(HelperJob::Queued(_))) {
                    let Some(HelperJob::Queued(worker)) = state.job.replace(HelperJob::Joining)
                    else {
                        unreachable!();
                    };
                    break worker;
                }
                if state.stopping {
                    return;
                }
                state = joins.wait(state);
            }
        };
        let tid = worker.tid;
        // No registry lock is held here. The group owns our exact handle and
        // the active entry throughout the worker's real pthread termination.
        let result = worker.handle.join();
        {
            let mut state = joins.lock();
            debug_assert!(matches!(state.job, Some(HelperJob::Joining)));
            state.job = Some(HelperJob::Ready(tid, result));
        }
        joins.notify();
    }
}

struct Drain<'a>(&'a WorkerJoins);

impl Drop for Drain<'_> {
    fn drop(&mut self) {
        self.0.lock().draining = None;
        self.0.notify();
    }
}

// A physical join may depend on progress made by the executor polling the
// owner's future. The job owns the joinable pthread throughout a suspension.
// Before launch it reserves space in the ledger for an infallible handoff
// on unwind or cancellation. Only the independent reaper joins that list.
struct JoinOwner<'a> {
    ledger: &'a WorkerJoins,
    caller: ThreadId,
    thread: Option<ChildThread>,
}

impl<'a> JoinOwner<'a> {
    fn reserve(ledger: &'a WorkerJoins) -> Self {
        let mut state = ledger.lock();
        let needed = state.in_flight.len() + 1;
        state.abandoned.reserve(needed);
        Self::register(ledger, &mut state)
    }

    fn register(ledger: &'a WorkerJoins, state: &mut JoinLedger) -> Self {
        let caller = std::thread::current().id();
        state.in_flight.push(caller);
        Self {
            ledger,
            caller,
            thread: None,
        }
    }
}

impl Drop for JoinOwner<'_> {
    fn drop(&mut self) {
        let mut state = self.ledger.lock();
        let index = state
            .in_flight
            .iter()
            .position(|&id| id == self.caller)
            .expect("join owner registered until drop");
        state.in_flight.swap_remove(index);
        if let Some(thread) = self.thread.take() {
            state.abandoned.push(thread);
        }
        self.ledger.changed.notify_all();
    }
}

impl GuestThreadGroup {
    // AUTONOMOUS-BOT-IMPLEMENTED
    // Never queue a cancelled child behind a job joining its own creator.
    // Both forms use the same publication and abandonment protocol.
    async fn run_join(
        self: &Arc<Self>,
        terminal: bool,
        work: impl FnOnce(&Self, ThreadId) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let mut owner = JoinOwner::reserve(&self.worker_joins);
        // The reaper is never itself a guest worker. Self-dependency
        // checks must follow the caller that launched the operation,
        // even if a later poll or drop runs on a different thread.
        let caller = owner.caller;
        let (start, ready) = std::sync::mpsc::channel();
        let builder = crate::supervisor_thread::builder().name("reverie-kvm-reap".into());
        #[cfg(test)]
        let builder = terminal_tests::builder(builder);
        let spawned = ChildThread::spawn_owned(builder, self.clone(), move |group| {
            // No handle or worker is claimed until the owner is installed.
            if ready.recv().is_err() {
                return Err(Error::RunAborted);
            }
            work(&group, caller)
        });
        match spawned {
            Ok(thread) => owner.thread = Some(thread),
            Err((error, _)) => {
                // Only a terminal drain may cancel the group here. An exact
                // discard exists because siblings are still live, so a
                // refused reaper returns its named error and leaves them
                // running; the cancelled child stays registered for the
                // later drain.
                if terminal {
                    self.cancel_workers();
                }
                return Err(Error::from(error).cleanup("worker reaper spawn"));
            }
        }
        #[cfg(test)]
        terminal_tests::after_install();
        let _ = start.send(());
        let thread = owner.thread.as_mut().expect("join owner installed");
        let result = std::future::poll_fn(|cx| thread.poll_reap(cx)).await;
        owner.thread.take();
        match result {
            Ok(result) => result,
            Err(payload) => {
                self.worker_joins.lock().payloads.push(payload);
                Err(Error::GuestWorkerPanic.cleanup("worker reaper"))
            }
        }
    }

    pub(super) async fn discard_unstarted_worker_suspending(
        self: &Arc<Self>,
        tid: i32,
        registered: bool,
    ) -> Result<()> {
        self.run_join(false, move |group, caller| {
            if group.discard_unstarted_worker_from(tid, caller)? || registered {
                Ok(())
            } else {
                Err(Error::UnexpectedVcpuExit(format!(
                    "unstarted KVM guest thread {tid} was not registered"
                )))
            }
        })
        .await
    }

    pub(super) async fn drain_suspending(self: &Arc<Self>) -> Result<()> {
        if !self.has_unjoined_workers() {
            return Ok(());
        }
        self.run_join(true, |group, caller| {
            group.drain_workers(caller);
            Ok(())
        })
        .await
    }

    fn reap_abandoned_joins(&self) {
        loop {
            let mut state = self.worker_joins.lock();
            if state.abandoned.is_empty() {
                if state.in_flight.is_empty() {
                    return;
                }
                drop(self.worker_joins.wait(state));
                continue;
            }
            // Popping the handle frees its slot for a handoff on unwind.
            let mut owner = JoinOwner::register(&self.worker_joins, &mut state);
            owner.thread = state.abandoned.pop();
            drop(state);
            let joined = owner.thread.as_mut().unwrap().join_blocking();
            owner.thread.take();
            let mut state = self.worker_joins.lock();
            match joined {
                Ok(Ok(())) => (),
                Ok(Err(error)) => state.errors.push(Arc::new(error)),
                Err(payload) => {
                    state
                        .errors
                        .push(Arc::new(Error::GuestWorkerPanic.cleanup("worker reaper")));
                    state.payloads.push(payload);
                }
            }
        }
    }
}

impl GuestThreadGroup {
    #[cfg(test)]
    pub(super) fn has_owned_worker_joins(&self) -> bool {
        let state = self.worker_joins.lock();
        !state.active.is_empty()
            || !self
                .worker_handles
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .is_empty()
    }

    /// Observe transfer of this exact target to this exact joiner. Unlike the
    /// all-owned predicate, this can become true while its physical join waits.
    #[cfg(test)]
    pub(crate) fn worker_join_owns_target(
        &self,
        tid: i32,
        target: ThreadId,
        joiner: ThreadId,
    ) -> bool {
        let state = self.worker_joins.lock();
        let handles = self
            .worker_handles
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state
            .active
            .get(&tid)
            .is_some_and(|flight| flight.target == target && flight.joiner == joiner)
            && !handles.iter().any(|worker| worker.tid == tid)
    }

    fn start_worker_join_helper(&self) -> Result<()> {
        self.start_worker_join_helper_with(
            crate::supervisor_thread::builder().name("reverie-kvm-join".into()),
            || {},
        )
    }

    pub(super) fn start_worker_join_helper_with(
        &self,
        builder: std::thread::Builder,
        before_ready: impl FnOnce() + Send + 'static,
    ) -> Result<()> {
        {
            let mut state = self.worker_joins.lock();
            if let Some(error) = &state.failure {
                return Err(Error::SharedFailure(error.clone()));
            }
            if state.handle.is_some()
                || state.launching
                || state.reaping
                || state.draining.is_some()
            {
                return Ok(());
            }
            state.launching = true;
            state.ready = false;
            state.exited = false;
            state.stopping = false;
        }
        let mut launch = Launch {
            joins: &self.worker_joins,
            committed: false,
        };
        let bootstrap = Bootstrap {
            joins: self.worker_joins.clone(),
            entered: false,
        };
        // Parent test hooks run after `launch` exists, so a panicking hook
        // unwinds through the same ownership restoration as a spawn panic.
        #[cfg(test)]
        let child_hooks = join_spawn_hook::run_parent_hooks();
        // No originals are transferred until both Ready and this exact handle
        // are in the ledger. Refusal returns the bootstrap owner to this scope.
        match crate::failure::spawn_owned(builder, bootstrap, move |bootstrap| {
            #[cfg(test)]
            for hook in child_hooks {
                hook();
            }
            run_helper(bootstrap, before_ready)
        }) {
            Ok(handle) => {
                let mut state = self.worker_joins.lock();
                state.handle = Some(handle);
                state.launching = false;
                launch.committed = true;
            }
            Err((error, bootstrap)) => {
                let error = {
                    let mut state = self.worker_joins.lock();
                    state.launching = false;
                    launch.committed = true;
                    WorkerJoins::fail(
                        &mut state,
                        Error::from(error).cleanup("worker join helper spawn"),
                    )
                };
                drop(bootstrap);
                self.worker_joins.notify();
                return Err(Error::SharedFailure(error));
            }
        }
        self.worker_joins.notify();
        Ok(())
    }

    /// Collect exactly once outside every ledger lock, retaining real errors
    /// and opaque panic payloads through the same caches as direct teardown.
    fn collect_worker_join(&self, tid: i32, joined: JoinedWorker, cache: bool) -> Result<()> {
        enum JoinedError {
            Returned(Error),
            Panicked(Arc<Error>),
        }
        let error = match joined {
            Ok(result) => result.err().map(JoinedError::Returned),
            Err(payload) => Some(JoinedError::Panicked(
                self.retain_joined_worker_panic(tid, payload),
            )),
        };
        let gate = {
            self.worker_start_gates
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .remove(&tid)
        };
        drop(gate);
        let result = match (cache, error) {
            (_, None) => Ok(()),
            (true, Some(error)) => {
                let error = match error {
                    JoinedError::Returned(error) => Arc::new(error),
                    // Preserve the exact published Arc, including the direct
                    // WorkerFailure identity required by existing controls.
                    JoinedError::Panicked(error) => error,
                };
                self.worker_errors
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .entry(tid)
                    .or_default()
                    .push(error);
                Ok(())
            }
            (false, Some(JoinedError::Returned(error))) => Err(error),
            (false, Some(JoinedError::Panicked(error))) => Err(Error::SharedFailure(error)),
        };
        self.worker_joins.lock().active.remove(&tid);
        self.worker_joins.notify();
        result
    }

    fn collect_helper_result(&self) -> bool {
        let ready = {
            let mut state = self.worker_joins.lock();
            if !matches!(state.job, Some(HelperJob::Ready(..))) {
                return false;
            }
            let Some(HelperJob::Ready(tid, result)) = state.job.replace(HelperJob::Collecting)
            else {
                unreachable!();
            };
            (tid, result)
        };
        let _ = self.collect_worker_join(ready.0, ready.1, true);
        self.worker_joins.lock().job = None;
        self.worker_joins.notify();
        true
    }

    #[cfg(test)]
    pub(super) fn worker_join_helper_state(&self) -> (Option<ThreadId>, bool) {
        let state = self.worker_joins.lock();
        (
            state.handle.as_ref().map(|handle| handle.thread().id()),
            matches!(state.job, Some(HelperJob::Joining)),
        )
    }

    #[cfg(test)]
    pub(super) fn worker_join_helper_payload_addresses(&self) -> Vec<usize> {
        self.worker_joins
            .lock()
            .payloads
            .iter()
            .map(|payload| (&**payload as *const dyn std::any::Any as *const ()) as usize)
            .collect()
    }

    /// No physical join is performed by this method. The sole helper slot
    /// prevents nested discard from queuing a child behind its enclosing worker.
    pub(super) fn advance_worker_joins_for_exec(&self) -> Result<(bool, bool)> {
        self.collect_helper_result();
        let mut state = self.worker_joins.lock();
        if let Some(error) = &state.failure {
            return Err(Error::SharedFailure(error.clone()));
        }
        if state.draining.is_some() || state.reaping {
            return Ok((false, false));
        }
        let mut handles = self
            .worker_handles
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if handles.is_empty()
            && state.active.is_empty()
            && state.job.is_none()
            && !state.launching
            && (state.handle.is_none() || state.ready)
        {
            return Ok((true, false));
        }
        let eligible = handles
            .iter()
            .position(|worker| worker.handle.is_finished());
        let returning = handles.iter().any(|worker| {
            !worker.handle.is_finished()
                && worker
                    .returning
                    .as_ref()
                    .is_none_or(|returning| returning.load(Ordering::Acquire))
        });
        if state.job.is_none()
            && let Some(index) = eligible
        {
            if handles[index].handle.thread().id() == std::thread::current().id() {
                return Err(Error::UnexpectedVcpuExit(
                    "Exec cannot join its own worker".into(),
                ));
            }
            if state.handle.is_none() && !state.launching {
                drop(handles);
                drop(state);
                self.start_worker_join_helper()?;
                return Ok((false, true));
            }
            if state.ready
                && let Some(helper) = state.handle.as_ref()
            {
                let joiner = helper.thread().id();
                let worker = handles.remove(index);
                state.active.insert(
                    worker.tid,
                    WorkerFlight {
                        target: worker.handle.thread().id(),
                        joiner,
                    },
                );
                state.job = Some(HelperJob::Queued(worker));
                drop(handles);
                drop(state);
                self.worker_joins.notify();
                return Ok((false, returning));
            }
        }
        Ok((false, returning))
    }

    #[cfg(test)]
    pub(super) fn discard_unstarted_worker(&self, tid: i32) -> Result<bool> {
        self.discard_unstarted_worker_from(tid, std::thread::current().id())
    }

    /// Claim only this registered cancelled child. Another direct/helper join
    /// retains it if it has already moved; the caller verifies the exact gate.
    fn discard_unstarted_worker_from(&self, tid: i32, caller: ThreadId) -> Result<bool> {
        let worker = {
            let mut state = self.worker_joins.lock();
            let mut handles = self
                .worker_handles
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let Some(index) = handles.iter().position(|worker| {
                worker.tid == tid
                    && worker
                        .start
                        .as_ref()
                        .is_some_and(ChildStartGate::is_cancelled)
            }) else {
                return Ok(false);
            };
            let joiner = std::thread::current().id();
            if handles[index].handle.thread().id() == caller {
                return Err(Error::UnexpectedVcpuExit(
                    "worker cannot discard itself".into(),
                ));
            }
            let worker = handles.swap_remove(index);
            state.active.insert(
                tid,
                WorkerFlight {
                    target: worker.handle.thread().id(),
                    joiner,
                },
            );
            worker
        };
        #[cfg(test)]
        let target = worker.handle.thread().id();
        #[cfg(test)]
        crate::entry::driver::test_observation::join(target, false, false);
        let result = worker.handle.join();
        #[cfg(test)]
        crate::entry::driver::test_observation::join(target, false, true);
        self.collect_worker_join(tid, result, false)?;
        Ok(true)
    }

    /// Whether `join_workers` would still wait for a worker or the join
    /// helper. A run that returns with this set did not join its workers, so
    /// it is retired like a dropped run instead of by its backend's drop.
    pub(crate) fn has_unjoined_workers(&self) -> bool {
        let state = self.worker_joins.lock();
        let handles = self
            .worker_handles
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        !handles.is_empty()
            || !state.active.is_empty()
            || state.job.is_some()
            || !state.in_flight.is_empty()
            || !state.abandoned.is_empty()
            || state.draining.is_some()
            || state.reaping
            || state.launching
            || state.handle.is_some()
    }

    /// Terminal boundary only: the callback has ended and the caller has
    /// published any failure before waiting for physical worker/helper exit.
    /// A polling executor must finish its outstanding joins for this
    /// group before entering synchronous teardown, or drop them and cancel
    /// the group's workers: a dropped join's reaper can still be draining a
    /// worker that needs that executor, and `reap_abandoned_joins` below
    /// would wait for it.
    pub(crate) fn join_workers(&self) {
        let caller = std::thread::current().id();
        {
            let mut state = self.worker_joins.lock();
            if state.in_flight.contains(&caller) {
                WorkerJoins::fail(
                    &mut state,
                    Error::UnexpectedVcpuExit(
                        "blocking join on its own pending worker operation".into(),
                    ),
                );
                return;
            }
        }
        self.reap_abandoned_joins();
        self.drain_workers(caller);
        // A worker itself can have dropped a pending exact-child future.
        self.reap_abandoned_joins();
    }

    fn drain_workers(&self, caller: ThreadId) {
        let current = std::thread::current().id();
        {
            let mut state = self.worker_joins.lock();
            while let Some(owner) = state.draining {
                if owner == current || owner == caller {
                    WorkerJoins::fail(
                        &mut state,
                        Error::UnexpectedVcpuExit("recursive worker drain".into()),
                    );
                    return;
                }
                state = self.worker_joins.wait(state);
            }
            state.draining = Some(current);
        }
        let _drain = Drain(&self.worker_joins);
        loop {
            self.collect_helper_result();
            let mut state = self.worker_joins.lock();
            let mut handles = self
                .worker_handles
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            // A pre-body failure cannot own a job; a later helper unwind can
            // still leave a queued job untouched. Recover that original before
            // waiting for the failed helper, without dropping its handle.
            if state.exited && matches!(state.job, Some(HelperJob::Queued(_))) {
                let Some(HelperJob::Queued(worker)) = state.job.take() else {
                    unreachable!();
                };
                state.active.remove(&worker.tid);
                handles.push(worker);
            }
            if let Some(worker) = handles.first() {
                if worker.handle.thread().id() == caller {
                    WorkerJoins::fail(
                        &mut state,
                        Error::UnexpectedVcpuExit("worker cannot drain itself".into()),
                    );
                    return;
                }
                let worker = handles.remove(0);
                state.active.insert(
                    worker.tid,
                    WorkerFlight {
                        target: worker.handle.thread().id(),
                        joiner: current,
                    },
                );
                drop(handles);
                drop(state);
                if self.cancelled.load(Ordering::Acquire) {
                    self.cancel_pending_worker_gates(std::slice::from_ref(&worker));
                }
                let tid = worker.tid;
                #[cfg(test)]
                let target = worker.handle.thread().id();
                #[cfg(test)]
                crate::entry::driver::test_observation::join(target, false, false);
                let result = worker.handle.join();
                #[cfg(test)]
                crate::entry::driver::test_observation::join(target, false, true);
                let _ = self.collect_worker_join(tid, result, true);
                continue;
            }
            drop(handles);
            if matches!(state.job, Some(HelperJob::Ready(..))) {
                drop(state);
                continue;
            }
            if !state.active.is_empty() || state.job.is_some() || state.launching {
                if state
                    .active
                    .values()
                    .any(|flight| flight.target == caller || flight.joiner == caller)
                {
                    WorkerJoins::fail(
                        &mut state,
                        Error::UnexpectedVcpuExit("worker drain depends on itself".into()),
                    );
                    return;
                }
                // The state check and condvar handoff share this lock. Every
                // result/registration transition is committed before its wake.
                drop(self.worker_joins.wait(state));
                continue;
            }
            let Some(handle) = state.handle.take() else {
                return;
            };
            state.stopping = true;
            state.reaping = true;
            drop(state);
            self.worker_joins.notify();
            // Never reached by advance_worker_joins_for_exec, even when the
            // helper main closure has returned: helper TLS is user-extensible.
            let result = handle.join();
            {
                let mut state = self.worker_joins.lock();
                if let Err(payload) = result {
                    WorkerJoins::fail(
                        &mut state,
                        Error::GuestWorkerPanic.cleanup("worker join helper"),
                    );
                    state.payloads.push(payload);
                }
                state.reaping = false;
                state.ready = false;
                state.stopping = false;
                state.exited = false;
            }
            self.worker_joins.notify();
        }
    }
}

impl crate::executor::GuestWorkers for GuestThreadGroup {
    fn has_unjoined_workers(&self) -> bool {
        GuestThreadGroup::has_unjoined_workers(self)
    }

    fn join_workers(&self) {
        GuestThreadGroup::join_workers(self)
    }
}

/// Test-only spawn seam for the join helper, mirroring the two halves of
/// std's unstable thread spawn hooks: a parent hook runs on the launching
/// thread and returns a child hook that runs on the helper thread before
/// `run_helper`. Registered hooks are thread-local to the launching thread
/// and live for its lifetime; tests register one-shot hooks on the thread
/// that drives the launch. Unlike std, hooks run in registration order and
/// are not inherited by other threads. Production builds contain no seam.
/// Register a test spawn hook for later join-helper launches on this
/// thread; see `join_spawn_hook`.
#[cfg(test)]
pub(super) fn add_join_spawn_hook(hook: impl Fn() -> Box<dyn FnOnce() + Send + 'static> + 'static) {
    join_spawn_hook::add(hook);
}

#[cfg(test)]
mod join_spawn_hook {
    use std::cell::RefCell;
    use std::rc::Rc;

    pub(super) type ChildHook = Box<dyn FnOnce() + Send + 'static>;
    type ParentHook = Rc<dyn Fn() -> ChildHook + 'static>;

    thread_local! {
        static HOOKS: RefCell<Vec<ParentHook>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn add(hook: impl Fn() -> ChildHook + 'static) {
        HOOKS.with(|hooks| hooks.borrow_mut().push(Rc::new(hook)));
    }

    /// Snapshot the hooks, then run them with no borrow held, so a hook may
    /// itself register hooks or launch (as std's clone-then-iterate does).
    /// Collect child hooks in registration order. A panicking parent hook
    /// unwinds to the caller; hooks already run keep their effects, and
    /// collected child hooks drop during that unwind outside any borrow.
    pub(super) fn run_parent_hooks() -> Vec<ChildHook> {
        let snapshot: Vec<ParentHook> =
            HOOKS.with(|hooks| hooks.borrow().iter().map(Rc::clone).collect());
        snapshot.iter().map(|hook| hook()).collect()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod terminal_tests {
    use std::cell::Cell;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    use futures::executor::block_on;

    use super::*;
    use crate::failure::FailureContext;
    use crate::failure::RunFailure;
    use crate::failure::references_shared_error;

    thread_local! {
        static REFUSE: Cell<bool> = const { Cell::new(false) };
        static UNWIND: Cell<bool> = const { Cell::new(false) };
    }

    fn spawn(
        job: impl FnOnce() -> GuestWorkerResult + Send + 'static,
    ) -> std::thread::JoinHandle<GuestWorkerResult> {
        crate::supervisor_thread::builder().spawn(job).unwrap()
    }

    // An impossible stack size is how these tests force the operating
    // system to refuse the joiner's spawn.
    pub(super) fn builder(builder: std::thread::Builder) -> std::thread::Builder {
        if REFUSE.replace(false) {
            builder.stack_size(usize::MAX / 2)
        } else {
            builder
        }
    }

    pub(super) fn after_install() {
        assert!(!UNWIND.replace(false), "test publication unwind");
    }

    // Hand off after the first poll so even a broken reaper that joins its
    // caller can finish. The identity under test is the one at launch.
    fn self_join(exact: bool) {
        let group = Arc::new(GuestThreadGroup::default());
        let caller = group.clone();
        let (start, command) = channel();
        let gate = ChildStartGate::new(start);
        let (send, receive) = channel();
        let worker = spawn(move || {
            assert_eq!(
                command.recv().unwrap(),
                ChildStartCommand::CancelAfterFailure
            );
            let mut job = Box::pin(async move {
                if exact {
                    caller.discard_unstarted_worker_suspending(2, false).await
                } else {
                    caller.drain_suspending().await
                }
            });
            let mut cx = std::task::Context::from_waker(futures::task::noop_waker_ref());
            let first = job.as_mut().poll(&mut cx);
            send.send((first, job)).unwrap();
            Ok((ExitStatus::SUCCESS, vec![], vec![]))
        });
        group.add_unstarted_worker(2, gate.clone(), worker);
        gate.cancel_after_failure();
        let (first, job) = receive.recv().unwrap();
        let result = match first {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => block_on(job),
        };
        if exact {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("worker cannot discard itself")
            );
            group.teardown_result().unwrap();
        } else {
            result.unwrap();
            assert!(
                group
                    .teardown_result()
                    .unwrap_err()
                    .to_string()
                    .contains("worker cannot drain itself")
            );
        }
        assert_eq!(group.worker_handles.lock().unwrap()[0].tid, 2);
        group.join_workers();
        assert!(!group.has_unjoined_workers());
    }

    #[test]
    fn exact_join_rejects_the_originating_worker() {
        self_join(true);
    }

    #[test]
    fn terminal_join_rejects_the_originating_worker() {
        self_join(false);
    }

    fn active_self_join(as_target: bool) {
        let group = Arc::new(GuestThreadGroup::default());
        let other = spawn(|| Ok((ExitStatus::SUCCESS, vec![], vec![])));
        let here = std::thread::current().id();
        let there = other.thread().id();
        other.join().unwrap().unwrap();
        let flight = WorkerFlight {
            target: if as_target { here } else { there },
            joiner: if as_target { there } else { here },
        };
        {
            let mut state = group.worker_joins.lock();
            state.forbid_wait = true;
            state.active.insert(2, flight);
        }
        block_on(group.drain_suspending()).unwrap();
        assert!(
            group
                .teardown_result()
                .unwrap_err()
                .to_string()
                .contains("worker drain depends on itself")
        );
        assert!(group.worker_joins.lock().active.remove(&2).is_some());
        assert!(!group.has_unjoined_workers());
    }

    #[test]
    fn active_claim_rejects_the_originating_target() {
        active_self_join(true);
    }

    #[test]
    fn active_claim_rejects_the_originating_joiner() {
        active_self_join(false);
    }

    #[test]
    fn blocking_join_rejects_its_pending_owner() {
        let group = GuestThreadGroup::default();
        group.worker_joins.lock().forbid_wait = true;
        let first = JoinOwner::reserve(&group.worker_joins);
        let second = JoinOwner::reserve(&group.worker_joins);
        drop(first);
        group.join_workers();
        assert!(
            group
                .teardown_result()
                .unwrap_err()
                .to_string()
                .contains("blocking join on its own pending worker operation")
        );
        assert!(group.has_unjoined_workers());
        drop(second);
        assert!(!group.has_unjoined_workers());
    }

    #[test]
    fn empty_group_skips_spawn_and_keeps_admission() {
        let group = Arc::new(GuestThreadGroup::default());
        let runs = Arc::new(Mutex::new(AbandonedRuns::default()));
        let admission = RunAdmission::begin(&runs).unwrap();
        REFUSE.set(true);
        block_on(group.finish_workers(WorkerExit::Natural)).unwrap();
        assert!(REFUSE.replace(false));
        admission.finish(&*group);
        AbandonedRuns::admit(&runs).unwrap();
        assert!(!group.has_unjoined_workers());
    }

    #[test]
    fn a_published_result_still_waits_for_joiner_destructors() {
        struct Hold(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
        impl Drop for Hold {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
                self.1.recv().unwrap();
            }
        }
        thread_local! { static HOLD: Cell<Option<Hold>> = const { Cell::new(None) }; }
        let group = Arc::new(GuestThreadGroup::default());
        let (entered, destructing) = channel();
        let (release, held) = channel();
        let mut job = Box::pin(group.run_join(true, move |_, _| {
            HOLD.set(Some(Hold(entered, held)));
            Ok(())
        }));
        let mut cx = std::task::Context::from_waker(futures::task::noop_waker_ref());
        assert!(job.as_mut().poll(&mut cx).is_pending());
        destructing.recv().unwrap();
        assert!(job.as_mut().poll(&mut cx).is_pending());
        assert!(group.has_unjoined_workers());
        release.send(()).unwrap();
        block_on(job).unwrap();
        assert!(!group.has_unjoined_workers());
    }

    #[test]
    fn a_reaper_panic_keeps_its_payload_and_leaves_no_unjoined_handle() {
        let group = Arc::new(GuestThreadGroup::default());
        let error = block_on(group.run_join(true, |_, _| panic!("join body"))).unwrap_err();
        assert!(error.to_string().contains("worker reaper"));
        assert!(!group.has_unjoined_workers());
        let state = group.worker_joins.lock();
        assert_eq!(state.payloads.len(), 1);
        assert_eq!(state.payloads[0].downcast_ref::<&str>(), Some(&"join body"));
    }

    #[test]
    fn dropped_poll_retires_a_live_joiner_before_readmission() {
        let group = Arc::new(GuestThreadGroup::default());
        let runs = Arc::new(Mutex::new(AbandonedRuns::default()));
        let admission = RunAdmission::begin(&runs).unwrap();
        let (release, held) = channel();
        let (entered, drained) = channel();
        let mut job = Box::pin(group.run_join(true, move |_, _| {
            entered.send(()).unwrap();
            held.recv().unwrap();
            Err(Error::GuestClock("abandoned secondary".into()))
        }));
        let mut cx = std::task::Context::from_waker(futures::task::noop_waker_ref());
        assert!(job.as_mut().poll(&mut cx).is_pending());
        drained.recv().unwrap();
        assert!(group.has_unjoined_workers());
        drop(job);
        assert_eq!(group.worker_joins.lock().abandoned.len(), 1);
        admission.finish(&*group);
        assert!(matches!(
            AbandonedRuns::admit(&runs),
            Err(Error::AbandonedRunNotRetired)
        ));
        assert!(AbandonedRuns::retire(&runs, &group));
        release.send(()).unwrap();
        let start = std::time::Instant::now();
        while group.has_unjoined_workers() {
            assert!(start.elapsed() < Duration::from_secs(60));
            std::thread::yield_now();
        }
        assert_eq!(group.worker_joins.errors().len(), 1);
        assert!(
            group
                .teardown_result()
                .unwrap_err()
                .to_string()
                .contains("abandoned secondary")
        );
    }

    #[test]
    fn publication_unwind_keeps_joiner_and_original_worker() {
        let group = Arc::new(GuestThreadGroup::default());
        group.add_worker_handle(2, spawn(|| Ok((ExitStatus::SUCCESS, vec![], vec![]))));
        UNWIND.set(true);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                block_on(group.finish_workers(WorkerExit::Natural))
            }))
            .is_err()
        );
        assert_eq!(group.worker_handles.lock().unwrap().len(), 1);
        assert_eq!(group.worker_joins.lock().abandoned.len(), 1);
        group.join_workers();
        assert!(!group.has_unjoined_workers());
        assert!(matches!(
            &*group.worker_joins.errors()[0],
            Error::RunAborted
        ));
    }

    fn refuse_spawn(worker_first: bool) {
        let mut backend = KvmBackend::new(0x10000).expect("this control requires KVM");
        let group = backend.thread_group.clone();
        let global = Arc::new(());
        let run = RunFailure::new(&global);
        let ctx = FailureContext::new(run.clone(), Pid::from_raw(1), Pid::from_raw(1));
        backend.set_tool_failure(Some(ctx.clone()));
        let worker = ctx.for_thread(Pid::from_raw(2));
        let (publish, ready) = channel();
        let (published, acknowledged) = channel();
        let (start, command) = channel();
        let gate = ChildStartGate::new(start);
        let cause = Arc::new(Error::GuestClock("worker failed".into()));
        let original = cause.clone();
        group.add_unstarted_worker(
            2,
            gate.clone(),
            spawn(move || {
                ready.recv().unwrap();
                let error = worker.publish("worker", Error::SharedFailure(original));
                published.send(()).unwrap();
                assert_eq!(command.recv().unwrap(), ChildStartCommand::Cancel);
                Err(error)
            }),
        );
        if worker_first {
            publish.send(()).unwrap();
            acknowledged.recv().unwrap();
        }
        let admission = RunAdmission::begin(&backend.abandoned_runs).unwrap();
        REFUSE.set(true);
        let error = block_on(backend.finish_guest_workers(WorkerExit::Natural, true)).unwrap_err();
        assert!(error.to_string().contains("worker reaper spawn"));
        assert!(gate.is_cancelled());
        assert_eq!(group.worker_handles.lock().unwrap().len(), 1);
        let primary = run.published_primary().unwrap();
        assert_eq!(references_shared_error(&primary, &cause), worker_first);
        if !worker_first {
            publish.send(()).unwrap();
            acknowledged.recv().unwrap();
        }
        assert!(Arc::ptr_eq(&primary, &run.published_primary().unwrap()));
        admission.finish(&*group);
        assert!(AbandonedRuns::admit(&backend.abandoned_runs).is_err());
        drop(backend);
        let start = std::time::Instant::now();
        while group.has_unjoined_workers() {
            assert!(start.elapsed() < Duration::from_secs(60));
            std::thread::yield_now();
        }
        assert_eq!(group.worker_errors.lock().unwrap()[&2].len(), 1);
        assert!(references_shared_error(
            &group.teardown_result().unwrap_err(),
            &cause
        ));
    }

    #[test]
    fn worker_failure_before_reaper_spawn_refusal() {
        refuse_spawn(true);
    }

    #[test]
    fn worker_failure_after_reaper_spawn_refusal() {
        refuse_spawn(false);
    }

    #[test]
    fn exact_discard_spawn_refusal_leaves_live_sibling_running() {
        let group = Arc::new(GuestThreadGroup::default());
        let (start, command) = channel();
        let gate = ChildStartGate::new(start);
        group.add_unstarted_worker(
            2,
            gate.clone(),
            spawn(move || {
                assert_eq!(command.recv().unwrap(), ChildStartCommand::Cancel);
                Ok((ExitStatus::SUCCESS, vec![], vec![]))
            }),
        );
        gate.cancel();
        let (release, held) = channel();
        group.add_worker_handle(
            3,
            spawn(move || {
                held.recv().unwrap();
                Ok((ExitStatus::SUCCESS, vec![], vec![]))
            }),
        );
        REFUSE.set(true);
        let error = block_on(group.discard_unstarted_worker_suspending(2, true)).unwrap_err();
        assert!(error.to_string().contains("worker reaper spawn"));
        assert!(
            !group.cancelled.load(std::sync::atomic::Ordering::Acquire),
            "a refused exact discard cancelled the live group"
        );
        assert_eq!(group.worker_handles.lock().unwrap().len(), 2);
        release.send(()).unwrap();
        group.join_workers();
        assert!(!group.has_unjoined_workers());
    }

    #[derive(Clone, Copy)]
    enum Winner {
        Exact,
        Drain,
        Helper,
    }

    fn cancelled_error_owner(winner: Winner) {
        let group = Arc::new(GuestThreadGroup::default());
        let (start, command) = channel();
        let gate = ChildStartGate::new(start);
        let cause = Arc::new(Error::GuestClock("cancelled hook".into()));
        let original = cause.clone();
        let (ready, done) = channel();
        group.add_unstarted_worker(
            2,
            gate.clone(),
            spawn(move || {
                assert_eq!(
                    command.recv().unwrap(),
                    ChildStartCommand::CancelAfterFailure
                );
                ready.send(()).unwrap();
                Err(Error::SharedFailure(original))
            }),
        );
        gate.cancel_after_failure();
        done.recv().unwrap();
        let (release, held) = channel();
        match winner {
            Winner::Exact => {
                group.add_worker_handle(
                    3,
                    spawn(move || {
                        held.recv().unwrap();
                        Ok((ExitStatus::SUCCESS, vec![], vec![]))
                    }),
                );
                let error =
                    block_on(group.discard_unstarted_worker_suspending(2, true)).unwrap_err();
                assert!(references_shared_error(&error, &cause));
                assert_eq!(group.worker_handles.lock().unwrap()[0].tid, 3);
                release.send(()).unwrap();
            }
            Winner::Drain => {
                block_on(group.finish_workers(WorkerExit::Natural)).unwrap();
            }
            Winner::Helper => {
                let start = std::time::Instant::now();
                while !group.worker_handles.lock().unwrap().is_empty() {
                    assert!(start.elapsed() < Duration::from_secs(60));
                    group.advance_worker_joins_for_exec().unwrap();
                    std::thread::yield_now();
                }
                assert!(group.worker_join_helper_state().0.is_some());
            }
        }
        if !matches!(winner, Winner::Exact) {
            block_on(group.discard_unstarted_worker_suspending(2, true)).unwrap();
        }
        group.join_workers();
        assert!(!group.has_unjoined_workers());
        assert!(group.worker_start_gates.lock().unwrap().is_empty());
        if matches!(winner, Winner::Exact) {
            group.teardown_result().unwrap();
        } else {
            assert_eq!(group.worker_errors.lock().unwrap()[&2].len(), 1);
            assert!(references_shared_error(
                &group.teardown_result().unwrap_err(),
                &cause
            ));
        }
    }

    #[test]
    fn exact_claim_reports_secondary_without_waiting_for_unrelated_sibling() {
        cancelled_error_owner(Winner::Exact);
    }

    #[test]
    fn terminal_claim_reports_secondary_at_teardown_only() {
        cancelled_error_owner(Winner::Drain);
    }

    #[test]
    fn helper_claim_reports_secondary_at_teardown_only() {
        cancelled_error_owner(Winner::Helper);
    }
}
