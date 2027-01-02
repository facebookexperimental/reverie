/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The launcher's exec service (attach-around-exec): it lets a guest runtime
//! execute a new image under the seccomp filter its lineage keeps, by
//! preparing that image before its first instruction.
//!
//! It runs on the launcher's leader-wait thread, the only waiter for the
//! leader, so it adds no thread (a thread would take a guest-visible PID when
//! the launcher shares the guest's PID namespace) and every ptrace request
//! comes from the one tracer thread. It never blocks on one caller: a stopped
//! one stays stopped while the others, the leader and its output are served.
//!
//! Bounded window: PTRACE_SYSCALL stepping covers only the runtime's own few
//! syscalls inside the attach window, never the guest's run. The caller is
//! seized only after it asked and while it waits for the reply; every resume
//! inside the window is PTRACE_SYSCALL (PTRACE_CONT would end the stepping);
//! the caller is detached at a failed exec's exit stop, or once the new image
//! is prepared, before that image's first instruction. A window that no signal
//! interrupts has a fixed number of stops: a failed exec takes 5 (interrupt,
//! reply receive entry and exit, exec entry and exit), a successful one 12 with
//! TSC faulting on (PTRACE_EVENT_EXEC, the exec's exit, then three injected
//! calls of two stops each) and 10 off.
//!
//! The service then follows each new image, without tracing it, until its
//! runtime says it adopted the image. One that ends before its runtime started
//! ran outside the runtime, whatever its status says, so it ends the run by
//! name ([`ExecAttachFailure`]), as an image refused before its first
//! instruction and a runtime that could not install do. That includes an image
//! Linux alone would have ended the same way (a missing library, say), and one
//! that another process killed while it was loading: nothing tells those from
//! an image whose loader skipped the runtime. A loader that is still running
//! after [`LOADER_LOOKS`] seconds, not counting those the process is stopped
//! for, ends the run too. What the runtime does once it started has no limit
//! here: its installation can wait for the Tool.
//!
//! A failure ends the service with the run, and so does a launch that stops
//! waiting for it. It ends the callers it holds, the images nobody adopted and
//! the run's first process, which can be waiting for one of them for good, sees
//! them dead, and closes its socket.
//!
//! What this can't see: the new image's loader, and every library constructor
//! it runs before the runtime's, make their calls straight to Linux. Nor is it
//! a barrier against a guest that means to deceive it: such a process can send
//! the notices itself.

use std::fs::File;
use std::io;
use std::io::PipeReader;
use std::io::Read as _;
use std::io::Write as _;
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::ExitStatus;
use std::process::Output;
use std::time::Duration;
use std::time::Instant;

use super::ChildWait;
use super::ExecAttachFailure;
use super::ExecAttachFailureKind;
use super::RPC_CONNECTION_DRAIN_TIMEOUT;
use crate::bootstrap::SUCCESSOR_ANSWER_PAGE_BYTES;
use crate::bootstrap::answer_page_format_error;
use crate::exec_attach_abi::EXEC_ATTACH_SOCKET;
use crate::exec_attach_abi::ExecAttachMessage;
use crate::exec_attach_abi::ExecAttachNotice;
use crate::exec_attach_abi::ExecAttachRequest;
use crate::exec_attach_abi::FLAG_TSC_FAULTING;
use crate::exec_attach_abi::NOTICE_REASON_MAX_BYTES;
use crate::exec_attach_abi::REPLY_ATTACHED;
use crate::exec_attach_abi::REPLY_BAD_REQUEST;
use crate::exec_attach_abi::REPLY_BOOTSTRAP_REFUSED;
use crate::exec_attach_abi::REPLY_SEIZE_REFUSED;
use crate::exec_attach_abi::REQUEST_BYTES;
use crate::exec_attach_abi::image;
use crate::exec_attach_abi::image::AUDIT_REFUSED;
use crate::trap::FIXED_GATE_BASE;
use crate::trap::FIXED_GATE_BYTES;
use crate::trap::FIXED_WINDOW_PASS_ACTION;
use crate::r#unsafe::tracee;

#[cfg(test)]
mod image_tests;

/// More runtime syscalls than this between the request and the exec is a
/// protocol break: the runtime makes one (the reply's receive).
const MAX_WINDOW_SYSCALLS: u32 = 16;
/// How often the service looks at the images whose loader still runs.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// How many of those looks may find a loader running. They are counted, not
/// timed, so a stopped process and a launcher that itself gets no time use up
/// none.
const LOADER_LOOKS: u32 = 120;
/// How long the processes of a run may take to end once this service killed
/// them.
const KILL_BOUND: Duration = Duration::from_secs(10);
/// Exit values with which the kernel restarts the call after the stop
/// (-ERESTARTSYS, -ERESTARTNOINTR, -ERESTARTNOHAND, -ERESTART_RESTARTBLOCK).
const RESTART_CODES: [i64; 4] = [-512, -513, -514, -516];
const OPTIONS: libc::c_int = libc::PTRACE_O_TRACESYSGOOD
    | libc::PTRACE_O_TRACEEXEC
    | libc::PTRACE_O_TRACEEXIT
    | libc::PTRACE_O_EXITKILL;
const SYSCALL_INFO_ENTRY: u8 = 1;
const SYSCALL_INFO_EXIT: u8 = 2;
const SYSCALL_STOP: libc::c_int = libc::SIGTRAP | 0x80;
/// The native gate's `syscall` instruction and the return address the
/// lineage filter admits.
const NATIVE_GATE_SYSCALL: u64 = FIXED_GATE_BASE + 0x80;
const NATIVE_GATE_RETURN: u64 = FIXED_GATE_BASE + 0x82;

/// Takes each failure of the service, which ends the run.
type OnFailure = Box<dyn Fn(ExecAttachFailure) + Send>;

/// The exec service of one launch.
pub(super) struct ExecAttachService {
    listener: UnixListener,
    runtime: PathBuf,
    vdso_syscall_offset: u64,
    on_failure: OnFailure,
    /// Closes once nobody waits for the run any more, which ends it.
    given_up: PipeReader,
    /// The run's lifecycle table. Only a test makes one: a production run
    /// records nothing.
    lifecycle: Option<&'static crate::fork::lifecycle_table::LifecycleTable>,
}

/// A new image the service prepared, until its runtime adopts it.
struct Prepared {
    tgid: libc::pid_t,
    pidfd: OwnedFd,
    /// Its runtime said that it started installing.
    started: bool,
    /// The looks that found its loader running.
    looks: u32,
}

/// A connection to the exec socket that has not said all it has to.
struct Connection {
    stream: UnixStream,
    /// The process at its other end.
    tgid: libc::pid_t,
    bytes: Vec<u8>,
}

/// What a connection has said so far.
enum Heard {
    /// Its message is not all here yet.
    Unfinished,
    /// It closed without a message.
    Closed,
    /// Its frame is no message of this protocol.
    Malformed,
    Message(ExecAttachMessage),
}

impl Connection {
    /// Reads what is there, without waiting for more.
    fn hear(&mut self) -> Heard {
        loop {
            let message = match self.bytes.first_chunk::<REQUEST_BYTES>() {
                Some(frame) => match ExecAttachMessage::decode(frame) {
                    Some(message) => Some(message),
                    None => return Heard::Malformed,
                },
                None => None,
            };
            let wanted = match message {
                Some(ExecAttachMessage::Notice(ExecAttachNotice::InstallFailed {
                    reason_bytes,
                })) => REQUEST_BYTES + reason_bytes as usize,
                _ => REQUEST_BYTES,
            };
            let mut chunk = [0_u8; REQUEST_BYTES + NOTICE_REASON_MAX_BYTES];
            let left = wanted - self.bytes.len();
            let ended = left == 0
                || match self.stream.read(&mut chunk[..left]) {
                    Ok(read) => {
                        self.bytes.extend_from_slice(&chunk[..read]);
                        read == 0
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => false,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        return Heard::Unfinished;
                    }
                    Err(_) => true,
                };
            if ended {
                // A failed installation whose reason was cut short is still one.
                return message.map_or(Heard::Closed, Heard::Message);
            }
        }
    }
}

impl ExecAttachService {
    /// Arm the route: bind the exec socket beside the coordinator socket in
    /// `directory`. `runtime` is the runtime library each new image's loader
    /// must reach, and `on_failure` takes each failure that ends the run. The
    /// run also ends when the other end of `given_up` closes, which the caller
    /// keeps open for as long as it waits for the run.
    pub(super) fn bind(
        directory: &Path,
        runtime: &Path,
        on_failure: OnFailure,
        given_up: PipeReader,
    ) -> io::Result<Self> {
        let listener = UnixListener::bind(directory.join(EXEC_ATTACH_SOCKET))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            runtime: runtime.to_owned(),
            vdso_syscall_offset: own_vdso_syscall_offset()?,
            on_failure,
            given_up,
            lifecycle: None,
        })
    }

    /// Serve exec requests on this thread until the leader has exited, every
    /// image prepared here has been adopted or has ended, and, when
    /// `capture_output`, the leader's stdout and stderr have closed; returns
    /// what `Child::wait` or `Child::wait_with_output` would. A process still
    /// held or starting when nothing else is left has as long as the
    /// coordinator gives an open connection. A failure, or an error of the
    /// service itself, ends the run at once ([`Run::finish`]).
    pub(super) fn serve_until_exit(
        self,
        child: Child,
        capture_output: bool,
    ) -> io::Result<ChildWait> {
        let mut run = Run::new(self, child, capture_output)?;
        while !run.is_over() {
            let timeout = run.patience();
            if let Err(error) = run.turn(timeout) {
                run.failed = true;
                let _ = run.finish();
                return Err(error);
            }
        }
        run.finish()
    }
}

/// One launch being served.
struct Run {
    service: ExecAttachService,
    child: Child,
    leader: libc::pid_t,
    leader_pidfd: OwnedFd,
    /// The leader's status, once collected.
    exited: Option<ExitStatus>,
    capture_output: bool,
    /// The leader's stdout and stderr while open, and what came from each.
    pipes: [(Option<File>, Vec<u8>); 2],
    connections: Vec<Connection>,
    windows: Vec<Window>,
    prepared: Vec<Prepared>,
    failed: bool,
    starting_deadline: Option<Instant>,
    /// When to look next at the images whose loader still runs, if any does.
    next_look: Option<Instant>,
    /// [`LOOK_EVERY`], except in a test.
    look_every: Duration,
    /// Turns since a held caller last moved.
    quiet_turns: u32,
}

impl Run {
    fn new(service: ExecAttachService, mut child: Child, capture_output: bool) -> io::Result<Self> {
        let leader = child.id() as libc::pid_t;
        let leader_pidfd = crate::r#unsafe::open_pidfd(leader).inspect_err(|_| {
            // Nothing would serve it, and dropping it leaves it running.
            let _ = child.kill();
            let _ = child.wait();
        })?;
        let mut pipes = [(None, Vec::new()), (None, Vec::new())];
        if capture_output {
            pipes[0].0 = child
                .stdout
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe)));
            pipes[1].0 = child
                .stderr
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe)));
        }
        Ok(Self {
            service,
            child,
            leader,
            leader_pidfd,
            exited: None,
            capture_output,
            pipes,
            connections: Vec::new(),
            windows: Vec::new(),
            prepared: Vec::new(),
            failed: false,
            starting_deadline: None,
            next_look: None,
            look_every: LOOK_EVERY,
            quiet_turns: 0,
        })
    }

    /// Whether nothing is left to serve, or the run has failed.
    fn is_over(&mut self) -> bool {
        if self.failed {
            return true;
        }
        if self.exited.is_none() || self.pipes.iter().any(|(pipe, _)| pipe.is_some()) {
            return false;
        }
        let unfinished = self
            .windows
            .first()
            .map(|window| (window.tgid, None))
            .or_else(|| {
                self.prepared
                    .first()
                    .map(|image| (image.tgid, Some(image.started)))
            });
        let Some((process, started)) = unfinished else {
            return true;
        };
        let deadline = *self
            .starting_deadline
            .get_or_insert_with(|| Instant::now() + RPC_CONNECTION_DRAIN_TIMEOUT);
        if Instant::now() < deadline {
            return false;
        }
        self.fail(still_starting(process, started));
        true
    }

    /// How long the next turn may wait for a descriptor, in milliseconds. A
    /// held caller's next stop wakes no descriptor, so while there is one the
    /// turns look for it: at once at first, since a step takes microseconds,
    /// then ever less often, since a stopped caller can stay so for good.
    fn patience(&self) -> libc::c_int {
        if !self.windows.is_empty() {
            return match self.quiet_turns {
                0..200 => 0,
                200..1200 => 1,
                _ => 10,
            };
        }
        // Rounded up, so that the last wait isn't a spin.
        let wake = self.starting_deadline.into_iter().chain(self.next_look);
        wake.min().map_or(-1, |wake| {
            wake.saturating_duration_since(Instant::now()).as_millis() as libc::c_int + 1
        })
    }

    /// Wait at most `timeout` milliseconds for a descriptor, without a limit
    /// when it is negative, then serve everything that is ready.
    fn turn(&mut self, timeout: libc::c_int) -> io::Result<()> {
        let poll_entry = |fd: libc::c_int| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut fds = vec![
            poll_entry(self.service.listener.as_raw_fd()),
            poll_entry(self.service.given_up.as_raw_fd()),
        ];
        let leader_slot = self.exited.is_none().then(|| {
            fds.push(poll_entry(self.leader_pidfd.as_raw_fd()));
            fds.len() - 1
        });
        let mut pipe_slots = [None, None];
        for (slot, (pipe, _)) in pipe_slots.iter_mut().zip(&self.pipes) {
            if let Some(pipe) = pipe {
                fds.push(poll_entry(pipe.as_raw_fd()));
                *slot = Some(fds.len() - 1);
            }
        }
        let first_prepared = fds.len();
        fds.extend(
            self.prepared
                .iter()
                .map(|image| poll_entry(image.pidfd.as_raw_fd())),
        );
        fds.extend(
            self.connections
                .iter()
                .map(|connection| poll_entry(connection.stream.as_raw_fd())),
        );
        if crate::r#unsafe::poll_descriptors(&mut fds, timeout) < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(error)
            };
        }
        if fds[1].revents != 0 {
            // Whoever gave the run up knows why, so there is nothing to report.
            self.failed = true;
            return Ok(());
        }
        // The images that had died by this poll. They are judged only once
        // the socket is drained: a notice was sent before its process died.
        let dead: Vec<libc::pid_t> = self
            .prepared
            .iter()
            .zip(&fds[first_prepared..])
            .filter(|(_, entry)| entry.revents != 0)
            .map(|(image, _)| image.tgid)
            .collect();
        if leader_slot.is_some_and(|slot| fds[slot].revents != 0) {
            self.collect_leader()?;
        }
        for (slot, (pipe, buffer)) in pipe_slots.iter().zip(&mut self.pipes) {
            let Some(slot) = slot else { continue };
            if fds[*slot].revents == 0 {
                continue;
            }
            let mut chunk = [0_u8; 65536];
            match pipe.as_mut().map(|pipe| pipe.read(&mut chunk)) {
                Some(Ok(0)) => *pipe = None,
                Some(Ok(read)) => buffer.extend_from_slice(&chunk[..read]),
                Some(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Some(Err(error)) => return Err(error),
                None => {}
            }
        }
        self.quiet_turns = self.quiet_turns.saturating_add(1);
        for mut window in std::mem::take(&mut self.windows) {
            let step = window.advance(&self.service);
            self.settle(window, step);
        }
        self.accept()?;
        for mut connection in std::mem::take(&mut self.connections) {
            match connection.hear() {
                Heard::Unfinished => self.connections.push(connection),
                Heard::Closed => {}
                Heard::Malformed => {
                    let _ = connection.stream.write_all(&[REPLY_BAD_REQUEST]);
                }
                Heard::Message(ExecAttachMessage::Attach(request)) => {
                    self.hold(connection.stream, connection.tgid, request);
                }
                Heard::Message(ExecAttachMessage::Notice(notice)) => {
                    let reason = String::from_utf8_lossy(&connection.bytes[REQUEST_BYTES..]);
                    let failure = notice_from(connection.tgid, notice, &reason, &mut self.prepared);
                    if let Some(failure) = failure {
                        self.fail(failure);
                    }
                }
            }
        }
        for tgid in dead {
            self.judge(tgid)?;
        }
        self.look_at_loaders();
        Ok(())
    }

    /// Once every [`LOOK_EVERY`], counts the images whose loader still runs. One
    /// counted [`LOADER_LOOKS`] times fails the run: it hangs, and whoever waits
    /// for it would too. A stopped process isn't counted, since a stop can last.
    fn look_at_loaders(&mut self) {
        if self.prepared.iter().all(|image| image.started) {
            self.next_look = None;
            return;
        }
        let now = Instant::now();
        if now < *self.next_look.get_or_insert(now + self.look_every) {
            return;
        }
        self.next_look = Some(now + self.look_every);
        let mut hung = None;
        for image in self.prepared.iter_mut().filter(|image| !image.started) {
            if !is_stopped(image.tgid) {
                image.looks += 1;
            }
            if image.looks >= LOADER_LOOKS {
                hung = Some(image.tgid);
            }
        }
        if let Some(process) = hung {
            self.fail(ExecAttachFailure {
                process,
                kind: ExecAttachFailureKind::DiedBeforeRuntime,
                reason: format!(
                    "it had not started its runtime after {LOADER_LOOKS} seconds, so it ran \
                     outside the runtime and was ended: its loader hangs or skipped the runtime"
                ),
            });
        }
    }

    /// Collects the leader's status if it has ended, after its pidfd said so.
    ///
    /// Not while a thread of its process is held: Linux gives any wait of the
    /// tracer the stops of its tracees too, so one would be taken for the
    /// leader's end and be lost to the window, which sees that end itself. And
    /// the pidfd can say so too early, while another thread executes and takes
    /// the leader's place.
    fn collect_leader(&mut self) -> io::Result<()> {
        let held = self.windows.iter().any(|window| window.tgid == self.leader);
        if self.exited.is_none() && !held {
            self.exited = self.child.try_wait()?;
        }
        Ok(())
    }

    fn settle(&mut self, window: Window, step: Step) {
        if !matches!(step, Step::Quiet) {
            self.quiet_turns = 0;
        }
        match step {
            Step::Quiet | Step::Moved => self.windows.push(window),
            Step::Ended(outcome) => self.conclude(window, outcome),
        }
    }

    /// Accepts every waiting connection, whatever the poll said, for the
    /// notice of an image that died after the socket's entry was looked at.
    fn accept(&mut self) -> io::Result<()> {
        loop {
            let stream = match self.service.listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            stream.set_nonblocking(true)?;
            if let Ok(tgid) = crate::r#unsafe::peer_process(&stream) {
                self.connections.push(Connection {
                    stream,
                    tgid,
                    bytes: Vec::new(),
                });
            }
        }
    }

    /// Seize the thread of process `tgid` that asked for `request` on
    /// `stream`. Its reply comes once it is held.
    fn hold(&mut self, mut stream: UnixStream, tgid: libc::pid_t, request: ExecAttachRequest) {
        // The process's own descriptor comes first: without it nothing could
        // follow the new image, so the exec is refused while it still can be.
        let seized = crate::r#unsafe::open_pidfd(tgid).and_then(|pidfd| {
            let pid = caller_thread(tgid, request.tid)?;
            seize(pid)?;
            Ok((pidfd, pid))
        });
        match seized {
            Ok((pidfd, pid)) => {
                self.quiet_turns = 0;
                self.windows.push(Window {
                    pid,
                    tgid,
                    pidfd,
                    stream,
                    request,
                    phase: Phase::Seized,
                    stops: 0,
                });
            }
            Err(error) => {
                tracing::warn!(tgid, %error, "exec service: the caller could not be seized");
                let _ = stream.write_all(&[REPLY_SEIZE_REFUSED]);
            }
        }
    }

    /// The death of prepared image `tgid`, if it has not been heard of since.
    fn judge(&mut self, tgid: libc::pid_t) -> io::Result<()> {
        let Some(at) = self.prepared.iter().position(|image| image.tgid == tgid) else {
            return Ok(());
        };
        if tgid == self.leader {
            // It can have died after its own entry was looked at.
            self.collect_leader()?;
            if self.exited.is_none() {
                return Ok(());
            }
        }
        let image = self.prepared.remove(at);
        let status = if tgid == self.leader {
            self.exited
        } else {
            exit_status(&image.pidfd, tgid)
        };
        if let Some(failure) = death_before_adoption(&image, status) {
            self.fail(failure);
        }
        Ok(())
    }

    /// What the end of `window` means for the run.
    fn conclude(&mut self, window: Window, outcome: Outcome) {
        let (tgid, stops) = (window.tgid, window.stops);
        let (kind, reason) = match outcome {
            Outcome::Rearmed => {
                tracing::debug!(tgid, stops, "exec service: new image prepared");
                self.prepared.push(Prepared {
                    tgid,
                    pidfd: window.pidfd,
                    started: false,
                    looks: 0,
                });
                return;
            }
            Outcome::Released(why) => {
                tracing::debug!(tgid, stops, why, "exec service: the caller goes on");
                return;
            }
            Outcome::Died(status) => {
                tracing::debug!(tgid, stops, "exec service: the caller died while held");
                // This tracer is also the leader's parent, so what it
                // collected from that thread is the leader's status. Another
                // thread's is its own.
                if status.is_some() && window.pid == self.leader {
                    self.exited = status;
                }
                return;
            }
            Outcome::Refused(reason) => (ExecAttachFailureKind::ImageRefused, reason),
            Outcome::Killed(reason) => (ExecAttachFailureKind::CallerEnded, reason),
            Outcome::Lost => (
                ExecAttachFailureKind::CallerEnded,
                "it left its stop and did not die".to_owned(),
            ),
        };
        // The caller is still held, and `finish` kills it. The run hears why
        // first: whoever watches for its exit would otherwise find a process
        // that ended for no reason anyone gave.
        self.fail(ExecAttachFailure {
            process: tgid,
            kind,
            reason,
        });
        self.windows.push(window);
    }

    fn fail(&mut self, failure: ExecAttachFailure) {
        self.failed = true;
        (self.service.on_failure)(failure);
    }

    /// The leader's wait result. After a failure the run is ended first: nobody
    /// would let a held caller go, an image nobody adopted runs outside its
    /// runtime, and the leader can wait for either for good. All of them are
    /// dead when this returns, unless one outlived its SIGKILL for
    /// [`KILL_BOUND`]. The leader has that time for itself, whatever the others
    /// took; an error says that it outlived it.
    fn finish(mut self) -> io::Result<ChildWait> {
        let give_up = Instant::now() + KILL_BOUND;
        if self.failed {
            // All at once, so that one bound is enough for all.
            let held = self.windows.iter().map(|window| &window.pidfd);
            for pidfd in held.chain(self.prepared.iter().map(|image| &image.pidfd)) {
                crate::r#unsafe::signal_process(pidfd, libc::SIGKILL);
            }
            for window in &mut self.windows {
                let status = window.abandon(give_up);
                if window.pid == self.leader && self.exited.is_none() {
                    self.exited = status;
                }
            }
            let held = self.windows.iter().map(|window| &window.pidfd);
            for pidfd in held.chain(self.prepared.iter().map(|image| &image.pidfd)) {
                await_death(pidfd, give_up);
            }
        }
        let status = match self.exited {
            Some(status) => status,
            None => self.end_leader()?,
        };
        let [(_, stdout), (_, stderr)] = self.pipes;
        Ok(if self.capture_output {
            ChildWait::Output(Output {
                status,
                stdout,
                stderr,
            })
        } else {
            ChildWait::Status(status)
        })
    }

    /// Kills the leader and collects its status.
    fn end_leader(&mut self) -> io::Result<ExitStatus> {
        let give_up = Instant::now() + KILL_BOUND;
        crate::r#unsafe::signal_process(&self.leader_pidfd, libc::SIGKILL);
        while Instant::now() < give_up {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the run's first process did not end when it was killed",
        ))
    }
}

/// Waits until the process of `pidfd` is dead, whether or not its parent has
/// collected it, or until `give_up`.
fn await_death(pidfd: &OwnedFd, give_up: Instant) {
    let mut fds = [libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    loop {
        // Rounded up, so that the last wait isn't a spin.
        let left = give_up.saturating_duration_since(Instant::now());
        let left = left.as_millis() as libc::c_int + 1;
        match crate::r#unsafe::poll_descriptors(&mut fds, left) {
            1 => return,
            0 => break tracing::warn!("exec service: a process outlived its SIGKILL"),
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return,
        }
    }
}

/// A notice from process `tgid`, with the `reason` that came after it; returns
/// the failure it reports, if any. Only an image this service prepared, and
/// that has not said how it ended, has anything to say.
fn notice_from(
    tgid: libc::pid_t,
    notice: ExecAttachNotice,
    reason: &str,
    prepared: &mut Vec<Prepared>,
) -> Option<ExecAttachFailure> {
    let Some(at) = prepared.iter().position(|image| image.tgid == tgid) else {
        tracing::warn!(
            tgid,
            ?notice,
            "exec service: a notice from no prepared image"
        );
        return None;
    };
    match notice {
        ExecAttachNotice::Started => {
            prepared[at].started = true;
            None
        }
        ExecAttachNotice::Adopted => {
            prepared.remove(at);
            None
        }
        ExecAttachNotice::InstallFailed { .. } => {
            prepared.remove(at);
            Some(ExecAttachFailure {
                process: tgid,
                kind: ExecAttachFailureKind::InstallFailed,
                reason: reason.to_owned(),
            })
        }
    }
}

/// Whether the death of a prepared `image` that never said it was adopted ends
/// the run, and why; `status` is `None` where it could not be read.
///
/// An image that ended before its runtime started ran outside it, so no such
/// end is the guest's own, not even a clean exit: the loader may have skipped
/// the runtime. Once the runtime started, no guest program has run outside it,
/// and only the runtime's installation can go wrong. A signal that no fault
/// raises was sent by someone then, and the process dies of it as it would on
/// Linux; every other end is a failed installation.
fn death_before_adoption(
    image: &Prepared,
    status: Option<ExitStatus>,
) -> Option<ExecAttachFailure> {
    let signal = status.and_then(|status| status.signal());
    // A runtime that gives up aborts itself.
    let sent = signal.is_some_and(|signal| !is_fault(signal) && signal != libc::SIGABRT);
    if image.started && sent {
        tracing::debug!(
            tgid = image.tgid,
            signal,
            "exec service: the image was killed"
        );
        return None;
    }
    let ended = match status {
        Some(status) => format!("it ended with {status}"),
        None => "it ended, and its exit status could not be read,".to_owned(),
    };
    let (kind, reason) = if image.started {
        (
            ExecAttachFailureKind::InstallFailed,
            format!("{ended} before its runtime finished installing"),
        )
    } else {
        let cause = if signal == Some(libc::SIGSYS) {
            "its loader or a constructor made a call the exec window can't serve, or a seccomp \
             filter ended it"
        } else {
            "its loader could not load a library or skipped the runtime, a constructor ended it, \
             or another process killed it"
        };
        (
            ExecAttachFailureKind::DiedBeforeRuntime,
            format!("{ended} before its runtime started, so it ran outside the runtime: {cause}"),
        )
    };
    Some(ExecAttachFailure {
        process: image.tgid,
        kind,
        reason,
    })
}

/// The failure for a process still held for its exec (`started` is `None`), or
/// whose new image is still starting, once the run's first process has gone,
/// its output has closed and the wait for the others has run out.
fn still_starting(process: libc::pid_t, started: Option<bool>) -> ExecAttachFailure {
    let (kind, what) = match started {
        None => (
            ExecAttachFailureKind::CallerEnded,
            "it was still held for its exec",
        ),
        Some(false) => (
            ExecAttachFailureKind::DiedBeforeRuntime,
            "it had not started its runtime",
        ),
        Some(true) => (
            ExecAttachFailureKind::InstallFailed,
            "its runtime was still installing",
        ),
    };
    ExecAttachFailure {
        process,
        kind,
        reason: format!(
            "{what} {} seconds after the run's first process exited and its output closed",
            RPC_CONNECTION_DRAIN_TIMEOUT.as_secs()
        ),
    }
}

/// The exit status of a dead process that is not this one's child. A zombie
/// shows it in `/proc/<tgid>/stat`, to this process, which was allowed to
/// trace it; one already reaped shows it through its pidfd, from Linux 6.15.
fn exit_status(pidfd: &OwnedFd, tgid: libc::pid_t) -> Option<ExitStatus> {
    let shown = std::fs::read_to_string(format!("/proc/{tgid}/stat"))
        .ok()
        .and_then(|stat| zombie_status(&stat));
    // Still there after the read, so the ID was still this process's.
    if shown.is_some() && crate::r#unsafe::pidfd_unreaped(pidfd) {
        return shown;
    }
    crate::r#unsafe::pidfd_exit_status(pidfd).map(ExitStatus::from_raw)
}

/// The exit code of a dead process's `stat` line (its last field, `exit_code`,
/// the 52nd), whether its parent still has to collect it (`Z`) or is just doing
/// so (`X`); `None` for a line of any other state.
fn zombie_status(stat: &str) -> Option<ExitStatus> {
    // The command, in parentheses, can hold spaces and parentheses itself.
    let mut fields = stat[stat.rfind(')')? + 1..].split_ascii_whitespace();
    if !matches!(fields.next()?, "Z" | "X") {
        return None;
    }
    fields.nth(48)?.parse().ok().map(ExitStatus::from_raw)
}

/// Whether process `tgid` is stopped, by a signal or by a tracer.
fn is_stopped(tgid: libc::pid_t) -> bool {
    let stat = std::fs::read_to_string(format!("/proc/{tgid}/stat")).unwrap_or_default();
    // The state follows the command, whose parentheses can hold others.
    stat.rsplit(')')
        .next()
        .is_some_and(|rest| matches!(rest.trim_start().chars().next(), Some('T' | 't')))
}

/// How one attach window ended.
enum Outcome {
    /// The new image is prepared and running.
    Rearmed,
    /// The caller goes on in its old image, for this reason.
    Released(&'static str),
    /// The caller died while held; its status if this tracer collected it.
    Died(Option<ExitStatus>),
    /// The new image cannot run with the runtime, so it was ended before its
    /// first instruction.
    Refused(String),
    /// A protocol break, so the caller was ended.
    Killed(String),
    /// A request found the caller not stopped any more. Only a SIGKILL takes a
    /// thread out of a stop this tracer holds it in, so its death is still to
    /// come.
    Lost,
}

/// A ptrace request that failed.
impl From<io::Error> for Outcome {
    fn from(error: io::Error) -> Self {
        if error.raw_os_error() == Some(libc::ESRCH) {
            Self::Lost
        } else {
            Self::Killed(error.to_string())
        }
    }
}

/// A new image that can't run under the runtime.
impl From<String> for Outcome {
    fn from(reason: String) -> Self {
        Self::Refused(reason)
    }
}

/// What one look at a held caller found.
enum Step {
    /// No new stop.
    Quiet,
    /// One stop served.
    Moved,
    Ended(Outcome),
}

/// What a wait status says about a seized thread.
enum Stop {
    /// A syscall's entry or exit.
    Syscall,
    /// The exec succeeded; its exit stop comes next.
    Exec,
    /// The interrupt's trap, or SIGCONT's after a group stop.
    Trap,
    /// A group stop: the thread is stopped until SIGCONT.
    Group,
    /// A signal is about to be delivered.
    Signal(libc::c_int),
    /// The thread is about to exit.
    Exiting,
    /// The thread is gone; its status, unless something else collected it.
    Gone(Option<ExitStatus>),
}

/// Where a seized caller is.
enum Phase {
    /// Seized, not yet held: the interrupt's trap is still to come.
    Seized,
    /// Its runtime makes its last few calls and the exec.
    Stepping {
        bootstrap: File,
        last_entry: i64,
        others: u32,
    },
    /// The exec succeeded.
    Executed { bootstrap: File },
    /// The new image makes the injected calls.
    Preparing(Box<Preparation>),
    /// Something killed it, so its end is all that is still to come.
    Dying,
}

/// The preparation of a new image, stopped at its exec's exit.
struct Preparation {
    /// The registers it starts with.
    saved: libc::user_regs_struct,
    calls: Vec<Call>,
    /// The call being made, and whether its entry stop has passed.
    at: usize,
    entered: bool,
}

/// One syscall the new image makes before its first instruction.
struct Call {
    number: i64,
    args: [u64; 6],
    /// The `syscall` instruction that makes it.
    ip: u64,
    /// The IP it shows a seccomp filter, where that isn't `ip`'s own.
    entry_ip: Option<u64>,
    /// Why the new image can't run after this result, if it can't.
    refusal: fn(i64) -> Option<String>,
}

/// One seized caller.
struct Window {
    /// The tracee's thread ID in this process's PID namespace.
    pid: libc::pid_t,
    /// Its thread group's ID.
    tgid: libc::pid_t,
    pidfd: OwnedFd,
    /// Where it waits for its reply.
    stream: UnixStream,
    request: ExecAttachRequest,
    phase: Phase,
    stops: u32,
}

/// Seizes thread `pid` and asks it to stop.
fn seize(pid: libc::pid_t) -> io::Result<()> {
    tracee::command(tracee::Command::Seize(OPTIONS), pid)?;
    tracee::command(tracee::Command::Interrupt, pid).inspect_err(|_| {
        let _ = tracee::command(tracee::Command::Detach(0), pid);
    })
}

impl Window {
    /// The caller entered an exec, which renumbers a thread other than the
    /// leader to `tgid` when it succeeds.
    fn exec_entered(&self) -> bool {
        match self.phase {
            Phase::Stepping { last_entry, .. } => is_exec(last_entry),
            _ => false,
        }
    }

    /// The caller's next stop, if it has reached one.
    fn next_stop(&mut self) -> io::Result<Option<Stop>> {
        let status = loop {
            let error = match tracee::poll_status(self.pid) {
                Ok(Some(status)) => break status,
                Ok(None) => return Ok(None),
                Err(error) => error,
            };
            match error.raw_os_error() {
                Some(libc::EINTR) => {}
                // A successful exec gives the thread the thread group's ID
                // (de_thread). Waiting for the old ID would never end: Linux
                // wakes only the waiters for the ID a stop is reported under.
                Some(libc::ECHILD) if self.exec_entered() && self.pid != self.tgid => {
                    self.pid = self.tgid
                }
                // The leader's own status can be collected as its parent.
                Some(libc::ECHILD) => return Ok(Some(Stop::Gone(None))),
                _ => return Err(error),
            }
        };
        if !libc::WIFSTOPPED(status) {
            return Ok(Some(Stop::Gone(Some(ExitStatus::from_raw(status)))));
        }
        self.stops += 1;
        let signal = libc::WSTOPSIG(status);
        Ok(Some(match status >> 16 {
            libc::PTRACE_EVENT_STOP if signal == libc::SIGTRAP => Stop::Trap,
            libc::PTRACE_EVENT_STOP => Stop::Group,
            libc::PTRACE_EVENT_EXIT => Stop::Exiting,
            libc::PTRACE_EVENT_EXEC => Stop::Exec,
            _ if signal == SYSCALL_STOP => Stop::Syscall,
            _ => Stop::Signal(signal),
        }))
    }

    /// Takes the caller through its next stop, if it has reached one.
    fn advance(&mut self, service: &ExecAttachService) -> Step {
        match self.next_stop() {
            Ok(Some(stop)) => self.take(stop, service),
            Ok(None) => Step::Quiet,
            Err(error) => self.end(Outcome::from(error)),
        }
    }

    fn take(&mut self, stop: Stop, service: &ExecAttachService) -> Step {
        match self.serve(stop, service) {
            Ok(()) => Step::Moved,
            Err(outcome @ (Outcome::Refused(_) | Outcome::Killed(_) | Outcome::Lost)) => {
                self.end(outcome)
            }
            Err(outcome) => Step::Ended(outcome),
        }
    }

    /// The caller can't go on from this stop, for `outcome`. It stays held
    /// until the run has been told (`Run::conclude`).
    ///
    /// Unless something else killed it first. Then it left the stop it
    /// reported, and what went wrong here can follow from that, so its own
    /// death is what counts: its exit stop is waiting already, or is still to
    /// come. Only a held caller's registers can be read, so a caller that
    /// shows them was held when it went wrong.
    fn end(&mut self, outcome: Outcome) -> Step {
        if !matches!(outcome, Outcome::Lost) {
            if let Ok(Some(stop @ (Stop::Exiting | Stop::Gone(_)))) = self.next_stop() {
                return Step::Ended(self.death(stop));
            }
            let held = tracee::registers(self.pid);
            if !held.is_err_and(|error| error.raw_os_error() == Some(libc::ESRCH)) {
                return Step::Ended(outcome);
            }
        }
        self.phase = Phase::Dying;
        Step::Moved
    }

    /// The caller's own death, at its exit stop or after it.
    fn death(&self, stop: Stop) -> Outcome {
        if let Stop::Gone(status) = stop {
            return Outcome::Died(status);
        }
        let _ = tracee::command(tracee::Command::Detach(0), self.pid);
        Outcome::Died(None)
    }

    /// Lets a caller that was killed end, wherever it is, by `give_up`; its
    /// status if this tracer collected it.
    fn abandon(&mut self, give_up: Instant) -> Option<ExitStatus> {
        // Linux drops a signal to a process that is already ending, so one held
        // at its exit stop leaves it only this way. Anywhere else the SIGKILL
        // has taken it out of its stop, and its exit stop waits for this tracer.
        let _ = tracee::command(tracee::Command::Detach(libc::SIGKILL), self.pid);
        while Instant::now() < give_up {
            match self.next_stop() {
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                Ok(Some(Stop::Gone(status))) => return status,
                Err(_) => return None,
                Ok(Some(_)) => {
                    let _ = tracee::command(tracee::Command::Detach(libc::SIGKILL), self.pid);
                }
            }
        }
        None
    }

    fn resume(&self, signal: libc::c_int) -> io::Result<()> {
        tracee::command(tracee::Command::ToSyscall(signal), self.pid)
    }

    /// Serves one stop; `Err` is how the window ended. Whatever the phase, a
    /// signal goes on to the caller, a group stop lasts until SIGCONT, and a
    /// death is the caller's own. Only a fault of the injected calls is not.
    fn serve(&mut self, stop: Stop, service: &ExecAttachService) -> Result<(), Outcome> {
        match stop {
            Stop::Gone(_) | Stop::Exiting => return Err(self.death(stop)),
            Stop::Group => tracee::command(tracee::Command::Listen, self.pid)?,
            Stop::Signal(signal) => {
                // A fault's signal has a code above 0, which another process
                // can't send. The new image has run nothing of its own yet.
                if let Phase::Preparing(preparation) = &self.phase
                    && is_fault(signal)
                    && tracee::signal_code(self.pid)? > 0
                {
                    return Err(Outcome::Refused(format!(
                        "call {}, which prepares the new image, raised a fault ({})",
                        preparation.calls[preparation.at].number,
                        ExitStatus::from_raw(signal)
                    )));
                }
                self.resume(signal)?;
            }
            Stop::Trap => {
                if matches!(self.phase, Phase::Seized) {
                    self.held()?;
                }
                self.resume(0)?;
            }
            Stop::Exec => {
                match std::mem::replace(&mut self.phase, Phase::Dying) {
                    Phase::Stepping { bootstrap, .. } => self.phase = Phase::Executed { bootstrap },
                    _ => return Err(Outcome::Killed("it executed out of turn".to_owned())),
                }
                // This service is the only witness that the exec succeeded,
                // since the thread that asked for it never came back.
                if let Some(table) = service.lifecycle
                    && let Some(pid) = innermost_id(Path::new(&format!("/proc/{}", self.tgid)))
                {
                    crate::fork::lifecycle_table::image_replaced_by_pid(table, pid);
                }
                self.resume(0)?;
            }
            Stop::Syscall => {
                let (operation, value, error) = self.syscall_info()?;
                self.syscall(operation, value, error, service)?;
            }
        }
        Ok(())
    }

    /// The caller is held, so what it hands to its new image can be checked;
    /// only then may it execute.
    fn held(&mut self) -> Result<(), Outcome> {
        let bootstrap = match open_bootstrap(self.pid, self.request.bootstrap_fd) {
            Ok(bootstrap) => bootstrap,
            Err(why) => {
                tracing::warn!(tgid = self.tgid, why, "exec service: bootstrap refused");
                let _ = self.stream.write_all(&[REPLY_BOOTSTRAP_REFUSED]);
                tracee::command(tracee::Command::Detach(0), self.pid)?;
                return Err(Outcome::Released("its bootstrap was refused"));
            }
        };
        self.stream
            .write_all(&[REPLY_ATTACHED])
            .map_err(|_| Outcome::Killed("its reply could not be written".to_owned()))?;
        self.phase = Phase::Stepping {
            bootstrap,
            last_entry: -1,
            others: 0,
        };
        Ok(())
    }

    /// The stop's (operation, number or return value, error flag), from
    /// PTRACE_GET_SYSCALL_INFO.
    fn syscall_info(&self) -> io::Result<(u8, i64, bool)> {
        let info = tracee::syscall_info(self.pid)?;
        let word = i64::from_ne_bytes(info[24..32].try_into().expect("8 bytes"));
        Ok((info[0], word, info[32] != 0))
    }

    /// A syscall's entry (`value` is its number) or exit (its result).
    fn syscall(
        &mut self,
        operation: u8,
        value: i64,
        error: bool,
        service: &ExecAttachService,
    ) -> Result<(), Outcome> {
        let entry = match operation {
            SYSCALL_INFO_ENTRY => true,
            SYSCALL_INFO_EXIT => false,
            _ => return Err(Outcome::Killed("it left its syscall stop".to_owned())),
        };
        match &mut self.phase {
            Phase::Stepping {
                last_entry, others, ..
            } if entry => {
                *last_entry = value;
                if !is_exec(value) {
                    *others += 1;
                    if *others > MAX_WINDOW_SYSCALLS {
                        return Err(Outcome::Killed(format!(
                            "the runtime made more than {MAX_WINDOW_SYSCALLS} syscalls between \
                             its exec request and the exec"
                        )));
                    }
                }
            }
            // The exec failed: detach here, and the kernel's errno returns to
            // the caller.
            Phase::Stepping { last_entry, .. }
                if is_exec(*last_entry) && error && !RESTART_CODES.contains(&value) =>
            {
                tracee::command(tracee::Command::Detach(0), self.pid)?;
                return Err(Outcome::Released("the exec failed"));
            }
            Phase::Stepping { .. } | Phase::Seized => {}
            // The exec's exit stop, in the new image.
            Phase::Executed { bootstrap } if !entry => {
                let preparation = prepare(self.pid, &self.request, bootstrap, service)?;
                self.phase = Phase::Preparing(Box::new(preparation));
                return self.next_call();
            }
            Phase::Preparing(_) => return self.injected(entry, value),
            Phase::Executed { .. } | Phase::Dying => {
                return Err(Outcome::Killed("it made a call out of turn".to_owned()));
            }
        }
        Ok(self.resume(0)?)
    }

    /// Makes the preparation's next call. After the last one the image starts:
    /// with its entry registers and the guest's mask, and untraced.
    fn next_call(&mut self) -> Result<(), Outcome> {
        let Phase::Preparing(preparation) = &mut self.phase else {
            return Ok(());
        };
        let Some(call) = preparation.calls.get(preparation.at) else {
            tracee::set_registers(self.pid, &preparation.saved)?;
            let mask = self.request.mask & !(1_u64 << (libc::SIGSYS - 1));
            tracee::set_signal_mask(self.pid, mask)?;
            tracee::command(tracee::Command::Detach(0), self.pid)?;
            return Err(Outcome::Rearmed);
        };
        preparation.entered = false;
        let mut registers = preparation.saved;
        registers.rax = call.number as u64;
        // No syscall, so no signal restarts one.
        registers.orig_rax = u64::MAX;
        registers.rdi = call.args[0];
        registers.rsi = call.args[1];
        registers.rdx = call.args[2];
        registers.r10 = call.args[3];
        registers.r8 = call.args[4];
        registers.r9 = call.args[5];
        registers.rip = call.ip;
        tracee::set_registers(self.pid, &registers)?;
        Ok(self.resume(0)?)
    }

    /// The entry or exit stop of the preparation's current call.
    fn injected(&mut self, entry: bool, value: i64) -> Result<(), Outcome> {
        let Phase::Preparing(preparation) = &mut self.phase else {
            return Ok(());
        };
        let call = &preparation.calls[preparation.at];
        if entry == preparation.entered || (entry && value != call.number) {
            return Err(Outcome::Killed(format!(
                "the injected call {} stopped out of turn, with {value}",
                call.number
            )));
        }
        if entry {
            preparation.entered = true;
            if let Some(entry_ip) = call.entry_ip {
                let mut registers = tracee::registers(self.pid)?;
                registers.rip = entry_ip;
                tracee::set_registers(self.pid, &registers)?;
            }
            return Ok(self.resume(0)?);
        }
        // A filter that traps a call, or ends its process, leaves its number for
        // a result, which none of these calls returns.
        if value == call.number {
            return Err(Outcome::Refused(format!(
                "a seccomp filter of the guest's own stopped call {value}, which prepares the \
                 new image"
            )));
        }
        if let Some(reason) = (call.refusal)(value) {
            return Err(Outcome::Refused(reason));
        }
        preparation.at += 1;
        self.next_call()
    }
}

/// The successor bootstrap that descriptor `fd` of the held thread `pid`
/// names, if it is one its runtime wrote. The thread's siblings still run, and
/// they share its descriptors, so the number alone proves nothing: the file is
/// sealed, its first page is the caller's own gate page, and its second page
/// holds the exec window's action and nothing out of format. Those two pages
/// are all of it that runs or answers before the new image's runtime checks the
/// rest.
fn open_bootstrap(pid: libc::pid_t, fd: i32) -> Result<File, &'static str> {
    let bootstrap = File::open(format!("/proc/{pid}/fd/{fd}"))
        .map_err(|_| "its descriptor is closed or names no file")?;
    let sealed = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if crate::r#unsafe::file_seals(&bootstrap) & sealed != sealed {
        return Err("its descriptor does not name a sealed file");
    }
    let mut gate_page = [0_u8; FIXED_GATE_BYTES as usize];
    let mut own_gate_page = gate_page;
    let mut answer_page = [0_u8; SUCCESSOR_ANSWER_PAGE_BYTES];
    bootstrap
        .read_exact_at(&mut gate_page, 0)
        .and_then(|()| bootstrap.read_exact_at(&mut answer_page, FIXED_GATE_BYTES))
        .map_err(|_| "its file is too short")?;
    File::open(format!("/proc/{pid}/mem"))
        .and_then(|memory| memory.read_exact_at(&mut own_gate_page, FIXED_GATE_BASE))
        .map_err(|_| "the caller has no gate page to compare it with")?;
    if gate_page != own_gate_page {
        return Err("its first page is not the caller's gate page");
    }
    match answer_page_format_error(&answer_page) {
        Some(why) => Err(why),
        None => Ok(bootstrap),
    }
}

/// Check the new image, stopped at its exec's exit, and list the calls that
/// prepare it: map the gate page and the answer page from its bootstrap at
/// their fixed address, install the exec window's SIGSYS action, and enable TSC
/// reads where faulting was on. Fails with why the image can't run under the
/// runtime.
fn prepare(
    pid: libc::pid_t,
    request: &ExecAttachRequest,
    bootstrap: &File,
    service: &ExecAttachService,
) -> Result<Preparation, Outcome> {
    let refused = |why: &str| Outcome::Refused(why.to_owned());
    let saved = tracee::registers(pid)?;
    let auxv = read_auxv(pid)
        .map_err(|_| refused("the kernel withholds the new image's memory from the launcher"))?;
    let aux = |key: u64| auxv.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    if aux(libc::AT_SECURE).unwrap_or(0) != 0 {
        return Err(refused(
            "the new image runs in secure-execution mode: its loader ignores LD_PRELOAD, so the \
             runtime would never load and the image would run outside it",
        ));
    }
    let image = File::open(format!("/proc/{pid}/exe")).map_err(|e| e.to_string())?;
    check_image(&image)?;
    check_environment(pid, &service.runtime)?;
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    let runtime = service
        .runtime
        .strip_prefix("/")
        .unwrap_or(&service.runtime);
    if !root.join(runtime).is_file() {
        return Err(refused(
            "the runtime library is not reachable under the new image's root, so its loader could \
             not load it",
        ));
    }
    // The exec ended the caller's siblings and gave the new image its own
    // descriptor table, so what the number names now is what gets mapped.
    let same = std::fs::metadata(format!("/proc/{pid}/fd/{}", request.bootstrap_fd))
        .and_then(|now| {
            let held = bootstrap.metadata()?;
            Ok((now.dev(), now.ino()) == (held.dev(), held.ino()))
        })
        .unwrap_or(false);
    if !same {
        return Err(refused(
            "another thread closed or replaced the successor bootstrap's descriptor before the \
             exec",
        ));
    }
    let vdso = aux(libc::AT_SYSINFO_EHDR).ok_or_else(|| refused("the new image has no vDSO"))?;
    let syscall_ip = vdso + service.vdso_syscall_offset;
    if tracee::peek(pid, syscall_ip)? as u16 != 0x050f {
        return Err(refused("the new image's vDSO differs from the launcher's"));
    }
    // One mapping of the bootstrap's pages 0 and 1: the gate page at the
    // fixed address, and the exec window's answer page right after it,
    // where the window reads it. The vDSO's `syscall` runs the mapping
    // with its entry IP set to the native gate's return address, which the
    // inherited filter admits: seccomp reads the IP after the entry stop.
    let mut calls = vec![
        Call {
            number: libc::SYS_mmap,
            args: [
                FIXED_GATE_BASE,
                2 * FIXED_GATE_BYTES,
                (libc::PROT_READ | libc::PROT_EXEC) as u64,
                (libc::MAP_PRIVATE | libc::MAP_FIXED_NOREPLACE) as u64,
                request.bootstrap_fd as u64,
                0,
            ],
            ip: syscall_ip,
            entry_ip: Some(NATIVE_GATE_RETURN),
            refusal: |mapped| {
                if mapped == -i64::from(libc::EEXIST) {
                    Some(
                        "the new image already maps the fixed gate address or the answer page \
                         after it"
                            .to_owned(),
                    )
                } else {
                    (mapped != FIXED_GATE_BASE as i64).then(|| {
                        format!("mapping the gate page into the new image failed ({mapped})")
                    })
                }
            },
        },
        Call {
            number: libc::SYS_rt_sigaction,
            args: [libc::SIGSYS as u64, FIXED_WINDOW_PASS_ACTION, 0, 8, 0, 0],
            ip: NATIVE_GATE_SYSCALL,
            entry_ip: None,
            refusal: |result| {
                (result != 0).then(|| {
                    format!("installing the exec window's SIGSYS action failed ({result})")
                })
            },
        },
    ];
    if request.flags & FLAG_TSC_FAULTING != 0 {
        calls.push(Call {
            number: libc::SYS_prctl,
            args: [
                libc::PR_SET_TSC as u64,
                libc::PR_TSC_ENABLE as u64,
                0,
                0,
                0,
                0,
            ],
            ip: NATIVE_GATE_SYSCALL,
            entry_ip: None,
            refusal: |result| {
                (result != 0)
                    .then(|| format!("enabling TSC reads in the new image failed ({result})"))
            },
        });
    }
    Ok(Preparation {
        saved,
        calls,
        at: 0,
        entered: false,
    })
}

/// Whether Linux raises `signal` for what a thread itself does, such as an
/// instruction that faults or a call that a seccomp filter traps.
fn is_fault(signal: libc::c_int) -> bool {
    matches!(
        signal,
        libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE | libc::SIGTRAP | libc::SIGSYS
    )
}

fn is_exec(number: i64) -> bool {
    number == libc::SYS_execve || number == libc::SYS_execveat
}

/// The ID a task has in its own PID namespace: the innermost entry of the
/// `NSpid` line under its `/proc` directory `task`, which holds in every
/// namespace arrangement between the launcher and the guest.
fn innermost_id(task: &Path) -> Option<i32> {
    std::fs::read_to_string(task.join("status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("NSpid:"))
        .and_then(|ids| ids.split_whitespace().last())
        .and_then(|id| id.parse().ok())
}

/// The thread of process `tgid` whose ID in its own PID namespace is `tid`.
fn caller_thread(tgid: libc::pid_t, tid: i32) -> io::Result<libc::pid_t> {
    for entry in std::fs::read_dir(format!("/proc/{tgid}/task"))? {
        let entry = entry?;
        let Some(thread) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        if innermost_id(&entry.path()) == Some(tid) {
            return Ok(thread);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("process {tgid} has no thread {tid}"),
    ))
}

fn read_auxv(pid: libc::pid_t) -> io::Result<Vec<(u64, u64)>> {
    let bytes = std::fs::read(format!("/proc/{pid}/auxv"))?;
    Ok(bytes
        .as_chunks::<16>()
        .0
        .iter()
        .map(|pair| {
            (
                u64::from_ne_bytes(pair[..8].try_into().expect("8 bytes")),
                u64::from_ne_bytes(pair[8..].try_into().expect("8 bytes")),
            )
        })
        .take_while(|(key, _)| *key != libc::AT_NULL)
        .collect())
}

/// Whether the image Linux started, `file`, can run under the runtime
/// (`image::check_image`).
fn check_image(file: &File) -> Result<(), String> {
    image::check_image(|bytes, offset| file.read_exact_at(bytes, offset))
        .map_err(|refusal| refusal.to_string())
}

/// The new image's loader must always load the runtime: each `LD_PRELOAD`
/// the image actually starts with names it first, and there is at least one.
/// That doesn't run it first, since glibc runs the first preloaded library's
/// constructor last, so constructors of the program's and the guest's
/// preloaded libraries run before it. The executing runtime writes them so,
/// but from memory that another thread can change before the kernel copies
/// it, so what the kernel copied is what gets checked.
fn check_environment(pid: libc::pid_t, runtime: &Path) -> Result<(), String> {
    let environment =
        std::fs::read(format!("/proc/{pid}/environ")).map_err(|error| error.to_string())?;
    if asks_for_audit(&environment) {
        return Err(AUDIT_REFUSED.to_owned());
    }
    if preloads_runtime_first(&environment, runtime) {
        Ok(())
    } else {
        Err(
            "the new image's LD_PRELOAD does not name the runtime first, so the runtime might \
             not load at all"
                .to_owned(),
        )
    }
}

/// Whether `environment` (NUL-separated entries) has an `LD_AUDIT` that names
/// anything.
fn asks_for_audit(environment: &[u8]) -> bool {
    environment
        .split(|byte| *byte == 0)
        .filter_map(|entry| entry.strip_prefix(b"LD_AUDIT="))
        .any(|value| !value.is_empty())
}

/// Whether `environment` (NUL-separated entries) has an `LD_PRELOAD`, and each
/// one it has names `runtime` first. A loader splits the value at colons and
/// spaces.
fn preloads_runtime_first(environment: &[u8], runtime: &Path) -> bool {
    let mut preloads = environment
        .split(|byte| *byte == 0)
        .filter_map(|entry| entry.strip_prefix(b"LD_PRELOAD="))
        .peekable();
    preloads.peek().is_some()
        && preloads.all(|value| {
            value.split(|byte| matches!(byte, b':' | b' ')).next()
                == Some(runtime.as_os_str().as_bytes())
        })
}

/// Offset in the vDSO of a `syscall` instruction: the first one that follows
/// a `mov eax, imm32` (a fallback's syscall number). The vDSO is the same
/// image in every 64-bit process on one kernel; `prepare` checks the bytes.
fn own_vdso_syscall_offset() -> io::Result<u64> {
    let maps = std::fs::read_to_string("/proc/self/maps")?;
    let line = maps
        .lines()
        .find(|line| line.ends_with("[vdso]"))
        .ok_or_else(|| io::Error::other("this process has no vDSO"))?;
    let range = line.split(' ').next().unwrap_or(line);
    let (start, end) = range
        .split_once('-')
        .ok_or_else(|| io::Error::other("unreadable vDSO line in /proc/self/maps"))?;
    let start = u64::from_str_radix(start, 16).map_err(io::Error::other)?;
    let end = u64::from_str_radix(end, 16).map_err(io::Error::other)?;
    let mut bytes = vec![0_u8; end.saturating_sub(start) as usize];
    File::open("/proc/self/mem")?.read_exact_at(&mut bytes, start)?;
    bytes
        .windows(7)
        .position(|w| w[0] == 0xb8 && w[3] == 0 && w[4] == 0 && w[5] == 0x0f && w[6] == 0x05)
        .map(|at| at as u64 + 5)
        .ok_or_else(|| io::Error::other("no syscall instruction in the vDSO"))
}

/// The service's loop, on real processes that execute real images.
#[cfg(test)]
mod real_exec_tests;

#[cfg(test)]
mod tests {
    use std::os::unix::process::CommandExt as _;
    use std::process::Command;

    use super::*;
    use crate::exec_attach_abi::image::names_audit_library;

    fn image(started: bool) -> Prepared {
        Prepared {
            tgid: 7,
            pidfd: crate::r#unsafe::open_pidfd(std::process::id() as libc::pid_t).unwrap(),
            started,
            looks: 0,
        }
    }

    #[test]
    fn only_a_signal_sent_to_a_started_runtime_is_the_guests_own_end() {
        let exit = |code: i32| Some(ExitStatus::from_raw(code << 8));
        let signal = |signal: i32| Some(ExitStatus::from_raw(signal));
        let kind = |started: bool, status: Option<ExitStatus>| {
            death_before_adoption(&image(started), status).map(|failure| failure.kind)
        };
        for (status, sent) in [
            (exit(0), false),
            (exit(127), false),
            (signal(libc::SIGSEGV), false),
            (signal(libc::SIGABRT | 0x80), false),
            (signal(libc::SIGSYS), false),
            (None, false),
            (signal(libc::SIGKILL), true),
            (signal(libc::SIGTERM), true),
        ] {
            assert_eq!(
                kind(false, status),
                Some(ExecAttachFailureKind::DiedBeforeRuntime),
                "{status:?}"
            );
            assert_eq!(
                kind(true, status),
                (!sent).then_some(ExecAttachFailureKind::InstallFailed),
                "{status:?}"
            );
        }
    }

    #[test]
    fn a_zombies_status_is_its_last_stat_field() {
        let line = |state: &str, code: i32| {
            format!("41 (a ) Z 9 (b) {state} 1{} {code}\n", " 0".repeat(47))
        };
        assert_eq!(
            zombie_status(&line("Z", 0x1f)),
            Some(ExitStatus::from_raw(0x1f))
        );
        assert_eq!(
            zombie_status(&line("Z", 0x7f00)),
            Some(ExitStatus::from_raw(0x7f00))
        );
        assert_eq!(zombie_status(&line("S", 0)), None);
        assert_eq!(zombie_status("41 (short) Z 1 2"), None);
    }

    /// The two ways to a non-child's status, on a real process: this test's
    /// own child, first as a zombie and then reaped.
    #[test]
    fn a_dead_processs_status_is_read_before_and_after_its_reaping() {
        let mut child = Command::new("/bin/sh")
            .arg0("sh")
            .args(["-c", "exit 41"])
            .spawn()
            .unwrap();
        let tgid = child.id() as libc::pid_t;
        let pidfd = crate::r#unsafe::open_pidfd(tgid).unwrap();
        let mut entry = [libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        assert_eq!(crate::r#unsafe::poll_descriptors(&mut entry, -1), 1);
        assert_eq!(
            exit_status(&pidfd, tgid).and_then(|status| status.code()),
            Some(41)
        );
        child.wait().unwrap();
        // From Linux 6.15 the pidfd still knows; before that nothing does.
        // Never another answer.
        let reaped = exit_status(&pidfd, tgid).map(|status| status.code());
        assert!(matches!(reaped, None | Some(Some(41))), "{reaped:?}");
    }

    #[test]
    fn every_preload_has_to_name_the_runtime_first() {
        let first =
            |environment: &[u8]| preloads_runtime_first(environment, Path::new("/r/lib.so"));
        for accepted in [
            &b"A=1\0LD_PRELOAD=/r/lib.so\0B=2\0"[..],
            b"LD_PRELOAD=/r/lib.so:/g/other.so\0",
            b"LD_PRELOAD=/r/lib.so /g/other.so\0LD_PRELOAD=/r/lib.so\0",
        ] {
            assert!(first(accepted), "{}", String::from_utf8_lossy(accepted));
        }
        for refused in [
            &b""[..],
            b"A=1\0",
            b"LD_PRELOAD=\0",
            b"LD_PRELOAD=/g/other.so:/r/lib.so\0",
            b"LD_PRELOAD=:/r/lib.so\0",
            b"LD_PRELOAD=/r/lib.so.1\0",
            b"LD_PRELOAD=/r/lib.so\0LD_PRELOAD=/g/other.so\0",
            b"XLD_PRELOAD=/r/lib.so\0",
        ] {
            assert!(!first(refused), "{}", String::from_utf8_lossy(refused));
        }
    }

    #[test]
    fn an_audit_library_is_seen_in_the_environment_and_in_the_image() {
        for (environment, asks) in [
            (&b"A=1\0LD_AUDIT=/g/audit.so\0"[..], true),
            (b"LD_AUDIT=\0A=1\0", false),
            (b"XLD_AUDIT=/g/audit.so\0", false),
            (b"", false),
        ] {
            let shown = String::from_utf8_lossy(environment);
            assert_eq!(asks_for_audit(environment), asks, "{shown}");
        }
        let dynamic = |tags: &[u64]| -> Vec<u8> {
            tags.iter()
                .flat_map(|tag| [tag.to_le_bytes(), 9_u64.to_le_bytes()].concat())
                .collect()
        };
        assert_eq!(
            names_audit_library(&dynamic(&[1, 0x6fff_fefc, 0])),
            Some(true)
        );
        assert_eq!(
            names_audit_library(&dynamic(&[1, 0x6fff_fefb, 0])),
            Some(true)
        );
        assert_eq!(
            names_audit_library(&dynamic(&[1, 0x6fff_fffb, 0])),
            Some(false)
        );
        assert_eq!(names_audit_library(&dynamic(&[1, 0x6fff_fffb])), None);
        // The section ends at its first null entry.
        assert_eq!(
            names_audit_library(&dynamic(&[1, 0, 0x6fff_fefc])),
            Some(false)
        );
    }

    /// What a connection has said, when its other end wrote `bytes` and closed.
    fn heard(bytes: &[u8]) -> (Heard, Vec<u8>) {
        let (stream, mut other) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut connection = Connection {
            stream,
            tgid: 7,
            bytes: Vec::new(),
        };
        let (first, rest) = bytes.split_at(bytes.len().min(5));
        other.write_all(first).unwrap();
        assert!(matches!(connection.hear(), Heard::Unfinished));
        other.write_all(rest).unwrap();
        // Not a drop: a process that another test starts just then has its own
        // copy of this end until it executes, and would keep it open.
        other.shutdown(std::net::Shutdown::Write).unwrap();
        (connection.hear(), connection.bytes)
    }

    #[test]
    fn a_message_is_heard_whole_however_it_arrives() {
        let failed = ExecAttachNotice::InstallFailed { reason_bytes: 7 };
        for (reason, kept) in [(&b"no room"[..], 7), (b"no", 2), (b"no room left", 7)] {
            let (heard, bytes) = heard(&[&failed.encode()[..], reason].concat());
            assert!(matches!(heard, Heard::Message(ExecAttachMessage::Notice(n)) if n == failed));
            assert_eq!(bytes[REQUEST_BYTES..], reason[..kept]);
        }
        assert!(matches!(heard(&failed.encode()[..31]).0, Heard::Closed));
        assert!(matches!(heard(&[1; REQUEST_BYTES]).0, Heard::Malformed));
    }

    #[test]
    fn a_notice_moves_only_the_image_that_sent_it() {
        let mut prepared = vec![image(false)];
        // Another process's notice changes nothing.
        assert_eq!(
            notice_from(8, ExecAttachNotice::Adopted, "", &mut prepared),
            None
        );
        assert!(!prepared[0].started);
        assert_eq!(
            notice_from(7, ExecAttachNotice::Started, "", &mut prepared),
            None
        );
        assert!(prepared[0].started);
        let failed = ExecAttachNotice::InstallFailed { reason_bytes: 7 };
        let failure = notice_from(7, failed, "no room", &mut prepared).unwrap();
        assert_eq!(failure.kind, ExecAttachFailureKind::InstallFailed);
        assert_eq!((failure.process, failure.reason.as_str()), (7, "no room"));
        assert!(prepared.is_empty());
    }
}
