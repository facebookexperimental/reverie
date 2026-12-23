/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::collections::BTreeMap;
use std::os::fd::BorrowedFd;
use std::os::fd::IntoRawFd;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use bytes::BytesMut;
use futures::future::FutureExt;
use futures::stream::FuturesUnordered;
use futures::stream::Stream;
use futures::stream::StreamExt;
use nix::fcntl;
use nix::fcntl::OFlag;
use nix::sys::signal::Signal;
use nix::sys::stat;
use nix::sys::stat::Mode;
use nix::sys::uio;
use nix::unistd;
use reverie::Pid;
use safeptrace::ChildOp;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

use super::Breakpoint;
use super::BreakpointType;
use super::ClientFeatures;
use super::Error;
use super::GdbRequest;
use super::Inferior;
use super::InferiorThreadId;
use super::Interrupt;
use super::Packet;
use super::ResumeInferior;
use super::StoppedInferior;
use super::ThreadState;
use super::ThreadView;
use super::commands;
use super::commands::*;
use super::regs::CoreRegs;
#[cfg(target_arch = "x86_64")]
use super::regs::REGISTER_INFOS;
use super::response::*;
use super::signals::PassedSignals;

/// Opens process `pid`'s auxv for a `qXfer:auxv:read`. Close-on-exec: this
/// is a transient tracer descriptor, and a guest launched on another thread
/// must never inherit it across its exec.
fn open_auxv(pid: impl std::fmt::Display) -> nix::Result<std::os::fd::OwnedFd> {
    fcntl::open(
        format!("/proc/{pid}/auxv").as_str(),
        OFlag::O_RDONLY | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o644),
    )
}

type BoxWriter = Box<dyn AsyncWrite + Unpin + Send + Sync + 'static>;

/// How often the session looks again for a thread that can take gdb's
/// interrupt where it waits (`Session::next_stop`).
const INTERRUPT_CHECK: Duration = Duration::from_millis(10);

/// How long gdb's interrupt waits for a thread's next stop before, under a
/// Tool that runs one thread at a time, a thread waiting inside a Tool
/// callback may take it where it waits, whether or not another thread still
/// runs, or, under any other Tool, every thread is sent SIGSTOP to make it
/// stop (`Session::next_stop`).
pub(super) const INTERRUPT_IN_PLACE_AFTER: Duration = Duration::from_secs(1);

/// Target triple reported to LLDB via `qHostInfo`/`qProcessInfo`.
#[cfg(target_arch = "x86_64")]
const HOST_TRIPLE: &str = "x86_64-unknown-linux-gnu";
#[cfg(target_arch = "aarch64")]
const HOST_TRIPLE: &str = "aarch64-unknown-linux-gnu";

/// Gdb session manager.
/// recv commands over tcp stream
/// recv request from Tracee (new task, reap orphans, etc..)
/// Session ends when client disconnect from tcp stream.
/// (gdb) detach semantics?
pub struct Session {
    /// No-ACK mode, set by gdb client.
    pub no_ack_mode: bool,

    /// Stream to send reply to.
    pub stream_tx: BoxWriter,

    /// buffer use to send data over to tcp stream
    #[allow(dead_code)]
    pub tx_buf: BytesMut,

    /// Gdb remote protocol command notifier.
    pub pkt_rx: Option<mpsc::Receiver<Packet>>,

    /// buffer used by hostio.
    pub bufsiz: usize,

    /// Current pid used by vFile (hostio).
    pub hostio_pid: Option<Pid>,

    /// Inferiors managed by this session.
    pub inferiors: Arc<Mutex<BTreeMap<Pid, Inferior>>>,

    /// Current thread
    pub current: Option<InferiorThreadId>,

    /// The thread whose stop gdb was last told about. It answers requests on
    /// its own channel until gdb resumes it, even before it reaches the gdb stop.
    pub stopped: Option<InferiorThreadId>,

    /// The signals gdb asked to have passed without a stop (`QPassSignals`),
    /// shared with the traced threads, which deliver them unreported.
    pub passed_signals: PassedSignals,

    /// The optional stop events gdb asked for in its `qSupported`, shared
    /// with the traced threads, which report only those.
    pub client_features: ClientFeatures,

    /// gdb's interrupt, armed while gdb waits for a stop and shared with the
    /// packet relay, which raises it, and the traced threads, which take it.
    pub interrupt: Interrupt,

    /// Reporters to tell once the reply now being written reaches gdb
    /// (`StoppedInferior::replied`).
    replied: Vec<oneshot::Sender<()>>,

    /// How many commands gdb has sent, which numbers the one now handled, as
    /// the packet relay numbers them (`Interrupt::arm`).
    commands: u64,

    /// Channel to report stop event.
    // NB: even though we could use a single `gdb_stop_rx` to receive all
    // stop events (mpsc), we use a `stop_rx` channel for each `inferior`
    // instead, this is because `vCont;p<pid>:-1` could resume multiple
    // threads hence there are could be multiple threads reporting stop
    // event at the same time, causing de-sync issue. This can be mitigated
    // if each inferior has its own `stop_rx` channel. As a result,
    // `gdb_stop_rx` is moved after initial gdb attach, once we can create
    // the first inferior.
    pub gdb_stop_rx: Option<mpsc::Receiver<StoppedInferior>>,
}

struct VcontResumeResult {
    /// stop reason
    reason: StopReason,
    /// A new inferior was created.
    new_inferior: Option<Inferior>,
    /// ptids must be removed, due to some tasks are exited.
    ptid_to_remove: Vec<ThreadId>,
    /// The thread that reported the stop, which then waits in a gdb stop.
    reporter: Option<InferiorThreadId>,
    /// Tells the reporter once the reply is written (`StoppedInferior::replied`).
    replied: Option<oneshot::Sender<()>>,
    /// Switch to a new task
    //
    // NB: This is possible when supporting multi-threaded programs. See
    // Below examples.
    //
    // Sending packet: $vCont;c:p2.-1#10...Packet received: T05create:p02.12;06:70d9ffffff7f0000;07:28d9ffffff7f0000;10:1138eef7ff7f0000;thread:p02.02;
    // Sending packet: $vCont;c:p2.-1#10...Packet received: T05swbreak:;06:201e5cf5ff7f0000;07:f01d5cf5ff7f0000;10:0e14400000000000;thread:p02.10;
    // Sending packet: $qfThreadInfo#bb...Packet received: mp02.02,p02.06,p02.08,p02.0a,p02.0c,p02.0e,p02.10,p02.12,
    // Sending packet: $qsThreadInfo#c8...Packet received: l
    // [New Thread 2.18]
    // [Switching to Thread 2.16]
    // Sending packet: $z0,40140e,1#91...Packet received: OK
    // Sending packet: $z0,7ffff7fe3340,1#ce...Packet received: OK
    //
    // Even though gdb (client) said `[Switching to Thread 2.16]`, No packets
    // was sent to the server side (such as `Hgp2.16`) hence the server side
    // was completely unaware of the switching. Presumably gdb (client)
    // assumed *any* thread in the same process group and read/write memory,
    // but it is not necessarily true for us because we use different
    // channels to communicate between gdbstub <-> reverie. As a result
    // we switch current to thread `switch_to`, to simulate gdb's (client)
    // (mis)behavior.
    switch_to: Option<InferiorThreadId>,
}

/// The stops resumed threads report, until one that gdb is told about.
#[derive(Default)]
struct StopCollector {
    reason: Option<StopReason>,
    replied: Option<oneshot::Sender<()>>,
    new_inferior: Option<Inferior>,
    ptid_to_remove: Vec<ThreadId>,
    reporter: Option<InferiorThreadId>,
    switch_to: Option<InferiorThreadId>,
}

impl StopCollector {
    /// Takes what thread `id` reported, returning whether gdb is to be told.
    /// A thread exit is not reported, nor is a thread whose stop channel has
    /// closed: it has gone, its exit with it.
    fn take(
        &mut self,
        id: InferiorThreadId,
        stop: Result<(StopReason, Option<oneshot::Sender<()>>), Error>,
    ) -> Result<bool, Error> {
        let (mut stop_reason, replied) = match stop {
            Ok(stop) => stop,
            Err(Error::GdbServerStopEventRecvError) => {
                self.ptid_to_remove.push(id.into());
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        match &mut stop_reason {
            StopReason::ThreadExited(pid, tgid, _exit_status) => {
                self.ptid_to_remove
                    .push(ThreadId::pid_tid(tgid.as_raw(), pid.as_raw()));
                // The thread exit event `w XX; ptid is not reported
                return Ok(false);
            }
            StopReason::Exited(pid, _exit_staus) => {
                self.ptid_to_remove.push(ThreadId::pid(pid.as_raw()));
            }
            StopReason::NewTask(new_task) => {
                self.reporter = Some(InferiorThreadId::new(new_task.pid, new_task.tgid));
                let id = match new_task.op {
                    ChildOp::Fork | ChildOp::Vfork => {
                        InferiorThreadId::new(new_task.child, new_task.child)
                    }
                    ChildOp::Clone => InferiorThreadId::new(new_task.child, new_task.tgid),
                };
                self.new_inferior = Some(Inferior {
                    id,
                    view: new_task.view.clone(),
                    resume_tx: new_task.resume_tx.take(),
                    request_tx: new_task.request_tx.take(),
                    stop_rx: new_task.stop_rx.take(),
                    resume_pending: false,
                });
            }
            StopReason::Stopped(stopped) => {
                self.reporter = Some(InferiorThreadId::new(stopped.pid, stopped.tgid));
                self.switch_to = self.reporter;
            }
        }
        self.reason = Some(stop_reason);
        self.replied = replied;
        Ok(true)
    }
}

/// Where the session reads a thread's registers.
enum RegistersSource {
    /// The thread answers requests on this channel.
    Ask(mpsc::Sender<GdbRequest>),
    /// The thread is held in a tool callback with these registers.
    Parked(Box<CoreRegs>),
}

enum HandleVcontResume {
    /// vCont resume not handled, this is possible because vCont can encode
    /// multiple actions, only the left-most action is used if it matches
    /// a given ptid.
    NotHandled,
    /// vCont matches a `ptid`.
    Handled(VcontResumeResult),
}

impl Session {
    /// Create a new session from root task.
    pub fn new(
        stream_tx: BoxWriter,
        pkt_rx: mpsc::Receiver<Packet>,
        gdb_stop_rx: mpsc::Receiver<StoppedInferior>,
    ) -> Self {
        Session {
            no_ack_mode: false,
            stream_tx,
            tx_buf: BytesMut::with_capacity(0x8000),
            pkt_rx: Some(pkt_rx),
            hostio_pid: None,
            bufsiz: 0x8000,
            inferiors: Arc::new(Mutex::new(BTreeMap::new())),
            current: None,
            stopped: None,
            replied: Vec::new(),
            commands: 0,
            passed_signals: PassedSignals::default(),
            client_features: ClientFeatures::default(),
            interrupt: Interrupt::default(),
            gdb_stop_rx: Some(gdb_stop_rx),
        }
    }

    fn current_id(&self) -> Result<InferiorThreadId, Error> {
        self.current.ok_or(Error::SessionNotStarted)
    }

    /// Whether `inferior` answers requests on its own channel now.
    fn answers(&self, inferior: &Inferior) -> bool {
        self.stopped == Some(inferior.id) || matches!(inferior.view.state(), ThreadState::InGdbStop)
    }

    /// The requests channel of a thread that can act on the current thread's
    /// address space: the current thread when it answers, else a thread of the
    /// same process that does. Every thread of a process shares its memory and
    /// breakpoints, so any of them serves memory and breakpoint requests.
    async fn process_request_tx(&self) -> Result<mpsc::Sender<GdbRequest>, Error> {
        let current = self.current_id()?;
        let inferiors = self.inferiors.lock().await;
        let target = inferiors
            .get(&current.tid)
            .ok_or(Error::UnknownThread(current.tid))?;
        let same_process = |inferior: &&Inferior| inferior.getpid() == target.getpid();
        let answering = if self.answers(target) {
            Some(target)
        } else {
            self.stopped
                .and_then(|stopped| inferiors.get(&stopped.tid))
                .filter(same_process)
                .or_else(|| {
                    inferiors
                        .values()
                        .find(|inferior| same_process(inferior) && self.answers(inferior))
                })
        };
        answering
            .ok_or(Error::ThreadRunning(current.tid))?
            .request_tx
            .clone()
            .ok_or(Error::SessionNotStarted)
    }

    /// Where the current thread's registers come from: the thread itself when it
    /// answers requests, else what it published when a tool callback held it.
    async fn registers_source(&self) -> Result<RegistersSource, Error> {
        let current = self.current_id()?;
        let inferiors = self.inferiors.lock().await;
        let target = inferiors
            .get(&current.tid)
            .ok_or(Error::UnknownThread(current.tid))?;
        if self.answers(target) {
            return target
                .request_tx
                .clone()
                .map(RegistersSource::Ask)
                .ok_or(Error::SessionNotStarted);
        }
        match target.view.state() {
            ThreadState::Parked(regs) => Ok(RegistersSource::Parked(regs)),
            ThreadState::Running | ThreadState::InGdbStop => Err(Error::ThreadRunning(current.tid)),
        }
    }

    /// create a new response writer
    fn response(&self, mut tx: BytesMut) -> ResponseWriter {
        ResponseWriter::new(tx.split(), self.no_ack_mode)
    }

    /// Detach or Kill all threads matching `threadid`.
    async fn detach_or_kill(&self, threadid: ThreadId, kill: bool) -> Result<(), Error> {
        let mut inferiors = self.inferiors.lock().await;
        let resume = ResumeInferior {
            action: if kill {
                ResumeAction::Continue(Some(Signal::SIGKILL.into()))
            } else {
                ResumeAction::Continue(None)
            },
            detach: true,
        };
        for inferior in inferiors.values_mut() {
            if inferior.matches(&threadid) {
                inferior.notify_resume(resume).await?;
            }
        }
        inferiors.retain(|_, inferior| !inferior.matches(&threadid));
        Ok(())
    }

    /// The next stop in `waiting`, the stops of the threads of `views`.
    /// Meanwhile, if gdb interrupts the guest, a running thread takes the
    /// interrupt at its next stop. If none has after `INTERRUPT_CHECK`, and no
    /// thread runs (each waits inside a Tool callback, such as threads that
    /// all sleep or block, or waits for gdb), one that waits inside a callback
    /// may take it where it waits; after `INTERRUPT_IN_PLACE_AFTER`, one may
    /// whatever the others do. Under a Tool that lets threads run at once,
    /// which none waits for, every thread is then sent SIGSTOP: a thread that
    /// spins or blocks in the kernel makes no stop of its own.
    async fn next_stop<S: Stream + Unpin>(
        &self,
        waiting: &mut S,
        views: &BTreeMap<Pid, (Pid, ThreadView)>,
    ) -> Option<S::Item> {
        self.interrupt.wait_for(views.keys().copied());
        let allow_in_place = async {
            // A request taken while gdb held the guest stopped, by a thread
            // whose stop gdb has yet to resume, is not one to decide; the
            // next request after that thread's resume is.
            loop {
                self.interrupt.requested().await;
                let mut waited = Duration::ZERO;
                loop {
                    // A thread that runs reaches its next stop meanwhile, as
                    // does one that waits only briefly in the Tool.
                    tokio::time::sleep(INTERRUPT_CHECK).await;
                    waited += INTERRUPT_CHECK;
                    if !self.interrupt.is_requested() {
                        break;
                    }
                    let none_runs = views
                        .values()
                        .all(|(_, view)| !matches!(view.state(), ThreadState::Running));
                    let fallback = waited >= INTERRUPT_IN_PLACE_AFTER;
                    if self.interrupt.sequentialized() && (none_runs || fallback) {
                        tracing::debug!(
                            none_runs,
                            ?waited,
                            "gdb's interrupt may be taken where a thread waits"
                        );
                        self.interrupt.allow_in_place();
                        break;
                    }
                    if !self.interrupt.sequentialized() && fallback {
                        tracing::debug!(
                            ?waited,
                            "stopping the guest's threads for gdb's interrupt"
                        );
                        for (tid, (pid, _)) in views {
                            self.interrupt.kick(*tid);
                            // SAFETY: a plain syscall with integer arguments.
                            let _ = unsafe {
                                libc::syscall(
                                    libc::SYS_tgkill,
                                    pid.as_raw(),
                                    tid.as_raw(),
                                    libc::SIGSTOP,
                                )
                            };
                        }
                        break;
                    }
                }
                self.interrupt.settled().await;
            }
        };
        tokio::pin!(allow_in_place);
        tokio::select! {
            biased;
            stop = waiting.next() => stop,
            _ = &mut allow_in_place => unreachable!("deciding never ends"),
        }
    }

    /// handle vCont resume
    async fn vcont_resume(
        &self,
        threadid: ThreadId,
        resume: ResumeInferior,
    ) -> Result<HandleVcontResume, Error> {
        // An interrupt may come while gdb waits for the stop that answers
        // this resume. Whatever stop gdb gets answers it.
        self.interrupt.arm(self.commands);
        let resumed = self.vcont_resume_until_stop(threadid, resume).await;
        self.interrupt.disarm();
        resumed
    }

    async fn vcont_resume_until_stop(
        &self,
        threadid: ThreadId,
        resume: ResumeInferior,
    ) -> Result<HandleVcontResume, Error> {
        let mut inferiors = self.inferiors.lock().await;

        let to_resume: Vec<Pid> = match threadid.tid {
            // vCont a specific ptid, such as $vCont;c:p2.2#.. Matching
            // the whole ptid keeps a thread named under another process
            // from resuming, and a thread the session doesn't hold
            // matches nothing, just as a process it doesn't hold does.
            IdKind::Id(_) => inferiors
                .values()
                .filter(|inferior| inferior.matches(&threadid))
                .map(Inferior::gettid)
                .collect(),
            // Invalid vCont
            IdKind::Any => {
                return Err(Error::ThreadIdNotSpecified);
            }
            // vCont all threads, such as $vCont;c:p2.-1#10
            IdKind::All => match threadid.pid {
                IdKind::Id(pid) => inferiors
                    .values()
                    .filter(|inferior| inferior.getpid() == pid)
                    .map(Inferior::gettid)
                    .collect(),
                _ => return Err(Error::ThreadIdNotSpecified),
            },
        };

        if to_resume.is_empty() {
            return Ok(HandleVcontResume::NotHandled);
        }
        let processes: Vec<Pid> = to_resume
            .iter()
            .filter_map(|tid| inferiors.get(tid).map(Inferior::getpid))
            .collect();

        let mut stops = StopCollector::default();
        {
            // The threads waited for, where each is, to tell whether one runs
            // when gdb interrupts the guest.
            let mut views = BTreeMap::new();
            let mut inferiors_to_wait = FuturesUnordered::new();
            for inferior in inferiors.values_mut() {
                if to_resume.contains(&inferior.gettid()) {
                    inferior.notify_resume(resume).await?;
                    let id = inferior.id;
                    views.insert(id.tid, (id.pid, inferior.view.clone()));
                    inferiors_to_wait.push(inferior.wait_for_stop().map(move |stop| (id, stop)));
                }
            }
            while let Some((id, stop)) = self.next_stop(&mut inferiors_to_wait, &views).await {
                if stops.take(id, stop)? {
                    break;
                }
                // Gone, or exited: it will not run again.
                views.remove(&id.tid);
            }
        }
        if stops.reason.is_none() {
            // Every thread this resumed exited without reporting a stop: a
            // fatal signal it was resumed or stepped with ends the whole
            // group. The process's exit then comes from a thread of it that an
            // earlier resume left running, from gdb's view stopped, such as a
            // leader that reports its exit last.
            let mut views = BTreeMap::new();
            let mut inferiors_to_wait = FuturesUnordered::new();
            for inferior in inferiors.values_mut() {
                if inferior.resume_pending && processes.contains(&inferior.getpid()) {
                    let id = inferior.id;
                    views.insert(id.tid, (id.pid, inferior.view.clone()));
                    inferiors_to_wait.push(inferior.wait_for_stop().map(move |stop| (id, stop)));
                }
            }
            while let Some((id, stop)) = self.next_stop(&mut inferiors_to_wait, &views).await {
                if stops.take(id, stop)? {
                    break;
                }
                views.remove(&id.tid);
            }
        }
        let StopCollector {
            reason,
            replied,
            new_inferior,
            ptid_to_remove,
            reporter,
            switch_to,
        } = stops;
        Ok(HandleVcontResume::Handled(VcontResumeResult {
            reason: reason.ok_or(Error::GdbServerStopEventRecvError)?,
            new_inferior,
            ptid_to_remove,
            reporter,
            replied,
            switch_to,
        }))
    }

    /// handle gdb remote base command
    async fn handle_base(&mut self, cmd: Base, writer: &mut ResponseWriter) -> Result<(), Error> {
        match cmd {
            Base::QuestionMark(_) => {
                writer.put_str("S05");
            }
            Base::QStartNoAckMode(_) => {
                self.no_ack_mode = true;
                writer.put_str("OK");
            }
            Base::qSupported(supported) => {
                self.client_features
                    .set_from_qsupported(&supported.features);
                writer.put_str("PacketSize=8000;vContSupported+;multiprocess+;exec-events+;fork-events+;vfork-events+;QThreadEvents+;QStartNoAckMode+;QPassSignals+;swbreak+;qXfer:features:read+;qXfer:auxv:read+;qXfer:threads:read+;");
            }
            // LLDB extensions. See
            // https://github.com/llvm/llvm-project/blob/main/lldb/docs/resources/lldbgdbremote.md
            Base::qHostInfo(_) => {
                self.write_host_info(writer);
            }
            Base::qProcessInfo(_) => {
                self.write_process_info(writer);
            }
            Base::qRegisterInfo(reg) => {
                Self::write_register_info(reg.reg, writer);
            }
            Base::jThreadsInfo(_) => {
                self.write_threads_info(writer).await;
            }
            Base::QThreadSuffixSupported(_) => {
                // We honor a `;thread:<id>;` suffix on `g`/`G` packets.
                writer.put_str("OK");
            }
            Base::qXfer(request) => match request {
                qXfer::FeaturesRead { offset: _, len: _ } => {
                    // gdb/64bit-sse.xml
                    writer.put_str("l<target version=\"1.0\"><architecture>i386:x86-64</architecture><feature name=\"org.gnu.gdb.i386.sse\"></feature></target>");
                }
                qXfer::AuxvRead { offset, len } => {
                    if let Some(id) = self.current {
                        let buffer_size = std::cmp::min(self.bufsiz, len);
                        let mut auxv: Vec<u8> = vec![0; buffer_size];
                        let read = {
                            let _open = crate::launch_window::TransientOpen::begin();
                            open_auxv(id.pid).and_then(|fd| {
                                let nb = uio::pread(&fd, &mut auxv, offset as libc::off_t)?;
                                let _ = unistd::close(fd);
                                Ok(nb)
                            })
                        };
                        if let Ok(nb) = read {
                            writer.put_str("l");
                            writer.put_binary_encoded(&auxv[..nb]);
                        }
                    }
                }
                qXfer::ThreadsRead { offset, len } => {
                    let xml = self.threads_xml().await;
                    let start = offset.min(xml.len());
                    let end = offset.saturating_add(len).min(xml.len());
                    writer.put_str(if end < xml.len() { "m" } else { "l" });
                    writer.put_binary_encoded(&xml.as_bytes()[start..end]);
                }
            },
            Base::qfThreadInfo(_) => {
                writer.put_str("m");
                for task in self.inferiors.lock().await.values() {
                    let threadid: ThreadId = task.id.into();
                    threadid.write_response(writer);
                    writer.put_str(",");
                }
            }
            Base::T(t) => {
                // Thread-alive query. GDB treats every reply other than `OK`
                // as "thread is dead", including the empty "unsupported" reply.
                let inferiors = self.inferiors.lock().await;
                writer.put_str(t.reply(inferiors.values().map(|task| task.id)));
            }
            Base::qsThreadInfo(_) => {
                writer.put_str("l");
            }
            Base::qAttached(_pid) => {
                writer.put_str("0");
            }
            Base::QPassSignals(passed) => {
                self.passed_signals.set(&passed.signals);
                writer.put_str("OK");
            }
            Base::QThreadEvents(_thread_events) => {
                // NB: This should toggle reporting thread event, such as
                // `T05Create`, but I couldn't find any examples even with
                // vanilla gdbserver debugging threaded programs. gdb client
                // never send this command, even after I tried to run
                // `set remote thread-events on`, as described in gdb remote
                // protocol doc.
                writer.put_str("OK");
            }
            Base::qC(_) => {
                if let Some(id) = self.current {
                    let thread_id: ThreadId = id.into();
                    writer.put_str("QC");
                    thread_id.write_response(writer);
                }
            }
            Base::H(h) => {
                match h.op {
                    ThreadOp::g => {
                        // qeury or set current threadid.
                        if h.id.pid == IdKind::Any && h.id.tid == IdKind::Any {
                            ResponseOk.write_response(writer);
                        } else {
                            h.id.try_into()
                                .map(|id| {
                                    self.current = Some(id);
                                    ResponseOk
                                })
                                .write_response(writer)
                        }
                    }
                    _ => {
                        // Hc is deprecated, others not supported.
                        writer.put_str("E01");
                    }
                }
            }
            Base::g(g) => {
                self.select_thread(g.thread).await;
                self.read_registers()
                    .await
                    .map(ResponseAsHex)
                    .write_response(writer)
            }
            Base::G(regs) => {
                self.select_thread(regs.thread).await;
                self.write_registers(regs.vals)
                    .await
                    .map(|_| ResponseOk)
                    .write_response(writer)
            }
            Base::m(m) => self
                .read_inferior_memory(m.addr, m.length)
                .await
                .map(ResponseAsHex)
                .write_response(writer),
            Base::M(mem) => self
                .write_inferior_memory(mem.addr, mem.length, mem.vals)
                .await
                .map(|_| ResponseOk)
                .write_response(writer),
            Base::X(mem) => self
                .write_inferior_memory(mem.addr, mem.length, mem.vals)
                .await
                .map(|_| ResponseOk)
                .write_response(writer),
            // NB: detach is a resume, but we don't care about receiving
            // further (gdb) stop events.
            Base::D(pid) => {
                let pid = pid.pid;
                let threadid = pid.map_or_else(ThreadId::all, |pid| ThreadId::pid(pid.as_raw()));
                self.stopped = None;
                self.detach_or_kill(threadid, false)
                    .await
                    .map(|_| ResponseOk)
                    .write_response(writer);
            }
            // Read watchpoints (`Z3`/`z3`) are not answered here or in `Z`
            // below: x86 has no read-only hardware watch, and a native
            // gdbserver leaves the type unsupported (an empty reply), on
            // which GDB emulates `rwatch` with an access watchpoint and
            // filters writes itself. Answering OK with a read-write watch
            // would make GDB report writes as read hits.
            Base::z(bkpt) => {
                if bkpt.ty == BreakpointType::Software
                    || matches!(
                        bkpt.ty,
                        BreakpointType::WriteWatch | BreakpointType::AccessWatch
                    )
                {
                    let bkpt = Breakpoint {
                        ty: bkpt.ty,
                        addr: bkpt.addr,
                        kind: bkpt.kind,
                        bytecode: None,
                    };
                    self.remove_breakpoint(bkpt)
                        .await
                        .map(|_| ResponseOk)
                        .write_response(writer);
                }
            }
            Base::Z(bkpt) => {
                if bkpt.ty == BreakpointType::Software
                    || matches!(
                        bkpt.ty,
                        BreakpointType::WriteWatch | BreakpointType::AccessWatch
                    )
                {
                    let bkpt = Breakpoint {
                        ty: bkpt.ty,
                        addr: bkpt.addr,
                        kind: bkpt.kind,
                        bytecode: None,
                    };
                    self.set_breakpoint(bkpt)
                        .await
                        .map(|_| ResponseOk)
                        .write_response(writer);
                }
            }
            // NB: kill is a resume(SIGKILL), but we don't care about
            // receiving further (gdb) stop events.
            Base::vKill(pid) => {
                let threadid = ThreadId::pid(pid.pid.as_raw());
                self.stopped = None;
                self.detach_or_kill(threadid, true)
                    .await
                    .map(|_| ResponseOk)
                    .write_response(writer);
            }
            Base::vCont(vcont) => match vcont {
                vCont::Query => {
                    writer.put_str("vCont;c;C;s;S");
                }
                vCont::Actions(actions) => {
                    // `vCont` can encode multiple actions, but we should
                    // resume only one matching ptid only (left-most). An
                    // action that matches no inferior moves on to the
                    // next one, and a packet whose actions all miss is
                    // an error: retrying the first action spun the
                    // session forever when a client resumed a process
                    // whose exit it had already been told about.
                    let mut handled = false;
                    for (action, threadid) in &actions {
                        let resume = match action {
                            ResumeAction::Step(step) => ResumeInferior {
                                action: ResumeAction::Step(*step),
                                detach: false,
                            },
                            ResumeAction::Continue(cont) => ResumeInferior {
                                action: ResumeAction::Continue(*cont),
                                detach: false,
                            },
                            not_supported => {
                                // Shouldn't reach here because only `c;C;s:S` are advertised.
                                panic!("Unsupported vCont command: {:?}", not_supported);
                            }
                        };
                        match self.vcont_resume(*threadid, resume).await? {
                            HandleVcontResume::NotHandled => {}
                            HandleVcontResume::Handled(VcontResumeResult {
                                reason,
                                new_inferior,
                                ptid_to_remove,
                                reporter,
                                replied,
                                switch_to,
                            }) => {
                                self.stopped = reporter;
                                self.replied.extend(replied);
                                let mut inferiors = self.inferiors.lock().await;
                                for ptid in ptid_to_remove {
                                    if let Some(tid) = ptid.gettid() {
                                        let _ = inferiors.remove(&tid);
                                    } else {
                                        inferiors.retain(|_, inferior| !inferior.matches(&ptid));
                                    }
                                }
                                if let Some(new_inferior) = new_inferior {
                                    inferiors.insert(new_inferior.gettid(), new_inferior);
                                }
                                if let Some(switch_to) = switch_to {
                                    self.current = Some(switch_to);
                                }
                                reason.write_response(writer);
                                handled = true;
                                break;
                            }
                        }
                    }
                    if !handled {
                        writer.put_str("E01");
                    }
                }
            },
            // TODO T92309086: implement ACL for hostio.
            Base::vFile(hostio) => match hostio {
                // Unsupported Host-I/O is an empty reply, not an F-success
                // result and not a request to access the host filesystem.
                vFile::Unsupported => {}
                vFile::Setfs(pid) => {
                    match pid {
                        Some(pid) => {
                            self.hostio_pid = Some(Pid::from_raw(pid));
                        }
                        None => {
                            self.hostio_pid = self.current.as_ref().map(|x| x.pid);
                        }
                    }
                    writer.put_str("F0");
                }
                vFile::Open(fname, flags, mode) => {
                    // The stub only ever uses this descriptor in-process
                    // (pread/pwrite/close by number), so force close-on-exec
                    // whatever the client asked for: no guest this process
                    // execs may inherit a held hostio descriptor.
                    let oflag = OFlag::from_bits_truncate(flags) | OFlag::O_CLOEXEC;
                    let mode = Mode::from_bits_truncate(mode);
                    writer.put_str("F");
                    match fcntl::open(&fname, oflag, mode) {
                        Ok(fd) => writer.put_num(fd.into_raw_fd()),
                        Err(_) => writer.put_str("-1"),
                    }
                }
                vFile::Close(fd) => {
                    writer.put_str(unistd::close(fd).map_or("F-1", |_| "F0"));
                }
                vFile::Pread(fd, count, offset) => {
                    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
                    let count = std::cmp::min(count as usize, self.bufsiz);
                    let mut buf: Vec<u8> = vec![0; count];
                    match uio::pread(fd, &mut buf, offset as i64) {
                        Ok(nb) => {
                            writer.put_str("F");
                            writer.put_num(nb);
                            writer.put_str(";");
                            writer.put_binary_encoded(&buf[..nb]);
                        }
                        Err(_) => {
                            writer.put_str("F-1");
                        }
                    }
                }
                vFile::Pwrite(fd, offset, data) => {
                    let fd = unsafe { BorrowedFd::borrow_raw(fd) };
                    match uio::pwrite(fd, &data, offset as i64) {
                        Ok(nb) => {
                            writer.put_str("F");
                            writer.put_num(nb);
                        }
                        Err(_) => {
                            writer.put_str("F-1");
                        }
                    }
                }
                vFile::Unlink(fname) => {
                    writer.put_str(unistd::unlink(&fname).map_or("F-1", |_| "F0"));
                }
                vFile::Readlink(fname) => {
                    match fcntl::readlink(&fname)
                        .ok()
                        .and_then(|s| s.to_str().map(|s| s.as_bytes().to_vec()))
                    {
                        Some(bytes) => {
                            writer.put_str("F");
                            writer.put_num(bytes.len());
                            writer.put_str(";");
                            writer.put_binary_encoded(&bytes)
                        }
                        None => {
                            writer.put_str("F-1");
                        }
                    }
                }
                vFile::Fstat(fd) => {
                    // NB: HostioStat is not the same as FileStat.
                    const STAT_SIZE: usize = std::mem::size_of::<HostioStat>();
                    // SAFETY: FIXME(JakobDegen): Please explain
                    match stat::fstat(unsafe { BorrowedFd::borrow_raw(fd) })
                        .ok()
                        .map(|st| {
                            let st: HostioStat = st.into();
                            let bytes: [u8; STAT_SIZE] = unsafe { std::mem::transmute(st) };
                            bytes
                        }) {
                        Some(bytes) => {
                            writer.put_str("F");
                            writer.put_num(STAT_SIZE);
                            writer.put_str(";");
                            writer.put_binary_encoded(&bytes);
                        }
                        None => {
                            writer.put_str("F-1");
                        }
                    }
                }
            },
        }
        Ok(())
    }

    /// handle gdb remote extended mode command
    async fn handle_extended_mode(
        &mut self,
        cmd: ExtendedMode,
        writer: &mut ResponseWriter,
    ) -> Result<(), Error> {
        match cmd {
            ExtendedMode::ExclamationMark(_) => {
                writer.put_str("OK");
            }
            ExtendedMode::QDisableRandomization(disable_aslr) => {
                // ASLR is always disabled by reverie.
                if disable_aslr.val {
                    writer.put_str("OK");
                } else {
                    writer.put_str("E22");
                }
            }
        }
        Ok(())
    }

    /// handle gdb remote monitor command
    async fn handle_monitor_cmd(
        &mut self,
        cmd: MonitorCmd,
        _writer: &mut ResponseWriter,
    ) -> Result<(), Error> {
        match cmd {
            MonitorCmd::qRcmd(_) => {
                unimplemented!()
            }
        }
    }

    /// handle gdb remote section offset command
    async fn handle_section_offsets(
        &mut self,
        cmd: SectionOffsets,
        writer: &mut ResponseWriter,
    ) -> Result<(), Error> {
        match cmd {
            // should use libraries-svr4:read instead
            SectionOffsets::qOffsets(_) => {
                writer.put_str("");
            }
        }
        Ok(())
    }

    /// handle gdb remote command
    async fn handle_command(
        &mut self,
        cmd: commands::Command,
        resp: BytesMut,
    ) -> Result<Bytes, Error> {
        let mut writer = self.response(resp);
        match cmd {
            Command::Unknown(cmd) => {
                tracing::info!("Unknown command: {:?}", cmd);
            }
            Command::Base(cmd) => self.handle_base(cmd, &mut writer).await?,
            Command::ExtendedMode(cmd) => self.handle_extended_mode(cmd, &mut writer).await?,
            Command::MonitorCmd(cmd) => self.handle_monitor_cmd(cmd, &mut writer).await?,
            Command::SectionOffsets(cmd) => self.handle_section_offsets(cmd, &mut writer).await?,
        };
        Ok(writer.finish())
    }

    /// Handle incoming request sent over tcp stream
    pub async fn run(&mut self) -> Result<(), Error> {
        let cmd_rx = self.pkt_rx.take().ok_or(Error::SessionNotStarted)?;

        let mut gdb_stop_rx = self.gdb_stop_rx.take().ok_or(Error::Detached)?;
        let stop_reason = gdb_stop_rx.recv().await.ok_or(Error::Detached)?;

        // set initial task as current attached task.
        match stop_reason.reason {
            StopReason::Stopped(stopped) => {
                let id = InferiorThreadId::new(stopped.pid, stopped.tgid);
                self.current = Some(id);
                self.stopped = Some(id);
                let mut inferior = Inferior::new(id);
                inferior.view = stop_reason.view;
                inferior.request_tx = Some(stop_reason.request_tx);
                inferior.resume_tx = Some(stop_reason.resume_tx);
                inferior.stop_rx = Some(gdb_stop_rx);
                self.inferiors.lock().await.insert(id.tid, inferior);
            }
            _ => unreachable!(),
        }

        self.handle_gdb_commands(cmd_rx).await
    }

    async fn handle_gdb_commands(
        &mut self,
        mut cmd_rx: mpsc::Receiver<Packet>,
    ) -> Result<(), Error> {
        let mut tx_buf = BytesMut::with_capacity(0x8000);

        while let Some(pkt) = cmd_rx.recv().await {
            match pkt {
                Packet::Ack => {}
                Packet::Nack => {
                    panic!("client send Nack")
                }
                // handle interrupt
                Packet::Interrupt => {}
                Packet::Command(cmd) => {
                    self.commands += 1;
                    tx_buf.clear();
                    let resp = self.handle_command(cmd, tx_buf.clone()).await?;
                    self.stream_tx
                        .write_all(&resp)
                        .await
                        .map_err(|_| Error::GdbServerSendPacketError)?;
                    if !self.replied.is_empty() {
                        self.stream_tx
                            .flush()
                            .await
                            .map_err(|_| Error::GdbServerSendPacketError)?;
                        for replied in self.replied.drain(..) {
                            let _ = replied.send(());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Send `request`, made with a reply channel, to `request_tx` and await the reply.
    async fn ask<T>(
        request_tx: mpsc::Sender<GdbRequest>,
        request: impl FnOnce(oneshot::Sender<Result<T, safeptrace::Error>>) -> GdbRequest,
    ) -> Result<T, Error> {
        let (reply_tx, reply_rx) = oneshot::channel();
        request_tx
            .send(request(reply_tx))
            .await
            .map_err(|_| Error::GdbRequestSendError)?;
        Ok(reply_rx.await.map_err(|_| Error::GdbRequestRecvError)??)
    }

    /// Set a breakpoint or watchpoint. must have an active inferior.
    async fn set_breakpoint(&self, bkpt: Breakpoint) -> Result<(), Error> {
        let request_tx = self.process_request_tx().await?;
        Self::ask(request_tx, |reply_tx| {
            GdbRequest::SetBreakpoint(bkpt, reply_tx)
        })
        .await
    }

    async fn remove_breakpoint(&self, bkpt: Breakpoint) -> Result<(), Error> {
        let request_tx = self.process_request_tx().await?;
        Self::ask(request_tx, |reply_tx| {
            GdbRequest::RemoveBreakpoint(bkpt, reply_tx)
        })
        .await
    }

    async fn read_inferior_memory(&self, addr: u64, size: usize) -> Result<Vec<u8>, Error> {
        let request_tx = self.process_request_tx().await?;
        Self::ask(request_tx, |reply_tx| {
            GdbRequest::ReadInferiorMemory(addr, size, reply_tx)
        })
        .await
    }

    async fn write_inferior_memory(
        &self,
        addr: u64,
        size: usize,
        data: Vec<u8>,
    ) -> Result<(), Error> {
        let request_tx = self.process_request_tx().await?;
        Self::ask(request_tx, |reply_tx| {
            GdbRequest::WriteInferiorMemory(addr, size, data, reply_tx)
        })
        .await
    }

    /// Write the response to an LLDB `qHostInfo` query.
    fn write_host_info(&self, writer: &mut ResponseWriter) {
        writer.put_str("triple:");
        writer.put_hex_encoded(HOST_TRIPLE.as_bytes());
        writer.put_str(";endian:little;ptrsize:8;ostype:linux;");
    }

    /// Write the response to an LLDB `qProcessInfo` query.
    fn write_process_info(&self, writer: &mut ResponseWriter) {
        if let Some(id) = self.current {
            // NB: the `pid` field is expected in hexadecimal.
            writer.put_str("pid:");
            writer.put_num(id.pid.as_raw());
            writer.put_str(";ptrsize:8;endian:little;ostype:linux;triple:");
            writer.put_hex_encoded(HOST_TRIPLE.as_bytes());
            writer.put_str(";");
        }
    }

    /// Write the response to an LLDB `qRegisterInfo<n>` query. Replies `E45`
    /// once `index` runs past the end of the register table, which is LLDB's
    /// signal to stop probing.
    #[cfg(target_arch = "x86_64")]
    fn write_register_info(index: usize, writer: &mut ResponseWriter) {
        match REGISTER_INFOS.get(index) {
            None => writer.put_str("E45"),
            Some(info) => {
                let mut resp = format!(
                    "name:{};bitsize:{};offset:{};encoding:{};format:{};set:{};",
                    info.name, info.bitsize, info.offset, info.encoding, info.format, info.set,
                );
                if let Some(ehframe) = info.ehframe {
                    resp.push_str(&format!("ehframe:{};", ehframe));
                }
                if let Some(dwarf) = info.dwarf {
                    resp.push_str(&format!("dwarf:{};", dwarf));
                }
                if let Some(generic) = info.generic {
                    resp.push_str(&format!("generic:{};", generic));
                }
                writer.put_str(&resp);
            }
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn write_register_info(_index: usize, writer: &mut ResponseWriter) {
        writer.put_str("E45");
    }

    /// Write the response to an LLDB `jThreadsInfo` query: a JSON array with one
    /// object per thread. The JSON is binary-escaped because it contains `}`,
    /// which is a reserved character in the remote protocol.
    async fn write_threads_info(&self, writer: &mut ResponseWriter) {
        let mut json = String::from("[");
        for (i, inferior) in self.inferiors.lock().await.values().enumerate() {
            if i > 0 {
                json.push(',');
            }
            json.push_str(&format!("{{\"tid\":{}}}", inferior.gettid().as_raw()));
        }
        json.push(']');
        writer.put_binary_encoded(json.as_bytes());
    }

    /// The `qXfer:threads:read` object: every thread, named as the guest named it,
    /// so that gdb can tell a program's many threads apart.
    async fn threads_xml(&self) -> String {
        let mut xml = String::from("<?xml version=\"1.0\"?>\n<threads>\n");
        for inferior in self.inferiors.lock().await.values() {
            let (pid, tid) = (inferior.getpid().as_raw(), inferior.gettid().as_raw());
            xml.push_str(&format!("<thread id=\"p{pid:x}.{tid:x}\""));
            if let Some(name) = thread_name(pid, tid) {
                xml.push_str(&format!(" name=\"{}\"", xml_escape(&name)));
            }
            xml.push_str("/>\n");
        }
        xml.push_str("</threads>\n");
        xml
    }

    /// Select the current thread from an optional LLDB `;thread:<id>;` suffix.
    /// A missing suffix leaves the current thread unchanged.
    async fn select_thread(&mut self, thread: Option<ThreadId>) {
        let Some(threadid) = thread else {
            return;
        };
        // Full `pPID.TID` form.
        if let Ok(id) = InferiorThreadId::try_from(threadid) {
            self.current = Some(id);
            return;
        }
        // Bare thread id: resolve against the known inferiors by tid.
        if let Some(tid) = threadid.gettid()
            && let Some(inferior) = self.inferiors.lock().await.get(&tid)
        {
            self.current = Some(inferior.id);
        }
    }

    async fn read_registers(&self) -> Result<CoreRegs, Error> {
        match self.registers_source().await? {
            RegistersSource::Ask(request_tx) => {
                Self::ask(request_tx, GdbRequest::ReadRegisters).await
            }
            RegistersSource::Parked(regs) => Ok(*regs),
        }
    }

    async fn write_registers(&self, regs: Vec<u8>) -> Result<(), Error> {
        let core_regs: CoreRegs =
            bincode::serde::decode_from_slice(regs.as_slice(), bincode::config::legacy())
                .map(|(v, _)| v)
                .map_err(|_| CommandParseError::MalformedRegisters)?;
        match self.registers_source().await? {
            RegistersSource::Ask(request_tx) => {
                Self::ask(request_tx, |reply_tx| {
                    GdbRequest::WriteRegisters(core_regs, reply_tx)
                })
                .await
            }
            // The tool resumes the thread from registers it may have kept, so
            // changing them under it would be lost or, worse, half applied.
            RegistersSource::Parked(_) => Err(Error::ThreadParked(self.current_id()?.tid)),
        }
    }
}

/// The name of thread `tid` of process `pid`, as `/proc` reports it.
fn thread_name(pid: i32, tid: i32) -> Option<String> {
    let comm = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm")).ok()?;
    Some(comm.trim_end_matches('\n').to_owned())
}

fn xml_escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&apos;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

// The tests tell threads apart by `CoreRegs::rip`.
#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use reverie::Pid;

    use super::*;

    fn session() -> Session {
        let (_pkt_tx, pkt_rx) = mpsc::channel(1);
        let (_stop_tx, stop_rx) = mpsc::channel(1);
        Session::new(Box::new(tokio::io::sink()), pkt_rx, stop_rx)
    }

    /// Registers that tell threads apart by their instruction pointer.
    fn regs(rip: u64) -> CoreRegs {
        CoreRegs {
            rip,
            ..Default::default()
        }
    }

    /// Adds thread `tid` of process `pid` in `state`, returning its requests
    /// receiver and the guard that keeps the state.
    async fn add_thread(
        session: &Session,
        pid: i32,
        tid: i32,
        state: ThreadState,
    ) -> (mpsc::Receiver<GdbRequest>, crate::gdbstub::ThreadStateGuard) {
        let mut inferior = Inferior::new(InferiorThreadId::new(
            Pid::from_raw(tid),
            Pid::from_raw(pid),
        ));
        let (request_tx, request_rx) = mpsc::channel(1);
        inferior.request_tx = Some(request_tx);
        let guard = inferior.view.enter(state);
        session
            .inferiors
            .lock()
            .await
            .insert(Pid::from_raw(tid), inferior);
        (request_rx, guard)
    }

    fn select(session: &mut Session, pid: i32, tid: i32) {
        session.current = Some(InferiorThreadId::new(
            Pid::from_raw(tid),
            Pid::from_raw(pid),
        ));
    }

    /// Answers one memory read on `requests` with `bytes`.
    fn answer_memory_read(
        mut requests: mpsc::Receiver<GdbRequest>,
        bytes: Vec<u8>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            match requests.recv().await {
                Some(GdbRequest::ReadInferiorMemory(_, _, reply_tx)) => {
                    let _ = reply_tx.send(Ok(bytes));
                }
                other => panic!("expected a memory read, got {other:?}"),
            }
        })
    }

    #[tokio::test]
    async fn threads_object_lists_every_thread() {
        let session = session();
        let (_main_rx, _main) = add_thread(&session, 3, 3, ThreadState::InGdbStop).await;
        let (_worker_rx, _worker) = add_thread(&session, 3, 0x1f, ThreadState::Running).await;

        let xml = session.threads_xml().await;
        assert!(xml.contains(r#"<thread id="p3.3""#), "{xml}");
        assert!(
            xml.contains(r#"<thread id="p3.1f""#),
            "thread ids are hex, as in packets: {xml}"
        );
    }

    #[test]
    fn thread_names_come_from_proc() {
        let pid = std::process::id() as i32;
        let name = thread_name(pid, pid).expect("this process names its main thread");
        assert!(!name.is_empty() && !name.ends_with('\n'), "{name:?}");
        assert_eq!(thread_name(pid, i32::MAX), None, "no such thread");
    }

    #[test]
    fn thread_names_are_escaped_for_xml() {
        assert_eq!(xml_escape(r#"a<b>&"c'"#), "a&lt;b&gt;&amp;&quot;c&apos;");
    }

    #[tokio::test]
    async fn parked_thread_registers_come_from_its_snapshot() {
        let mut session = session();
        let (_stopped_rx, _stopped) = add_thread(&session, 3, 3, ThreadState::InGdbStop).await;
        let (mut parked_rx, _parked) =
            add_thread(&session, 3, 5, ThreadState::Parked(Box::new(regs(0x5555)))).await;
        select(&mut session, 3, 5);

        let read = session
            .read_registers()
            .await
            .expect("parked registers are readable");
        assert_eq!(read.rip, 0x5555, "the snapshot the parked thread published");
        assert!(
            parked_rx.try_recv().is_err(),
            "a parked thread cannot answer, so it is not asked"
        );
    }

    #[tokio::test]
    async fn stopped_thread_answers_before_it_reaches_the_gdb_stop() {
        let mut session = session();
        // The thread has reported its stop but still looks parked: it has not
        // entered its gdb stop yet, where it reads the request.
        let (mut stopped_rx, _stopped) =
            add_thread(&session, 3, 3, ThreadState::Parked(Box::new(regs(0x1)))).await;
        session.stopped = Some(InferiorThreadId::new(Pid::from_raw(3), Pid::from_raw(3)));
        select(&mut session, 3, 3);
        let answer = tokio::spawn(async move {
            match stopped_rx.recv().await {
                Some(GdbRequest::ReadRegisters(reply_tx)) => {
                    let _ = reply_tx.send(Ok(regs(0x3333)));
                }
                other => panic!("expected a register read, got {other:?}"),
            }
        });

        let read = session
            .read_registers()
            .await
            .expect("the stopped thread answers");
        assert_eq!(read.rip, 0x3333, "live registers, not the stale snapshot");
        answer.await.unwrap();
    }

    #[tokio::test]
    async fn parked_thread_memory_is_read_through_a_stopped_thread() {
        let mut session = session();
        let (stopped_rx, _stopped) = add_thread(&session, 3, 3, ThreadState::InGdbStop).await;
        let (_parked_rx, _parked) =
            add_thread(&session, 3, 5, ThreadState::Parked(Box::new(regs(0x5555)))).await;
        select(&mut session, 3, 5);
        let answer = answer_memory_read(stopped_rx, vec![1, 2, 3]);

        let bytes = session
            .read_inferior_memory(0x1000, 3)
            .await
            .expect("memory is shared");
        assert_eq!(bytes, vec![1, 2, 3]);
        answer.await.unwrap();
    }

    #[tokio::test]
    async fn running_thread_fails_instead_of_waiting() {
        let mut session = session();
        let (_stopped_rx, _stopped) = add_thread(&session, 3, 3, ThreadState::InGdbStop).await;
        let (_running_rx, _running) = add_thread(&session, 3, 7, ThreadState::Running).await;
        select(&mut session, 3, 7);

        let read =
            tokio::time::timeout(std::time::Duration::from_secs(10), session.read_registers())
                .await
                .expect("a thread that cannot answer must not block the session");
        assert!(
            matches!(read, Err(Error::ThreadRunning(tid)) if tid == Pid::from_raw(7)),
            "{read:?}"
        );
    }

    #[tokio::test]
    async fn parked_registers_are_read_only() {
        let mut session = session();
        let (_stopped_rx, _stopped) = add_thread(&session, 3, 3, ThreadState::InGdbStop).await;
        let (_parked_rx, _parked) =
            add_thread(&session, 3, 5, ThreadState::Parked(Box::new(regs(0x5555)))).await;
        select(&mut session, 3, 5);
        let encoded =
            bincode::serde::encode_to_vec(regs(0x6666), bincode::config::legacy()).unwrap();

        let written = session.write_registers(encoded).await;
        assert!(
            matches!(written, Err(Error::ThreadParked(tid)) if tid == Pid::from_raw(5)),
            "{written:?}"
        );
    }

    #[tokio::test]
    async fn another_process_memory_is_not_read_through_this_one() {
        let mut session = session();
        let (_stopped_rx, _stopped) = add_thread(&session, 3, 3, ThreadState::InGdbStop).await;
        // A forked child has its own address space.
        let (_child_rx, _child) = add_thread(&session, 9, 9, ThreadState::Running).await;
        select(&mut session, 9, 9);

        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            session.read_inferior_memory(0x1000, 3),
        )
        .await
        .expect("must not block");
        assert!(matches!(read, Err(Error::ThreadRunning(_))), "{read:?}");
    }

    /// The auxv descriptor is close-on-exec: a child this process execs
    /// must not see it, as for any transient tracer open. The probe
    /// compares the descriptor's readlink target (not mere existence, so a
    /// reused number cannot false-fail it): exit 0 means the target was
    /// seen (leak), 1 means unseen, 74 means the probe itself could not
    /// run. Without the flag the child sees the target and this fails;
    /// on base (no `open_auxv`) it does not compile.
    #[test]
    fn an_execed_child_does_not_see_the_auxv_descriptor() {
        use std::os::fd::AsRawFd;

        let fd = open_auxv(std::process::id()).expect("open own auxv");
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(
                "command -v readlink >/dev/null 2>&1 || exit 74; \
                 t=$(readlink /proc/self/fd/\"$1\" 2>/dev/null); \
                 [ -n \"$t\" ] && [ \"$t\" = \"$2\" ] && exit 0; exit 1",
            )
            .arg("sh")
            .arg(fd.as_raw_fd().to_string())
            .arg(format!("/proc/{}/auxv", std::process::id()))
            .status()
            .expect("run exec probe");
        assert_eq!(
            status.code(),
            Some(1),
            "exec'd child must not see auxv descriptor {} (0 = target seen, \
             74 = probe could not run)",
            fd.as_raw_fd()
        );
    }
}
