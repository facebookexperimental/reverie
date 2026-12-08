/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Real retained-owner captures. Forks precede observer installation; no
//! lifecycle permission, whole-run census or external-writer exclusion is
//! inferred from these snapshots. The outer runner supplies the CPU box.

use std::cell::RefCell;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use reverie::Error;
use reverie::ExecutionBoundary;
use reverie::ExecutionBoundaryKind;
use reverie::ExecutionBoundaryObserver;
use reverie::ExitStatus;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::MappingBacking;
use reverie::MemoryMap;
use reverie::NativeOperationGuest;
use reverie::Pid;
use reverie::RetainedTaskSnapshot;
use reverie::Subscription;
use reverie::Tool;
use reverie::native_syscall::NativeOperation;
use reverie::native_syscall::NativeOperationCompletion;
use reverie::native_syscall::NativeOperationObserver;
use reverie::native_syscall::NativeSyscallCall;
use reverie::native_syscall::NativeSyscallFacts;
use reverie::native_syscall::NativeSyscallObserver;
use reverie::syscalls::Getuid;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use serde::Deserialize;
use serde::Serialize;
use tokio::sync::Notify;

const FINISHED: &str = "retained snapshot fixture complete";
const MEMBER_NOT_HELD: &str = "execution-snapshot-member-not-held";
const STILL_HELD: &str = "execution-snapshot-still-held";
const ABANDONED: &str = "execution-snapshot-abandoned";
const NATIVE_UNSETTLED: &str = "execution-snapshot-native-work-unsettled";

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
enum Case {
    #[default]
    Single,
    RenamedFile,
    Multiple,
    UnheldSibling,
    DropSnapshot,
    CancelCallback,
    PeerFinishes,
    NativeClosed,
    NativeOpen,
}

impl Case {
    fn has_child(self) -> bool {
        matches!(
            self,
            Self::Multiple | Self::UnheldSibling | Self::PeerFinishes
        )
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Config {
    case: Case,
    words: usize,
}

struct Words(usize);

impl Words {
    fn new() -> Self {
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(address, libc::MAP_FAILED);
        for index in 0..2 {
            unsafe {
                address
                    .cast::<AtomicUsize>()
                    .add(index)
                    .write(AtomicUsize::new(0))
            };
        }
        Self(address as usize)
    }

    fn read(&self, index: usize) -> usize {
        word(self.0, index).load(Ordering::SeqCst)
    }
}

impl Drop for Words {
    fn drop(&mut self) {
        assert_eq!(unsafe { libc::munmap(self.0 as *mut _, 4096) }, 0);
    }
}

fn word(address: usize, index: usize) -> &'static AtomicUsize {
    assert!(index < 2);
    // The host retains this mapping until confirmed completion of every child.
    unsafe { &*(address as *const AtomicUsize).add(index) }
}

struct MappedFile {
    directory: PathBuf,
    before: PathBuf,
    after: PathBuf,
    address: usize,
    cleanup_confirmed: bool,
}

impl MappedFile {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // The boxed runner sets TMPDIR to its owned scratch directory. No
        // shared file name or existing file is reused by another test.
        let directory = std::env::temp_dir().join(format!(
            "reverie-retained-snapshot-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let before = directory.join("before-rename");
        let after = directory.join("after-rename");
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&before)
            .unwrap();
        file.set_len(4096).unwrap();
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(address, libc::MAP_FAILED);
        Self {
            directory,
            before,
            after,
            address: address as usize,
            cleanup_confirmed: false,
        }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        if self.cleanup_confirmed {
            assert_eq!(unsafe { libc::munmap(self.address as *mut _, 4096) }, 0);
            std::fs::remove_dir_all(&self.directory).unwrap();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BoundarySeen {
    tid: Pid,
    pid: Pid,
    sequence: u64,
    kind: ExecutionBoundaryKind,
    ticks: u64,
}

#[derive(Default)]
struct Evidence {
    boundaries: Mutex<Vec<BoundarySeen>>,
    captures: Mutex<Vec<u64>>,
    refusals: Mutex<Vec<String>>,
    root: AtomicI32,
    unheld_child: AtomicBool,
    snapshot_held: AtomicBool,
    peer_returned: AtomicBool,
    dropped_callbacks: AtomicUsize,
    finished: AtomicBool,
    changed: Notify,
    peer_release: Notify,
    kill_owner: Mutex<Option<safeptrace::TerminalCleanup>>,
    native_observations: Arc<AtomicUsize>,
    native_returned: AtomicBool,
    native_completion: Mutex<Option<NativeOperationCompletion>>,
    rename: Option<(usize, PathBuf, PathBuf)>,
}

thread_local! {
    static EVIDENCE: RefCell<Arc<Evidence>> = RefCell::new(Arc::default());
}

#[derive(Default)]
struct Global(Arc<Evidence>);

#[reverie::global_tool]
impl GlobalTool for Global {
    type Config = Config;
    type Request = ();
    type Response = ();

    async fn init_global_state(_: &Config) -> Self {
        Self(EVIDENCE.with(|slot| slot.borrow().clone()))
    }

    async fn receive_rpc(&self, _: Pid, _: ()) {}
}

#[derive(Default)]
struct SnapshotTool(Config);

struct Observer {
    config: Config,
    root: bool,
}

#[derive(Debug)]
struct ObserverlessOperation(Arc<AtomicUsize>);

impl NativeOperationObserver for ObserverlessOperation {
    fn observe(
        &self,
        _: &dyn NativeSyscallFacts,
        call: &NativeSyscallCall,
    ) -> Result<Option<Arc<dyn NativeSyscallObserver>>, Error> {
        assert_eq!(call.number, Sysno::getuid as u64);
        assert!(call.operation_bound);
        self.0.fetch_add(1, Ordering::SeqCst);
        // The backend must account the explicitly bound operation even when
        // its caller creates no per-attempt observation callback.
        Ok(None)
    }
}

struct PendingCallback(Arc<Evidence>);

impl Drop for PendingCallback {
    fn drop(&mut self) {
        self.0.dropped_callbacks.fetch_add(1, Ordering::SeqCst);
    }
}

async fn wait_for(evidence: &Evidence, ready: impl Fn() -> bool) {
    loop {
        let changed = evidence.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if ready() {
            return;
        }
        assert!(
            !evidence.finished.load(Ordering::SeqCst),
            "snapshot fixture ended before its state handshake"
        );
        changed.await;
    }
}

fn inspect(snapshot: &dyn RetainedTaskSnapshot, evidence: &Evidence, count: usize) {
    snapshot.check_current().unwrap();
    let expected = evidence.boundaries.lock().unwrap();
    assert_eq!(expected.len(), count);
    assert_eq!(snapshot.members().len(), count);
    let mut tids = Vec::new();
    for fact in snapshot.members() {
        let observed = expected.iter().find(|row| row.tid == fact.tid).unwrap();
        assert_eq!(fact.pid, observed.pid);
        assert_eq!(fact.boundary_sequence, observed.sequence);
        assert_eq!(fact.kind, observed.kind);
        assert_eq!(fact.clock_ticks, observed.ticks);
        assert!(fact.memory_map.complete);
        fact.memory_map.validate().unwrap();
        assert!(!fact.memory_map.mappings.is_empty());
        assert!(!tids.contains(&fact.tid), "duplicate retained generation");
        tids.push(fact.tid);
    }
    evidence.captures.lock().unwrap().push(snapshot.sequence());
}

fn file_mapping(map: &MemoryMap, address: usize) -> (u64, u64, Vec<u8>) {
    let mapping = map
        .mappings
        .iter()
        .find(|mapping| mapping.start <= address as u64 && (address as u64) < mapping.end)
        .expect("inherited file mapping omitted");
    match &mapping.backing {
        MappingBacking::File {
            raw_device,
            raw_inode,
            path,
        } => (*raw_device, *raw_inode, path.clone()),
        other => panic!("inherited file has wrong backing: {other:?}"),
    }
}

#[async_trait::async_trait]
impl ExecutionBoundaryObserver<Global, usize> for Observer {
    async fn observe(
        &self,
        global: &Global,
        state: &usize,
        boundary: &dyn ExecutionBoundary,
    ) -> Result<(), Error> {
        let evidence = &global.0;
        assert_eq!(*state, 1);
        assert_eq!(
            self.root,
            boundary.tid().as_raw() == evidence.root.load(Ordering::SeqCst)
        );
        assert_eq!(boundary.kind(), ExecutionBoundaryKind::ReadyAfterSyscall);
        boundary.check_current().unwrap();
        {
            let mut rows = evidence.boundaries.lock().unwrap();
            assert!(rows.len() < 2, "snapshot fixture boundary budget exhausted");
            rows.push(BoundarySeen {
                tid: boundary.tid(),
                pid: boundary.pid(),
                sequence: boundary.sequence(),
                kind: boundary.kind(),
                ticks: boundary.clock_ticks(),
            });
        }
        evidence.changed.notify_waiters();

        if !self.root {
            let _pending = PendingCallback(evidence.clone());
            evidence.peer_release.notified().await;
            assert_eq!(self.config.case, Case::PeerFinishes);
            assert!(evidence.snapshot_held.load(Ordering::SeqCst));
            evidence.peer_returned.store(true, Ordering::SeqCst);
            return Ok(());
        }

        if matches!(self.config.case, Case::Multiple | Case::PeerFinishes) {
            wait_for(evidence, || evidence.boundaries.lock().unwrap().len() == 2).await;
        } else if self.config.case == Case::UnheldSibling {
            wait_for(evidence, || evidence.unheld_child.load(Ordering::SeqCst)).await;
        }

        if matches!(self.config.case, Case::NativeClosed | Case::NativeOpen) {
            assert!(evidence.native_returned.load(Ordering::SeqCst));
            assert_eq!(evidence.native_observations.load(Ordering::SeqCst), 1);
            assert_eq!(
                evidence
                    .native_completion
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .effects_complete(),
                self.config.case == Case::NativeClosed,
            );
        }

        if matches!(self.config.case, Case::UnheldSibling | Case::NativeOpen) {
            let expected = if self.config.case == Case::NativeOpen {
                NATIVE_UNSETTLED
            } else {
                MEMBER_NOT_HELD
            };
            let refused = match boundary.capture_retained_tasks() {
                Ok(snapshot) => {
                    // End the unexpected grant explicitly before failing the
                    // assertion, so an isolated mutant can still be cleaned up.
                    snapshot.release().unwrap();
                    panic!("capture omitted the required refusal: {expected}");
                }
                Err(error) => error,
            };
            assert_eq!(refused.to_string(), expected);
            evidence.refusals.lock().unwrap().push(refused.to_string());
            return Err(refused.into());
        }

        let snapshot = boundary.capture_retained_tasks().unwrap();
        inspect(
            snapshot.as_ref(),
            evidence,
            if self.config.case.has_child() { 2 } else { 1 },
        );
        assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
        assert_eq!(word(self.config.words, 1).load(Ordering::SeqCst), 0);

        match self.config.case {
            Case::Single | Case::NativeClosed => snapshot.release().unwrap(),
            Case::RenamedFile => {
                let (address, before, after) = evidence.rename.as_ref().unwrap();
                let first = file_mapping(&snapshot.members()[0].memory_map, *address);
                assert_eq!(first.2, before.as_os_str().as_bytes());
                let first_sequence = snapshot.sequence();
                snapshot.release().unwrap();
                // This is deliberately an external backing-name mutation, not
                // guest execution or a claim that external writers are excluded.
                std::fs::rename(before, after).unwrap();
                let second = boundary.capture_retained_tasks().unwrap();
                inspect(second.as_ref(), evidence, 1);
                assert!(second.sequence() > first_sequence);
                let renamed = file_mapping(&second.members()[0].memory_map, *address);
                assert_eq!((renamed.0, renamed.1), (first.0, first.1));
                assert_eq!(renamed.2, after.as_os_str().as_bytes());
                assert_ne!(first.2, renamed.2);
                second.release().unwrap();
            }
            Case::Multiple => {
                snapshot.release().unwrap();
                // Both genuine captures and explicit release succeeded. Stop
                // here to avoid claiming an unported SIGCHLD/lifecycle route.
                return Err(anyhow::anyhow!(FINISHED).into());
            }
            Case::DropSnapshot => drop(snapshot),
            Case::CancelCallback => {
                {
                    let stopped =
                        safeptrace::Stopped::try_new_current_unchecked(boundary.tid()).unwrap();
                    stopped.getsiginfo().unwrap();
                    *evidence.kill_owner.lock().unwrap() = Some(stopped.terminal_cleanup());
                }
                evidence.snapshot_held.store(true, Ordering::SeqCst);
                evidence.changed.notify_waiters();
                let _pending = PendingCallback(evidence.clone());
                // Keep the actual snapshot live across cancellation, including
                // under optimization; no fabricated callback/drop state.
                std::future::pending::<()>().await;
                snapshot.check_current().unwrap();
                unreachable!("cancelled snapshot callback returned");
            }
            Case::PeerFinishes => {
                evidence.snapshot_held.store(true, Ordering::SeqCst);
                evidence.peer_release.notify_one();
                let _pending = PendingCallback(evidence.clone());
                std::future::pending::<()>().await;
                snapshot.check_current().unwrap();
                unreachable!("peer release did not cancel captured callback");
            }
            Case::UnheldSibling | Case::NativeOpen => unreachable!(),
        }
        Ok(())
    }
}

#[reverie::tool]
impl Tool for SnapshotTool {
    type GlobalState = Global;
    type ThreadState = usize;

    fn new(_: Pid, config: &Config) -> Self {
        Self(config.clone())
    }

    fn subscriptions(_: &Config) -> Subscription {
        [Sysno::getpid, Sysno::getppid].into_iter().collect()
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        let evidence = EVIDENCE.with(|slot| slot.borrow().clone());
        if call.number() == Sysno::getppid {
            assert!(!guest.is_root_process());
            assert_eq!(self.0.case, Case::UnheldSibling);
            evidence.unheld_child.store(true, Ordering::SeqCst);
            evidence.changed.notify_waiters();
            std::future::pending::<()>().await;
            unreachable!("uncustodied sibling resumed without a release");
        }
        assert_eq!(call.number(), Sysno::getpid);
        assert_eq!(*guest.thread_state(), 0);
        *guest.thread_state_mut() = 1;
        if matches!(self.0.case, Case::NativeClosed | Case::NativeOpen) {
            let operation = NativeOperation::new(Arc::new(ObserverlessOperation(
                evidence.native_observations.clone(),
            )));
            {
                let mut bound = NativeOperationGuest::new(guest, operation.clone())?;
                let returned = bound.inject(Getuid::new()).await?;
                assert_eq!(returned, i64::from(unsafe { libc::getuid() }));
            }
            evidence.native_returned.store(true, Ordering::SeqCst);
            // A returned native result cannot close its caller's operation.
            assert!(!operation.effects_complete());
            if self.0.case == Case::NativeClosed {
                operation.close();
                assert!(operation.effects_complete());
            }
            *evidence.native_completion.lock().unwrap() = Some(operation.completion());
            // Dropping the original handle is deliberately not close(). The
            // NativeOpen case leaves real backend-retained ownership pending.
        }
        let observer = Observer {
            config: self.0.clone(),
            root: guest.is_root_process(),
        };
        guest.install_execution_observer(Arc::new(observer))?;
        Ok(701)
    }
}

fn guest(config: Config) {
    unsafe {
        if config.case.has_child() {
            // No observer is installed yet. Both real processes must reach
            // their own supported callback before any snapshot can succeed.
            let child = libc::fork();
            assert!(child >= 0);
            if child == 0 {
                if config.case == Case::UnheldSibling {
                    assert_eq!(libc::syscall(libc::SYS_getppid), 702);
                }
                assert_eq!(libc::syscall(libc::SYS_getpid), 701);
                word(config.words, 1).store(1, Ordering::SeqCst);
                if config.case == Case::PeerFinishes {
                    // If a deliberate missing-pin/guard mutant lets this task
                    // escape, reach another intercepted boundary immediately
                    // instead of leaving the root waiting for a wall timeout.
                    libc::syscall(libc::SYS_getppid);
                }
                libc::_exit(0);
            }
        }
        assert_eq!(libc::syscall(libc::SYS_getpid), 701);
        word(config.words, 0).store(1, Ordering::SeqCst);
        libc::_exit(0);
    }
}

fn run(
    case: Case,
) -> (
    Words,
    Arc<Evidence>,
    crate::ToolRunCompletion<Global, reverie::process::Output>,
) {
    let words = Words::new();
    let mut file = (case == Case::RenamedFile).then(MappedFile::new);
    let evidence = Arc::new(Evidence {
        rename: file
            .as_ref()
            .map(|file| (file.address, file.before.clone(), file.after.clone())),
        ..Default::default()
    });
    EVIDENCE.with(|slot| *slot.borrow_mut() = evidence.clone());
    let config = Config {
        case,
        words: words.0,
    };
    let completed = crate::testing::run_tokio_test(async {
        let copied = config.clone();
        let tracer = crate::tracer::spawn_fn_with_config::<SnapshotTool, _>(
            move || guest(copied),
            config,
            true,
        )
        .await
        .unwrap();
        evidence
            .root
            .store(tracer.guest_pid().as_raw(), Ordering::SeqCst);
        let wait = async {
            let result = tracer.wait_with_output_completion().await;
            evidence.finished.store(true, Ordering::SeqCst);
            evidence.changed.notify_waiters();
            result
        };
        let control = async {
            if case == Case::CancelCallback {
                wait_for(&evidence, || evidence.snapshot_held.load(Ordering::SeqCst)).await;
                evidence
                    .kill_owner
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .request_sigkill()
                    .unwrap();
            }
        };
        let (outcome, ()) = tokio::time::timeout(std::time::Duration::from_secs(600), async {
            tokio::join!(wait, control)
        })
        .await
        .expect("retained snapshot test wall backstop");
        let crate::ToolRunOutcome::Complete(completed) = outcome else {
            panic!("retained snapshot fixture did not confirm physical cleanup");
        };
        completed
    });
    if let Some(file) = &mut file {
        file.cleanup_confirmed = true;
    }
    (words, evidence, completed)
}

fn assert_failure(case: Case, primary: &str) -> Arc<Evidence> {
    let (words, evidence, completed) = run(case);
    let error = completed.result.unwrap_err();
    assert_eq!(error.primary().to_string(), primary, "{error:#?}");
    assert_eq!(words.read(0), 0);
    assert_eq!(words.read(1), 0);
    evidence
}

#[test]
fn retained_singleton_release_allows_its_original_continuation() {
    let (words, evidence, completed) = run(Case::Single);
    let output = completed.result.unwrap();
    assert_eq!(output.status, ExitStatus::Exited(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    assert_eq!(words.read(0), 1);
    assert_eq!(evidence.captures.lock().unwrap().len(), 1);
}

#[test]
fn recapture_advances_sequence_and_rereads_the_kernel_map() {
    let (words, evidence, completed) = run(Case::RenamedFile);
    assert_eq!(completed.result.unwrap().status, ExitStatus::Exited(0));
    assert_eq!(words.read(0), 1);
    let captures = evidence.captures.lock().unwrap();
    assert_eq!(captures.len(), 2);
    assert!(captures[1] > captures[0]);
}

#[test]
fn both_real_forked_owners_are_captured_while_their_callbacks_are_held() {
    let (words, evidence, completed) = run(Case::Multiple);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert_eq!(words.read(0), 0);
    assert_eq!(words.read(1), 0);
    assert_eq!(evidence.captures.lock().unwrap().len(), 1);
    assert_eq!(evidence.boundaries.lock().unwrap().len(), 2);
    assert_eq!(evidence.dropped_callbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn an_uncustodied_sibling_is_not_filtered_out_of_capture() {
    let evidence = assert_failure(Case::UnheldSibling, MEMBER_NOT_HELD);
    assert_eq!(
        evidence.refusals.lock().unwrap().as_slice(),
        [MEMBER_NOT_HELD]
    );
    assert!(evidence.captures.lock().unwrap().is_empty());
}

#[test]
fn dropping_a_snapshot_keeps_custody_until_confirmed_cleanup() {
    let evidence = assert_failure(Case::DropSnapshot, ABANDONED);
    assert_eq!(evidence.captures.lock().unwrap().len(), 1);
}

#[test]
fn cancelling_a_callback_drops_its_real_snapshot_without_permission() {
    let evidence = assert_failure(Case::CancelCallback, ABANDONED);
    assert_eq!(evidence.captures.lock().unwrap().len(), 1);
    assert_eq!(evidence.dropped_callbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn another_held_callback_cannot_finish_through_a_live_snapshot() {
    let evidence = assert_failure(Case::PeerFinishes, STILL_HELD);
    assert!(evidence.peer_returned.load(Ordering::SeqCst));
    assert_eq!(evidence.captures.lock().unwrap().len(), 1);
    assert_eq!(evidence.dropped_callbacks.load(Ordering::SeqCst), 2);
}

#[test]
fn a_returned_and_closed_observerless_native_operation_allows_capture() {
    let (words, evidence, completed) = run(Case::NativeClosed);
    let output = completed.result.unwrap();
    assert_eq!(output.status, ExitStatus::Exited(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    assert_eq!(words.read(0), 1);
    assert_eq!(evidence.native_observations.load(Ordering::SeqCst), 1);
    assert!(evidence.native_returned.load(Ordering::SeqCst));
    assert_eq!(evidence.captures.lock().unwrap().len(), 1);
    assert!(
        evidence
            .native_completion
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .effects_complete()
    );
}

#[test]
fn a_returned_but_open_observerless_native_operation_refuses_capture() {
    let evidence = assert_failure(Case::NativeOpen, NATIVE_UNSETTLED);
    assert_eq!(evidence.native_observations.load(Ordering::SeqCst), 1);
    assert!(evidence.native_returned.load(Ordering::SeqCst));
    assert!(evidence.captures.lock().unwrap().is_empty());
    assert_eq!(
        evidence.refusals.lock().unwrap().as_slice(),
        [NATIVE_UNSETTLED]
    );
    // The failed capture never closed the operation. Only the subsequently
    // authenticated owner retirement can supply this final completion proof.
    assert!(
        evidence
            .native_completion
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .effects_complete()
    );
}
