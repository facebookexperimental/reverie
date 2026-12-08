/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Real retained-owner captures. Forks precede observer installation; no
//! lifecycle permission, whole-run census or external-writer exclusion is
//! inferred from these snapshots. The outer runner supplies the CPU box.

use std::cell::RefCell;
use std::ffi::CString;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use reverie::BackendFailure;
use reverie::Errno;
use reverie::Error;
use reverie::ExecutionBoundary;
use reverie::ExecutionBoundaryKind;
use reverie::ExecutionBoundaryObserver;
use reverie::ExecutionBoundaryRefusal;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::MappingBacking;
use reverie::MemoryMap;
use reverie::NativeOperationGuest;
use reverie::Pid;
use reverie::RetainedTaskCaptureAttempt;
use reverie::RetainedTaskPendingReason;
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
    RootReleasesPeer,
    ChildReleasesPeer,
    InstalledEffectSibling,
    VforkRetained,
    AttemptEffectSibling,
    AttemptNativeClose,
    AttemptRetiringSibling,
    StrictRetiringSibling,
    StrictInvalidCurrentness,
    AttemptInvalidCurrentness,
    AttemptAlreadyHeld,
    AttemptVforkRetained,
}

impl Case {
    fn has_child(self) -> bool {
        matches!(
            self,
            Self::Multiple
                | Self::UnheldSibling
                | Self::PeerFinishes
                | Self::RootReleasesPeer
                | Self::ChildReleasesPeer
                | Self::InstalledEffectSibling
                | Self::VforkRetained
                | Self::AttemptVforkRetained
        )
    }

    fn releases_peer(self) -> bool {
        matches!(self, Self::RootReleasesPeer | Self::ChildReleasesPeer)
    }

    fn attempts_capture(self) -> bool {
        matches!(self, Self::AttemptEffectSibling | Self::AttemptNativeClose)
    }

    fn retires_sibling(self) -> bool {
        matches!(
            self,
            Self::AttemptRetiringSibling | Self::StrictRetiringSibling
        )
    }

    fn checks_api_contract(self) -> bool {
        matches!(
            self,
            Self::StrictInvalidCurrentness
                | Self::AttemptInvalidCurrentness
                | Self::AttemptAlreadyHeld
        )
    }

    fn retains_vfork(self) -> bool {
        matches!(self, Self::VforkRetained | Self::AttemptVforkRetained)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Config {
    case: Case,
    words: usize,
    exec_image: Option<PathBuf>,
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
        for index in 0..3 {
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
    assert!(index < 3);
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

struct VforkImage {
    path: PathBuf,
    cleanup_confirmed: bool,
}

impl VforkImage {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "reverie-snapshot-vfork-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // The same single-segment ELF layout used by clock_origin_tests. The
        // replacement image's first syscall installs its observer; no loader,
        // shell startup, native injection or lifecycle permission is needed.
        let code = [
            0xb8, 39, 0, 0, 0, 0x0f, 0x05, // mov eax, getpid; syscall
            0xb8, 60, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05, // exit(0), never reached
        ];
        let size = 0x1000 + code.len();
        let mut elf = vec![0u8; size];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&5u32.to_le_bytes());
        elf[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[88..96].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&(size as u64).to_le_bytes());
        elf[104..112].copy_from_slice(&(size as u64).to_le_bytes());
        elf[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[0x1000..].copy_from_slice(&code);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, &elf).unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o700))
            .unwrap();
        drop(file);
        Self {
            path,
            cleanup_confirmed: false,
        }
    }
}

impl Drop for VforkImage {
    fn drop(&mut self) {
        if self.cleanup_confirmed {
            std::fs::remove_file(&self.path).unwrap();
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
struct AttemptEvidence {
    boundaries: Mutex<Vec<BoundarySeen>>,
    pending: Mutex<Vec<RetainedTaskPendingReason>>,
    effect_waiting: AtomicBool,
    handler_release: Notify,
    ready_after_effect: AtomicBool,
    native_operation: Mutex<Option<NativeOperation>>,
    operation_closed: AtomicBool,
}

#[derive(Default)]
struct RetirementEvidence {
    child: AtomicI32,
    root_held: AtomicBool,
    thread_hook_waiting: AtomicBool,
    thread_hook_released: AtomicBool,
    thread_hook_release: Notify,
    process_hook_returned: AtomicBool,
    failures: Mutex<Vec<BackendFailure>>,
}

#[derive(Default)]
struct ApiEvidence {
    record_failures: AtomicBool,
    failures: Mutex<Vec<BackendFailure>>,
    currentness_samples: AtomicUsize,
    checked_before_return: AtomicBool,
}

struct ReleaseRetiringHook<'a>(&'a Notify);

impl Drop for ReleaseRetiringHook<'_> {
    fn drop(&mut self) {
        // Both a deliberate release and a failed assertion let the actual
        // consuming exit hook return; neither fabricates its owner retirement.
        self.0.notify_one();
    }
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
    capture_released: AtomicBool,
    installed_effect: AtomicBool,
    execed_child: AtomicI32,
    later_boundaries: Mutex<Vec<BoundarySeen>>,
    dropped_callbacks: AtomicUsize,
    finished: AtomicBool,
    changed: Notify,
    peer_release: Notify,
    kill_owner: Mutex<Option<safeptrace::TerminalCleanup>>,
    native_observations: Arc<AtomicUsize>,
    native_returned: AtomicBool,
    native_completion: Mutex<Option<NativeOperationCompletion>>,
    rename: Option<(usize, PathBuf, PathBuf)>,
    attempt: AttemptEvidence,
    retirement: RetirementEvidence,
    api: ApiEvidence,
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

    fn report_backend_failure(&self, event: BackendFailure) {
        if self.0.retirement.child.load(Ordering::SeqCst) > 0 {
            self.0.retirement.failures.lock().unwrap().push(event);
        }
        if self.0.api.record_failures.load(Ordering::SeqCst) {
            self.0.api.failures.lock().unwrap().push(event);
        }
    }
}

#[derive(Default)]
struct SnapshotTool(Config);

struct Observer {
    config: Config,
    root: bool,
}

struct ContinuationObserver {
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
    if count == 2 {
        // The root was registered before this real fork child. Callback
        // arrival and the initiating member do not change registration order.
        let root = Pid::from_raw(evidence.root.load(Ordering::SeqCst));
        let child = expected.iter().find(|row| row.tid != root).unwrap().tid;
        assert_eq!(
            snapshot.members()[0].tid,
            root,
            "snapshot facts did not retain root registration order"
        );
        assert_eq!(snapshot.members()[1].tid, child);
    }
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

        if matches!(
            self.config.case,
            Case::Multiple | Case::PeerFinishes | Case::VforkRetained | Case::AttemptVforkRetained
        ) {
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

        if self.config.case.retains_vfork() {
            // The parent has returned from a genuine CLONE_VFORK, and the
            // same child reached the Tool's actual successful-exec callback.
            // Both are now held at their independently installed observers.
            let child = evidence.execed_child.load(Ordering::SeqCst);
            assert!(child > 0);
            assert_eq!(
                word(self.config.words, 2).load(Ordering::SeqCst),
                child as usize
            );
            let rows = evidence.boundaries.lock().unwrap();
            assert_eq!(
                rows.iter().filter(|row| row.tid.as_raw() == child).count(),
                1
            );
            assert_eq!(
                rows.iter().filter(|row| row.tid == boundary.tid()).count(),
                1
            );
        }

        if self.config.case == Case::AttemptVforkRetained {
            expect_pending(
                boundary,
                evidence,
                RetainedTaskPendingReason::RetainedVforkChild,
            );
            let failures = evidence.api.failures.lock().unwrap().clone();
            assert!(failures.is_empty(), "vfork NotReady published a failure");
            assert!(evidence.captures.lock().unwrap().is_empty());
            assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
            evidence
                .api
                .checked_before_return
                .store(true, Ordering::SeqCst);
            return Err(anyhow::anyhow!(FINISHED).into());
        }

        if matches!(
            self.config.case,
            Case::UnheldSibling | Case::NativeOpen | Case::VforkRetained
        ) {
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
            Case::UnheldSibling
            | Case::NativeOpen
            | Case::RootReleasesPeer
            | Case::ChildReleasesPeer
            | Case::InstalledEffectSibling
            | Case::VforkRetained
            | Case::AttemptEffectSibling
            | Case::AttemptNativeClose
            | Case::AttemptRetiringSibling
            | Case::StrictRetiringSibling
            | Case::StrictInvalidCurrentness
            | Case::AttemptInvalidCurrentness
            | Case::AttemptAlreadyHeld
            | Case::AttemptVforkRetained => unreachable!(),
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl ExecutionBoundaryObserver<Global, usize> for ContinuationObserver {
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
        boundary.check_current().unwrap();
        let observed = BoundarySeen {
            tid: boundary.tid(),
            pid: boundary.pid(),
            sequence: boundary.sequence(),
            kind: boundary.kind(),
            ticks: boundary.clock_ticks(),
        };
        let initiator = self.root != (self.config.case == Case::ChildReleasesPeer);
        if boundary.kind() == ExecutionBoundaryKind::ArrivedAtSyscall {
            assert!(!initiator);
            {
                let ready = evidence.boundaries.lock().unwrap();
                let previous = ready.iter().find(|row| row.tid == boundary.tid()).unwrap();
                assert!(boundary.sequence() > previous.sequence);
            }
            {
                let mut later = evidence.later_boundaries.lock().unwrap();
                assert!(later.is_empty(), "unexpected extra syscall arrival");
                later.push(observed);
            }
            if self.config.case == Case::InstalledEffectSibling {
                // The real Arrived callback returns normally. The syscall
                // handler below then parks while custody is in Effect.
                assert!(!self.root);
                return Ok(());
            }
            assert!(self.config.case.releases_peer());
            assert!(evidence.capture_released.load(Ordering::SeqCst));
            assert!(evidence.peer_returned.load(Ordering::SeqCst));
            assert_eq!(
                word(self.config.words, usize::from(!self.root)).load(Ordering::SeqCst),
                1
            );
            assert_eq!(
                word(self.config.words, usize::from(self.root)).load(Ordering::SeqCst),
                0
            );
            // End on the actual next syscall entry, while the initiator's
            // original callback is still pending. No exit/SIGCHLD route runs.
            return Err(anyhow::anyhow!(FINISHED).into());
        }
        assert_eq!(boundary.kind(), ExecutionBoundaryKind::ReadyAfterSyscall);
        {
            let mut rows = evidence.boundaries.lock().unwrap();
            assert!(rows.len() < 2, "snapshot fixture boundary budget exhausted");
            assert!(!rows.iter().any(|row| row.tid == boundary.tid()));
            rows.push(observed);
        }
        evidence.changed.notify_waiters();

        if self.config.case == Case::InstalledEffectSibling {
            if !self.root {
                return Ok(());
            }
            wait_for(evidence, || {
                evidence.installed_effect.load(Ordering::SeqCst)
            })
            .await;
            let refused = match boundary.capture_retained_tasks() {
                Ok(snapshot) => {
                    snapshot.release().unwrap();
                    panic!("capture accepted an installed owner outside its callback");
                }
                Err(error) => error,
            };
            assert_eq!(refused.to_string(), MEMBER_NOT_HELD);
            evidence.refusals.lock().unwrap().push(refused.to_string());
            return Err(refused.into());
        }

        assert!(self.config.case.releases_peer());
        if !initiator {
            evidence.peer_release.notified().await;
            assert!(evidence.capture_released.load(Ordering::SeqCst));
            evidence.peer_returned.store(true, Ordering::SeqCst);
            return Ok(());
        }
        wait_for(evidence, || evidence.boundaries.lock().unwrap().len() == 2).await;
        let snapshot = boundary.capture_retained_tasks().unwrap();
        inspect(snapshot.as_ref(), evidence, 2);
        assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
        assert_eq!(word(self.config.words, 1).load(Ordering::SeqCst), 0);
        snapshot.release().unwrap();
        // Explicit release removes the capture's restriction; it does not
        // finish either original callback or lend the initiator's grant.
        boundary.check_current().unwrap();
        evidence.capture_released.store(true, Ordering::SeqCst);
        evidence.peer_release.notify_one();
        let _pending = PendingCallback(evidence.clone());
        std::future::pending::<()>().await;
        unreachable!("initiator resumed before the peer's syscall sentinel");
    }
}

struct AttemptObserver {
    config: Config,
    root: bool,
}

fn expect_pending(
    boundary: &dyn ExecutionBoundary,
    evidence: &Evidence,
    expected: RetainedTaskPendingReason,
) {
    let pending = match boundary.try_capture_retained_tasks() {
        Ok(RetainedTaskCaptureAttempt::NotReady(reason)) => reason,
        Ok(RetainedTaskCaptureAttempt::Captured(snapshot)) => {
            snapshot.release().unwrap();
            panic!("retry capture granted custody before the owner was ready");
        }
        Err(error) => panic!("retry capture fatally refused a pending owner: {error}"),
        Ok(_) => panic!("retry capture returned an unknown capture outcome"),
    };
    assert_eq!(pending, expected);
    evidence.attempt.pending.lock().unwrap().push(pending);
    // A readiness miss grants no permission and leaves this actual callback
    // current. Progress below requires the peer's real handler completion.
    boundary.check_current().unwrap();
}

fn expect_first_capture<'a>(
    boundary: &'a dyn ExecutionBoundary,
    evidence: &Evidence,
    count: usize,
) -> Box<dyn RetainedTaskSnapshot + 'a> {
    let snapshot = match boundary.try_capture_retained_tasks() {
        Ok(RetainedTaskCaptureAttempt::Captured(snapshot)) => snapshot,
        Ok(RetainedTaskCaptureAttempt::NotReady(reason)) => {
            panic!("retry capture stayed pending after authentic readiness: {reason:?}");
        }
        Err(error) => panic!("retry capture refused after authentic readiness: {error}"),
        Ok(_) => panic!("retry capture returned an unknown capture outcome"),
    };
    // The ptrace registry starts at zero. An earlier NotReady must neither
    // reserve a collection nor consume the first published capture identity.
    assert_eq!(
        snapshot.sequence(),
        1,
        "NotReady consumed a capture sequence"
    );
    snapshot.check_current().unwrap();
    assert_eq!(snapshot.members().len(), count);
    let observations = evidence.attempt.boundaries.lock().unwrap();
    let mut tids = Vec::new();
    for fact in snapshot.members() {
        let observed = observations
            .iter()
            .rev()
            .find(|row| row.tid == fact.tid)
            .unwrap();
        assert_eq!(observed.kind, ExecutionBoundaryKind::ReadyAfterSyscall);
        assert_eq!(fact.pid, observed.pid);
        assert_eq!(fact.boundary_sequence, observed.sequence);
        assert_eq!(fact.kind, observed.kind);
        assert_eq!(fact.clock_ticks, observed.ticks);
        assert!(fact.memory_map.complete);
        fact.memory_map.validate().unwrap();
        assert!(!fact.memory_map.mappings.is_empty());
        assert!(
            !tids.contains(&fact.tid),
            "duplicate retry capture generation"
        );
        tids.push(fact.tid);
    }
    evidence.captures.lock().unwrap().push(snapshot.sequence());
    snapshot
}

#[async_trait::async_trait]
impl ExecutionBoundaryObserver<Global, usize> for AttemptObserver {
    async fn observe(
        &self,
        global: &Global,
        state: &usize,
        boundary: &dyn ExecutionBoundary,
    ) -> Result<(), Error> {
        let evidence = &global.0;
        assert!(self.config.case.attempts_capture());
        assert_eq!(
            self.root,
            boundary.tid().as_raw() == evidence.root.load(Ordering::SeqCst)
        );
        boundary.check_current().unwrap();
        {
            let mut rows = evidence.attempt.boundaries.lock().unwrap();
            let budget = if self.config.case == Case::AttemptEffectSibling {
                5
            } else {
                2
            };
            assert!(
                rows.len() < budget,
                "retry fixture boundary budget exhausted"
            );
            if let Some(previous) = rows.iter().rev().find(|row| row.tid == boundary.tid()) {
                assert!(boundary.sequence() > previous.sequence);
            }
            rows.push(BoundarySeen {
                tid: boundary.tid(),
                pid: boundary.pid(),
                sequence: boundary.sequence(),
                kind: boundary.kind(),
                ticks: boundary.clock_ticks(),
            });
        }
        evidence.changed.notify_waiters();

        if boundary.kind() == ExecutionBoundaryKind::ArrivedAtSyscall {
            if self.config.case == Case::AttemptEffectSibling && *state == 1 {
                assert!(!self.root);
                // Return normally, then let the actual syscall handler below
                // publish that this installed owner is in its Effect phase.
                return Ok(());
            }
            assert_eq!(
                *state,
                if self.config.case == Case::AttemptEffectSibling {
                    2
                } else {
                    1
                }
            );
            assert_eq!(self.root, self.config.case == Case::AttemptNativeClose);
            assert!(evidence.capture_released.load(Ordering::SeqCst));
            assert_eq!(
                word(self.config.words, usize::from(!self.root)).load(Ordering::SeqCst),
                1
            );
            assert_eq!(
                word(self.config.words, usize::from(self.root)).load(Ordering::SeqCst),
                0
            );
            return Err(anyhow::anyhow!(FINISHED).into());
        }

        assert_eq!(boundary.kind(), ExecutionBoundaryKind::ReadyAfterSyscall);
        if !self.root {
            assert_eq!(self.config.case, Case::AttemptEffectSibling);
            if *state == 1 {
                return Ok(());
            }
            assert_eq!(*state, 2);
            assert!(evidence.attempt.effect_waiting.load(Ordering::SeqCst));
            assert_eq!(
                evidence.attempt.pending.lock().unwrap().as_slice(),
                [RetainedTaskPendingReason::OwnerNotHeld]
            );
            evidence
                .attempt
                .ready_after_effect
                .store(true, Ordering::SeqCst);
            evidence.changed.notify_waiters();
            evidence.peer_release.notified().await;
            assert!(evidence.capture_released.load(Ordering::SeqCst));
            evidence.peer_returned.store(true, Ordering::SeqCst);
            return Ok(());
        }

        assert_eq!(*state, 1);
        if self.config.case == Case::AttemptEffectSibling {
            wait_for(evidence, || {
                evidence.attempt.effect_waiting.load(Ordering::SeqCst)
            })
            .await;
            expect_pending(boundary, evidence, RetainedTaskPendingReason::OwnerNotHeld);
            assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
            assert_eq!(word(self.config.words, 1).load(Ordering::SeqCst), 0);
            evidence.attempt.handler_release.notify_one();
            wait_for(evidence, || {
                evidence.attempt.ready_after_effect.load(Ordering::SeqCst)
            })
            .await;
        } else {
            assert_eq!(self.config.case, Case::AttemptNativeClose);
            assert!(evidence.native_returned.load(Ordering::SeqCst));
            assert_eq!(evidence.native_observations.load(Ordering::SeqCst), 1);
            expect_pending(
                boundary,
                evidence,
                RetainedTaskPendingReason::NativeWorkUnsettled,
            );
            assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
            let operation = evidence
                .attempt
                .native_operation
                .lock()
                .unwrap()
                .take()
                .unwrap();
            assert!(!operation.effects_complete());
            // The real native result arrived before installation. Closing its
            // original host-side operation issues no further guest operation.
            operation.close();
            assert!(operation.effects_complete());
            evidence
                .attempt
                .operation_closed
                .store(true, Ordering::SeqCst);
        }

        let snapshot = expect_first_capture(
            boundary,
            evidence,
            if self.config.case == Case::AttemptEffectSibling {
                2
            } else {
                1
            },
        );
        assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
        assert_eq!(word(self.config.words, 1).load(Ordering::SeqCst), 0);
        snapshot.release().unwrap();
        boundary.check_current().unwrap();
        evidence.capture_released.store(true, Ordering::SeqCst);
        if self.config.case == Case::AttemptEffectSibling {
            evidence.peer_release.notify_one();
            let _pending = PendingCallback(evidence.clone());
            std::future::pending::<()>().await;
            unreachable!("retry initiator resumed before the peer's syscall sentinel");
        }
        Ok(())
    }
}

async fn handle_attempt_syscall<G: Guest<SnapshotTool>>(
    config: &Config,
    guest: &mut G,
    call: Syscall,
    evidence: &Arc<Evidence>,
) -> Result<i64, Error> {
    if call.number() == Sysno::getppid {
        assert_eq!(config.case, Case::AttemptEffectSibling);
        assert!(!guest.is_root_process());
        assert_eq!(*guest.thread_state(), 1);
        {
            let rows = evidence.attempt.boundaries.lock().unwrap();
            let arrived = rows
                .iter()
                .rev()
                .find(|row| row.tid == guest.tid())
                .unwrap();
            assert_eq!(arrived.kind, ExecutionBoundaryKind::ArrivedAtSyscall);
        }
        *guest.thread_state_mut() = 2;
        evidence
            .attempt
            .effect_waiting
            .store(true, Ordering::SeqCst);
        evidence.changed.notify_waiters();
        evidence.attempt.handler_release.notified().await;
        assert_eq!(
            evidence.attempt.pending.lock().unwrap().as_slice(),
            [RetainedTaskPendingReason::OwnerNotHeld]
        );
        return Ok(702);
    }
    assert_eq!(call.number(), Sysno::getpid);
    assert_eq!(*guest.thread_state(), 0);
    if config.case == Case::AttemptNativeClose {
        assert!(guest.is_root_process());
        let operation = NativeOperation::new(Arc::new(ObserverlessOperation(
            evidence.native_observations.clone(),
        )));
        {
            let mut bound = NativeOperationGuest::new(guest, operation.clone())?;
            let returned = bound.inject(Getuid::new()).await?;
            assert_eq!(returned, i64::from(unsafe { libc::getuid() }));
        }
        evidence.native_returned.store(true, Ordering::SeqCst);
        assert!(!operation.effects_complete());
        *evidence.native_completion.lock().unwrap() = Some(operation.completion());
        *evidence.attempt.native_operation.lock().unwrap() = Some(operation);
    }
    *guest.thread_state_mut() = 1;
    guest.install_execution_observer(Arc::new(AttemptObserver {
        config: config.clone(),
        root: guest.is_root_process(),
    }))?;
    Ok(701)
}

struct RetirementObserver {
    config: Config,
    root: bool,
}

#[async_trait::async_trait]
impl ExecutionBoundaryObserver<Global, usize> for RetirementObserver {
    async fn observe(
        &self,
        global: &Global,
        state: &usize,
        boundary: &dyn ExecutionBoundary,
    ) -> Result<(), Error> {
        let evidence = &global.0;
        assert!(self.config.case.retires_sibling());
        assert_eq!(*state, 1);
        assert_eq!(
            self.root,
            boundary.tid().as_raw() == evidence.root.load(Ordering::SeqCst)
        );
        boundary.check_current().unwrap();
        {
            let mut rows = evidence.attempt.boundaries.lock().unwrap();
            assert!(
                rows.len() < 3,
                "retirement fixture boundary budget exhausted"
            );
            if let Some(previous) = rows.iter().find(|row| row.tid == boundary.tid()) {
                assert!(boundary.sequence() > previous.sequence);
            }
            rows.push(BoundarySeen {
                tid: boundary.tid(),
                pid: boundary.pid(),
                sequence: boundary.sequence(),
                kind: boundary.kind(),
                ticks: boundary.clock_ticks(),
            });
        }

        if boundary.kind() == ExecutionBoundaryKind::ArrivedAtSyscall {
            assert!(self.root);
            assert_eq!(self.config.case, Case::AttemptRetiringSibling);
            assert!(evidence.capture_released.load(Ordering::SeqCst));
            assert!(
                evidence
                    .retirement
                    .process_hook_returned
                    .load(Ordering::SeqCst)
            );
            assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 1);
            assert_eq!(word(self.config.words, 1).load(Ordering::SeqCst), 1);
            return Err(anyhow::anyhow!(FINISHED).into());
        }

        assert_eq!(boundary.kind(), ExecutionBoundaryKind::ReadyAfterSyscall);
        if !self.root {
            assert_eq!(
                evidence.retirement.child.compare_exchange(
                    0,
                    boundary.tid().as_raw(),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ),
                Ok(0)
            );
            wait_for(evidence, || {
                evidence.retirement.root_held.load(Ordering::SeqCst)
            })
            .await;
            // Return the real continuation. The child writes its marker and
            // exits normally before the consuming Tool hook parks its owner.
            return Ok(());
        }

        evidence.retirement.root_held.store(true, Ordering::SeqCst);
        evidence.changed.notify_waiters();
        let release_hook = ReleaseRetiringHook(&evidence.retirement.thread_hook_release);
        wait_for(evidence, || {
            evidence
                .retirement
                .thread_hook_waiting
                .load(Ordering::SeqCst)
        })
        .await;
        assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
        assert_eq!(word(self.config.words, 1).load(Ordering::SeqCst), 1);
        assert!(
            !evidence
                .retirement
                .thread_hook_released
                .load(Ordering::SeqCst)
        );
        assert!(
            !evidence
                .retirement
                .process_hook_returned
                .load(Ordering::SeqCst)
        );
        assert!(evidence.retirement.failures.lock().unwrap().is_empty());
        if self.config.case == Case::StrictRetiringSibling {
            let captured = boundary.capture_retained_tasks();
            // Release even if the strict-publication assertion below fails.
            // This LocalSet cannot poll the child until this callback yields.
            drop(release_hook);
            let refused = match captured {
                Ok(snapshot) => {
                    snapshot.release().unwrap();
                    panic!("strict capture accepted an owner still in its exit hook");
                }
                Err(error) => error,
            };
            assert_eq!(refused.to_string(), MEMBER_NOT_HELD);
            {
                let failures = evidence.retirement.failures.lock().unwrap().clone();
                assert_eq!(
                    failures.len(),
                    1,
                    "strict retirement refusal was not published before returning to the observer"
                );
                assert_eq!(failures[0].pid, boundary.pid());
                assert_eq!(failures[0].tid, boundary.tid());
                assert_eq!(failures[0].phase, "ptrace execution boundary");
            }
            assert!(
                boundary.check_current().is_err(),
                "strict retirement refusal did not fail the run"
            );
            evidence.refusals.lock().unwrap().push(refused.to_string());
            return Err(refused.into());
        }

        expect_pending(boundary, evidence, RetainedTaskPendingReason::OwnerNotHeld);
        assert!(evidence.retirement.failures.lock().unwrap().is_empty());
        assert!(evidence.captures.lock().unwrap().is_empty());
        drop(release_hook);
        wait_for(evidence, || {
            evidence
                .retirement
                .process_hook_returned
                .load(Ordering::SeqCst)
        })
        .await;
        assert!(
            evidence
                .retirement
                .thread_hook_released
                .load(Ordering::SeqCst)
        );
        // All traced task bodies use the same LocalSet. Once the child's final
        // Tool hook below returns, tool_exit_ordinary and session.finished run
        // without another await before this notified callback can be polled.
        let snapshot = expect_first_capture(boundary, evidence, 1);
        assert_eq!(snapshot.members()[0].tid, boundary.tid());
        assert_ne!(
            snapshot.members()[0].tid.as_raw(),
            evidence.retirement.child.load(Ordering::SeqCst)
        );
        assert_eq!(word(self.config.words, 0).load(Ordering::SeqCst), 0);
        snapshot.release().unwrap();
        boundary.check_current().unwrap();
        evidence.capture_released.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct ApiObserver(Config);

fn assert_real_currentness_refusal(refused: &ExecutionBoundaryRefusal) {
    assert!(
        matches!(
            refused,
            ExecutionBoundaryRefusal::IdentityChanged | ExecutionBoundaryRefusal::StopUnproved(_)
        ),
        "real terminal transition produced another refusal: {refused}"
    );
}

#[async_trait::async_trait]
impl ExecutionBoundaryObserver<Global, usize> for ApiObserver {
    async fn observe(
        &self,
        global: &Global,
        state: &usize,
        boundary: &dyn ExecutionBoundary,
    ) -> Result<(), Error> {
        let evidence = &global.0;
        assert_eq!(*state, 1);
        assert_eq!(
            boundary.tid().as_raw(),
            evidence.root.load(Ordering::SeqCst)
        );
        boundary.check_current().unwrap();
        if boundary.kind() == ExecutionBoundaryKind::ArrivedAtSyscall {
            assert_eq!(self.0.case, Case::AttemptAlreadyHeld);
            assert!(evidence.capture_released.load(Ordering::SeqCst));
            assert!(evidence.api.checked_before_return.load(Ordering::SeqCst));
            assert_eq!(word(self.0.words, 0).load(Ordering::SeqCst), 1);
            evidence
                .later_boundaries
                .lock()
                .unwrap()
                .push(BoundarySeen {
                    tid: boundary.tid(),
                    pid: boundary.pid(),
                    sequence: boundary.sequence(),
                    kind: boundary.kind(),
                    ticks: boundary.clock_ticks(),
                });
            return Err(anyhow::anyhow!(FINISHED).into());
        }
        assert_eq!(boundary.kind(), ExecutionBoundaryKind::ReadyAfterSyscall);
        assert_eq!(word(self.0.words, 0).load(Ordering::SeqCst), 0);

        if self.0.case == Case::AttemptAlreadyHeld {
            evidence.boundaries.lock().unwrap().push(BoundarySeen {
                tid: boundary.tid(),
                pid: boundary.pid(),
                sequence: boundary.sequence(),
                kind: boundary.kind(),
                ticks: boundary.clock_ticks(),
            });
            let first = match boundary.try_capture_retained_tasks() {
                Ok(RetainedTaskCaptureAttempt::Captured(snapshot)) => snapshot,
                Ok(_) => panic!("first singleton attempt did not capture its held owner"),
                Err(error) => panic!("first singleton attempt refused: {error}"),
            };
            inspect(first.as_ref(), evidence, 1);
            assert_eq!(first.sequence(), 1);
            let refused = match boundary.try_capture_retained_tasks() {
                Err(error) => error,
                Ok(RetainedTaskCaptureAttempt::Captured(second)) => {
                    second.release().unwrap();
                    panic!("second attempt granted a second live snapshot");
                }
                Ok(_) => panic!("second attempt did not refuse the live snapshot"),
            };
            assert!(matches!(
                refused,
                ExecutionBoundaryRefusal::SnapshotAlreadyHeld
            ));
            let failures = evidence.api.failures.lock().unwrap().clone();
            assert!(failures.is_empty(), "AlreadyHeld published a run failure");
            first.check_current().unwrap();
            boundary.check_current().unwrap();
            evidence.refusals.lock().unwrap().push(refused.to_string());
            first.release().unwrap();
            boundary.check_current().unwrap();
            evidence.capture_released.store(true, Ordering::SeqCst);
            evidence
                .api
                .checked_before_return
                .store(true, Ordering::SeqCst);
            return Ok(());
        }

        assert!(matches!(
            self.0.case,
            Case::StrictInvalidCurrentness | Case::AttemptInvalidCurrentness
        ));
        // Join the existing real stopped generation, as in CancelCallback.
        // Its retained pidfd sends the fatal signal; no test changes an Event,
        // phase, observation, or owner identity.
        let terminal = {
            let stopped = safeptrace::Stopped::try_new_current_unchecked(boundary.tid()).unwrap();
            stopped.getsiginfo().unwrap();
            stopped.terminal_cleanup()
        };
        terminal.request_sigkill().unwrap();
        let invalid = loop {
            evidence
                .api
                .currentness_samples
                .fetch_add(1, Ordering::SeqCst);
            match boundary.check_current() {
                Ok(()) => std::thread::yield_now(),
                Err(error) => break error,
            }
        };
        // Do not await: the same LocalSet callback must exercise the API
        // before its independent exit waiter can cancel the observer. The
        // condition is an actual kernel/retained-generation observation;
        // neither a sample count nor elapsed host time can make it pass.
        // The runner's CPU budget and wall backstop bound failure to progress.
        assert_real_currentness_refusal(&invalid);
        let refused = if self.0.case == Case::StrictInvalidCurrentness {
            match boundary.capture_retained_tasks() {
                Err(error) => error,
                Ok(snapshot) => {
                    snapshot.release().unwrap();
                    panic!("strict capture accepted an invalid initiating stop");
                }
            }
        } else {
            match boundary.try_capture_retained_tasks() {
                Err(error) => error,
                Ok(RetainedTaskCaptureAttempt::Captured(snapshot)) => {
                    snapshot.release().unwrap();
                    panic!("attempt capture accepted an invalid initiating stop");
                }
                Ok(_) => panic!("attempt capture treated an invalid stop as readiness"),
            }
        };
        assert_real_currentness_refusal(&refused);
        // Clone before asserting: a failed control can synchronously publish
        // another report during unwinding, and must not poison this mutex.
        let failures = evidence.api.failures.lock().unwrap().clone();
        if self.0.case == Case::StrictInvalidCurrentness {
            assert!(
                failures.is_empty(),
                "strict currentness refusal published a run failure"
            );
        } else {
            assert_eq!(
                failures.len(),
                1,
                "attempt currentness refusal was not published exactly once"
            );
            assert_eq!(failures[0].pid, boundary.pid());
            assert_eq!(failures[0].tid, boundary.tid());
            assert_eq!(failures[0].phase, "ptrace execution boundary");
        }
        evidence.refusals.lock().unwrap().push(refused.to_string());
        assert_eq!(word(self.0.words, 0).load(Ordering::SeqCst), 0);
        evidence
            .api
            .checked_before_return
            .store(true, Ordering::SeqCst);
        // Only now deliberately end the observer. In the strict case this
        // sentinel, rather than the API's returned error, fails the run.
        Err(anyhow::anyhow!(FINISHED).into())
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

    async fn handle_post_exec<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Errno> {
        assert!(self.0.case.retains_vfork());
        assert!(!guest.is_root_process());
        assert_eq!(*guest.thread_state(), 0);
        assert_eq!(guest.regs().await.rip, 0x401000);
        let evidence = EVIDENCE.with(|slot| slot.borrow().clone());
        assert_eq!(
            evidence.execed_child.compare_exchange(
                0,
                guest.tid().as_raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ),
            Ok(0)
        );
        Ok(())
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        let evidence = EVIDENCE.with(|slot| slot.borrow().clone());
        if self.0.case.checks_api_contract() {
            assert_eq!(call.number(), Sysno::getpid);
            assert_eq!(*guest.thread_state(), 0);
            *guest.thread_state_mut() = 1;
            guest.install_execution_observer(Arc::new(ApiObserver(self.0.clone())))?;
            return Ok(701);
        }
        if self.0.case.retires_sibling() {
            assert_eq!(call.number(), Sysno::getpid);
            assert_eq!(*guest.thread_state(), 0);
            *guest.thread_state_mut() = 1;
            guest.install_execution_observer(Arc::new(RetirementObserver {
                config: self.0.clone(),
                root: guest.is_root_process(),
            }))?;
            return Ok(701);
        }
        if self.0.case.attempts_capture() {
            return handle_attempt_syscall(&self.0, guest, call, &evidence).await;
        }
        if call.number() == Sysno::getppid {
            assert!(!guest.is_root_process());
            if self.0.case == Case::InstalledEffectSibling {
                assert_eq!(*guest.thread_state(), 1);
                {
                    let later = evidence.later_boundaries.lock().unwrap();
                    assert_eq!(later.len(), 1);
                    assert_eq!(later[0].tid, guest.tid());
                    assert_eq!(later[0].kind, ExecutionBoundaryKind::ArrivedAtSyscall);
                }
                evidence.installed_effect.store(true, Ordering::SeqCst);
                evidence.changed.notify_waiters();
                std::future::pending::<()>().await;
                unreachable!("installed Effect sibling resumed without a result");
            }
            assert_eq!(self.0.case, Case::UnheldSibling);
            evidence.unheld_child.store(true, Ordering::SeqCst);
            evidence.changed.notify_waiters();
            std::future::pending::<()>().await;
            unreachable!("uncustodied sibling resumed without a release");
        }
        assert_eq!(call.number(), Sysno::getpid);
        assert_eq!(*guest.thread_state(), 0);
        if self.0.case.retains_vfork() && !guest.is_root_process() {
            assert_eq!(
                evidence.execed_child.load(Ordering::SeqCst),
                guest.tid().as_raw()
            );
        }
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
        if self.0.case.releases_peer() || self.0.case == Case::InstalledEffectSibling {
            guest.install_execution_observer(Arc::new(ContinuationObserver {
                config: self.0.clone(),
                root: guest.is_root_process(),
            }))?;
        } else {
            let observer = Observer {
                config: self.0.clone(),
                root: guest.is_root_process(),
            };
            guest.install_execution_observer(Arc::new(observer))?;
        }
        Ok(701)
    }

    async fn on_exit_thread<G: GlobalRPC<Self::GlobalState>>(
        &self,
        tid: Pid,
        _: &G,
        thread_state: usize,
        status: ExitStatus,
    ) -> Result<(), Error> {
        if !self.0.case.retires_sibling() {
            return Ok(());
        }
        let evidence = EVIDENCE.with(|slot| slot.borrow().clone());
        if tid.as_raw() == evidence.root.load(Ordering::SeqCst) {
            return Ok(());
        }
        assert_eq!(
            tid.as_raw(),
            evidence.retirement.child.load(Ordering::SeqCst)
        );
        assert_eq!(thread_state, 1);
        assert_eq!(status, ExitStatus::Exited(37));
        assert_eq!(word(self.0.words, 1).load(Ordering::SeqCst), 1);
        assert!(
            !evidence
                .retirement
                .thread_hook_waiting
                .swap(true, Ordering::SeqCst)
        );
        evidence.changed.notify_waiters();
        evidence.retirement.thread_hook_release.notified().await;
        evidence
            .retirement
            .thread_hook_released
            .store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn on_exit_process<G: GlobalRPC<Self::GlobalState>>(
        self,
        pid: Pid,
        _: &G,
        status: ExitStatus,
    ) -> Result<(), Error> {
        if !self.0.case.retires_sibling() {
            return Ok(());
        }
        let evidence = EVIDENCE.with(|slot| slot.borrow().clone());
        if pid.as_raw() == evidence.root.load(Ordering::SeqCst) {
            return Ok(());
        }
        assert_eq!(
            pid.as_raw(),
            evidence.retirement.child.load(Ordering::SeqCst)
        );
        assert_eq!(status, ExitStatus::Exited(37));
        assert!(
            evidence
                .retirement
                .thread_hook_released
                .load(Ordering::SeqCst)
        );
        assert!(
            !evidence
                .retirement
                .process_hook_returned
                .swap(true, Ordering::SeqCst)
        );
        evidence.changed.notify_waiters();
        Ok(())
    }
}

fn guest(config: Config) {
    if config.case.checks_api_contract() {
        unsafe {
            assert_eq!(libc::syscall(libc::SYS_getpid), 701);
            word(config.words, 0).store(1, Ordering::SeqCst);
            libc::syscall(libc::SYS_getppid);
            libc::_exit(99);
        }
    }
    if config.case.retires_sibling() {
        return retirement_guest(config);
    }
    if config.case.attempts_capture() {
        return attempt_guest(config);
    }
    unsafe {
        if config.case.retains_vfork() {
            let image =
                CString::new(config.exec_image.as_ref().unwrap().as_os_str().as_bytes()).unwrap();
            let arguments = [image.as_ptr(), std::ptr::null()];
            let environment = [std::ptr::null()];
            // No CLONE_VM: the child uses its copied Rust stack only to exec.
            // The kernel still blocks the parent until that genuine exec/exit.
            // Both operations precede any observer installation.
            let child = libc::syscall(
                libc::SYS_clone,
                libc::CLONE_VFORK | libc::SIGCHLD,
                0,
                0,
                0,
                0,
            );
            assert!(child >= 0);
            if child == 0 {
                libc::execve(image.as_ptr(), arguments.as_ptr(), environment.as_ptr());
                libc::_exit(127);
            }
            word(config.words, 2).store(child as usize, Ordering::SeqCst);
        } else if config.case.has_child() {
            // No observer is installed yet. Both real processes must reach
            // their own supported callback before any snapshot can succeed.
            let child = libc::fork();
            assert!(child >= 0);
            if child == 0 {
                if config.case == Case::UnheldSibling {
                    assert_eq!(libc::syscall(libc::SYS_getppid), 702);
                }
                assert_eq!(libc::syscall(libc::SYS_getpid), 701);
                if config.case == Case::InstalledEffectSibling {
                    // No progress marker is written before the handler parks.
                    libc::syscall(libc::SYS_getppid);
                }
                word(config.words, 1).store(1, Ordering::SeqCst);
                if config.case == Case::PeerFinishes || config.case.releases_peer() {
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
        if config.case.releases_peer() {
            libc::syscall(libc::SYS_getppid);
        }
        libc::_exit(0);
    }
}

fn attempt_guest(config: Config) {
    unsafe {
        if config.case == Case::AttemptEffectSibling {
            // As in the strict-capture controls, birth precedes installation.
            let child = libc::fork();
            assert!(child >= 0);
            if child == 0 {
                assert_eq!(libc::syscall(libc::SYS_getpid), 701);
                assert_eq!(libc::syscall(libc::SYS_getppid), 702);
                word(config.words, 1).store(1, Ordering::SeqCst);
                libc::syscall(libc::SYS_getppid);
                libc::_exit(99);
            }
        }
        assert_eq!(libc::syscall(libc::SYS_getpid), 701);
        word(config.words, 0).store(1, Ordering::SeqCst);
        libc::syscall(libc::SYS_getppid);
        libc::_exit(99);
    }
}

fn retirement_guest(config: Config) {
    unsafe {
        // Set the real disposition before birth or observer installation.
        // This fixture tests owner retirement, not the unported delivery of a
        // parent's SIGCHLD through an enrolled execution boundary.
        let mut ignore: libc::sigaction = std::mem::zeroed();
        ignore.sa_sigaction = libc::SIG_IGN;
        assert_eq!(libc::sigemptyset(&mut ignore.sa_mask), 0);
        assert_eq!(
            libc::sigaction(libc::SIGCHLD, &ignore, std::ptr::null_mut()),
            0
        );
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            assert_eq!(libc::syscall(libc::SYS_getpid), 701);
            word(config.words, 1).store(1, Ordering::SeqCst);
            libc::_exit(37);
        }
        assert_eq!(libc::syscall(libc::SYS_getpid), 701);
        word(config.words, 0).store(1, Ordering::SeqCst);
        libc::syscall(libc::SYS_getppid);
        libc::_exit(99);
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
    let mut exec_image = case.retains_vfork().then(VforkImage::new);
    let evidence = Arc::new(Evidence {
        rename: file
            .as_ref()
            .map(|file| (file.address, file.before.clone(), file.after.clone())),
        ..Default::default()
    });
    evidence.api.record_failures.store(
        case.checks_api_contract() || case == Case::AttemptVforkRetained,
        Ordering::SeqCst,
    );
    EVIDENCE.with(|slot| *slot.borrow_mut() = evidence.clone());
    let config = Config {
        case,
        words: words.0,
        exec_image: exec_image.as_ref().map(|image| image.path.clone()),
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
    if let Some(image) = &mut exec_image {
        image.cleanup_confirmed = true;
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

fn assert_peer_continues_after_release(case: Case, peer_word: usize) {
    let (words, evidence, completed) = run(case);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert!(evidence.capture_released.load(Ordering::SeqCst));
    assert!(evidence.peer_returned.load(Ordering::SeqCst));
    assert_eq!(words.read(peer_word), 1);
    assert_eq!(words.read(1 - peer_word), 0);
    assert_eq!(evidence.captures.lock().unwrap().len(), 1);
    assert_eq!(evidence.boundaries.lock().unwrap().len(), 2);
    let later = evidence.later_boundaries.lock().unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].kind, ExecutionBoundaryKind::ArrivedAtSyscall);
    assert_eq!(
        later[0].tid.as_raw() == evidence.root.load(Ordering::SeqCst),
        peer_word == 0
    );
    assert_eq!(evidence.dropped_callbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn root_capture_release_allows_the_childs_next_syscall() {
    assert_peer_continues_after_release(Case::RootReleasesPeer, 1);
}

#[test]
fn child_capture_release_allows_the_roots_next_syscall() {
    assert_peer_continues_after_release(Case::ChildReleasesPeer, 0);
}

#[test]
fn an_installed_sibling_outside_its_callback_is_not_capturable() {
    let evidence = assert_failure(Case::InstalledEffectSibling, MEMBER_NOT_HELD);
    assert!(evidence.installed_effect.load(Ordering::SeqCst));
    assert_eq!(evidence.boundaries.lock().unwrap().len(), 2);
    assert_eq!(evidence.later_boundaries.lock().unwrap().len(), 1);
    assert_eq!(
        evidence.refusals.lock().unwrap().as_slice(),
        [MEMBER_NOT_HELD]
    );
    assert!(evidence.captures.lock().unwrap().is_empty());
}

#[test]
fn an_execed_vfork_child_remains_in_the_retained_inventory() {
    let (words, evidence, completed) = run(Case::VforkRetained);
    let error = completed.result.unwrap_err();
    assert_eq!(error.primary().to_string(), MEMBER_NOT_HELD, "{error:#?}");
    assert_eq!(words.read(0), 0);
    // exec replaced the child's inherited mapping. Its real held Ready
    // receipt, rather than this unused child word, witnesses its custody.
    assert_eq!(words.read(1), 0);
    let child = evidence.execed_child.load(Ordering::SeqCst);
    assert!(child > 0);
    assert_eq!(words.read(2), child as usize);
    let rows = evidence.boundaries.lock().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter().filter(|row| row.tid.as_raw() == child).count(),
        1
    );
    assert_eq!(evidence.dropped_callbacks.load(Ordering::SeqCst), 1);
    assert_eq!(
        evidence.refusals.lock().unwrap().as_slice(),
        [MEMBER_NOT_HELD]
    );
    assert!(evidence.captures.lock().unwrap().is_empty());
}

#[test]
fn retry_capture_waits_for_a_real_effect_owner_and_preserves_first_sequence() {
    let (words, evidence, completed) = run(Case::AttemptEffectSibling);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert_eq!(words.read(0), 0);
    assert_eq!(words.read(1), 1);
    assert_eq!(evidence.captures.lock().unwrap().as_slice(), [1]);
    assert_eq!(
        evidence.attempt.pending.lock().unwrap().as_slice(),
        [RetainedTaskPendingReason::OwnerNotHeld]
    );
    assert!(evidence.attempt.effect_waiting.load(Ordering::SeqCst));
    assert!(evidence.attempt.ready_after_effect.load(Ordering::SeqCst));
    assert!(evidence.capture_released.load(Ordering::SeqCst));
    assert!(evidence.peer_returned.load(Ordering::SeqCst));
    assert_eq!(evidence.attempt.boundaries.lock().unwrap().len(), 5);
    assert_eq!(evidence.dropped_callbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn retry_capture_waits_for_a_real_open_operation_to_close() {
    let (words, evidence, completed) = run(Case::AttemptNativeClose);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert_eq!(words.read(0), 1);
    assert_eq!(words.read(1), 0);
    assert_eq!(evidence.captures.lock().unwrap().as_slice(), [1]);
    assert_eq!(
        evidence.attempt.pending.lock().unwrap().as_slice(),
        [RetainedTaskPendingReason::NativeWorkUnsettled]
    );
    assert!(evidence.native_returned.load(Ordering::SeqCst));
    assert_eq!(evidence.native_observations.load(Ordering::SeqCst), 1);
    assert!(evidence.attempt.operation_closed.load(Ordering::SeqCst));
    assert!(evidence.capture_released.load(Ordering::SeqCst));
    assert_eq!(evidence.attempt.boundaries.lock().unwrap().len(), 2);
    assert!(evidence.attempt.native_operation.lock().unwrap().is_none());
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
fn retry_capture_waits_for_a_normal_exited_owners_consuming_hook() {
    let (words, evidence, completed) = run(Case::AttemptRetiringSibling);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert_eq!(words.read(0), 1);
    assert_eq!(words.read(1), 1);
    assert_eq!(evidence.captures.lock().unwrap().as_slice(), [1]);
    assert_eq!(
        evidence.attempt.pending.lock().unwrap().as_slice(),
        [RetainedTaskPendingReason::OwnerNotHeld]
    );
    assert!(evidence.retirement.child.load(Ordering::SeqCst) > 0);
    assert!(evidence.retirement.root_held.load(Ordering::SeqCst));
    assert!(
        evidence
            .retirement
            .thread_hook_waiting
            .load(Ordering::SeqCst)
    );
    assert!(
        evidence
            .retirement
            .thread_hook_released
            .load(Ordering::SeqCst)
    );
    assert!(
        evidence
            .retirement
            .process_hook_returned
            .load(Ordering::SeqCst)
    );
    assert!(evidence.capture_released.load(Ordering::SeqCst));
    assert_eq!(evidence.attempt.boundaries.lock().unwrap().len(), 3);
    assert!(evidence.refusals.lock().unwrap().is_empty());
}

#[test]
fn strict_capture_still_fails_while_a_normal_exited_owner_is_retained() {
    let (words, evidence, completed) = run(Case::StrictRetiringSibling);
    let error = completed.result.unwrap_err();
    assert_eq!(error.primary().to_string(), MEMBER_NOT_HELD);
    assert_eq!(words.read(0), 0);
    assert_eq!(words.read(1), 1);
    assert_eq!(
        evidence.refusals.lock().unwrap().as_slice(),
        [MEMBER_NOT_HELD]
    );
    assert!(evidence.retirement.child.load(Ordering::SeqCst) > 0);
    assert!(
        evidence
            .retirement
            .thread_hook_waiting
            .load(Ordering::SeqCst)
    );
    assert!(
        evidence
            .retirement
            .thread_hook_released
            .load(Ordering::SeqCst)
    );
    assert!(
        evidence
            .retirement
            .process_hook_returned
            .load(Ordering::SeqCst)
    );
    assert!(evidence.captures.lock().unwrap().is_empty());
    assert!(evidence.attempt.pending.lock().unwrap().is_empty());
    assert!(!evidence.capture_released.load(Ordering::SeqCst));
    assert_eq!(evidence.attempt.boundaries.lock().unwrap().len(), 2);
}

#[test]
fn strict_capture_currentness_failure_does_not_publish_run_failure() {
    let (words, evidence, completed) = run(Case::StrictInvalidCurrentness);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert!(evidence.api.checked_before_return.load(Ordering::SeqCst));
    assert!(evidence.api.currentness_samples.load(Ordering::SeqCst) > 0);
    assert_eq!(evidence.refusals.lock().unwrap().len(), 1);
    assert!(evidence.captures.lock().unwrap().is_empty());
    assert_eq!(words.read(0), 0);
    assert_eq!(words.read(1), 0);
}

#[test]
fn attempt_capture_currentness_failure_publishes_once_before_return() {
    let (words, evidence, completed) = run(Case::AttemptInvalidCurrentness);
    let error = completed.result.unwrap_err();
    let refusals = evidence.refusals.lock().unwrap();
    assert_eq!(refusals.len(), 1);
    assert_eq!(error.primary().to_string(), refusals[0], "{error:#?}");
    assert!(evidence.api.checked_before_return.load(Ordering::SeqCst));
    assert!(evidence.api.currentness_samples.load(Ordering::SeqCst) > 0);
    assert_eq!(evidence.api.failures.lock().unwrap().len(), 1);
    assert!(evidence.captures.lock().unwrap().is_empty());
    assert_eq!(words.read(0), 0);
    assert_eq!(words.read(1), 0);
}

#[test]
fn a_second_capture_attempt_is_nonfatal_while_the_first_remains_held() {
    let (words, evidence, completed) = run(Case::AttemptAlreadyHeld);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert_eq!(evidence.captures.lock().unwrap().as_slice(), [1]);
    assert_eq!(
        evidence.refusals.lock().unwrap().as_slice(),
        [ExecutionBoundaryRefusal::SnapshotAlreadyHeld.to_string()]
    );
    assert!(evidence.api.checked_before_return.load(Ordering::SeqCst));
    assert!(evidence.capture_released.load(Ordering::SeqCst));
    assert_eq!(words.read(0), 1);
    assert_eq!(words.read(1), 0);
    let later = evidence.later_boundaries.lock().unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].kind, ExecutionBoundaryKind::ArrivedAtSyscall);
    assert_eq!(later[0].tid.as_raw(), evidence.root.load(Ordering::SeqCst));
    assert!(later[0].sequence > evidence.boundaries.lock().unwrap()[0].sequence);
}

#[test]
fn retry_capture_keeps_an_execed_vfork_child_pending() {
    let (words, evidence, completed) = run(Case::AttemptVforkRetained);
    let error = completed.result.unwrap_err();
    assert_eq!(
        error.primary().to_string(),
        "execution-boundary-observer-refused"
    );
    assert!(format!("{error:#?}").contains(FINISHED));
    assert!(evidence.api.checked_before_return.load(Ordering::SeqCst));
    assert_eq!(
        evidence.attempt.pending.lock().unwrap().as_slice(),
        [RetainedTaskPendingReason::RetainedVforkChild]
    );
    assert!(evidence.captures.lock().unwrap().is_empty());
    assert_eq!(words.read(0), 0);
    assert_eq!(words.read(1), 0);
    let child = evidence.execed_child.load(Ordering::SeqCst);
    assert!(child > 0);
    assert_eq!(words.read(2), child as usize);
    let rows = evidence.boundaries.lock().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter().filter(|row| row.tid.as_raw() == child).count(),
        1
    );
    assert_eq!(evidence.dropped_callbacks.load(Ordering::SeqCst), 1);
}
