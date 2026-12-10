/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Standalone native provider controls. No Detcore dependency or permission.
//! The prototype interpreter observations are not same-object proof across
//! subvolumes; these controls do not upgrade that declared residual.

#![cfg(target_arch = "x86_64")]

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;

use reverie::Backend;
use reverie::BackendCapabilities;
use reverie::Errno;
use reverie::Error;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::PostExecMappingReceipt;
use reverie::ProcessLifecycleEvidence;
use reverie::ProcessLifecycleSnapshot;
use reverie::Tool;
use reverie::reserved_input::*;
use reverie::syscalls::Addr;
use reverie::syscalls::AddrMut;
use reverie::syscalls::MemoryAccess;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallArgs;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use reverie_ptrace::PtraceBackend;

static SERIAL: Mutex<()> = Mutex::new(());
static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
static REFUSE_CHILD_IMAGE: AtomicBool = AtomicBool::new(false);
// 1 cancels before native creation; 2 kills the newborn; 3 kills its
// vfork-suspended parent. Every kill targets an owned task from a real receipt.
static CANCEL_AT: AtomicU8 = AtomicU8::new(0);
static STAGE_CLONE3: AtomicBool = AtomicBool::new(false);
static STAGED_ROOT: AtomicI32 = AtomicI32::new(0);

#[derive(Clone, Debug)]
enum Event {
    Start(ProcessLifecycleSnapshot),
    Exec(ProcessLifecycleSnapshot, PostExecMappingReceipt),
    Return(ProcessLifecycleSnapshot, i64),
    OutsideExec,
    Unavailable(String),
    ChildInstruction,
    Cancellation(u8),
}

fn observe<T>(evidence: ProcessLifecycleEvidence<T>) -> Result<T, Errno> {
    match evidence {
        ProcessLifecycleEvidence::Observed(value) => Ok(value),
        ProcessLifecycleEvidence::Unavailable(reason) => {
            EVENTS.lock().unwrap().push(Event::Unavailable(reason));
            Err(Errno::EIO)
        }
        _ => Err(Errno::EIO),
    }
}

#[derive(Debug, Default)]
struct LifecycleInputs {
    child_may_run: tokio::sync::Notify,
    child_finished: tokio::sync::Notify,
}

#[reverie::global_tool]
impl GlobalTool for LifecycleInputs {
    type Config = ();
    type Request = u8;
    type Response = ();

    async fn receive_rpc(&self, _: reverie::Pid, event: u8) {
        match event {
            1 => self.child_may_run.notified().await,
            2 => {
                self.child_may_run.notify_one();
                self.child_finished.notified().await;
            }
            3 => self.child_finished.notify_one(),
            _ => panic!("unknown standalone serialization event"),
        }
    }

    fn admit_reserved_input_initial_state(
        &self,
        _: &InputNativeFacts,
    ) -> Result<InputAdmission, Error> {
        // This standalone fixture has one staged issuer, before its sole fork,
        // no shared mappings and no external writer. This is test admission,
        // not the production Tool's environment qualification.
        Ok(InputAdmission::Qualified)
    }

    fn on_reserved_input_setup(&self, receipt: InputSetupReceipt) -> Result<(), Error> {
        assert!(
            matches!(receipt.outcome, InputSetupOutcome::Qualified(_)),
            "{receipt:?}"
        );
        Ok(())
    }
}

struct StagedClone3;
impl Drop for StagedClone3 {
    fn drop(&mut self) {
        STAGE_CLONE3.store(false, Ordering::Relaxed);
        STAGED_ROOT.store(0, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug, Default)]
struct Observer;

#[reverie::tool]
impl Tool for Observer {
    type GlobalState = LifecycleInputs;
    type ThreadState = bool;

    fn enforces_serialized_execution(_: &()) -> bool {
        // In this mode the child parks before any receipt read. The parent
        // parks at wait4 before releasing it, and resumes only after child exit.
        STAGE_CLONE3.load(Ordering::Relaxed)
    }

    fn reserved_input_requirement(_: &()) -> Option<ReservedInputRequirement> {
        STAGE_CLONE3
            .load(Ordering::Relaxed)
            .then(ReservedInputRequirement::sealed_page)
    }

    fn observes_process_lifecycle(_: &()) -> bool {
        true
    }

    async fn handle_thread_start<T: Guest<Self>>(&self, guest: &mut T) -> Result<(), Error> {
        if STAGE_CLONE3.load(Ordering::Relaxed) {
            let tid = guest.tid().as_raw();
            let root = STAGED_ROOT.compare_exchange(0, tid, Ordering::Relaxed, Ordering::Relaxed);
            if root.is_err_and(|root| root != tid) {
                guest.send_rpc(1).await;
            }
        }
        let value = observe(guest.process_lifecycle_snapshot())?;
        let birth = value.birth.clone();
        *guest.thread_state_mut() = birth.is_some();
        EVENTS.lock().unwrap().push(Event::Start(value));
        if let Some(birth) = birth {
            let target = match CANCEL_AT.load(Ordering::Relaxed) {
                2 => Some(birth.child.tid),
                3 => Some(birth.parent.tid),
                _ => None,
            };
            if let Some(target) = target {
                assert_eq!(
                    unsafe { libc::kill(target.as_raw(), libc::SIGKILL) },
                    0,
                    "kill only the live owner from this real vfork birth"
                );
                let mode = CANCEL_AT.load(Ordering::Relaxed);
                EVENTS.lock().unwrap().push(Event::Cancellation(mode));
                return Err(
                    anyhow::anyhow!("provider-control-owned-lifecycle-cancelled:{mode}").into(),
                );
            }
        }
        Ok(())
    }

    async fn on_exit_thread<G: reverie::GlobalRPC<Self::GlobalState>>(
        &self,
        _: reverie::Tid,
        global: &G,
        child: bool,
        _: reverie::ExitStatus,
    ) -> Result<(), Error> {
        if child && STAGE_CLONE3.load(Ordering::Relaxed) {
            global.send_rpc(3).await;
        }
        Ok(())
    }

    async fn handle_post_exec<T: Guest<Self>>(&self, guest: &mut T) -> Result<(), Errno> {
        let owner = observe(guest.process_lifecycle_snapshot())?;
        let receipt = observe(guest.post_exec_mapping_receipt())?;
        assert_eq!(
            receipt.owner, owner.owner,
            "post-exec receipt binds the current owner"
        );
        assert_eq!(
            receipt.stack_pointer,
            guest.initial_stack_pointer().unwrap(),
            "post-exec receipt is before the first replacement instruction"
        );
        let child = owner.birth.is_some();
        EVENTS.lock().unwrap().push(Event::Exec(owner, receipt));
        if child && REFUSE_CHILD_IMAGE.load(Ordering::Relaxed) {
            // An ordinary instrumentation consumer may reject these facts.
            // The backend must not execute the rejected replacement image.
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    async fn handle_syscall_event<T: Guest<Self>>(
        &self,
        guest: &mut T,
        call: Syscall,
    ) -> Result<i64, Error> {
        assert!(
            matches!(guest.post_exec_mapping_receipt(),
            ProcessLifecycleEvidence::Unavailable(ref why)
                if why == "native-process-not-at-post-exec"),
            "a copied mapping receipt is not a new observation outside post-exec"
        );
        EVENTS.lock().unwrap().push(Event::OutsideExec);
        let owner = observe(guest.process_lifecycle_snapshot())?;
        if owner.birth.is_some() && owner.owner.exec_epoch > 0 {
            EVENTS.lock().unwrap().push(Event::ChildInstruction);
        }
        let creation = matches!(
            call,
            Syscall::Fork(_) | Syscall::Vfork(_) | Syscall::Clone(_) | Syscall::Clone3(_)
        );
        if creation && CANCEL_AT.load(Ordering::Relaxed) == 1 {
            EVENTS.lock().unwrap().push(Event::Cancellation(1));
            return Err(
                anyhow::anyhow!("provider-control-cancelled-before-native-creation").into(),
            );
        }
        if STAGE_CLONE3.load(Ordering::Relaxed) {
            if matches!(call, Syscall::Seccomp(_)) || matches!(call, Syscall::Prctl(_)) {
                return Err(Errno::EPERM.into());
            }
            if matches!(call, Syscall::Wait4(_)) && !*guest.thread_state() {
                guest.send_rpc(2).await;
            }
        }
        let result = if matches!(call, Syscall::Clone3(_)) && STAGE_CLONE3.load(Ordering::Relaxed) {
            let (_, args) = call.into_parts();
            assert_eq!(args.arg1, 88, "the real fixture supplies clone_args v2");
            let address = Addr::<u8>::from_raw(args.arg0).unwrap();
            let mut bytes = vec![0; args.arg1];
            guest.memory().read_exact(address, &mut bytes)?;
            assert_eq!(
                u64::from_ne_bytes(bytes[32..40].try_into().unwrap()),
                libc::SIGCHLD as u64
            );
            let control = guest.reserved_input_control().unwrap();
            let owner = guest.reserved_input_task().unwrap();
            let layout = control.layout(owner).unwrap();
            control.grant(owner, InputGrantKind::Ordinary).unwrap();
            let scope = control.begin_operation(owner, 1).unwrap();
            let image = ReservedInputImage::new(
                layout,
                &[InputWrite {
                    offset: 0,
                    bytes: &bytes,
                }],
            )
            .unwrap();
            let submitted = Syscall::from_raw(
                Sysno::clone3,
                SyscallArgs::new(layout.base as usize, args.arg1, 0, 0, 0, 0),
            );
            let description = PhysicalInjectionDescription {
                number: Sysno::clone3 as u64,
                args: [layout.base, args.arg1 as u64, 0, 0, 0, 0],
                input: InputCallInput::Immutable {
                    address: layout.base,
                    bytes: Arc::from(bytes),
                },
                expected_sharing: InputExpectedSharing {
                    memory: Some(false),
                    files: Some(false),
                    may_create: true,
                    thread_group: Some(false),
                },
                transient: vec![],
                prospective: vec![],
                unknown_lifecycle: None,
            };
            let receipt = control.prepare_injection(&scope, description).unwrap();
            // Change the original guest buffer after capturing the exact image.
            // The kernel and receipt must both use the sealed SIGCHLD copy.
            guest.memory().write_exact(
                AddrMut::<u8>::from_raw(args.arg0 + 32).unwrap(),
                &(libc::SIGUSR1 as u64).to_ne_bytes(),
            )?;
            let result = guest
                .inject_staged_input(submitted, &scope, image, receipt)
                .await;
            control.finish_operation(scope).unwrap();
            result.map_err(anyhow::Error::new)??
        } else {
            guest.inject(call).await?
        };
        if creation {
            let completion = observe(guest.process_lifecycle_snapshot())?;
            EVENTS
                .lock()
                .unwrap()
                .push(Event::Return(completion, result));
        }
        Ok(result)
    }
}

#[derive(Clone, Debug, Default)]
struct OptOut;

#[reverie::tool]
impl Tool for OptOut {
    type GlobalState = ();
    type ThreadState = ();

    async fn handle_post_exec<T: Guest<Self>>(&self, guest: &mut T) -> Result<(), Errno> {
        assert!(matches!(guest.process_lifecycle_snapshot(),
            ProcessLifecycleEvidence::Unavailable(ref why)
                if why == "native-process-observation-not-enabled"));
        assert!(matches!(guest.post_exec_mapping_receipt(),
            ProcessLifecycleEvidence::Unavailable(ref why)
                if why == "native-process-observation-not-enabled"));
        Ok(())
    }
}

fn fixture(dynamic: bool) -> String {
    std::env::var(if dynamic {
        "REVERIE_PROCESS_LIFECYCLE_DYNAMIC"
    } else {
        "REVERIE_PROCESS_LIFECYCLE_STATIC"
    })
    .expect("sealed native-validated lifecycle fixture path")
}

fn run(mode: &str, dynamic: bool) -> Vec<Event> {
    EVENTS.lock().unwrap().clear();
    let result = reverie_ptrace::testing::test_cmd::<Observer>(&fixture(dynamic), &[mode]);
    let events = std::mem::take(&mut *EVENTS.lock().unwrap());
    let (output, _) = result.unwrap_or_else(|error| panic!("provider failed: {error}; {events:?}"));
    assert!(output.status.success(), "{output:?}; {events:?}");
    assert_eq!(output.stdout, b"process creation ok\n");
    let unavailable: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Unavailable(reason) => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    assert!(unavailable.is_empty(), "{unavailable:?}");
    events
}

#[test]
fn shared_capability_constants_do_not_inherit_the_provider_opt_in() {
    for cap in [
        BackendCapabilities::PTRACE,
        BackendCapabilities::E9PATCH,
        BackendCapabilities::LITEINST_IN_GUEST,
        BackendCapabilities::SABRE,
        BackendCapabilities::DBT,
        BackendCapabilities::KVM,
    ] {
        assert!(!cap.provides_native_process_lifecycle);
        let encoded = bincode::serde::encode_to_vec(cap, bincode::config::standard()).unwrap();
        let (decoded, used): (BackendCapabilities, _) =
            bincode::serde::decode_from_slice(&encoded, bincode::config::standard()).unwrap();
        assert_eq!(decoded, cap);
        assert_eq!(used, encoded.len());
    }
    assert!(PtraceBackend::capabilities().provides_native_process_lifecycle);
}

#[test]
fn opt_out_supplies_no_lifecycle_or_mapping_receipt() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    let (output, ()) =
        reverie_ptrace::testing::test_cmd::<OptOut>(&fixture(false), &["exec"]).unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn check_creation(events: &[Event], expect_vfork: bool, expect_exec: bool) {
    let child = events
        .iter()
        .find_map(|e| match e {
            Event::Start(s) if s.birth.is_some() => Some(s),
            _ => None,
        })
        .expect("real child entered its start callback");
    let birth = child.birth.as_ref().unwrap();
    assert_eq!(
        child.owner, birth.child,
        "birth binds the real child incarnation"
    );
    let (parent, returned) = events
        .iter()
        .find_map(|e| match e {
            Event::Return(s, value) => Some((s, *value)),
            _ => None,
        })
        .expect("the creating native syscall returned to the parent");
    assert_eq!(parent.last_creation.as_ref(), Some(birth));
    assert_eq!(
        returned,
        i64::from(birth.child.tid.as_raw()),
        "actual parent return names its child"
    );
    assert_eq!(
        parent.vfork_done,
        expect_vfork.then_some(birth.sequence),
        "native VFORK_DONE, not the child's Tool callback, binds parent completion"
    );
    let image = events.iter().find_map(|e| match e {
        Event::Exec(s, image) if s.owner.owner == child.owner.owner => Some((s, image)),
        _ => None,
    });
    assert_eq!(
        image.is_some(),
        expect_exec,
        "failed exec/exit cannot fabricate a replacement receipt"
    );
    if let Some((s, image)) = image {
        assert_eq!(s.owner.exec_epoch, child.owner.exec_epoch + 1);
        assert_ne!(
            s.owner, child.owner,
            "old epoch cannot identify the new image"
        );
        assert!(
            image
                .mappings
                .iter()
                .any(|m| m.start <= image.instruction_pointer
                    && image.instruction_pointer < m.end
                    && m.permissions & 4 != 0),
            "actual initial PC lies in an executable mapping"
        );
    }
}

#[test]
fn native_vfork_exec_has_child_birth_done_and_new_image_epoch() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    check_creation(&run("exec", false), true, true);
}

#[test]
fn native_vfork_exit_does_not_manufacture_an_exec_receipt() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    check_creation(&run("xit", false), true, false);
}

#[test]
fn failed_exec_preserves_the_image_epoch_until_real_exit() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    check_creation(&run("noexec", false), true, false);
}

#[test]
fn native_fork_exec_has_no_vfork_done_receipt() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    check_creation(&run("fork", false), false, true);
}

#[test]
fn dynamic_image_reports_actual_interpreter_mapping_and_note() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    let events = run("exec", true);
    check_creation(&events, true, true);
    let image = events
        .iter()
        .find_map(|e| match e {
            Event::Exec(_, image) => Some(image),
            _ => None,
        })
        .unwrap();
    let base = image
        .auxiliary_vector
        .iter()
        .find(|(kind, _)| *kind == 7)
        .unwrap()
        .1;
    assert_ne!(
        base, 0,
        "the sealed dynamic fixture uses a nonzero AT_BASE interpreter"
    );
    let mapping = image.mappings.iter().find(|m| m.start == base).unwrap();
    assert!(!mapping.path.is_empty() && mapping.inode != 0 && mapping.superblock_device != 0);
    assert!(
        !mapping.build_id.is_empty(),
        "this authentic interpreter carries a GNU note"
    );
    // No same-object or content-authentication conclusion follows from that note.
}

#[test]
fn refusing_a_real_child_exec_receipt_prevents_new_image_syscalls() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    EVENTS.lock().unwrap().clear();
    REFUSE_CHILD_IMAGE.store(true, Ordering::Relaxed);
    let result = reverie_ptrace::testing::test_cmd::<Observer>(&fixture(false), &["exec"]);
    REFUSE_CHILD_IMAGE.store(false, Ordering::Relaxed);
    let events = std::mem::take(&mut *EVENTS.lock().unwrap());
    assert!(result.is_err(), "Tool refusal must fail the run");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Exec(s, _) if s.birth.is_some())),
        "refusal was at a real child's post-exec callback"
    );
    assert!(
        !events.iter().any(|e| matches!(e, Event::ChildInstruction)),
        "the refused child image must not reach its first syscall"
    );
}

fn cancelled(mode: u8) -> Vec<Event> {
    EVENTS.lock().unwrap().clear();
    CANCEL_AT.store(mode, Ordering::Relaxed);
    let result = reverie_ptrace::testing::test_cmd::<Observer>(&fixture(false), &["exec"]);
    CANCEL_AT.store(0, Ordering::Relaxed);
    let events = std::mem::take(&mut *EVENTS.lock().unwrap());
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::Cancellation(at) if *at == mode)),
        "the named cancellation point was reached"
    );
    assert!(
        result.is_err(),
        "explicit cancellation fails the owned run: {events:?}"
    );
    events
}

#[test]
fn cancellation_before_native_creation_publishes_no_child_birth() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    let events = cancelled(1);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::Start(s) if s.birth.is_some())),
        "no child birth may be invented for an unissued creation"
    );
    assert!(
        !events.iter().any(|e| matches!(e, Event::Return(_, _))),
        "cancellation is not a native parent return"
    );
}

#[test]
fn killed_newborn_does_not_fabricate_exec_or_parent_completion() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    let events = cancelled(2);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Start(s) if s.birth.is_some()))
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::Exec(s, _) if s.birth.is_some()))
    );
    assert!(
        !events.iter().any(|e| matches!(e, Event::Return(_, _))),
        "fatal cancellation does not synthesize a successful native parent return"
    );
}

#[test]
fn killed_suspended_parent_does_not_authorize_the_newborn_to_run() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    let events = cancelled(3);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Start(s) if s.birth.is_some()))
    );
    assert!(
        !events.iter().any(|e| matches!(e, Event::ChildInstruction)),
        "parent death never supplies a child execution permission"
    );
    assert!(!events.iter().any(|e| matches!(e, Event::Return(_, _))));
}

#[test]
fn native_clone3_receipt_reads_the_actual_kernel_argument_structure() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    STAGE_CLONE3.store(true, Ordering::Relaxed);
    let _staged = StagedClone3;
    let events = run("3", false);
    check_creation(&events, false, true);
    let birth = events
        .iter()
        .find_map(|event| match event {
            Event::Start(snapshot) => snapshot.birth.as_ref(),
            _ => None,
        })
        .expect("actual clone3 child registration");
    assert_eq!(
        birth.syscall,
        libc::SYS_clone3,
        "provider must report the actual native syscall, not a Tool's original call"
    );
    assert_eq!(
        birth.flags,
        libc::SIGCHLD as u64,
        "flags and exit_signal must come from native clone_args"
    );
}

#[test]
fn unstaged_clone3_does_not_claim_an_immutable_birth() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    EVENTS.lock().unwrap().clear();
    let _result = reverie_ptrace::testing::test_cmd::<Observer>(&fixture(false), &["3"]);
    let events = std::mem::take(&mut *EVENTS.lock().unwrap());
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::Unavailable(why)
            if why == "native-process-clone3-immutable-input-unavailable")),
        "unstaged clone3 must refuse an unproved post-kernel argument receipt: {events:?}"
    );
}

#[test]
fn shared_writer_cannot_supply_the_clone3_birth_flags() {
    let _guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
    EVENTS.lock().unwrap().clear();
    let fixture = std::env::var("REVERIE_PROCESS_LIFECYCLE_SHARED_WRITER")
        .expect("sealed native-validated shared-writer fixture path");
    let _result = reverie_ptrace::testing::test_cmd::<Observer>(&fixture, &["run"]);
    let events = std::mem::take(&mut *EVENTS.lock().unwrap());
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::Start(snapshot)
        if snapshot.birth.as_ref().is_some_and(|birth| birth.syscall == libc::SYS_fork))),
        "the real shared-memory writer must be born before clone3"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::Unavailable(why)
        if why == "native-process-clone3-immutable-input-unavailable")),
        "a shared writer must not supply the post-kernel clone3 receipt: {events:?}"
    );
}
