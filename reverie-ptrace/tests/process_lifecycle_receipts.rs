/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Standalone native provider controls. No Detcore dependency or permission.
//! The prototype interpreter observations are not same-object proof across
//! subvolumes; these controls do not upgrade that declared residual.

#![cfg(target_arch = "x86_64")]

use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;

use reverie::Backend;
use reverie::BackendCapabilities;
use reverie::Errno;
use reverie::Error;
use reverie::Guest;
use reverie::PostExecMappingReceipt;
use reverie::ProcessLifecycleEvidence;
use reverie::ProcessLifecycleSnapshot;
use reverie::Tool;
use reverie::syscalls::Syscall;
use reverie_ptrace::PtraceBackend;

static SERIAL: Mutex<()> = Mutex::new(());
static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
static REFUSE_CHILD_IMAGE: AtomicBool = AtomicBool::new(false);
// 1 cancels before native creation; 2 kills the newborn; 3 kills its
// vfork-suspended parent. Every kill targets an owned task from a real receipt.
static CANCEL_AT: AtomicU8 = AtomicU8::new(0);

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

#[derive(Clone, Debug, Default)]
struct Observer;

#[reverie::tool]
impl Tool for Observer {
    type GlobalState = ();
    type ThreadState = ();

    fn observes_process_lifecycle(_: &()) -> bool {
        true
    }

    async fn handle_thread_start<T: Guest<Self>>(&self, guest: &mut T) -> Result<(), Error> {
        let value = observe(guest.process_lifecycle_snapshot())?;
        let birth = value.birth.clone();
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
        let result = guest.inject(call).await?;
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
    let (output, ()) =
        result.unwrap_or_else(|error| panic!("provider failed: {error}; {events:?}"));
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
