/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! These controls use the real ptrace page and clone decoder. Faults alter only
//! the return boundary of a real transport request, never the guest's oracle.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::Mutex;

use reverie::Error;
use reverie::GlobalTool;
use reverie::Subscription;
use serde::Deserialize;
use serde::Serialize;

use super::*;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    BeforeFirstWord,
    AfterFirstWord,
    AfterLaterWord,
    ReadbackTail,
    Normalization,
    Debugger,
    FutureView,
}

#[derive(Default)]
struct Evidence {
    config: Fault,
    control: Option<ReservedInputControl>,
    tasks: Vec<InputTaskId>,
    expected: Option<ReservedInputImage>,
    calls: Vec<PhysicalInjectionObservation>,
    prepared: Vec<PhysicalInjectionId>,
    child_page_reads: usize,
    after_clone: usize,
    transport_failures: usize,
    normalization_words: usize,
    debugger_requests: usize,
    exec_old_tasks: Vec<InputTaskId>,
    exec_callbacks: usize,
    before_fill: Vec<(Vec<u8>, ReservedInputImage)>,
}

thread_local! {
    static EVIDENCE: RefCell<Arc<Mutex<Evidence>>> = RefCell::new(Arc::default());
    static FAULT: RefCell<Option<Fault>> = const { RefCell::new(None) };
}

fn evidence() -> Arc<Mutex<Evidence>> {
    EVIDENCE.with(|slot| slot.borrow().clone())
}

pub(super) fn write_fault(index: usize, after: bool, normalizing: bool) -> Result<(), Errno> {
    if normalizing && after {
        evidence().lock().unwrap().normalization_words += 1;
    }
    let fail = FAULT.with(|slot| {
        let mut fault = slot.borrow_mut();
        let fail = match *fault {
            Some(Fault::BeforeFirstWord) => !normalizing && index == 0 && !after,
            Some(Fault::AfterFirstWord) => !normalizing && index == 0 && after,
            Some(Fault::AfterLaterWord) => !normalizing && index == 37 && after,
            Some(Fault::Normalization) => index == 0 && after,
            _ => false,
        };
        if fail && (*fault != Some(Fault::Normalization) || normalizing) {
            *fault = None;
        }
        fail
    });
    if fail {
        evidence().lock().unwrap().transport_failures += 1;
        Err(Errno::EIO)
    } else {
        Ok(())
    }
}

pub(super) fn readback_fault(mut bytes: Vec<u8>, normalizing: bool) -> Vec<u8> {
    FAULT.with(|slot| {
        if !normalizing && *slot.borrow() == Some(Fault::ReadbackTail) {
            *slot.borrow_mut() = None;
            *bytes.last_mut().unwrap() ^= 1;
            evidence().lock().unwrap().transport_failures += 1;
        }
    });
    bytes
}

#[derive(Default)]
struct PageGlobal;

#[reverie::global_tool]
impl GlobalTool for PageGlobal {
    type Config = Fault;
    type Request = ();
    type Response = ();

    async fn receive_rpc(&self, _: Pid, _: ()) {}

    fn install_reserved_input_control(
        &mut self,
        control: ReservedInputControl,
    ) -> Result<(), Error> {
        evidence().lock().unwrap().control = Some(control);
        Ok(())
    }

    fn on_reserved_input_task(&self, task: InputTaskRegistration) -> Result<(), Error> {
        evidence().lock().unwrap().tasks.push(task.task);
        Ok(())
    }

    fn admit_reserved_input_initial_state(
        &self,
        _: &InputNativeFacts,
    ) -> Result<InputAdmission, Error> {
        // This narrowly controlled transport fixture has one issuing parent;
        // descendants only read the page and exit. This is not a general native
        // environment admission policy or an rseq isolation claim.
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

#[derive(Default)]
struct PageTool {
    fault: Fault,
}

fn description(
    call: Syscall,
    image: Option<&ReservedInputImage>,
    creates: bool,
) -> PhysicalInjectionDescription {
    let (number, a) = call.into_parts();
    PhysicalInjectionDescription {
        number: number as u64,
        args: [
            a.arg0 as u64,
            a.arg1 as u64,
            a.arg2 as u64,
            a.arg3 as u64,
            a.arg4 as u64,
            a.arg5 as u64,
        ],
        input: image.map_or(InputCallInput::Unknown, |image| InputCallInput::Immutable {
            address: image.layout().base,
            bytes: Arc::from(image.bytes()),
        }),
        expected_sharing: InputExpectedSharing {
            memory: image.map(|image| {
                u64::from_ne_bytes(image.bytes()[..8].try_into().unwrap()) & libc::CLONE_VM as u64
                    != 0
            }),
            files: image.map(|image| {
                u64::from_ne_bytes(image.bytes()[..8].try_into().unwrap())
                    & libc::CLONE_FILES as u64
                    != 0
            }),
            may_create: creates,
            thread_group: Some(false),
        },
        transient: vec![],
        prospective: vec![],
        unknown_lifecycle: Some(InputExposure {
            target: InputTarget::Unknown,
            cause: "fixture-unobserved-birth".into(),
        }),
    }
}

#[reverie::tool]
impl Tool for PageTool {
    type GlobalState = PageGlobal;
    type ThreadState = ();

    fn new(_: Pid, fault: &Fault) -> Self {
        Self { fault: *fault }
    }

    fn enforces_serialized_execution(_: &Fault) -> bool {
        true
    }

    fn reserved_input_requirement(_: &Fault) -> Option<ReservedInputRequirement> {
        Some(ReservedInputRequirement::sealed_page())
    }

    fn observes_native_syscalls(config: &Fault) -> bool {
        *config == Fault::FutureView
    }

    fn observe_native_syscall(
        &self,
        _: &(),
        facts: &dyn reverie::native_syscall::NativeSyscallFacts,
        call: &reverie::native_syscall::NativeSyscallCall,
    ) -> Result<Option<Arc<dyn reverie::native_syscall::NativeSyscallObserver>>, Error> {
        if let Some(image) = &call.staged_image {
            let mut actual = vec![0u8; image.bytes().len()];
            let local = libc::iovec {
                iov_base: actual.as_mut_ptr().cast(),
                iov_len: actual.len(),
            };
            let remote = libc::iovec {
                iov_base: image.layout().base as *mut libc::c_void,
                iov_len: actual.len(),
            };
            let tid = facts.task().expect("owned stopped image").native_tid();
            let read = unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) };
            assert_eq!(
                read,
                actual.len() as isize,
                "real old page must remain fully readable before fill"
            );
            evidence()
                .lock()
                .unwrap()
                .before_fill
                .push((actual, image.clone()));
        }
        Ok(None)
    }

    fn subscriptions(_: &Fault) -> Subscription {
        [Sysno::write, Sysno::clone3].into_iter().collect()
    }

    async fn handle_thread_start<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Error> {
        let control = guest
            .reserved_input_control()
            .expect("actual backend control");
        let task = guest
            .reserved_input_task()
            .expect("actual registered generation");
        if control.registration(task).unwrap().parent.is_some() {
            let image = evidence()
                .lock()
                .unwrap()
                .expected
                .clone()
                .expect("parent prepared full B");
            let mut actual = vec![0; image.bytes().len()];
            guest.memory().read_exact(
                Addr::<u8>::from_raw(image.layout().base as usize).unwrap(),
                &mut actual,
            )?;
            assert_eq!(
                actual,
                image.bytes(),
                "first child Tool callback must see all of B"
            );
            evidence().lock().unwrap().child_page_reads += 1;
        }
        Ok(())
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        let (number, args) = call.into_parts();
        if number == Sysno::write && args.arg0 as i32 == -901 {
            evidence().lock().unwrap().after_clone += 1;
            return Ok(0);
        }
        if self.fault == Fault::FutureView && number == Sysno::write && args.arg0 as i32 == -900 {
            // This control observes the initial zero page A. Other controls
            // deliberately prefill it to distinguish normalization from A.
            return Ok(0);
        }
        if number != Sysno::clone3 && !(number == Sysno::write && args.arg0 as i32 == -900) {
            return Ok(guest.inject(call).await?);
        }
        let creating = number == Sysno::clone3;
        let control = guest.reserved_input_control().unwrap();
        let task = guest.reserved_input_task().unwrap();
        let layout = control.layout(task).expect("authenticated actual page");
        let is_vfork = if creating {
            guest
                .memory()
                .read_value::<_, u64>(Addr::<u64>::from_raw(args.arg0).unwrap())?
                & libc::CLONE_VFORK as u64
                != 0
        } else {
            false
        };
        control
            .grant(
                task,
                if is_vfork {
                    InputGrantKind::PendingVfork {
                        logical_operation: 2,
                    }
                } else {
                    InputGrantKind::Ordinary
                },
            )
            .unwrap();
        let scope = control
            .begin_operation(task, if creating { 2 } else { 1 })
            .unwrap();
        let mut bytes = vec![if creating { 0xa7 } else { 0x5c }; layout.page_bytes];
        if creating {
            assert_eq!(args.arg1, 88);
            guest
                .memory()
                .read_exact(Addr::<u8>::from_raw(args.arg0).unwrap(), &mut bytes[..88])?;
        }
        let image = ReservedInputImage::new(
            layout,
            &[InputWrite {
                offset: 0,
                bytes: &bytes,
            }],
        )
        .unwrap();
        let submitted = if creating {
            Syscall::from_raw(
                Sysno::clone3,
                SyscallArgs {
                    arg0: layout.base as usize,
                    ..args
                },
            )
        } else {
            Syscall::from_raw(Sysno::getpid, SyscallArgs::new(0, 0, 0, 0, 0, 0))
        };
        let receipt = control
            .prepare_injection(&scope, description(submitted, Some(&image), creating))
            .unwrap();
        let receipt_id = receipt.id();
        evidence().lock().unwrap().prepared.push(receipt_id);
        if creating {
            evidence().lock().unwrap().expected = Some(image.clone());
            FAULT.with(|slot| *slot.borrow_mut() = Some(self.fault));
        }
        let result = guest
            .inject_staged_input(submitted, &scope, image.clone(), receipt)
            .await;
        let observation = control.injection_observation(receipt_id).unwrap();
        evidence().lock().unwrap().calls.push(observation.clone());
        let result = match result {
            Ok(result) => {
                assert_eq!(observation.verified_image.as_ref(), Some(&image));
                if creating {
                    assert!(
                        matches!(observation.state, PhysicalInjectionState::RetainedBirth(_)),
                        "{observation:?}"
                    );
                }
                result
            }
            Err(InputInjectionError::Unavailable(_))
                if creating
                    && matches!(
                        self.fault,
                        Fault::BeforeFirstWord
                            | Fault::AfterFirstWord
                            | Fault::AfterLaterWord
                            | Fault::ReadbackTail
                    ) =>
            {
                assert_eq!(observation.state, PhysicalInjectionState::ProvedNoChild);
                assert_eq!(observation.verified_image.as_ref(), Some(&image));
                let mut actual = vec![0; layout.page_bytes];
                guest.memory().read_exact(
                    Addr::<u8>::from_raw(layout.base as usize).unwrap(),
                    &mut actual,
                )?;
                assert_eq!(
                    actual,
                    image.bytes(),
                    "fallback sees the complete normalized B, including unused tail"
                );
                let receipt = control
                    .prepare_observed_injection(
                        task,
                        scope.logical_operation(),
                        description(call, None, true),
                    )
                    .unwrap();
                let id = receipt.id();
                let result = guest
                    .inject_observed(call, receipt)
                    .await
                    .map_err(anyhow::Error::new)?;
                let observed = control.injection_observation(id).unwrap();
                assert!(
                    matches!(observed.state, PhysicalInjectionState::RetainedBirth(_)),
                    "{observed:?}"
                );
                evidence().lock().unwrap().calls.push(observed);
                result
            }
            Err(error) => return Err(anyhow::Error::new(error).into()),
        };
        control.finish_operation(scope).unwrap();
        if creating {
            Ok(result?)
        } else {
            assert!(result? > 0);
            Ok(0)
        }
    }
}

struct ChildContext {
    original: [u64; 11],
    page_bytes: usize,
}

unsafe extern "C" fn child_on_new_stack(context: *const ChildContext) -> ! {
    // No allocation, TLS operation or parent-stack write in the shared-MM
    // child. The native wrapper gives it a distinct aligned stack.
    let context = unsafe { &*context };
    let expected = context.original.as_ptr().cast::<u8>();
    let mut code = 0;
    for at in 0..context.page_bytes {
        let wanted = if at < 88 {
            unsafe { expected.add(at).read() }
        } else {
            0xa7
        };
        if unsafe { ((RESERVED_INPUT_BASE as usize + at) as *const u8).read_volatile() } != wanted {
            code = 19;
        }
    }
    unsafe {
        libc::syscall(libc::SYS_exit, code);
        libc::_exit(20)
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn clone_on_new_stack(args: &[u64; 11], context: &ChildContext) -> i64 {
    let result: i64;
    unsafe {
        std::arch::asm!(
            "syscall", "test rax, rax", "jnz 2f", "mov rdi, r12", "call r13", "ud2", "2:",
            inlateout("rax") libc::SYS_clone3 => result,
            inlateout("rdi") args.as_ptr() => _, inlateout("rsi") 88usize => _,
            in("r12") context as *const ChildContext,
            in("r13") child_on_new_stack as unsafe extern "C" fn(*const ChildContext) -> !,
            lateout("rcx") _, lateout("r11") _,
        );
    }
    result
}

// The child, which clone3 starts with this thread's registers but x0 = 0,
// finds its context in x21 (LLVM reserves x19 as an operand: it may be the
// base pointer).
#[cfg(target_arch = "aarch64")]
unsafe fn clone_on_new_stack(args: &[u64; 11], context: &ChildContext) -> i64 {
    let result: i64;
    unsafe {
        std::arch::asm!(
            "svc #0", "cbnz x0, 2f", "mov x0, x21", "blr x20", "brk #0", "2:",
            in("x8") libc::SYS_clone3, inlateout("x0") args.as_ptr() => result,
            inlateout("x1") 88usize => _, in("x21") context as *const ChildContext,
            in("x20") child_on_new_stack as unsafe extern "C" fn(*const ChildContext) -> !,
            lateout("x30") _,
        );
    }
    result
}

fn guest_clone_and_read(flags: u64) {
    // No test-side mmap or page write: the backend owns the real RO mapping.
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_write, -900i32, 0usize, 0usize) },
        0
    );
    let mut args = [0u64; 11];
    args[0] = flags;
    args[4] = libc::SIGCHLD as u64;
    let mut stack = vec![0u128; 8192];
    if flags & libc::CLONE_VM as u64 != 0 {
        args[5] = stack.as_mut_ptr() as u64;
        args[6] = (stack.len() * 16) as u64;
    }
    let before = args;
    let page_bytes = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let context = ChildContext {
        original: before,
        page_bytes,
    };
    let result = if flags & libc::CLONE_VM as u64 != 0 {
        unsafe { clone_on_new_stack(&args, &context) }
    } else {
        unsafe { libc::syscall(libc::SYS_clone3, args.as_ptr(), 88usize) }
    };
    assert!(
        result >= 0,
        "actual native clone3 failed: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(
        args, before,
        "original argument bytes must remain unchanged"
    );
    let page_bytes = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let page = unsafe { std::slice::from_raw_parts(RESERVED_INPUT_BASE as *const u8, page_bytes) };
    let original = unsafe { std::slice::from_raw_parts(before.as_ptr().cast::<u8>(), 88) };
    assert_eq!(&page[..88], original);
    assert!(
        page[88..].iter().all(|byte| *byte == 0xa7),
        "native parent/copied child sees full tail B"
    );
    if result == 0 {
        unsafe { libc::_exit(0) }
    }
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(result as i32, &mut status, 0) },
        result as i32
    );
    assert_eq!(
        status, 0,
        "copied child must execute its actual page oracle"
    );
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_write, -901i32, 0usize, 0usize) },
        0
    );
}

fn run_page_control(
    fault: Fault,
    flags: u64,
) -> Result<(reverie::process::Output, PageGlobal), Error> {
    // All hooks run on the same LocalSet thread. Each native run is bounded;
    // there is no host capability skip and no failed-run-as-success shortcut.
    EVIDENCE.with(|slot| {
        *slot.borrow_mut() = Arc::new(Mutex::new(Evidence {
            config: fault,
            ..Evidence::default()
        }))
    });
    FAULT.with(|slot| *slot.borrow_mut() = None);
    crate::testing::run_tokio_test(async move {
        let tracer = crate::tracer::spawn_fn_with_config::<PageTool, _>(
            move || guest_clone_and_read(flags),
            fault,
            true,
        )
        .await?;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tracer.wait_with_output(),
        )
        .await
        .expect("owned page/clone control timed out")
    })
}

#[test]
fn native_staged_clone_copies_the_complete_readback_image_before_child_start() {
    let (output, _) = run_page_control(Fault::None, 0).expect("native staged clone succeeds");
    assert_eq!(output.status, ExitStatus::Exited(0), "{output:?}");
    let log = evidence();
    let log = log.lock().unwrap();
    assert_eq!(log.tasks.len(), 2);
    assert_eq!(log.child_page_reads, 1);
    assert_eq!(log.after_clone, 1);
    assert_eq!(log.transport_failures, 0);
    assert_eq!(log.calls.len(), 2);
}

#[test]
fn native_partial_and_unknown_progress_failures_normalize_all_bytes_before_fallback() {
    for fault in [
        Fault::BeforeFirstWord,
        Fault::AfterFirstWord,
        Fault::AfterLaterWord,
        Fault::ReadbackTail,
    ] {
        let (output, _) =
            run_page_control(fault, 0).expect("normalized original-call fallback succeeds");
        assert_eq!(
            output.status,
            ExitStatus::Exited(0),
            "{fault:?}: {output:?}"
        );
        let log = evidence();
        let log = log.lock().unwrap();
        assert_eq!(log.tasks.len(), 2, "{fault:?}");
        assert_eq!(log.child_page_reads, 1, "{fault:?}");
        assert_eq!(log.after_clone, 1, "{fault:?}");
        assert_eq!(log.transport_failures, 1, "{fault:?}");
        assert_eq!(
            log.normalization_words * 8,
            log.expected.as_ref().unwrap().bytes().len()
        );
        assert_eq!(
            log.calls.len(),
            3,
            "one prefill, one failed staged call, one original call"
        );
    }
}

#[test]
fn native_failed_normalization_prevents_clone_child_and_guest_continuation() {
    let error = run_page_control(Fault::Normalization, 0)
        .err()
        .expect("failed normalization is terminal");
    assert!(
        error.to_string().contains("input-normalization"),
        "{error:#}"
    );
    let log = evidence();
    let log = log.lock().unwrap();
    assert_eq!(log.transport_failures, 2);
    assert_eq!(log.tasks.len(), 1, "no native child was registered");
    assert_eq!(log.child_page_reads, 0);
    assert_eq!(
        log.after_clone, 0,
        "guest did not reach the post-clone marker"
    );
    let control = log.control.as_ref().unwrap();
    for task in &log.tasks {
        assert_eq!(
            control.native_terminal(*task),
            Some(true),
            "fatal cleanup retained an unsettled task"
        );
    }
}

#[test]
fn native_shared_and_both_vfork_forms_observe_b_without_parent_return_repair() {
    for flags in [
        libc::CLONE_VM,
        libc::CLONE_VFORK,
        libc::CLONE_VM | libc::CLONE_VFORK,
    ] {
        let (output, _) =
            run_page_control(Fault::None, flags as u64).expect("native sharing control");
        assert_eq!(
            output.status,
            ExitStatus::Exited(0),
            "flags={flags:#x}: {output:?}"
        );
        let log = evidence();
        let log = log.lock().unwrap();
        assert_eq!(log.tasks.len(), 2);
        assert_eq!(log.child_page_reads, 1);
        assert_eq!(log.after_clone, 1);
        assert_eq!(log.transport_failures, 0);
        let control = log.control.as_ref().unwrap();
        let parent = control.registration(log.tasks[0]).unwrap();
        let child = control.registration(log.tasks[1]).unwrap();
        assert_eq!(parent.region == child.region, flags & libc::CLONE_VM != 0);
    }
}

pub(super) fn debugger_requests(
    task: &mut Stopped,
    control: &ReservedInputControl,
    identity: InputTaskId,
) {
    use tokio::sync::oneshot;

    use crate::gdbstub::Breakpoint;
    use crate::gdbstub::BreakpointType;
    use crate::gdbstub::GdbRequest;
    use crate::task::gdb_stop::GdbTracee;
    if evidence().lock().unwrap().config != Fault::Debugger {
        return;
    }
    let layout = control.layout(identity).unwrap();
    let before = read_image(task, layout).unwrap();
    let stack_address = task.getregs().unwrap().stack_ptr();
    let stack = AddrMut::<u64>::from_raw(stack_address as usize).unwrap();
    let saved: u64 = task.read_value(stack).unwrap();
    let breakpoints = Mutex::new(HashMap::new());
    let gdb_watch_specs = std::sync::Arc::new(crate::task::GdbWatchShared::default());
    let mut view = GdbTracee {
        task,
        breakpoints: &breakpoints,
        parked_registers: None,
        reserved_input: Some((control.clone(), identity)),
        watches: None,
        gdb_watch_specs: gdb_watch_specs.clone(),
    };
    {
        let mut request = |make: &dyn Fn(oneshot::Sender<Result<(), TraceError>>) -> GdbRequest| {
            let (tx, mut rx) = oneshot::channel();
            view.answer(make(tx));
            evidence().lock().unwrap().debugger_requests += 1;
            rx.try_recv().expect("synchronous actual debugger reply")
        };
        let tagged = match layout.abi {
            InputAbi::X86_64 => layout.base | (1 << 57),
            InputAbi::Aarch64 => layout.base | (0xab << 56),
        };
        for address in [layout.base, tagged] {
            assert!(matches!(
                request(&|tx| GdbRequest::WriteInferiorMemory(address, 8, vec![0x33; 8], tx)),
                Err(TraceError::Errno(Errno::EPERM))
            ));
        }
        // An int3 is one byte, but the existing transport writes an entire word.
        // Even an unmapped preceding address must be refused before its read.
        for address in [layout.base - 7, layout.base, tagged] {
            assert!(matches!(
                request(&|tx| GdbRequest::SetBreakpoint(
                    Breakpoint {
                        ty: BreakpointType::Software,
                        addr: address,
                        kind: 1,
                        bytecode: None
                    },
                    tx
                )),
                Err(TraceError::Errno(Errno::EPERM))
            ));
        }
        breakpoints.lock().unwrap().insert(layout.base, 0x55);
        assert!(matches!(
            request(&|tx| GdbRequest::RemoveBreakpoint(
                Breakpoint {
                    ty: BreakpointType::Software,
                    addr: layout.base,
                    kind: 1,
                    bytecode: None
                },
                tx
            )),
            Err(TraceError::Errno(Errno::EPERM))
        ));
        assert_eq!(breakpoints.lock().unwrap().get(&layout.base), Some(&0x55));
        breakpoints.lock().unwrap().clear();
        // Real ordinary-memory write and breakpoint add/remove remain supported.
        request(&|tx| {
            GdbRequest::WriteInferiorMemory(
                stack_address,
                8,
                saved.wrapping_add(1).to_ne_bytes().to_vec(),
                tx,
            )
        })
        .unwrap();
        request(&|tx| {
            GdbRequest::WriteInferiorMemory(stack_address, 8, saved.to_ne_bytes().to_vec(), tx)
        })
        .unwrap();
        request(&|tx| {
            GdbRequest::SetBreakpoint(
                Breakpoint {
                    ty: BreakpointType::Software,
                    addr: stack_address,
                    kind: 1,
                    bytecode: None,
                },
                tx,
            )
        })
        .unwrap();
        request(&|tx| {
            GdbRequest::RemoveBreakpoint(
                Breakpoint {
                    ty: BreakpointType::Software,
                    addr: stack_address,
                    kind: 1,
                    bytecode: None,
                },
                tx,
            )
        })
        .unwrap();
        // A view with no watch state set aside (a parked thread) still
        // answers gdb's watchpoints through the shared list: set and
        // remove both hold for the process, and no byte is written.
        // Reverie has no arm64 watchpoints (`watch::aarch64::Unsupported`):
        // there the view refuses both with EOPNOTSUPP and lists nothing.
        let watches = cfg!(target_arch = "x86_64");
        let watch_reply = |reply: Result<(), TraceError>| {
            if watches {
                reply.unwrap();
            } else {
                assert!(
                    matches!(reply, Err(TraceError::Errno(Errno::EOPNOTSUPP))),
                    "{reply:?}"
                );
            }
        };
        watch_reply(request(&|tx| {
            GdbRequest::SetBreakpoint(
                Breakpoint {
                    ty: BreakpointType::WriteWatch,
                    addr: stack_address,
                    kind: 1,
                    bytecode: None,
                },
                tx,
            )
        }));
        assert_eq!(gdb_watch_specs.snapshot().1.len(), usize::from(watches));
        watch_reply(request(&|tx| {
            GdbRequest::RemoveBreakpoint(
                Breakpoint {
                    ty: BreakpointType::WriteWatch,
                    addr: stack_address,
                    kind: 1,
                    bytecode: None,
                },
                tx,
            )
        }));
        assert!(gdb_watch_specs.snapshot().1.is_empty());
    }
    assert_eq!(view.task.read_value::<_, u64>(stack).unwrap(), saved);
    assert_eq!(
        read_image(view.task, layout).unwrap(),
        before,
        "debugger force writes must leave every reserved byte unchanged"
    );
}

#[test]
fn native_debugger_requests_protect_tagged_page_and_keep_ordinary_memory_working() {
    let (output, _) =
        run_page_control(Fault::Debugger, 0).expect("debugger guarded actual transport");
    assert_eq!(output.status, ExitStatus::Exited(0), "{output:?}");
    assert_eq!(evidence().lock().unwrap().debugger_requests, 12);
}

#[derive(Default)]
struct ExitFactsTool;

#[reverie::tool]
impl Tool for ExitFactsTool {
    type GlobalState = PageGlobal;
    type ThreadState = ();
    fn enforces_serialized_execution(_: &Fault) -> bool {
        true
    }
    fn reserved_input_requirement(_: &Fault) -> Option<ReservedInputRequirement> {
        Some(ReservedInputRequirement::sealed_page())
    }
    fn subscriptions(_: &Fault) -> Subscription {
        [Sysno::write, Sysno::clone, Sysno::clone3, Sysno::execve]
            .into_iter()
            .collect()
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        call: Syscall,
    ) -> Result<i64, Error> {
        let (number, args) = call.into_parts();
        let control = guest.reserved_input_control().unwrap();
        let owner = guest.reserved_input_task().unwrap();
        if number == Sysno::execve {
            let old = evidence().lock().unwrap().tasks.clone();
            for task in &old {
                control.freeze_tasks(&[*task]).unwrap();
            }
            evidence().lock().unwrap().exec_old_tasks = old;
            guest.tail_inject(call).await;
        }
        if matches!(number, Sysno::clone | Sysno::clone3) {
            control.grant(owner, InputGrantKind::Ordinary).unwrap();
            let mut desc = description(call, None, true);
            desc.expected_sharing = InputExpectedSharing {
                may_create: true,
                ..InputExpectedSharing::default()
            };
            if number == Sysno::clone {
                desc.input = InputCallInput::Registers;
            }
            let receipt = control.prepare_observed_injection(owner, 11, desc).unwrap();
            return Ok(guest
                .inject_observed(call, receipt)
                .await
                .map_err(anyhow::Error::new)??);
        }
        if number == Sysno::write && args.arg0 as i32 == -903 {
            assert!(
                !control.observe_exit_effects(owner).unwrap(),
                "a live retained owner is not effects-complete"
            );
            return Ok(0);
        }
        if number == Sysno::write && args.arg0 as i32 == -902 {
            // The fixture's surviving thread has already read Z from its
            // leader. This observation asserts that existing boundary; it
            // never decides when a staged operation may run.
            let root = evidence().lock().unwrap().tasks[0];
            assert_ne!(owner, root);
            assert_eq!(
                control.native_terminal(root),
                Some(false),
                "leader still has a live sibling, so final status must not be fabricated"
            );
            let fence = control.freeze_tasks(&[root]).unwrap();
            assert!(
                control.settle_fenced_tasks(&[root]).is_err(),
                "logical intent alone cannot settle native effects"
            );
            assert!(control.observe_exit_effects(root).unwrap());
            control.settle_fenced_tasks(&[root]).unwrap();
            assert!(
                control.cohort_members(&fence).is_err(),
                "the complete exact fence should settle"
            );
            evidence().lock().unwrap().after_clone += 1;
            return Ok(0);
        }
        Ok(guest.inject(call).await?)
    }

    async fn handle_post_exec<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Errno> {
        let control = guest.reserved_input_control().unwrap();
        let replacement = guest.reserved_input_task().unwrap();
        let old = evidence().lock().unwrap().exec_old_tasks.clone();
        assert!(!old.is_empty());
        assert!(!old.contains(&replacement));
        for task in &old {
            assert!(control.observe_exit_effects(*task).unwrap());
        }
        control.settle_fenced_tasks(&old).unwrap();
        control
            .grant(replacement, InputGrantKind::Ordinary)
            .unwrap();
        let layout = control
            .layout(replacement)
            .expect("new target image has independent authenticated setup");
        let mut actual = vec![0; layout.page_bytes];
        guest.memory().read_exact(
            Addr::<u8>::from_raw(layout.base as usize).unwrap(),
            &mut actual,
        )?;
        assert!(
            actual.iter().all(|byte| *byte == 0),
            "new image starts with a complete new page"
        );
        evidence().lock().unwrap().exec_callbacks += 1;
        Ok(())
    }
}

#[test]
fn native_zombie_leader_effects_settle_before_live_sibling_and_final_reap() {
    EVIDENCE.with(|slot| *slot.borrow_mut() = Arc::default());
    let (output, _) = crate::testing::run_tokio_test(async {
        let tracer = crate::tracer::spawn_fn_with_config::<ExitFactsTool, _>(
            || {
                let leader = unsafe { libc::getpid() };
                assert_eq!(
                    unsafe { libc::syscall(libc::SYS_write, -903i32, 0usize, 0usize) },
                    0
                );
                std::thread::spawn(move || {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    loop {
                        let stat = std::fs::read_to_string(format!("/proc/{leader}/stat")).unwrap();
                        let state = stat
                            .rsplit_once(')')
                            .unwrap()
                            .1
                            .split_whitespace()
                            .next()
                            .unwrap();
                        if state == "Z" {
                            break;
                        }
                        assert!(
                            std::time::Instant::now() < deadline,
                            "leader never reached its actual exit-effects boundary"
                        );
                        std::thread::yield_now();
                    }
                    assert_eq!(
                        unsafe { libc::syscall(libc::SYS_write, -902i32, 0usize, 0usize) },
                        0
                    );
                });
                unsafe {
                    libc::syscall(libc::SYS_exit, 0);
                    libc::_exit(99);
                }
            },
            Fault::None,
            true,
        )
        .await?;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tracer.wait_with_output(),
        )
        .await
        .expect("zombie-leader control timed out")
    })
    .expect("native leader/sibling control");
    assert_eq!(output.status, ExitStatus::Exited(0), "{output:?}");
    assert_eq!(evidence().lock().unwrap().after_clone, 1);
}

#[test]
fn native_decoder_retains_child_and_image_when_the_injection_future_is_cancelled() {
    for flags in [0, libc::CLONE_VM | libc::CLONE_VFORK] {
        EVIDENCE.with(|slot| *slot.borrow_mut() = Arc::default());
        FAULT.with(|slot| *slot.borrow_mut() = None);
        let pause = Arc::new(crate::task::FatalForkPause::default());
        crate::task::FATAL_FORK_PAUSE.with(|slot| *slot.borrow_mut() = Some(pause.clone()));
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::task::FATAL_FORK_PAUSE.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _reset = Reset;
        crate::testing::run_tokio_test(async {
            let tracer = crate::tracer::spawn_fn_with_config::<PageTool, _>(
                move || guest_clone_and_read(flags as u64),
                Fault::None,
                true,
            )
            .await
            .unwrap();
            let termination = tracer.termination_handle().unwrap();
            let cancel = async {
                loop {
                    let notified = pause.ready.notified();
                    if pause.child.lock().unwrap().is_some() {
                        break;
                    }
                    notified.await;
                }
                let (pid, terminal) = {
                    let slot = pause.child.lock().unwrap();
                    let child = slot.as_ref().unwrap();
                    (child.pid(), child.terminal_cleanup())
                };
                let (control, image, id) = {
                    let log = evidence();
                    let log = log.lock().unwrap();
                    (
                        log.control.clone().unwrap(),
                        log.expected.clone().unwrap(),
                        *log.prepared.last().unwrap(),
                    )
                };
                let child = control
                    .task_identity(pid.as_raw())
                    .expect("decoder retained exact native child before Tool publication");
                let observed = control.injection_observation(id).unwrap();
                assert_eq!(observed.state, PhysicalInjectionState::RetainedBirth(child));
                assert_eq!(observed.verified_image.as_ref(), Some(&image));
                let mut bytes = vec![0u8; image.bytes().len()];
                let local = libc::iovec {
                    iov_base: bytes.as_mut_ptr().cast(),
                    iov_len: bytes.len(),
                };
                let remote = libc::iovec {
                    iov_base: image.layout().base as *mut libc::c_void,
                    iov_len: bytes.len(),
                };
                assert_eq!(
                    unsafe { libc::process_vm_readv(pid.as_raw(), &local, 1, &remote, 1, 0) },
                    bytes.len() as isize
                );
                assert_eq!(
                    bytes,
                    image.bytes(),
                    "actual decoder-retained child already holds complete B"
                );
                assert!(
                    termination.terminate(anyhow::anyhow!("fixture-cancel-after-retention").into())
                );
                (control, child, terminal)
            };
            let (result, (control, child, terminal)) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(tracer.wait_with_output(), cancel)
                })
                .await
                .expect("cancelled native child was not settled");
            let error = result
                .err()
                .expect("supervisor cancellation must remain a failure");
            assert!(
                error.to_string().contains("fixture-cancel-after-retention"),
                "{error:#}"
            );
            assert_eq!(control.native_terminal(child), Some(true));
            assert!(terminal.wait(std::time::Duration::ZERO));
            assert_eq!(
                terminal.observed_exit_status().unwrap(),
                Some(ExitStatus::Signaled(Signal::SIGKILL, false))
            );
            let log = evidence();
            let log = log.lock().unwrap();
            assert_eq!(
                log.child_page_reads, 0,
                "child Tool start was never entered"
            );
            assert_eq!(log.after_clone, 0);
            assert_eq!(
                log.tasks.len(),
                1,
                "native retention is distinct from ordinary Tool registration"
            );
            assert!(matches!(
                control
                    .injection_observation(*log.prepared.last().unwrap())
                    .unwrap()
                    .state,
                PhysicalInjectionState::RetainedBirth(_)
            ));
        });
    }
}

fn exec_true() -> ! {
    let argv = [c"true".as_ptr(), std::ptr::null()];
    let env = [std::ptr::null::<libc::c_char>()];
    unsafe {
        libc::execve(c"/bin/true".as_ptr(), argv.as_ptr(), env.as_ptr());
        libc::_exit(98);
    }
}

#[test]
fn native_exec_and_nonleader_exec_keep_old_fences_separate_from_new_page_owner() {
    for nonleader in [false, true] {
        EVIDENCE.with(|slot| *slot.borrow_mut() = Arc::default());
        let (output, _) = crate::testing::run_tokio_test(async move {
            let tracer = crate::tracer::spawn_fn_with_config::<ExitFactsTool, _>(
                move || {
                    if nonleader {
                        std::thread::spawn(|| exec_true()).join().unwrap();
                        panic!("nonleader exec returned");
                    } else {
                        exec_true();
                    }
                },
                Fault::None,
                true,
            )
            .await?;
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tracer.wait_with_output(),
            )
            .await
            .expect("exec owner transfer timed out")
        })
        .expect("native successful exec control");
        assert_eq!(
            output.status,
            ExitStatus::Exited(0),
            "nonleader={nonleader}: {output:?}"
        );
        let log = evidence();
        let log = log.lock().unwrap();
        assert_eq!(log.exec_callbacks, 1);
        assert_eq!(log.exec_old_tasks.len(), if nonleader { 2 } else { 1 });
        assert_eq!(log.tasks.len(), if nonleader { 3 } else { 2 });
        let control = log.control.as_ref().unwrap();
        let replacement = *log.tasks.last().unwrap();
        let current = control.registration(replacement).unwrap();
        assert_eq!(current.tool_tid, Some(current.native_tid));
        assert_eq!(current.tool_pid, Some(current.native_pid));
        assert_eq!(control.native_terminal(replacement), Some(true));
        for old in &log.exec_old_tasks {
            assert_ne!(control.registration(*old).unwrap().region, current.region);
            assert!(control.observe_exit_effects(*old).unwrap());
        }
    }
}

#[test]
fn native_final_observation_sees_immutable_future_b_while_the_real_page_is_still_a() {
    let (output, _) = run_page_control(Fault::FutureView, 0).unwrap();
    assert!(output.status.success());
    let state = evidence();
    let state = state.lock().unwrap();
    assert_eq!(
        state.before_fill.len(),
        1,
        "one final observer, never a callback after fill"
    );
    let (actual, future) = &state.before_fill[0];
    assert!(actual.iter().all(|byte| *byte == 0), "initial real page A");
    assert_ne!(
        actual.as_slice(),
        future.bytes(),
        "future clone input B is distinct"
    );
    assert_eq!(actual.len(), future.layout().page_bytes);
    assert_eq!(state.expected.as_ref().unwrap(), future);
    assert_eq!(
        state.child_page_reads, 1,
        "the copied child subsequently saw complete B"
    );
}

// ---------------------------------------------------------------------------
// Linux ground truth for descriptor receipt (native_truth_*).
// Each guest runs as a real traced child (PageTool, Fault::None) and
// asserts only what Linux did: usable vs absent descriptors, returns,
// and table counts. The backend makes no receipt verdict here, so a
// tool can build its own classification on these witnesses. A guest
// exit of 77 records a named host-capability skip; the counted
// runners never record it as a pass.
// ---------------------------------------------------------------------------

const TRUTH_SKIP: i32 = 77;
const SO_PASSPIDFD_TRUTH: libc::c_int = 76;
const SCM_PIDFD_TRUTH: libc::c_int = 4;
const SYS_RECVMMSG_TRUTH: i64 = libc::SYS_recvmmsg;
#[cfg(target_arch = "x86_64")]
const SYS_PKEY_MPROTECT_TRUTH: i64 = 329;
#[cfg(target_arch = "x86_64")]
const SYS_PKEY_ALLOC_TRUTH: i64 = 330;

fn run_received_truth(guest: fn()) -> Result<(reverie::process::Output, PageGlobal), Error> {
    EVIDENCE.with(|slot| {
        *slot.borrow_mut() = Arc::new(Mutex::new(Evidence {
            config: Fault::None,
            ..Evidence::default()
        }))
    });
    FAULT.with(|slot| *slot.borrow_mut() = None);
    crate::testing::run_tokio_test(async move {
        let tracer =
            crate::tracer::spawn_fn_with_config::<PageTool, _>(guest, Fault::None, true).await?;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tracer.wait_with_output(),
        )
        .await
        .expect("received-truth guest timed out")
    })
}

/// Writes a named skip past libtest output capture (fd 2 directly),
/// so the counted runner reports it as skipped rather than as a
/// silent pass.
fn record_truth_skip(case: &str, reason: &str) {
    let line = format!("\nREVERIE_SKIP: {case}: {reason}\n");
    let mut rest = line.as_bytes();
    while !rest.is_empty() {
        // SAFETY: writes only the buffer above to this process's stderr.
        let written = unsafe { libc::write(libc::STDERR_FILENO, rest.as_ptr().cast(), rest.len()) };
        assert!(
            written > 0,
            "write the named skip for {case}: {}",
            std::io::Error::last_os_error()
        );
        rest = &rest[written as usize..];
    }
}

fn assert_received_truth(case: &str, guest: fn()) {
    let (output, _) = run_received_truth(guest).expect("received-truth run succeeds");
    if output.status == ExitStatus::Exited(TRUTH_SKIP) {
        record_truth_skip(
            case,
            &format!("host capability unavailable (guest exit {TRUTH_SKIP})"),
        );
        return;
    }
    assert_eq!(output.status, ExitStatus::Exited(0), "{case}: {output:?}");
}

fn truth_skip() -> ! {
    unsafe { libc::_exit(TRUTH_SKIP) }
}

fn truth_pair() -> [i32; 2] {
    let mut pair = [-1i32; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        },
        0,
        "socketpair: {}",
        std::io::Error::last_os_error()
    );
    pair
}

fn truth_donor() -> i32 {
    let mut ends = [-1i32; 2];
    assert_eq!(
        unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "pipe2: {}",
        std::io::Error::last_os_error()
    );
    unsafe { libc::close(ends[1]) };
    ends[0]
}

fn truth_fd_count() -> usize {
    (0..256)
        .filter(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0)
        .count()
}

fn truth_usable(fd: i32) -> bool {
    fd >= 0 && unsafe { libc::fcntl(fd, libc::F_GETFL) } >= 0
}

fn truth_set_opt(sock: i32, opt: i32, on: bool) {
    let value: i32 = i32::from(on);
    assert_eq!(
        unsafe {
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                opt,
                (&value as *const i32).cast(),
                size_of::<i32>() as libc::socklen_t,
            )
        },
        0,
        "setsockopt {opt}: {}",
        std::io::Error::last_os_error()
    );
}

const fn truth_cmsg_len(bytes: usize) -> usize {
    size_of::<libc::cmsghdr>() + bytes
}

const fn truth_cmsg_space(bytes: usize) -> usize {
    (truth_cmsg_len(bytes) + 7) & !7
}

/// Send one datagram with optional rights. Returns sendmsg result.
fn truth_send(sock: i32, payload: &[u8], rights: &[i32], flags: i32) -> isize {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut control = vec![0u8; truth_cmsg_space(std::mem::size_of_val(rights))];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !rights.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;
        // SAFETY: control is sized CMSG_SPACE for exactly these rights.
        unsafe {
            let header = control.as_mut_ptr().cast::<libc::cmsghdr>();
            (*header).cmsg_len = truth_cmsg_len(std::mem::size_of_val(rights)) as _;
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            std::ptr::copy_nonoverlapping(
                rights.as_ptr(),
                control[size_of::<libc::cmsghdr>()..].as_mut_ptr().cast(),
                rights.len(),
            );
        }
    }
    unsafe { libc::sendmsg(sock, &msg, flags) }
}

struct TruthRecv {
    ret: isize,
    errno: i32,
    flags: i32,
    controllen: usize,
}

/// Receive once into caller payload/control storage at raw addresses,
/// so alias and split layouts can place every extent exactly.
unsafe fn truth_recv_raw(
    sock: i32,
    header: *mut libc::msghdr,
    iov_array: *mut libc::iovec,
    segment: (*mut u8, usize),
    control: (*mut u8, usize),
    flags: i32,
) -> TruthRecv {
    // SAFETY: caller owns all extents for the call duration.
    unsafe {
        (*iov_array).iov_base = segment.0.cast();
        (*iov_array).iov_len = segment.1;
        std::ptr::write_bytes(header, 0, 1);
        (*header).msg_iov = iov_array;
        (*header).msg_iovlen = 1;
        (*header).msg_control = control.0.cast();
        (*header).msg_controllen = control.1 as _;
        let ret = libc::recvmsg(sock, header, flags);
        TruthRecv {
            ret,
            errno: if ret < 0 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            } else {
                0
            },
            flags: (*header).msg_flags,
            controllen: (*header).msg_controllen,
        }
    }
}

/// Parse installed integers by cmsg type from received control bytes.
/// Guest-side ground truth only (libc macros in C guests; manual here).
fn truth_parse(control: &[u8], controllen: usize, want_type: i32) -> Vec<i32> {
    let mut found = Vec::new();
    let mut offset = 0usize;
    while offset + size_of::<libc::cmsghdr>() <= controllen.min(control.len()) {
        // SAFETY: bounds checked against controllen before each read.
        let (len, level, kind) = unsafe {
            let header = control[offset..].as_ptr().cast::<libc::cmsghdr>();
            (
                (*header).cmsg_len,
                (*header).cmsg_level,
                (*header).cmsg_type,
            )
        };
        if len < size_of::<libc::cmsghdr>() || offset + len > controllen {
            break;
        }
        if level == libc::SOL_SOCKET && kind == want_type {
            let count = (len - size_of::<libc::cmsghdr>()) / size_of::<i32>();
            for index in 0..count {
                let at = offset + size_of::<libc::cmsghdr>() + index * size_of::<i32>();
                let mut value = 0i32;
                // SAFETY: at..at+4 lies inside the checked cmsg extent.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        control[at..].as_ptr().cast::<i32>(),
                        &mut value,
                        1,
                    );
                }
                found.push(value);
            }
        }
        offset += (len + 7) & !7;
    }
    found
}

fn truth_pages(count: usize) -> (*mut u8, usize) {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page * count,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(
        base,
        libc::MAP_FAILED,
        "mmap pages: {}",
        std::io::Error::last_os_error()
    );
    (base.cast(), page)
}

#[repr(C)]
struct TruthMmsghdr {
    msg_hdr: libc::msghdr,
    msg_len: libc::c_uint,
}

fn truth_recvmmsg(sock: i32, entries: *mut TruthMmsghdr, vlen: u32, flags: i32) -> isize {
    unsafe {
        libc::syscall(
            SYS_RECVMMSG_TRUTH,
            sock,
            entries,
            vlen,
            flags,
            std::ptr::null_mut::<libc::timespec>(),
        ) as isize
    }
}

fn guest_no_room_entry() {
    let capacities: [(bool, usize); 4] = [(true, 128), (false, 0), (false, 16), (false, 19)];
    for (null_control, capacity) in capacities {
        let pair = truth_pair();
        let donor = truth_donor();
        assert_eq!(truth_send(pair[0], b"abcd", &[donor], 0), 4);
        let before = truth_fd_count();
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
        let mut payload = [0u8; 16];
        let mut control = vec![0u8; 128];
        let recv = unsafe {
            truth_recv_raw(
                pair[1],
                &mut header,
                &mut iov,
                (payload.as_mut_ptr(), payload.len()),
                (
                    if null_control {
                        std::ptr::null_mut()
                    } else {
                        control.as_mut_ptr()
                    },
                    capacity,
                ),
                libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(recv.ret, 4, "no-room recv errno {}", recv.errno);
        assert_eq!(truth_fd_count(), before, "no-room must install nothing");
        unsafe {
            libc::close(pair[0]);
            libc::close(pair[1]);
            libc::close(donor);
        }
    }
    for capacity in [20usize, 24] {
        let pair = truth_pair();
        let donor = truth_donor();
        assert_eq!(truth_send(pair[0], b"abcd", &[donor], 0), 4);
        let before = truth_fd_count();
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
        let mut payload = [0u8; 16];
        let mut control = vec![0u8; 64];
        let recv = unsafe {
            truth_recv_raw(
                pair[1],
                &mut header,
                &mut iov,
                (payload.as_mut_ptr(), payload.len()),
                (control.as_mut_ptr(), capacity),
                libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(recv.ret, 4, "room twin recv errno {}", recv.errno);
        let rights = truth_parse(&control, recv.controllen, libc::SCM_RIGHTS);
        assert_eq!(rights.len(), 1, "capacity {capacity} must install");
        assert!(truth_usable(rights[0]), "installed fd must be usable");
        assert_eq!(truth_fd_count(), before + 1);
        unsafe {
            libc::close(rights[0]);
            libc::close(pair[0]);
            libc::close(pair[1]);
            libc::close(donor);
        }
    }
}

/// Caller-kept storage for a batch: (entries, iovs, payloads, controls).
type TruthBatchStorage = (
    Vec<TruthMmsghdr>,
    Vec<libc::iovec>,
    Vec<[u8; 16]>,
    Vec<Vec<u8>>,
);

/// Build `count` no-room batch entries over caller-kept storage.
/// Returns (entries, iovs, payloads, controls) kept alive by caller.
fn truth_batch(capacities: &[(bool, usize)]) -> TruthBatchStorage {
    let mut entries: Vec<TruthMmsghdr> = (0..capacities.len())
        .map(|_| unsafe { std::mem::zeroed() })
        .collect();
    let mut iovs: Vec<libc::iovec> = (0..capacities.len())
        .map(|_| unsafe { std::mem::zeroed() })
        .collect();
    let mut payloads = vec![[0u8; 16]; capacities.len()];
    let mut controls: Vec<Vec<u8>> = capacities.iter().map(|_| vec![0u8; 64]).collect();
    for index in 0..capacities.len() {
        iovs[index].iov_base = payloads[index].as_mut_ptr().cast();
        iovs[index].iov_len = payloads[index].len();
        entries[index].msg_hdr.msg_iov = &mut iovs[index];
        entries[index].msg_hdr.msg_iovlen = 1;
        let (null_control, capacity) = capacities[index];
        entries[index].msg_hdr.msg_control = if null_control {
            std::ptr::null_mut()
        } else {
            controls[index].as_mut_ptr().cast()
        };
        entries[index].msg_hdr.msg_controllen = capacity as _;
    }
    (entries, iovs, payloads, controls)
}

fn guest_all_no_room_batch() {
    let pair = truth_pair();
    let donor = truth_donor();
    for _ in 0..3 {
        assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    }
    let before = truth_fd_count();
    let (mut entries, _iovs, _payloads, _controls) =
        truth_batch(&[(true, 128), (false, 19), (true, 0)]);
    let ret = truth_recvmmsg(pair[1], entries.as_mut_ptr(), 3, libc::MSG_DONTWAIT);
    assert_eq!(ret, 3, "batch errno {}", std::io::Error::last_os_error());
    assert!(entries.iter().all(|entry| entry.msg_len == 4));
    assert_eq!(
        truth_fd_count(),
        before,
        "all-no-room batch installs nothing"
    );
}

fn guest_short_no_room() {
    let pair = truth_pair();
    let donor = truth_donor();
    for _ in 0..2 {
        assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    }
    let before = truth_fd_count();
    let (mut entries, _iovs, _payloads, _controls) =
        truth_batch(&[(false, 19), (false, 19), (false, 19)]);
    let ret = truth_recvmmsg(pair[1], entries.as_mut_ptr(), 3, libc::MSG_DONTWAIT);
    assert_eq!(
        ret,
        2,
        "short batch errno {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(
        truth_fd_count(),
        before,
        "short no-room batch installs nothing"
    );
}

/// Offset of `msg_control` inside native `msghdr` (x86_64 layout).
const TRUTH_CONTROL_OFFSET: usize = 32;

fn guest_payload_rewrites_later_entry() {
    let pair = truth_pair();
    let donor = truth_donor();
    let (mut entries, mut iovs, _payloads, mut controls) = truth_batch(&[(false, 19), (false, 19)]);
    let mut room = vec![0u8; 64];
    // Entry 0 payload lands on entry 1's control pointer + capacity.
    let target = unsafe { (entries.as_mut_ptr().add(1) as *mut u8).add(TRUTH_CONTROL_OFFSET) };
    iovs[0].iov_base = target.cast();
    iovs[0].iov_len = 16;
    entries[0].msg_hdr.msg_iov = &mut iovs[0];
    let mut craft = [0u8; 16];
    craft[..8].copy_from_slice(&(room.as_mut_ptr() as usize).to_ne_bytes());
    craft[8..].copy_from_slice(&64usize.to_ne_bytes());
    assert_eq!(truth_send(pair[0], &craft, &[], 0), 16);
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let ret = truth_recvmmsg(pair[1], entries.as_mut_ptr(), 2, libc::MSG_DONTWAIT);
    assert_eq!(
        ret,
        2,
        "alias batch errno {}",
        std::io::Error::last_os_error()
    );
    let written = entries[1].msg_hdr.msg_controllen;
    let rights = truth_parse(&room, written, libc::SCM_RIGHTS);
    assert_eq!(rights.len(), 1, "rewritten entry must install");
    assert!(truth_usable(rights[0]), "rewritten install must be usable");
    let _ = &mut controls;
}

fn guest_payload_into_later_iovec() {
    let pair = truth_pair();
    let donor = truth_donor();
    let (mut entries, mut iovs, _payloads, _controls) = truth_batch(&[(false, 19), (false, 19)]);
    let mut sink = [0u8; 16];
    // Entry 0 payload overwrites entry 1's iovec (base, len) with sink.
    let iov1 = unsafe { iovs.as_mut_ptr().add(1) };
    iovs[0].iov_base = iov1.cast();
    iovs[0].iov_len = size_of::<libc::iovec>();
    entries[0].msg_hdr.msg_iov = &mut iovs[0];
    let mut craft = [0u8; 16];
    craft[..8].copy_from_slice(&(sink.as_mut_ptr() as usize).to_ne_bytes());
    craft[8..].copy_from_slice(&16usize.to_ne_bytes());
    assert_eq!(truth_send(pair[0], &craft, &[], 0), 16);
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let before = truth_fd_count();
    let ret = truth_recvmmsg(pair[1], entries.as_mut_ptr(), 2, libc::MSG_DONTWAIT);
    assert_eq!(
        ret,
        2,
        "iovec alias errno {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(&sink[..4], b"wxyz", "entry 1 payload must land in sink");
    assert_eq!(truth_fd_count(), before, "no-room entries install nothing");
}

fn guest_hidden_tail_msg_len_fault() {
    let pair = truth_pair();
    let donor = truth_donor();
    let (base, page) = truth_pages(2);
    // Entry 1 header (56 bytes) ends at the page boundary; its msg_len
    // (offset 56) is the first word of the read-only second page.
    let entry1 = unsafe { base.add(page - 56) };
    let entry0 = unsafe { entry1.sub(size_of::<TruthMmsghdr>()) };
    let mut iovs: Vec<libc::iovec> = (0..2).map(|_| unsafe { std::mem::zeroed() }).collect();
    let mut payload0 = [0u8; 16];
    let mut payload1 = [0u8; 16];
    let mut control0 = vec![0u8; 64];
    let mut room = vec![0u8; 64];
    // SAFETY: both entries lie inside the two mapped pages.
    unsafe {
        std::ptr::write_bytes(entry0.cast::<TruthMmsghdr>(), 0, 1);
        std::ptr::write_bytes(entry1.cast::<TruthMmsghdr>(), 0, 1);
        let e0 = &mut *entry0.cast::<TruthMmsghdr>();
        let e1 = &mut *entry1.cast::<TruthMmsghdr>();
        iovs[0].iov_base = entry1.add(TRUTH_CONTROL_OFFSET).cast();
        iovs[0].iov_len = 16;
        iovs[1].iov_base = payload1.as_mut_ptr().cast();
        iovs[1].iov_len = payload1.len();
        e0.msg_hdr.msg_iov = &mut iovs[0];
        e0.msg_hdr.msg_iovlen = 1;
        e0.msg_hdr.msg_control = control0.as_mut_ptr().cast();
        e0.msg_hdr.msg_controllen = 19;
        e1.msg_hdr.msg_iov = &mut iovs[1];
        e1.msg_hdr.msg_iovlen = 1;
        e1.msg_hdr.msg_control = control0.as_mut_ptr().cast();
        e1.msg_hdr.msg_controllen = 19;
        assert_eq!(
            libc::mprotect(base.add(page).cast(), page, libc::PROT_READ),
            0,
            "mprotect tail: {}",
            std::io::Error::last_os_error()
        );
    }
    let mut craft = [0u8; 16];
    craft[..8].copy_from_slice(&(room.as_mut_ptr() as usize).to_ne_bytes());
    craft[8..].copy_from_slice(&64usize.to_ne_bytes());
    assert_eq!(truth_send(pair[0], &craft, &[], 0), 16);
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let ret = truth_recvmmsg(
        pair[1],
        entry0.cast::<TruthMmsghdr>(),
        2,
        libc::MSG_DONTWAIT,
    );
    assert_eq!(ret, 1, "hidden tail must return prefix only");
    // Tail header controllen was rewritten in place; parse room by scan.
    let rights = truth_parse(&room, truth_cmsg_space(size_of::<i32>()), libc::SCM_RIGHTS);
    assert_eq!(rights.len(), 1, "tail must install before msg_len fault");
    assert!(truth_usable(rights[0]), "tail install must be usable");
    let _ = &mut payload0;
}

/// One backing-alias batch over a memfd vector at private alias `a`.
/// `exploit` routes entry 0 payload through shared alias `b` onto
/// entry 1 control fields; otherwise payload goes to an anon sink.
fn truth_backing_batch(exploit: bool) -> (isize, Vec<i32>, usize, usize) {
    let pair = truth_pair();
    let donor = truth_donor();
    let mut iovs: Vec<libc::iovec> = (0..2).map(|_| unsafe { std::mem::zeroed() }).collect();
    let mut sink = [0u8; 16];
    let mut payload1 = [0u8; 16];
    let mut small = vec![0u8; 64];
    let mut room = vec![0u8; 64];
    iovs[1].iov_base = payload1.as_mut_ptr().cast();
    iovs[1].iov_len = payload1.len();
    // SAFETY: memfd sized to one page before either mapping exists.
    let (a, b, page) = unsafe {
        let fd = libc::memfd_create(c"received-truth".as_ptr(), libc::MFD_CLOEXEC);
        assert!(fd >= 0, "memfd: {}", std::io::Error::last_os_error());
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        assert_eq!(libc::ftruncate(fd, page as libc::off_t), 0);
        let mut headers: Vec<TruthMmsghdr> = (0..2).map(|_| std::mem::zeroed()).collect();
        for (index, header) in headers.iter_mut().enumerate() {
            header.msg_hdr.msg_iov = (iovs.as_mut_ptr().add(index)) as *mut libc::iovec;
            header.msg_hdr.msg_iovlen = 1;
            header.msg_hdr.msg_control = small.as_mut_ptr().cast();
            header.msg_hdr.msg_controllen = 19;
        }
        let bytes = std::slice::from_raw_parts(
            headers.as_ptr().cast::<u8>(),
            2 * size_of::<TruthMmsghdr>(),
        );
        assert_eq!(
            libc::pwrite(fd, bytes.as_ptr().cast(), bytes.len(), 0),
            bytes.len() as isize,
            "pwrite headers: {}",
            std::io::Error::last_os_error()
        );
        let a = libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE,
            fd,
            0,
        );
        let b = libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        );
        assert_ne!(a, libc::MAP_FAILED, "mmap private alias");
        assert_ne!(b, libc::MAP_FAILED, "mmap shared alias");
        libc::close(fd);
        (a.cast::<u8>(), b.cast::<u8>(), page)
    };
    let entry1_control_file_offset = size_of::<TruthMmsghdr>() + TRUTH_CONTROL_OFFSET;
    if exploit {
        iovs[0].iov_base = unsafe { b.add(entry1_control_file_offset).cast() };
        iovs[0].iov_len = 16;
    } else {
        iovs[0].iov_base = sink.as_mut_ptr().cast();
        iovs[0].iov_len = sink.len();
    }
    // Fix entry 0's iov pointer inside the file image via shared alias
    // store BEFORE the call would COW `a` if done through `a`; use `b`.
    // SAFETY: file offset of entry 0 msg_iov field (offset 16).
    unsafe {
        let iov_field = b.add(16).cast::<usize>();
        *iov_field = iovs.as_mut_ptr() as usize;
        let iov1_field = b.add(size_of::<TruthMmsghdr>() + 16).cast::<usize>();
        *iov1_field = iovs.as_mut_ptr().add(1) as usize;
    }
    let mut craft = [0u8; 16];
    craft[..8].copy_from_slice(&(room.as_mut_ptr() as usize).to_ne_bytes());
    craft[8..].copy_from_slice(&64usize.to_ne_bytes());
    let first: &[u8] = if exploit { &craft } else { b"wxyz" };
    assert_eq!(truth_send(pair[0], first, &[], 0), first.len() as isize);
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let before = truth_fd_count();
    let ret = truth_recvmmsg(pair[1], a.cast::<TruthMmsghdr>(), 2, libc::MSG_DONTWAIT);
    let after = truth_fd_count();
    let rights = truth_parse(&room, truth_cmsg_space(size_of::<i32>()), libc::SCM_RIGHTS);
    unsafe {
        libc::munmap(a.cast(), page);
        libc::munmap(b.cast(), page);
        libc::close(pair[0]);
        libc::close(pair[1]);
        libc::close(donor);
    }
    (ret, rights, before, after)
}

fn guest_backing_alias() {
    let (ret, rights, _before, _after) = truth_backing_batch(true);
    assert_eq!(ret, 2, "backing exploit must fully succeed");
    assert_eq!(rights.len(), 1, "backing exploit must install");
    assert!(truth_usable(rights[0]), "backing install must be usable");
    let (ret, rights, before, after) = truth_backing_batch(false);
    assert_eq!(ret, 2, "benign file twin must succeed");
    assert!(rights.is_empty(), "benign twin installs nothing");
    assert_eq!(after, before, "benign twin table unchanged");
    // Anonymous positive: same no-room batch in ordinary storage.
    guest_all_no_room_batch();
}

/// One room-capable single receive; returns (recv, rights, pidfds).
fn truth_room_once(
    pidfd_opt: bool,
    with_rights: bool,
    flags: i32,
) -> (TruthRecv, Vec<i32>, Vec<i32>, Vec<u8>) {
    let pair = truth_pair();
    if pidfd_opt {
        truth_set_opt(pair[1], SO_PASSPIDFD_TRUTH, true);
    }
    let donor = truth_donor();
    let rights: &[i32] = if with_rights { &[donor] } else { &[] };
    assert_eq!(truth_send(pair[0], b"wxyz", rights, 0), 4);
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let mut control = vec![0u8; 256];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control.as_mut_ptr(), 64),
            libc::MSG_DONTWAIT | flags,
        )
    };
    let got_rights = truth_parse(&control, recv.controllen, libc::SCM_RIGHTS);
    let got_pidfds = truth_parse(&control, recv.controllen, SCM_PIDFD_TRUTH);
    unsafe {
        libc::close(pair[0]);
        libc::close(pair[1]);
        libc::close(donor);
    }
    (recv, got_rights, got_pidfds, control)
}

fn guest_any_room() {
    let (recv, rights, _, _) = truth_room_once(false, true, 0);
    assert_eq!(recv.ret, 4);
    assert_eq!(rights.len(), 1);
    assert!(truth_usable(rights[0]));
    let (recv, _, pidfds, _) = truth_room_once(true, false, 0);
    assert_eq!(recv.ret, 4);
    assert_eq!(pidfds.len(), 1, "pidfd-only room case must install");
    assert!(truth_usable(pidfds[0]));
    // Live sender is this guest: signal 0 must succeed.
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfds[0],
                0,
                std::ptr::null_mut::<libc::c_void>(),
                0usize,
            )
        },
        0,
        "live pidfd signal-0: {}",
        std::io::Error::last_os_error()
    );
    let pair = truth_pair();
    assert_eq!(truth_send(pair[0], b"wxyz", &[], 0), 4);
    let before = truth_fd_count();
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let mut control = vec![0u8; 64];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control.as_mut_ptr(), 64),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(recv.ret, 4, "data-only room case");
    assert_eq!(truth_fd_count(), before, "data-only installs nothing");
}

fn guest_room_variants() {
    // PEEK twice: distinct numbers, message still queued.
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
        let mut payload = [0u8; 16];
        let mut control = vec![0u8; 64];
        let recv = unsafe {
            truth_recv_raw(
                pair[1],
                &mut header,
                &mut iov,
                (payload.as_mut_ptr(), payload.len()),
                (control.as_mut_ptr(), 64),
                libc::MSG_DONTWAIT | libc::MSG_PEEK,
            )
        };
        assert_eq!(recv.ret, 4);
        let rights = truth_parse(&control, recv.controllen, libc::SCM_RIGHTS);
        assert_eq!(rights.len(), 1);
        assert!(truth_usable(rights[0]));
        seen.push(rights[0]);
    }
    assert_ne!(seen[0], seen[1], "each peek installs a fresh number");
    // Truncated prefix (room for 1 of 3) + CLOEXEC + same OFD twice.
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor, donor, donor], 0), 4);
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let mut control = vec![0u8; 64];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control.as_mut_ptr(), truth_cmsg_len(size_of::<i32>())),
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    assert_eq!(recv.ret, 4);
    assert_ne!(recv.flags & libc::MSG_CTRUNC, 0, "prefix must truncate");
    let rights = truth_parse(&control, recv.controllen, libc::SCM_RIGHTS);
    assert_eq!(rights.len(), 1);
    assert_ne!(
        unsafe { libc::fcntl(rights[0], libc::F_GETFD) } & libc::FD_CLOEXEC,
        0,
        "MSG_CMSG_CLOEXEC must set FD_CLOEXEC"
    );
    // Zero-byte datagram with rights: Ok(0) payload still installs.
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"", &[donor, donor], 0), 0);
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let mut control = vec![0u8; 64];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control.as_mut_ptr(), 64),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(recv.ret, 0, "zero-byte datagram payload");
    let rights = truth_parse(&control, recv.controllen, libc::SCM_RIGHTS);
    assert_eq!(rights.len(), 2, "same OFD twice installs two numbers");
    assert_ne!(rights[0], rights[1]);
    assert!(rights.iter().all(|&fd| truth_usable(fd)));
}

/// Split control layout: header on page 0 tail, first integer on
/// page 1 head. Caller arranges page 0 denial; rights stay first
/// (cred/pidfd/timestamping off by default). Returns installed fd
/// read directly from page 1 (header store faults, so no cmsg walk).
fn truth_split_recv(control: *mut u8) -> (TruthRecv, i32) {
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control, 64),
            libc::MSG_DONTWAIT,
        )
    };
    let installed = unsafe { std::ptr::read_unaligned(control.add(16).cast::<i32>()) };
    unsafe {
        libc::close(pair[0]);
        libc::close(pair[1]);
        libc::close(donor);
    }
    (recv, installed)
}

fn guest_split_protection() {
    let (base, page) = truth_pages(2);
    assert_eq!(
        unsafe { libc::mprotect(base.cast(), page, libc::PROT_READ) },
        0,
        "mprotect page0: {}",
        std::io::Error::last_os_error()
    );
    let control = unsafe { base.add(page - 16) };
    let (recv, installed) = truth_split_recv(control);
    assert_eq!(recv.ret, 4, "split recv errno {}", recv.errno);
    assert!(truth_usable(installed), "split install must be usable");
}

#[cfg(target_arch = "x86_64")]
fn guest_pkey_denied_header() {
    let key = unsafe { libc::syscall(SYS_PKEY_ALLOC_TRUTH, 0usize, 0usize) };
    if key < 0 {
        truth_skip();
    }
    let (base, page) = truth_pages(2);
    let prot = libc::PROT_READ | libc::PROT_WRITE;
    assert_eq!(
        unsafe { libc::syscall(SYS_PKEY_MPROTECT_TRUTH, base, page, prot, key as i32,) },
        0,
        "pkey_mprotect page0: {}",
        std::io::Error::last_os_error()
    );
    let deny_write: u32 = 1u32 << (2 * key as u32 + 1);
    // SAFETY: WRPKRU with ECX=EDX=0 sets this thread's PKRU only.
    unsafe {
        std::arch::asm!(
            "wrpkru",
            in("eax") deny_write,
            in("ecx") 0u32,
            in("edx") 0u32,
        );
    }
    let control = unsafe { base.add(page - 16) };
    let (recv, installed) = truth_split_recv(control);
    // SAFETY: restore permissive PKRU before any further access.
    unsafe {
        std::arch::asm!(
            "wrpkru",
            in("eax") 0u32,
            in("ecx") 0u32,
            in("edx") 0u32,
        );
    }
    assert_eq!(recv.ret, 4, "pkey split recv errno {}", recv.errno);
    assert!(truth_usable(installed), "pkey split install must be usable");
}

/// Non-x86_64 fallback: WRPKRU and the x86_64 pkey syscall numbers
/// above have no equivalent here, so record the same named
/// host-capability skip (guest exit 77) as the other gates.
#[cfg(not(target_arch = "x86_64"))]
fn guest_pkey_denied_header() {
    truth_skip();
}

fn guest_shadow_whole() {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let stack = unsafe {
        libc::syscall(453i64, 0usize, page, 0u32) // map_shadow_stack
    };
    if stack < 0 {
        truth_skip();
    }
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let before = truth_fd_count();
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (stack as *mut u8, 64),
            libc::MSG_DONTWAIT,
        )
    };
    // Observed v6.17 truth: payload Ok, integer store faults first.
    assert_eq!(recv.ret, 4, "shadow-whole recv errno {}", recv.errno);
    assert_eq!(truth_fd_count(), before, "shadow-whole installs nothing");
}

fn guest_split_shadow_probe() {
    let (base, page) = truth_pages(2);
    // Free page 0, then hint the shadow stack exactly there.
    assert_eq!(unsafe { libc::munmap(base.cast(), page) }, 0);
    let stack = unsafe { libc::syscall(453i64, base as usize, page, 0u32) };
    if stack < 0 || stack as *mut u8 != base {
        truth_skip();
    }
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let end_hex = format!("{:x}", (base as usize) + page);
    let adjacent = maps.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|range| range.ends_with(&end_hex))
    });
    if !adjacent {
        truth_skip();
    }
    let control = unsafe { base.add(page - 16) };
    let (recv, installed) = truth_split_recv(control);
    assert_eq!(recv.ret, 4, "split shadow recv errno {}", recv.errno);
    assert!(truth_usable(installed), "split shadow install usable");
}

fn guest_prefix_straddle() {
    let pair = truth_pair();
    truth_set_opt(pair[1], libc::SO_PASSCRED, true);
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let (base, page) = truth_pages(2);
    assert_eq!(
        unsafe { libc::mprotect(base.add(page).cast(), page, libc::PROT_READ) },
        0,
        "mprotect readonly page: {}",
        std::io::Error::last_os_error()
    );
    // Cred CMSG_SPACE(ucred)=32 fully writable; rights header straddles.
    let control = unsafe { base.add(page - 40) };
    let before = truth_fd_count();
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control, 128),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(recv.ret, 4, "prefix straddle recv errno {}", recv.errno);
    assert_eq!(truth_fd_count(), before, "prefix straddle installs nothing");
}

fn truth_recvmmsg_timeout(
    sock: i32,
    entries: *mut TruthMmsghdr,
    vlen: u32,
    flags: i32,
    timeout: *mut libc::timespec,
) -> isize {
    unsafe { libc::syscall(SYS_RECVMMSG_TRUTH, sock, entries, vlen, flags, timeout) as isize }
}

/// Two room entries at a page boundary; `tail` selects which tail
/// write faults: 0 = msg_len only (header ends at boundary),
/// 1 = whole tail header read-only (outer copyout faults).
fn guest_short_batch_tail_fault(tail: usize) {
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let (base, page) = truth_pages(2);
    let entry1 = if tail == 0 {
        unsafe { base.add(page - 56) }
    } else {
        unsafe { base.add(page) }
    };
    let entry0 = unsafe { entry1.sub(size_of::<TruthMmsghdr>()) };
    let mut iovs: Vec<libc::iovec> = (0..2).map(|_| unsafe { std::mem::zeroed() }).collect();
    let mut payloads = [[0u8; 16]; 2];
    let mut controls = [vec![0u8; 64], vec![0u8; 64]];
    // SAFETY: entries lie in the two mapped pages; protect after init.
    unsafe {
        std::ptr::write_bytes(entry0.cast::<TruthMmsghdr>(), 0, 1);
        std::ptr::write_bytes(entry1.cast::<TruthMmsghdr>(), 0, 1);
        for (index, at) in [entry0, entry1].into_iter().enumerate() {
            iovs[index].iov_base = payloads[index].as_mut_ptr().cast();
            iovs[index].iov_len = payloads[index].len();
            let entry = &mut *at.cast::<TruthMmsghdr>();
            entry.msg_hdr.msg_iov = &mut iovs[index];
            entry.msg_hdr.msg_iovlen = 1;
            entry.msg_hdr.msg_control = controls[index].as_mut_ptr().cast();
            entry.msg_hdr.msg_controllen = 64;
        }
        assert_eq!(
            libc::mprotect(base.add(page).cast(), page, libc::PROT_READ),
            0,
            "mprotect tail page: {}",
            std::io::Error::last_os_error()
        );
    }
    let ret = truth_recvmmsg(pair[1], entry0.cast(), 2, libc::MSG_DONTWAIT);
    assert_eq!(ret, 1, "tail fault must return prefix only (tail={tail})");
    let tail_rights = truth_parse(
        &controls[1],
        truth_cmsg_space(size_of::<i32>()),
        libc::SCM_RIGHTS,
    );
    assert_eq!(tail_rights.len(), 1, "tail installs before its fault");
    assert!(truth_usable(tail_rights[0]));
}

fn guest_short_batch_msg_len_fault() {
    guest_short_batch_tail_fault(0);
}

fn guest_short_batch_outer_fault() {
    guest_short_batch_tail_fault(1);
}

fn guest_timeout_writeback_fault() {
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let (mut entries, _iovs, _payloads, controls) = truth_batch(&[(false, 64)]);
    let (base, page) = truth_pages(1);
    // SAFETY: timeout object lives at the start of a read-only page.
    let timeout = base.cast::<libc::timespec>();
    unsafe {
        (*timeout).tv_sec = 1;
        (*timeout).tv_nsec = 0;
        assert_eq!(libc::mprotect(base.cast(), page, libc::PROT_READ), 0);
    }
    let ret = truth_recvmmsg_timeout(pair[1], entries.as_mut_ptr(), 1, 0, timeout);
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let rights = truth_parse(
        &controls[0],
        truth_cmsg_space(size_of::<i32>()),
        libc::SCM_RIGHTS,
    );
    // Linux is determinate here: the entry installs inside
    // do_recvmmsg, then __sys_recvmmsg overwrites the positive count
    // with -EFAULT when the timeout writeback faults. A host that
    // returned 1 would be a kernel-behavior finding, not a second
    // acceptable answer.
    assert_eq!(ret, -1, "timeout writeback ret={ret} errno={errno}");
    assert_eq!(
        errno,
        libc::EFAULT,
        "timeout writeback ret={ret} errno={errno}"
    );
    assert_eq!(rights.len(), 1, "install precedes timeout writeback");
    assert!(truth_usable(rights[0]));
}

fn guest_short_dry_room() {
    let pair = truth_pair();
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let (mut entries, _iovs, _payloads, controls) =
        truth_batch(&[(false, 64), (false, 64), (false, 64)]);
    let ret = truth_recvmmsg(pair[1], entries.as_mut_ptr(), 3, libc::MSG_DONTWAIT);
    assert_eq!(
        ret,
        1,
        "dry short errno {}",
        std::io::Error::last_os_error()
    );
    let rights = truth_parse(
        &controls[0],
        entries[0].msg_hdr.msg_controllen,
        libc::SCM_RIGHTS,
    );
    assert_eq!(rights.len(), 1);
    assert!(truth_usable(rights[0]));
}

fn guest_ret_zero_producibility() {
    let pair = truth_pair();
    let (mut entries, _iovs, _payloads, _controls) = truth_batch(&[(false, 19)]);
    let ret = truth_recvmmsg(pair[1], entries.as_mut_ptr(), 1, libc::MSG_DONTWAIT);
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    assert_eq!(ret, -1, "dry recvmmsg must error, never return 0");
    assert_eq!(errno, libc::EAGAIN, "dry recvmmsg errno");
}

fn guest_non_unix_no_room() {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(sock >= 0, "udp socket: {}", std::io::Error::last_os_error());
    // SAFETY: loopback ephemeral bind, then self-send one datagram.
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 0;
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        assert_eq!(
            libc::bind(
                sock,
                (&addr as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ),
            0,
            "bind udp: {}",
            std::io::Error::last_os_error()
        );
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert_eq!(
            libc::getsockname(sock, (&mut addr as *mut libc::sockaddr_in).cast(), &mut len),
            0
        );
        assert_eq!(
            libc::sendto(
                sock,
                b"wxyz".as_ptr().cast(),
                4,
                0,
                (&addr as *const libc::sockaddr_in).cast(),
                len,
            ),
            4
        );
    }
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let before = truth_fd_count();
    let recv = unsafe {
        truth_recv_raw(
            sock,
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (std::ptr::null_mut(), 128),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(recv.ret, 4, "udp recv errno {}", recv.errno);
    assert_eq!(truth_fd_count(), before);
    unsafe { libc::close(sock) };
}

fn guest_pidfd_emfile() {
    let pair = truth_pair();
    truth_set_opt(pair[1], SO_PASSPIDFD_TRUTH, true);
    assert_eq!(truth_send(pair[0], b"wxyz", &[], 0), 4);
    // Fill the table to an explicitly controlled limit (the
    // deterministic EMFILE needs a controlled limit, not host luck).
    // SAFETY: lowering this guest's own soft NOFILE only.
    unsafe {
        let highest = (0..256)
            .filter(|&fd| libc::fcntl(fd, libc::F_GETFD) >= 0)
            .max()
            .unwrap_or(0) as u64;
        let mut limit: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = highest + 32;
        assert_eq!(
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit),
            0,
            "setrlimit NOFILE: {}",
            std::io::Error::last_os_error()
        );
    }
    let donor = truth_donor();
    let mut filled = Vec::new();
    loop {
        let fd = unsafe { libc::dup(donor) };
        if fd < 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EMFILE),
                "fill must stop at EMFILE"
            );
            break;
        }
        filled.push(fd);
        assert!(filled.len() < 8192, "fd fill runaway");
    }
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let mut control = vec![0u8; 64];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control.as_mut_ptr(), 64),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(recv.ret, 4, "emfile recv errno {}", recv.errno);
    let pidfds = truth_parse(&control, recv.controllen, SCM_PIDFD_TRUTH);
    assert_eq!(pidfds, vec![-libc::EMFILE], "negative payload, no install");
    for fd in filled {
        unsafe { libc::close(fd) };
    }
}

fn guest_pidfd_stale() {
    let pair = truth_pair();
    truth_set_opt(pair[1], SO_PASSPIDFD_TRUTH, true);
    // Child (raw clone3, no CLONE_VM) sends one datagram then exits;
    // parent reaps it before receiving, so the pidfd is stale-valid.
    let mut args = [0u64; 11];
    args[4] = libc::SIGCHLD as u64;
    let child = unsafe { libc::syscall(libc::SYS_clone3, args.as_ptr(), 88usize) };
    assert!(child >= 0, "clone3: {}", std::io::Error::last_os_error());
    if child == 0 {
        let mut iov = libc::iovec {
            iov_base: b"wxyz".as_ptr() as *mut libc::c_void,
            iov_len: 4,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        unsafe {
            libc::sendmsg(pair[0], &msg, 0);
            libc::_exit(0);
        }
    }
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(child as i32, &mut status, 0) },
        child as i32
    );
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let mut control = vec![0u8; 64];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control.as_mut_ptr(), 64),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(recv.ret, 4, "stale recv errno {}", recv.errno);
    let pidfds = truth_parse(&control, recv.controllen, SCM_PIDFD_TRUTH);
    assert_eq!(pidfds.len(), 1, "stale sender still installs a pidfd");
    // The answer depends on the kernel (`pidfd_prepare`). Linux 6.17 and
    // later build the pidfd from the pid the message holds, so the
    // descriptor is valid and signal 0 gives ESRCH below. Earlier ones
    // look the task up at receive time, don't find a reaped sender, and
    // put a negative errno in the payload: -ESRCH on 6.16, -EINVAL on
    // 6.5 to 6.15. Any other value is still a failure, and it's printed.
    if pidfds[0] < 0 {
        assert!(
            matches!(-pidfds[0], libc::ESRCH | libc::EINVAL),
            "stale pidfd payload {} is neither a descriptor, -ESRCH nor -EINVAL",
            pidfds[0]
        );
        return;
    }
    assert!(
        truth_usable(pidfds[0]),
        "stale pidfd {} is a valid descriptor",
        pidfds[0]
    );
    let signalled = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfds[0],
            0,
            std::ptr::null_mut::<libc::c_void>(),
            0usize,
        )
    };
    assert_eq!(signalled, -1, "stale pidfd signal-0 must not succeed");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH),
        "stale pidfd lifecycle truth is ESRCH-class"
    );
}

fn guest_mixed_stream() {
    let pair = truth_pair();
    truth_set_opt(pair[1], libc::SO_PASSCRED, true);
    truth_set_opt(pair[1], SO_PASSPIDFD_TRUTH, true);
    let donor = truth_donor();
    assert_eq!(truth_send(pair[0], b"wxyz", &[donor], 0), 4);
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    let mut iov: libc::iovec = unsafe { std::mem::zeroed() };
    let mut payload = [0u8; 16];
    let mut control = vec![0u8; 256];
    let recv = unsafe {
        truth_recv_raw(
            pair[1],
            &mut header,
            &mut iov,
            (payload.as_mut_ptr(), payload.len()),
            (control.as_mut_ptr(), 256),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(recv.ret, 4);
    let rights = truth_parse(&control, recv.controllen, libc::SCM_RIGHTS);
    let pidfds = truth_parse(&control, recv.controllen, SCM_PIDFD_TRUTH);
    let creds = truth_parse(&control, recv.controllen, libc::SCM_CREDENTIALS);
    assert_eq!(rights.len(), 1);
    assert_eq!(pidfds.len(), 1);
    assert_eq!(creds.len(), 3, "ucred is pid/uid/gid");
    assert!(truth_usable(rights[0]) && truth_usable(pidfds[0]));
}

#[test]
fn native_truth_no_room_entry_installs_nothing_despite_queued_rights() {
    assert_received_truth(
        "native_truth_no_room_entry_installs_nothing_despite_queued_rights",
        guest_no_room_entry,
    );
}

#[test]
fn native_truth_recvmmsg_all_no_room_batch_installs_nothing_with_queued_rights() {
    assert_received_truth(
        "native_truth_recvmmsg_all_no_room_batch_installs_nothing_with_queued_rights",
        guest_all_no_room_batch,
    );
}

#[test]
fn native_truth_recvmmsg_short_all_no_room_prefix_and_tail_installs_nothing() {
    assert_received_truth(
        "native_truth_recvmmsg_short_all_no_room_prefix_and_tail_installs_nothing",
        guest_short_no_room,
    );
}

#[test]
fn native_truth_first_payload_rewriting_later_no_room_entry_installs_usable_fd() {
    assert_received_truth(
        "native_truth_first_payload_rewriting_later_no_room_entry_installs_usable_fd",
        guest_payload_rewrites_later_entry,
    );
}

#[test]
fn native_truth_payload_into_later_iovec_array_redirects_receive() {
    assert_received_truth(
        "native_truth_payload_into_later_iovec_array_redirects_receive",
        guest_payload_into_later_iovec,
    );
}

#[test]
fn native_truth_recvmmsg_hidden_tail_rewritten_before_msg_len_fault_installs_usable_fd() {
    assert_received_truth(
        "native_truth_recvmmsg_hidden_tail_rewritten_before_msg_len_fault_installs_usable_fd",
        guest_hidden_tail_msg_len_fault,
    );
}

#[test]
fn native_truth_file_backed_private_vector_aliased_by_shared_payload_installs_usable_fd() {
    assert_received_truth(
        "native_truth_file_backed_private_vector_aliased_by_shared_payload_installs_usable_fd",
        guest_backing_alias,
    );
}

#[test]
fn native_truth_any_room_entry_linux_outcomes_by_contents() {
    assert_received_truth(
        "native_truth_any_room_entry_linux_outcomes_by_contents",
        guest_any_room,
    );
}

#[test]
fn native_truth_room_install_variants_install_usable_fds() {
    assert_received_truth(
        "native_truth_room_install_variants_install_usable_fds",
        guest_room_variants,
    );
    assert_received_truth(
        "native_truth_room_install_variants_install_usable_fds/mixed",
        guest_mixed_stream,
    );
}

#[test]
fn native_truth_split_protection_header_failure_installs_usable_fd() {
    assert_received_truth(
        "native_truth_split_protection_header_failure_installs_usable_fd",
        guest_split_protection,
    );
}

#[test]
fn native_truth_pkey_denied_header_installs_usable_fd() {
    assert_received_truth(
        "native_truth_pkey_denied_header_installs_usable_fd",
        guest_pkey_denied_header,
    );
}

#[test]
fn native_truth_shadow_stack_whole_control_installs_nothing() {
    assert_received_truth(
        "native_truth_shadow_stack_whole_control_installs_nothing",
        guest_shadow_whole,
    );
}

#[test]
fn native_truth_split_shadow_stack_header_only_probe() {
    assert_received_truth(
        "native_truth_split_shadow_stack_header_only_probe",
        guest_split_shadow_probe,
    );
}

#[test]
fn native_truth_prefix_header_straddle_into_readonly_installs_nothing() {
    assert_received_truth(
        "native_truth_prefix_header_straddle_into_readonly_installs_nothing",
        guest_prefix_straddle,
    );
}

#[test]
fn native_truth_recvmmsg_short_batch_msg_len_fault_installs_tail_usable_fd() {
    assert_received_truth(
        "native_truth_recvmmsg_short_batch_msg_len_fault_installs_tail_usable_fd",
        guest_short_batch_msg_len_fault,
    );
}

#[test]
fn native_truth_recvmmsg_short_batch_outer_copyout_fault_installs_tail_usable_fd() {
    assert_received_truth(
        "native_truth_recvmmsg_short_batch_outer_copyout_fault_installs_tail_usable_fd",
        guest_short_batch_outer_fault,
    );
}

#[test]
fn native_truth_recvmmsg_timeout_writeback_fault_linux_outcome() {
    assert_received_truth(
        "native_truth_recvmmsg_timeout_writeback_fault_linux_outcome",
        guest_timeout_writeback_fault,
    );
}

#[test]
fn native_truth_recvmmsg_short_nonblocking_empty_queue_with_room_linux_outcome() {
    assert_received_truth(
        "native_truth_recvmmsg_short_nonblocking_empty_queue_with_room_linux_outcome",
        guest_short_dry_room,
    );
}

#[test]
fn native_truth_recvmmsg_ret_zero_nonzero_vlen_producibility() {
    assert_received_truth(
        "native_truth_recvmmsg_ret_zero_nonzero_vlen_producibility",
        guest_ret_zero_producibility,
    );
}

#[test]
fn native_truth_pidfd_prepare_emfile_negative_is_not_a_descriptor() {
    assert_received_truth(
        "native_truth_pidfd_prepare_emfile_negative_is_not_a_descriptor",
        guest_pidfd_emfile,
    );
}

#[test]
fn native_truth_pidfd_stale_sender_still_installs_valid_pidfd() {
    assert_received_truth(
        "native_truth_pidfd_stale_sender_still_installs_valid_pidfd",
        guest_pidfd_stale,
    );
}

#[test]
fn native_truth_scm_pidfd_only_installs_usable_pidfd() {
    assert_received_truth(
        "native_truth_scm_pidfd_only_installs_usable_pidfd",
        guest_any_room,
    );
}

#[test]
fn native_truth_non_unix_no_room_receive_linux_outcome() {
    assert_received_truth(
        "native_truth_non_unix_no_room_receive_linux_outcome",
        guest_non_unix_no_room,
    );
}
