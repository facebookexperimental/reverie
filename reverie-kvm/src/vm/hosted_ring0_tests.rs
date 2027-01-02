/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A hosted processor takes the guest's steps through ring 0 itself. One small
//! program runs here on KVM, whose processor executes the trampoline and the
//! exception stubs, and on a hosted processor. After every exit a run loop has
//! to find the same registers and the same memory on both.

use std::sync::atomic::AtomicU8;

use reverie_kvm_core::hosted::Stop;
use reverie_kvm_core::hosted::Traps;
use reverie_kvm_core::hosted::UserCpu;
use reverie_kvm_core::hosted::UserState;

use super::*;
use crate::bootstrap::EXCEPTION_STACK_TOP;
use crate::bootstrap::KERNEL_CODE_SELECTOR;
use crate::bootstrap::KERNEL_DATA_SELECTOR;

const MEMORY_BYTES: usize = 16 * 1024 * 1024;

// The program's instructions, which `Interpreter` knows too.
const SYSCALL: &[u8] = &[0x0f, 0x05];
const MOV_R12_RCX: &[u8] = &[0x49, 0x89, 0xcc];
const MOV_R13_R11: &[u8] = &[0x4d, 0x89, 0xdd];
const UD2: &[u8] = &[0x0f, 0x0b];
const HLT: &[u8] = &[0xf4];
/// `mov rax, [UNMAPPED]`
const LOAD: &[u8] = &[0x48, 0x8b, 0x04, 0x25, UNMAPPED as u8, 0, 0, 0];
const UNMAPPED: u64 = 0x10;

/// What SYSRET leaves in RCX and R11 is visible only to the program, so it
/// copies both before the second system call, which would replace them.
const PROGRAM: &[&[u8]] = &[SYSCALL, MOV_R12_RCX, MOV_R13_R11, SYSCALL, UD2, HLT, LOAD];

/// Runs the program's instructions as a processor in user mode does.
struct Interpreter {
    program: Vec<u8>,
    /// The program's address, once it has started.
    start: Option<u64>,
}

impl UserCpu for Interpreter {
    fn run(&mut self, state: &mut UserState, _: Traps) -> Result<Stop> {
        let registers = &mut state.registers;
        let start = *self.start.get_or_insert(registers.rip);
        loop {
            let next = &self.program[(registers.rip - start) as usize..];
            if next.starts_with(MOV_R12_RCX) {
                registers.r12 = registers.rcx;
                registers.rip += MOV_R12_RCX.len() as u64;
            } else if next.starts_with(MOV_R13_R11) {
                registers.r13 = registers.r11;
                registers.rip += MOV_R13_R11.len() as u64;
            } else if next.starts_with(SYSCALL) {
                registers.rip += SYSCALL.len() as u64;
                return Ok(Stop::Syscall);
            } else {
                let (vector, error_code, address) = if next.starts_with(UD2) {
                    (6, 0, 0)
                } else if next.starts_with(HLT) {
                    (13, 0, 0)
                } else {
                    assert!(next.starts_with(LOAD), "an unknown instruction: {next:x?}");
                    // A read from user mode.
                    (14, 4, UNMAPPED)
                };
                // The frame of a fault has the resume flag.
                registers.rflags |= 1 << 16;
                return Ok(Stop::Exception {
                    vector,
                    error_code,
                    address,
                });
            }
        }
    }

    fn extended_state(&self) -> Result<kvm_xsave> {
        Ok(XsaveImage::initialized_kvm())
    }

    fn set_extended_state(&mut self, _: &kvm_xsave) -> Result<()> {
        Ok(())
    }

    fn reset_extended_state(&mut self) {}
}

struct Interpreters;

impl UserCpus for Interpreters {
    fn user_cpu(&self, _: &GuestMemory, _: Arc<AtomicU8>) -> Result<Box<dyn UserCpu>> {
        Ok(Box::new(Interpreter {
            program: PROGRAM.concat(),
            start: None,
        }))
    }

    fn traps_cpuid(&self) -> bool {
        false
    }
}

/// What a run loop finds after an exit.
#[derive(Debug, PartialEq)]
struct Found {
    registers: kvm_regs,
    /// CS and SS.
    selectors: [u16; 2],
    /// CR2.
    fault_address: u64,
    /// The frame of the last system call.
    frame: Vec<u64>,
    /// The top of the stack that exceptions use.
    exception_stack: Vec<u64>,
}

fn found(backend: &KvmBackend, registers: kvm_regs) -> Found {
    const EXCEPTION_FRAME_SIZE: usize = 6 * 8;
    let words = |address, length| {
        let mut bytes = vec![0; length];
        backend.memory.read_raw(address, &mut bytes).unwrap();
        let words = bytes.as_chunks().0.iter();
        words.map(|word| u64::from_le_bytes(*word)).collect()
    };
    let special = backend.vcpu.get_sregs().unwrap();
    Found {
        registers,
        selectors: [special.cs.selector, special.ss.selector],
        fault_address: special.cr2,
        frame: words(backend.syscall_frame_address, FRAME_SIZE),
        exception_stack: words(
            EXCEPTION_STACK_TOP - EXCEPTION_FRAME_SIZE as u64,
            EXCEPTION_FRAME_SIZE,
        ),
    }
}

/// Runs the program to its next system call.
fn run_to_syscall(backend: &mut KvmBackend) -> Found {
    let frame = backend.syscall_frame_address;
    match backend.vcpu.run().unwrap() {
        Some(VcpuExit::Hypercall(exit)) => {
            assert_eq!((exit.nr, exit.args[0]), (VMCALL_SYSCALL_TRANSPORT, frame));
        }
        other => panic!("not a system call: {other:?}"),
    }
    let (registers, _) = backend.completed_syscall_boundary_registers().unwrap();
    found(backend, registers)
}

/// Runs the program to its next exception.
fn run_to_exception(backend: &mut KvmBackend) -> Found {
    assert!(matches!(backend.vcpu.run().unwrap(), Some(VcpuExit::Hlt)));
    found(backend, backend.vcpu.get_regs().unwrap())
}

/// Takes the program through every way in and out of ring 0.
fn run_through_ring_0(mut backend: KvmBackend) -> Vec<(&'static str, Found)> {
    backend
        .install_static_elf(&minimal_test_elf(&PROGRAM.concat()), "/ring-0")
        .unwrap();
    let start = backend.vcpu.get_regs().unwrap().rip;
    let address_of = |index: usize| start + PROGRAM[..index].concat().len() as u64;
    let frame = backend.syscall_frame_address;
    let mut steps = vec![("a system call", run_to_syscall(&mut backend))];

    // Every arithmetic flag and the direction, identification and resume
    // flags. SYSRET drops the last one.
    let mut user = kvm_regs {
        rax: 0x10,
        rbx: 0x11,
        rcx: address_of(1),
        rdx: 0x13,
        rsi: 0x14,
        rdi: 0x15,
        rsp: 0x16_0000,
        rbp: 0x17,
        r8: 0x18,
        r9: 0x19,
        r10: 0x1a,
        r11: 0x21_0ed7,
        r12: 0x1c,
        r13: 0x1d,
        r14: 0x1e,
        r15: 0x1f,
        rip: address_of(1),
        rflags: 0x21_0ed7,
    };
    stage_process_syscall_return(&mut backend.memory, &backend.vcpu, frame, user).unwrap();
    steps.push(("a return with SYSRET", run_to_syscall(&mut backend)));

    user.rcx = 0x22;
    user.r11 = 0x23;
    user.rsp = 0x26_0000;
    user.rflags = 0x20_0ad7;
    stage_process_signal_return(&mut backend.memory, &backend.vcpu, frame, user).unwrap();
    steps.push(("a return with IRET", run_to_syscall(&mut backend)));

    let (boundary, _) = backend.completed_syscall_boundary_registers().unwrap();
    let never = std::pin::pin!(std::future::pending());
    assert!(
        futures::executor::block_on(backend.park_process_action("a parked thread", never)).unwrap()
    );
    let registers = backend.vcpu.get_regs().unwrap();
    steps.push(("a parked thread", found(&backend, registers)));

    backend.vcpu.set_regs(&boundary).unwrap();
    user.rip = address_of(4);
    stage_process_syscall_return(&mut backend.memory, &backend.vcpu, frame, user).unwrap();
    steps.push(("an exception", run_to_exception(&mut backend)));
    for (index, step) in [(5, "an exception with an error code"), (6, "a page fault")] {
        user.rip = address_of(index);
        configure_user_segments(&backend.vcpu).unwrap();
        backend.vcpu.set_regs(&user).unwrap();
        steps.push((step, run_to_exception(&mut backend)));
    }
    steps
}

#[test]
fn a_hosted_processor_takes_ring_0s_steps_as_kvms_does() {
    let kvm = KvmBackend::new(MEMORY_BYTES).expect("this comparison requires /dev/kvm");
    let hosted = KvmBackend::new_hosted(
        MEMORY_BYTES,
        Placement::Machine,
        None,
        Arc::new(Interpreters),
    )
    .unwrap();
    let kvm = run_through_ring_0(kvm);
    for (hosted, kvm) in run_through_ring_0(hosted).iter().zip(&kvm) {
        assert!(hosted == kvm, "hosted: {hosted:x?}\nKVM:    {kvm:x?}");
    }
    // The steps did what their names say.
    let [
        call,
        sysret,
        iret,
        parked,
        exception,
        error_code,
        page_fault,
    ] = &kvm[..]
    else {
        panic!("{} steps", kvm.len());
    };
    assert_eq!(
        call.1.selectors,
        [KERNEL_CODE_SELECTOR, KERNEL_DATA_SELECTOR]
    );
    assert_eq!(sysret.1.registers.r12, sysret.1.registers.r12 & !0xfff | 2);
    assert_eq!(sysret.1.registers.r13, 0x21_0ed7);
    assert_eq!((iret.1.registers.r12, iret.1.registers.r13), (0x22, 0x23));
    assert_eq!(parked.1.registers.rip, iret.1.registers.rip + 1);
    assert_eq!(
        exception.1.registers.rsp,
        error_code.1.registers.rsp + 8,
        "only the second has an error code"
    );
    assert_eq!(page_fault.1.fault_address, UNMAPPED);
}
