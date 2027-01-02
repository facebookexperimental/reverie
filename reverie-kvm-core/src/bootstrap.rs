/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::cell::Cell;

use kvm_bindings::Msrs;
use kvm_bindings::kvm_fpu;
use kvm_bindings::kvm_msr_entry;
use kvm_bindings::kvm_segment;

use crate::Error;
use crate::GuestMemory;
use crate::Result;
pub use crate::layout::*;
use crate::memory::Placement;
use crate::syscall::FRAME_SIZE;
use crate::syscall::FULL_RETURN_WORD;
use crate::syscall::IRET_FRAME_WORD;
use crate::syscall::RESULT_WORD;
use crate::syscall::RETURN_FLAGS_WORD;
use crate::syscall::RETURN_R11_WORD;
use crate::syscall::RETURN_RCX_WORD;
use crate::syscall::RETURN_RIP_WORD;
use crate::syscall::SAVED_RBX_WORD;
use crate::vcpu::Vcpu;

/// KVM currently permits userspace exits for this standardized hypercall.
/// The prototype uses it as a transport opcode and places the syscall frame
/// address in the first hypercall argument.
pub const VMCALL_SYSCALL_TRANSPORT: u64 = 12;

/// Returns the exclusive upper address of the Tool scratch page assigned to a
/// guest thread's transport slot.
pub fn thread_tool_stack_top(slot: usize) -> u64 {
    assert!(
        slot < MAX_GUEST_THREADS as usize,
        "KVM Tool scratch slot exceeds the guest thread limit"
    );
    THREAD_TOOL_STACK_AREA_START
        + (u64::try_from(slot).expect("KVM Tool scratch slot must fit u64") + 1) * TOOL_STACK_SIZE
}
// AUTONOMOUS-BOT-IMPLEMENTED: Isolate each KVM worker's privilege-transition state.
// TODO-HUMAN-REVIEW(PR-179): Review the packed per-thread TSS/stack layout.
const THREAD_TSS_OFFSET: u64 = PAGE_SIZE / 2;

const EXCEPTION_VECTOR_COUNT: usize = 32;
const IDT_ENTRY_SIZE: usize = 16;
pub(crate) const EXCEPTION_STUB_STRIDE: u64 = 16;

// Linux's descriptor layout (arch/x86/include/asm/segment.h): a guest
// reading its own selectors sees 0x33 and 0x2b, in a signal frame too.
pub const KERNEL_CODE_SELECTOR: u16 = 0x10;
pub const KERNEL_DATA_SELECTOR: u16 = 0x18;
const USER32_CODE_SELECTOR: u16 = 0x23;
pub(crate) const USER_DATA_SELECTOR: u16 = 0x2b;
pub(crate) const USER_CODE_SELECTOR: u16 = 0x33;
const TSS_SELECTOR: u16 = 0x38;

const CR0_PE: u64 = 1 << 0;
const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
const CR0_ET: u64 = 1 << 4;
const CR0_NE: u64 = 1 << 5;
const CR0_AM: u64 = 1 << 18;
const CR0_PG: u64 = 1 << 31;
pub(crate) const CR4_TSD: u64 = 1 << 2;
const CR4_PAE: u64 = 1 << 5;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
const CR4_OSXSAVE: u64 = 1 << 18;
const XCR0_X87: u64 = 1 << 0;
const XCR0_SSE: u64 = 1 << 1;
const XCR0_YMM: u64 = 1 << 2;

/// The exact guest XCR0 every vCPU is configured with: x87, SSE and YMM
/// only, the components its CPUID table presents (the backend's signal
/// frames carry exactly these). Pinned against the other definitions
/// of the same machine by cross-crate tests.
pub const FIXED_GUEST_XCR0: u64 = XCR0_X87 | XCR0_SSE | XCR0_YMM;

/// The named refusal for a vCPU whose installed XCR0 is not exactly
/// [`FIXED_GUEST_XCR0`], or `None` when it is. Pure, so the readback
/// check is testable without a vCPU.
pub(crate) fn fixed_xcr0_refusal(installed: u64) -> Option<Error> {
    (installed != FIXED_GUEST_XCR0).then(|| {
        Error::UnsupportedCpuidProfile(format!(
            "KVM installed guest XCR0 {installed:#x}, not the fixed {FIXED_GUEST_XCR0:#x} \
             (x87, SSE and YMM); use a host whose KVM supports AVX, or run with --backend=ptrace"
        ))
    })
}
const EFER_SCE: u64 = 1 << 0;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
const EFER_NXE: u64 = 1 << 11;

pub(crate) const MSR_STAR: u32 = 0xc000_0081;
pub(crate) const MSR_LSTAR: u32 = 0xc000_0082;
pub(crate) const MSR_CSTAR: u32 = 0xc000_0083;
pub(crate) const MSR_SYSCALL_MASK: u32 = 0xc000_0084;
pub(crate) const SYSCALL_MASK: u64 = (1 << 8) | (1 << 9) | (1 << 10);
// SYSRET loads SS with STAR[63:48] + 8 and forces RPL 3 on Intel but not on
// AMD, so the SYSRET base carries RPL 3 (as Linux's __USER32_CS does) to give
// the guest the same SS on both vendors.
const STAR: u64 = ((USER32_CODE_SELECTOR as u64) << 48) | ((KERNEL_CODE_SELECTOR as u64) << 32);

#[derive(Clone, Copy, Debug)]
pub enum SegmentBase {
    Fs,
    Gs,
}

impl From<SegmentBase> for reverie::provider::SegmentRegister {
    fn from(segment: SegmentBase) -> Self {
        match segment {
            SegmentBase::Fs => Self::Fs,
            SegmentBase::Gs => Self::Gs,
        }
    }
}

impl From<reverie::provider::SegmentRegister> for SegmentBase {
    fn from(register: reverie::provider::SegmentRegister) -> Self {
        match register {
            reverie::provider::SegmentRegister::Fs => Self::Fs,
            reverie::provider::SegmentRegister::Gs => Self::Gs,
        }
    }
}

pub fn configure_long_mode(
    memory: &mut GuestMemory,
    vcpu: &Vcpu,
    entry_point: u64,
    stack_pointer: u64,
    hypercall_instruction: [u8; 3],
) -> Result<()> {
    configure_long_mode_with_syscall_area(
        memory,
        vcpu,
        entry_point,
        stack_pointer,
        hypercall_instruction,
        SYSCALL_TRAMPOLINE_ADDRESS,
        SYSCALL_FRAME_ADDRESS,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
// TODO-HUMAN-REVIEW(PR-172): Review per-vCPU syscall transport initialization.
pub fn configure_long_mode_with_syscall_area(
    memory: &mut GuestMemory,
    vcpu: &Vcpu,
    entry_point: u64,
    stack_pointer: u64,
    hypercall_instruction: [u8; 3],
    syscall_trampoline_address: u64,
    syscall_frame_address: u64,
    initialize_shared_tables: bool,
) -> Result<()> {
    if memory.guest_base() != 0
        || memory.guest_end() <= BOOT_RESERVED_END
        || memory.guest_end() > MAX_IDENTITY_MAP
    {
        return Err(Error::LongModeMemoryTooSmall);
    }

    let task_state = if initialize_shared_tables {
        (TSS_ADDRESS, EXCEPTION_STACK_BOTTOM, EXCEPTION_STACK_TOP)
    } else {
        worker_task_state_layout(syscall_trampoline_address, syscall_frame_address)
    };
    if initialize_shared_tables {
        write_descriptor_tables(memory)?;
        write_page_tables(memory)?;
        write_vdso(memory)?;
    } else {
        write_task_state(memory, task_state.0, task_state.1, task_state.2)?;
    }
    let trampoline = syscall_trampoline(hypercall_instruction, syscall_frame_address);
    assert!(
        initialize_shared_tables || trampoline.len() <= THREAD_TSS_OFFSET as usize,
        "KVM syscall trampoline overlaps its private TSS"
    );
    memory.write_raw(syscall_trampoline_address, &trampoline)?;

    let mut sregs = vcpu.get_sregs()?;
    sregs.gdt.base = GDT_ADDRESS;
    sregs.gdt.limit = (9 * std::mem::size_of::<u64>() - 1) as u16;
    sregs.idt.base = IDT_ADDRESS;
    sregs.idt.limit = (EXCEPTION_VECTOR_COUNT * IDT_ENTRY_SIZE - 1) as u16;
    sregs.cs = code_segment(USER_CODE_SELECTOR, 3);
    let user_data = data_segment(USER_DATA_SELECTOR, 3);
    sregs.ds = user_data;
    sregs.es = user_data;
    sregs.fs = user_data;
    sregs.gs = user_data;
    sregs.ss = user_data;
    // Guest code never reloads TR, so KVM's per-vCPU segment cache can point at
    // private task state while the shared GDT retains the root descriptor.
    sregs.tr = tss_segment(task_state.0);

    // Linux leaves alignment checks on, so EFLAGS.AC decides them.
    sregs.cr0 |= CR0_PE | CR0_MP | CR0_ET | CR0_NE | CR0_AM | CR0_PG;
    sregs.cr0 &= !(CR0_EM | CR0_TS);
    sregs.cr3 = PML4_ADDRESS;
    sregs.cr4 |= CR4_PAE | CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE;
    sregs.efer |= EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE;
    if initialize_shared_tables {
        // The page tables were just rewritten, and an exec's new layout can
        // unmap identity pages the old image used. Passing through a different
        // CR3 makes KVM reset its MMU, which flushes the guest's cached
        // translations before the vCPU next runs; setting an unchanged CR3
        // alone does not.
        let mut through = sregs;
        through.cr3 = PDPT_ADDRESS;
        vcpu.set_sregs(&through)?;
    }
    vcpu.set_sregs(&sregs)?;

    let mut xcrs = vcpu.get_xcrs()?;
    let xcr0 = xcrs.xcrs[..xcrs.nr_xcrs as usize]
        .iter_mut()
        .find(|xcr| xcr.xcr == 0)
        .ok_or_else(|| {
            Error::UnsupportedCpuidProfile("KVM did not expose guest XCR0".to_string())
        })?;
    // The presented machine has exactly these components, never whatever
    // a vCPU reset left above them.
    xcr0.value = FIXED_GUEST_XCR0;
    // KVM_SET_XCRS fails before any readback can disagree (EINVAL when
    // the host's guest-supported XCR0 lacks a component), so name that
    // refusal here instead of surfacing a bare ioctl errno.
    vcpu.set_xcrs(&xcrs).map_err(|error| {
        Error::UnsupportedCpuidProfile(format!(
            "KVM refused guest XCR0 {FIXED_GUEST_XCR0:#x} (x87, SSE and YMM): {error}; \
             use a host whose KVM supports AVX, or run with --backend=ptrace"
        ))
    })?;
    let installed = vcpu.get_xcrs()?;
    let installed = installed.xcrs[..installed.nr_xcrs as usize]
        .iter()
        .find(|xcr| xcr.xcr == 0)
        .ok_or_else(|| {
            Error::UnsupportedCpuidProfile("KVM did not expose guest XCR0".to_string())
        })?;
    if let Some(refusal) = fixed_xcr0_refusal(installed.value) {
        return Err(refusal);
    }

    let fpu = kvm_fpu {
        fcw: 0x37f,
        mxcsr: 0x1f80,
        ..Default::default()
    };
    vcpu.set_fpu(&fpu)?;

    let entries = [
        kvm_msr_entry {
            index: MSR_STAR,
            data: STAR,
            ..Default::default()
        },
        kvm_msr_entry {
            index: MSR_LSTAR,
            data: syscall_trampoline_address,
            ..Default::default()
        },
        kvm_msr_entry {
            index: MSR_CSTAR,
            data: 0,
            ..Default::default()
        },
        kvm_msr_entry {
            index: MSR_SYSCALL_MASK,
            data: SYSCALL_MASK,
            ..Default::default()
        },
    ];
    let msrs = Msrs::from_entries(&entries).expect("fixed MSR array must fit");
    let written = vcpu.set_msrs(&msrs)?;
    if written != entries.len() {
        return Err(Error::IncompleteMsrSetup {
            expected: entries.len(),
            actual: written,
        });
    }

    let regs = initial_guest_registers(entry_point, stack_pointer);
    vcpu.set_regs(&regs)?;
    Ok(())
}

/// Set CPL3 timestamp interception only for the loop that owns its Tool callback.
/// CR4 is updated in place; unrelated execution and paging bits are retained.
pub fn set_userspace_rdtsc_interception(vcpu: &Vcpu, enabled: bool) -> Result<()> {
    let mut sregs = vcpu.get_sregs()?;
    if enabled {
        sregs.cr4 |= CR4_TSD;
    } else {
        sregs.cr4 &= !CR4_TSD;
    }
    vcpu.set_sregs(&sregs)?;
    Ok(())
}

/// The register state Linux hands a freshly `exec`'d x86-64 process.
///
/// The kernel zeroes every general-purpose register except `rsp`, and the
/// x86-64 ABI requires the outermost frame pointer to be null so that a
/// frame-pointer walk terminates at the entry frame rather than running off
/// into the initial stack. The only nonzero state here is therefore `rip`,
/// `rsp`, and the reserved and interrupt-enable bits of `rflags`.
///
/// This is a pure function so the ABI contract can be asserted without a VM.
fn initial_guest_registers(entry_point: u64, stack_pointer: u64) -> kvm_bindings::kvm_regs {
    kvm_bindings::kvm_regs {
        rip: entry_point,
        rsp: stack_pointer,
        // Linux enters user space with the reserved bit and IF set.
        rflags: 0x202,
        ..Default::default()
    }
}

pub fn set_user_segment_base(vcpu: &Vcpu, segment: SegmentBase, address: u64) -> Result<()> {
    let mut sregs = vcpu.get_sregs()?;
    match segment {
        SegmentBase::Fs => sregs.fs.base = address,
        SegmentBase::Gs => sregs.gs.base = address,
    }
    vcpu.set_sregs(&sregs)?;
    Ok(())
}

pub fn configure_user_segments(vcpu: &Vcpu) -> Result<()> {
    let mut sregs = vcpu.get_sregs()?;
    let fs_base = sregs.fs.base;
    let gs_base = sregs.gs.base;
    sregs.cs = code_segment(USER_CODE_SELECTOR, 3);
    let user_data = data_segment(USER_DATA_SELECTOR, 3);
    sregs.ds = user_data;
    sregs.es = user_data;
    sregs.ss = user_data;
    sregs.fs = user_data;
    sregs.fs.base = fs_base;
    sregs.gs = user_data;
    sregs.gs.base = gs_base;
    vcpu.set_sregs(&sregs)?;
    Ok(())
}

/// The frame words a syscall return reads: 1 through SAVED_RBX_WORD.
const RETURN_FIRST_WORD: usize = 1;
const RETURN_LAST_WORD: usize = SAVED_RBX_WORD;
const _: () = assert!(
    RETURN_FIRST_WORD <= RETURN_RIP_WORD
        && RETURN_RIP_WORD <= RETURN_LAST_WORD
        && RETURN_FIRST_WORD <= RETURN_FLAGS_WORD
        && RETURN_FLAGS_WORD <= RETURN_LAST_WORD
        && 6 <= RETURN_LAST_WORD
);
const RETURN_WORDS_BYTES: usize =
    (RETURN_LAST_WORD - RETURN_FIRST_WORD + 1) * std::mem::size_of::<u64>();
type ReturnWords = [u8; RETURN_WORDS_BYTES];

/// Reconstructs the userspace register file stopped at a syscall boundary.
///
/// The live vCPU is executing the ring-zero VMCALL trampoline, which has
/// overwritten RAX/RBX/RCX/RDX/RSI. The transport frame is authoritative for
/// those registers and for the userspace return RIP and RFLAGS.
pub fn process_syscall_return_registers(
    memory: &GuestMemory,
    registers: kvm_bindings::kvm_regs,
    syscall_frame_address: u64,
    result: i64,
    stack_pointer: Option<u64>,
) -> Result<kvm_bindings::kvm_regs> {
    // One guest-memory copy for the whole span, words 1 through
    // SAVED_RBX_WORD: each copy is admitted against the entry gate, and nine
    // separate word reads cost a quarter of a KVM guest syscall.
    let mut frame: ReturnWords = [0; RETURN_WORDS_BYTES];
    memory.read_raw(
        frame_word_address_u64(syscall_frame_address, RETURN_FIRST_WORD),
        &mut frame,
    )?;
    Ok(return_registers_from_words(
        &frame,
        registers,
        result,
        stack_pointer,
    ))
}

/// [`process_syscall_return_registers`] followed by
/// [`crate::SyscallRequest::write_result`]'s store of `result` into the
/// frame's result word, under one entry-gate admission instead of two. The
/// read precedes the store, a read error or a failure recorded or deferred
/// after the read returns before the store, and the store writes the same
/// eight bytes at the same address; see `GuestMemory::read_then_write_raw`.
///
/// The return registers are built in `registers`, which holds the exit's
/// registers on entry, rather than returned. On an error `registers` is
/// unchanged.
pub fn process_syscall_return_registers_storing_result(
    memory: &GuestMemory,
    registers: &mut kvm_bindings::kvm_regs,
    syscall_frame_address: u64,
    result: i64,
    stack_pointer: Option<u64>,
) -> Result<()> {
    let mut frame: ReturnWords = [0; RETURN_WORDS_BYTES];
    memory.read_then_write_raw(
        frame_word_address_u64(syscall_frame_address, RETURN_FIRST_WORD),
        &mut frame,
        frame_word_address_u64(syscall_frame_address, RESULT_WORD),
        &result.to_le_bytes(),
    )?;
    return_registers_from_words_in_place(&frame, registers, result, stack_pointer);
    Ok(())
}

fn return_registers_from_words(
    frame: &ReturnWords,
    mut registers: kvm_bindings::kvm_regs,
    result: i64,
    stack_pointer: Option<u64>,
) -> kvm_bindings::kvm_regs {
    return_registers_from_words_in_place(frame, &mut registers, result, stack_pointer);
    registers
}

fn return_registers_from_words_in_place(
    frame: &ReturnWords,
    registers: &mut kvm_bindings::kvm_regs,
    result: i64,
    stack_pointer: Option<u64>,
) {
    let word = |index: usize| {
        let start = (index - RETURN_FIRST_WORD) * std::mem::size_of::<u64>();
        u64::from_le_bytes(frame[start..start + 8].try_into().unwrap())
    };
    let return_rip = word(RETURN_RIP_WORD);
    let return_flags = word(RETURN_FLAGS_WORD);
    registers.rax = result as u64;
    registers.rdi = word(1);
    registers.rsi = word(2);
    registers.rdx = word(3);
    registers.r10 = word(4);
    registers.r8 = word(5);
    registers.r9 = word(6);
    registers.rbx = word(SAVED_RBX_WORD);
    registers.rcx = return_rip;
    registers.r11 = return_flags;
    registers.rip = return_rip;
    registers.rflags = return_flags;
    if let Some(stack_pointer) = stack_pointer {
        registers.rsp = stack_pointer;
    }
}

// TODO-HUMAN-REVIEW(PR-172): Review syscall-frame selection for concurrent vCPUs.
pub fn configure_process_syscall_return(
    memory: &GuestMemory,
    vcpu: &Vcpu,
    syscall_frame_address: u64,
    result: i64,
    stack_pointer: Option<u64>,
) -> Result<()> {
    configure_user_segments(vcpu)?;
    let regs = process_syscall_return_registers(
        memory,
        vcpu.get_regs()?,
        syscall_frame_address,
        result,
        stack_pointer,
    )?;
    vcpu.set_regs(&regs)?;
    Ok(())
}

/// Stages a userspace register file for the trampoline that is currently
/// stopped at its VMCALL. KVM completes that instruction before observing a
/// register write, so changing CS/RIP here would resume the remaining ring-zero
/// trampoline under user segments. Instead, put every trampoline-restored
/// register in its transport word and change only the registers it preserves.
pub fn stage_process_syscall_return(
    memory: &mut GuestMemory,
    vcpu: &Vcpu,
    syscall_frame_address: u64,
    registers: kvm_bindings::kvm_regs,
) -> Result<()> {
    for (word, value) in [
        (RESULT_WORD, registers.rax),
        (1, registers.rdi),
        (2, registers.rsi),
        (3, registers.rdx),
        (4, registers.r10),
        (5, registers.r8),
        (6, registers.r9),
        (RETURN_RIP_WORD, registers.rip),
        (RETURN_FLAGS_WORD, registers.rflags),
        (SAVED_RBX_WORD, registers.rbx),
        // A syscall return is SYSRETQ-shaped; never reuse an older request.
        (FULL_RETURN_WORD, 0),
    ] {
        write_u64(
            memory,
            frame_word_address_u64(syscall_frame_address, word),
            value,
        )?;
    }
    let mut live = vcpu.get_regs()?;
    live.rbp = registers.rbp;
    live.rsp = registers.rsp;
    live.r12 = registers.r12;
    live.r13 = registers.r13;
    live.r14 = registers.r14;
    live.r15 = registers.r15;
    vcpu.set_regs(&live)?;
    Ok(())
}

/// Where the trampoline, stopped at its VMCALL, returns the guest to user
/// mode, as the frame of `syscall_frame_address` holds it now: the IRET
/// frame's RIP when a full return is staged, the SYSRET return RIP otherwise,
/// for an execution breakpoint there. A full return's staged RFLAGS lose RF,
/// which holds off an instruction breakpoint for the one instruction IRETQ
/// returns to: with RF set (as in a frame a fault saved) that breakpoint would
/// never fire. RF has no other effect, the processor clears it once that
/// instruction completes, and SYSRET always clears it, so the guest sees no
/// change.
pub fn breakpoint_staged_return(memory: &GuestMemory, syscall_frame_address: u64) -> Result<u64> {
    const RESUME_FLAG: u64 = 1 << 16;
    let address = |word| frame_word_address_u64(syscall_frame_address, word);
    if read_u64(memory, address(FULL_RETURN_WORD))? == 0 {
        return read_u64(memory, address(RETURN_RIP_WORD));
    }
    let flags = read_u64(memory, address(IRET_FRAME_WORD + 2))?;
    memory.write_raw(
        address(IRET_FRAME_WORD + 2),
        &(flags & !RESUME_FLAG).to_le_bytes(),
    )?;
    read_u64(memory, address(IRET_FRAME_WORD))
}

/// Stages the context `rt_sigreturn` restored. Linux restores every register
/// from the signal frame, and returns with IRET whenever SYSRET could not
/// reproduce it (RCX != RIP or R11 != RFLAGS). That is the normal case for a
/// handler returning to an interrupted CPU exception, where RCX and R11 are
/// live program values; a SYSRET return would silently replace them.
pub fn stage_process_signal_return(
    memory: &mut GuestMemory,
    vcpu: &Vcpu,
    syscall_frame_address: u64,
    registers: kvm_bindings::kvm_regs,
) -> Result<()> {
    stage_process_syscall_return(memory, vcpu, syscall_frame_address, registers)?;
    if registers.rcx == registers.rip && registers.r11 == registers.rflags {
        return Ok(());
    }
    for (word, value) in [
        (RETURN_RCX_WORD, registers.rcx),
        (RETURN_R11_WORD, registers.r11),
        (IRET_FRAME_WORD, registers.rip),
        (IRET_FRAME_WORD + 1, u64::from(USER_CODE_SELECTOR)),
        (IRET_FRAME_WORD + 2, registers.rflags),
        (IRET_FRAME_WORD + 3, registers.rsp),
        (IRET_FRAME_WORD + 4, u64::from(USER_DATA_SELECTOR)),
        (FULL_RETURN_WORD, 1),
    ] {
        write_u64(
            memory,
            frame_word_address_u64(syscall_frame_address, word),
            value,
        )?;
    }
    Ok(())
}

pub fn syscall_hypercall_address(
    hypercall_instruction: [u8; 3],
    syscall_trampoline_address: u64,
    syscall_frame_address: u64,
) -> u64 {
    let (offset, _) = trampoline_hypercall(hypercall_instruction, syscall_frame_address);
    syscall_trampoline_address
        .checked_add(offset as u64)
        .expect("syscall hypercall address must not overflow")
}

/// [`trampoline_hypercall`]'s inputs: the hypercall instruction and the
/// syscall frame address.
type TrampolineKey = ([u8; 3], u64);
/// [`trampoline_hypercall`]'s result: the hypercall's offset and the byte
/// after it.
type TrampolineHypercall = (usize, u8);

thread_local! {
    /// The last [`trampoline_hypercall`] on this thread. Every guest syscall
    /// asks for it (its completed boundary, and parking), always with the
    /// same thread's inputs, and computing it builds the whole trampoline.
    static LAST_TRAMPOLINE_HYPERCALL: Cell<Option<(TrampolineKey, TrampolineHypercall)>> =
        const { Cell::new(None) };
}

/// The offset of the hypercall in the syscall trampoline for these inputs,
/// and the trampoline byte just after it (the return a parked thread's halt
/// replaces). Memoized per thread: a pure function of its inputs.
fn trampoline_hypercall(hypercall_instruction: [u8; 3], syscall_frame_address: u64) -> (usize, u8) {
    let key = (hypercall_instruction, syscall_frame_address);
    if let Some((last, result)) = LAST_TRAMPOLINE_HYPERCALL.get()
        && last == key
    {
        return result;
    }
    let trampoline = syscall_trampoline(hypercall_instruction, syscall_frame_address);
    let offset = trampoline
        .windows(hypercall_instruction.len())
        .position(|window| window == hypercall_instruction)
        .expect("syscall trampoline must contain its hypercall");
    let result = (offset, trampoline[offset + hypercall_instruction.len()]);
    LAST_TRAMPOLINE_HYPERCALL.set(Some((key, result)));
    result
}

/// The async owner retains its parking stage when admission is closed. This
/// helper neither waits for reopening nor executes a guest instruction.
// TODO-HUMAN-REVIEW(PR-172): Review per-thread trampoline park/unpark updates.
pub fn try_set_syscall_return_park(
    memory: &mut GuestMemory,
    hypercall_instruction: [u8; 3],
    syscall_trampoline_address: u64,
    syscall_frame_address: u64,
    park: bool,
) -> Result<Option<()>> {
    let (address, byte) = syscall_return_park_byte(
        hypercall_instruction,
        syscall_trampoline_address,
        syscall_frame_address,
        park,
    );
    memory.try_write_raw(address, &[byte])
}

fn syscall_return_park_byte(
    hypercall_instruction: [u8; 3],
    syscall_trampoline_address: u64,
    syscall_frame_address: u64,
    park: bool,
) -> (u64, u8) {
    let (offset, return_byte) = trampoline_hypercall(hypercall_instruction, syscall_frame_address);
    syscall_trampoline_address
        .checked_add(offset as u64)
        .expect("syscall hypercall address must not overflow");
    let return_offset = offset + hypercall_instruction.len();
    let byte = if park { 0xf4 } else { return_byte };
    (syscall_trampoline_address + return_offset as u64, byte)
}

fn write_descriptor_tables(memory: &mut GuestMemory) -> Result<()> {
    let tss_low = gdt_entry(0x008b, TSS_ADDRESS, 0x67);
    // Null, Linux's 32-bit kernel code, kernel code and data, the
    // 32-bit user code STAR's sysret base names, user data and code,
    // then the task state. The 32-bit entries exist so the selectors
    // land where Linux puts them, and they aren't present: sysret
    // computes its selectors from STAR without reading them, while a
    // guest that far-returns to 0x23 takes #NP at the jump instead of
    // running 32-bit code this backend doesn't support.
    let entries = [
        0,
        gdt_entry(0xc01b, 0, 0xfffff),
        gdt_entry(0xa09b, 0, 0xfffff),
        gdt_entry(0xc093, 0, 0xfffff),
        gdt_entry(0xc07b, 0, 0xfffff),
        gdt_entry(0xc0f3, 0, 0xfffff),
        gdt_entry(0xa0fb, 0, 0xfffff),
        tss_low,
        TSS_ADDRESS >> 32,
    ];
    let mut bytes = Vec::with_capacity(entries.len() * std::mem::size_of::<u64>());
    for entry in entries {
        bytes.extend_from_slice(&entry.to_le_bytes());
    }
    memory.write_raw(GDT_ADDRESS, &bytes)?;
    write_exception_tables(memory)?;
    write_task_state(
        memory,
        TSS_ADDRESS,
        EXCEPTION_STACK_BOTTOM,
        EXCEPTION_STACK_TOP,
    )
}

fn worker_task_state_layout(
    syscall_trampoline_address: u64,
    syscall_frame_address: u64,
) -> (u64, u64, u64) {
    debug_assert_eq!(
        syscall_frame_address,
        syscall_trampoline_address + PAGE_SIZE
    );
    (
        syscall_trampoline_address + THREAD_TSS_OFFSET,
        syscall_frame_address + FRAME_SIZE as u64,
        syscall_frame_address + PAGE_SIZE,
    )
}

fn write_task_state(
    memory: &mut GuestMemory,
    tss_address: u64,
    exception_stack_bottom: u64,
    exception_stack_top: u64,
) -> Result<()> {
    memory.zero_raw(tss_address, 0x68)?;
    write_u64(memory, tss_address + 4, exception_stack_top)?;
    memory.write_raw(tss_address + 0x66, &0x68_u16.to_le_bytes())?;
    let stack_length = usize::try_from(exception_stack_top - exception_stack_bottom)
        .expect("KVM exception stack length must fit usize");
    memory.zero_raw(exception_stack_bottom, stack_length)
}

fn write_exception_tables(memory: &mut GuestMemory) -> Result<()> {
    memory.zero_raw(IDT_ADDRESS, PAGE_SIZE as usize)?;
    memory.zero_raw(EXCEPTION_STUB_ADDRESS, PAGE_SIZE as usize)?;

    for vector in 0..EXCEPTION_VECTOR_COUNT {
        let handler = EXCEPTION_STUB_ADDRESS + vector as u64 * EXCEPTION_STUB_STRIDE;
        let gate = idt_gate(handler, vector);
        memory.write_raw(IDT_ADDRESS + (vector * IDT_ENTRY_SIZE) as u64, &gate)?;
        let stub = exception_stub();
        memory.write_raw(handler, &stub)?;
    }
    Ok(())
}

fn idt_gate(handler: u64, vector: usize) -> [u8; IDT_ENTRY_SIZE] {
    let mut gate = [0; IDT_ENTRY_SIZE];
    gate[0..2].copy_from_slice(&(handler as u16).to_le_bytes());
    gate[2..4].copy_from_slice(&KERNEL_CODE_SELECTOR.to_le_bytes());
    // Linux gives int3 a user gate. At ring 0 the guest's breakpoint
    // would arrive as #GP and die of SIGSEGV instead of SIGTRAP.
    gate[5] = if vector == 3 { 0xee } else { 0x8e };
    gate[6..8].copy_from_slice(&((handler >> 16) as u16).to_le_bytes());
    gate[8..12].copy_from_slice(&((handler >> 32) as u32).to_le_bytes());
    gate
}

fn exception_stub() -> [u8; 1] {
    [0xf4]
}

pub fn exception_pushes_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

pub fn exception_from_halt(rip: u64) -> Option<u8> {
    let offset = rip.checked_sub(EXCEPTION_STUB_ADDRESS + 1)?;
    if !offset.is_multiple_of(EXCEPTION_STUB_STRIDE) {
        return None;
    }
    let vector = u8::try_from(offset / EXCEPTION_STUB_STRIDE).ok()?;
    (usize::from(vector) < EXCEPTION_VECTOR_COUNT).then_some(vector)
}

pub fn write_page_tables(memory: &mut GuestMemory) -> Result<()> {
    memory.protect_bootstrap_page_tables();
    memory.zero_raw(FIRST_PAGE_TABLE_ADDRESS, PAGE_SIZE as usize)?;
    for index in 1..PAGE_SIZE / std::mem::size_of::<u64>() as u64 {
        write_u64(
            memory,
            FIRST_PAGE_TABLE_ADDRESS + index * std::mem::size_of::<u64>() as u64,
            (index * PAGE_SIZE) | 0x7,
        )?;
    }
    memory.zero_raw(PML4_ADDRESS, PAGE_SIZE as usize)?;
    memory.zero_raw(PDPT_ADDRESS, PAGE_SIZE as usize)?;
    write_u64(memory, PML4_ADDRESS, PDPT_ADDRESS | 0x7)?;

    // AUTONOMOUS-BOT-IMPLEMENTED: Map a second GiB for large KVM workloads.
    // TODO-HUMAN-REVIEW(PR-173): Review the three-directory identity map.
    let mapped_large_pages = memory.guest_end().div_ceil(LARGE_PAGE_SIZE);
    let entries_per_directory = PAGE_SIZE / std::mem::size_of::<u64>() as u64;
    for (directory_index, directory_address) in PAGE_DIRECTORY_ADDRESSES.into_iter().enumerate() {
        let first_page = directory_index as u64 * entries_per_directory;
        if first_page >= mapped_large_pages {
            break;
        }
        memory.zero_raw(directory_address, PAGE_SIZE as usize)?;
        write_u64(
            memory,
            PDPT_ADDRESS + directory_index as u64 * std::mem::size_of::<u64>() as u64,
            directory_address | 0x7,
        )?;
        let pages_in_directory = (mapped_large_pages - first_page).min(entries_per_directory);
        for index in 0..pages_in_directory {
            write_u64(
                memory,
                directory_address + index * std::mem::size_of::<u64>() as u64,
                if first_page + index == 0 {
                    FIRST_PAGE_TABLE_ADDRESS | 0x7
                } else {
                    ((first_page + index) * LARGE_PAGE_SIZE) | 0x87
                },
            )?;
        }
    }
    // The loader may already have placed windows; keep them.
    install_user_windows(memory)
}

/// Places the top `length` bytes of guest memory at the top of the user address
/// space, where Linux puts the initial stack, and maps every window in the
/// page tables (`install_user_windows`), if a virtual machine runs the guest.
/// Returns the window's first user address. `length` must be whole pages and
/// leave the first large page alone.
pub fn map_user_stack_window(memory: &mut GuestMemory, length: u64) -> Result<u64> {
    if memory
        .guest_end()
        .checked_sub(length)
        .is_none_or(|start| start < LARGE_PAGE_SIZE)
    {
        return Err(Error::LongModeMemoryTooSmall);
    }
    let user_start = memory.establish_user_stack_window(length)?;
    // Nothing else reads page tables. A process that runs the guest itself
    // maps the pages at the guest's addresses (`GuestMemory::host_ranges`).
    if memory.placement() == Placement::Machine {
        install_user_windows(memory)?;
    }
    Ok(user_start)
}

/// Page-table pages handed out from the window table pool.
struct TablePool {
    next: u64,
}

impl TablePool {
    const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

    fn allocate(&mut self, memory: &mut GuestMemory) -> Result<u64> {
        if self.next == WINDOW_TABLE_POOL_PAGES {
            return Err(Error::LongModeMemoryTooSmall);
        }
        let table = WINDOW_TABLE_POOL_ADDRESS + self.next * PAGE_SIZE;
        self.next += 1;
        memory.zero_raw(table, PAGE_SIZE as usize)?;
        Ok(table)
    }

    /// The table that entry `index` of `table` points to, allocating it when the
    /// entry is empty.
    fn child(&mut self, memory: &mut GuestMemory, table: u64, index: u64) -> Result<u64> {
        let entry_address = table + index * std::mem::size_of::<u64>() as u64;
        let entry = read_u64(memory, entry_address)?;
        if entry != 0 {
            return Ok(entry & Self::ADDRESS_MASK);
        }
        let child = self.allocate(memory)?;
        write_u64(memory, entry_address, child | 0x7)?;
        Ok(child)
    }
}

/// Maps every user window (see `crate::memory::UserWindow`) in the guest page
/// tables, maps the identity addresses below the identity limit and unmaps
/// those at and above it, so no physical page is reachable at two user addresses. A window uses a
/// 2 MiB page wherever a whole aligned block of it maps to an aligned physical
/// block, and 4 KiB pages elsewhere; addresses past a window's user end (the
/// stack window's TASK_SIZE page) stay unmapped, so a guest access faults as on
/// Linux. The tables come from a fixed pool in the boot area and are rebuilt
/// whole each time, so repeating it changes nothing.
pub(crate) fn install_user_windows(memory: &mut GuestMemory) -> Result<()> {
    // The stack window can also be installed independently of write_page_tables.
    memory.protect_bootstrap_page_tables();
    let (windows, identity_limit) = memory.user_layout();
    let entry = std::mem::size_of::<u64>() as u64;
    let entries = PAGE_SIZE / entry;
    let index = |address: u64, shift: u32| (address >> shift) & (entries - 1);
    // Only the first top-level entry maps identity addresses.
    for slot in 1..entries {
        write_u64(memory, PML4_ADDRESS + slot * entry, 0)?;
    }
    let mut pool = TablePool { next: 0 };
    for window in &windows {
        let mut user = window.user_start;
        while user < window.user_end {
            let physical = window.physical(user);
            let pdpt = pool.child(memory, PML4_ADDRESS, index(user, 39))?;
            let directory = pool.child(memory, pdpt, index(user, 30))?;
            if user.is_multiple_of(LARGE_PAGE_SIZE)
                && physical.is_multiple_of(LARGE_PAGE_SIZE)
                && user + LARGE_PAGE_SIZE <= window.user_end
            {
                write_u64(memory, directory + index(user, 21) * entry, physical | 0x87)?;
                user += LARGE_PAGE_SIZE;
                continue;
            }
            let table = pool.child(memory, directory, index(user, 21))?;
            write_u64(memory, table + index(user, 12) * entry, physical | 0x7)?;
            user += PAGE_SIZE;
        }
    }
    let mapped_large_pages = memory.guest_end().div_ceil(LARGE_PAGE_SIZE);
    // Identity addresses that cover all of memory are mapped as
    // `write_page_tables` maps them, in whole large pages.
    let identity_limit = if identity_limit >= memory.guest_end() {
        mapped_large_pages * LARGE_PAGE_SIZE
    } else {
        identity_limit
    };
    if identity_limit < LARGE_PAGE_SIZE {
        return Err(Error::LongModeMemoryTooSmall);
    }
    // Map the identity addresses below the limit and unmap those at and above
    // it, rewriting every large page after the first (which keeps its page
    // table) so that a limit an earlier layout lowered is raised again. A large
    // page wholly below the limit is mapped, one wholly above it unmapped, and
    // one that straddles it split so that only its pages below the limit stay
    // mapped.
    for large_page in 1..mapped_large_pages {
        let Some(directory_address) = PAGE_DIRECTORY_ADDRESSES.get((large_page / entries) as usize)
        else {
            continue;
        };
        let directory_entry = directory_address + (large_page % entries) * entry;
        let base = large_page * LARGE_PAGE_SIZE;
        if base + LARGE_PAGE_SIZE <= identity_limit {
            write_u64(memory, directory_entry, base | 0x87)?;
            continue;
        }
        if base >= identity_limit {
            write_u64(memory, directory_entry, 0)?;
            continue;
        }
        let table = pool.allocate(memory)?;
        for page in 0..(identity_limit - base) / PAGE_SIZE {
            write_u64(
                memory,
                table + page * entry,
                (base + page * PAGE_SIZE) | 0x7,
            )?;
        }
        write_u64(memory, directory_entry, table | 0x7)?;
    }
    Ok(())
}

// AUTONOMOUS-BOT-IMPLEMENTED: Emit a minimal kernel-note vDSO for glibc.
// TODO-HUMAN-REVIEW(PR-266): Review the synthetic vDSO ELF layout and note.
//
// Deterministic kernel version advertised by the vDSO note. Encoded as
// `(major << 16) | (minor << 8) | patch`, this is `LINUX_VERSION_CODE` for
// "6.0.0". The executor's `uname(2)` answers the run's configured identity
// and defaults to this release, so a direct run's two release strings agree;
// a caller that configures another machine owns the difference. Neither
// reads the real host kernel.
const GUEST_LINUX_VERSION_MAJOR: u32 = 6;
const GUEST_LINUX_VERSION_MINOR: u32 = 0;
const GUEST_LINUX_VERSION_PATCH: u32 = 0;
const GUEST_LINUX_VERSION_CODE: u32 = (GUEST_LINUX_VERSION_MAJOR << 16)
    | (GUEST_LINUX_VERSION_MINOR << 8)
    | GUEST_LINUX_VERSION_PATCH;
const _: () = assert!(GUEST_LINUX_VERSION_CODE == reverie::vdso::CANONICAL_LINUX_VERSION_CODE);

/// Writes the canonical vDSO at [`VDSO_ADDRESS`]. Its kernel-version note
/// reports [`GUEST_LINUX_VERSION_CODE`], the release the executor's `uname(2)`
/// reports unless the run configured another identity.
fn write_vdso(memory: &mut GuestMemory) -> Result<()> {
    memory.write_raw(VDSO_ADDRESS, reverie::vdso::canonical_vdso_image())
}

fn write_u64(memory: &mut GuestMemory, address: u64, value: u64) -> Result<()> {
    memory.write_raw(address, &value.to_le_bytes())
}

pub fn read_u64(memory: &GuestMemory, address: u64) -> Result<u64> {
    let mut value = [0; std::mem::size_of::<u64>()];
    memory.read_raw(address, &mut value)?;
    Ok(u64::from_le_bytes(value))
}

pub(crate) fn code_segment(selector: u16, dpl: u8) -> kvm_segment {
    kvm_segment {
        base: 0,
        limit: u32::MAX,
        selector,
        type_: 11,
        present: 1,
        dpl,
        db: 0,
        s: 1,
        l: 1,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

pub(crate) fn data_segment(selector: u16, dpl: u8) -> kvm_segment {
    kvm_segment {
        base: 0,
        limit: u32::MAX,
        selector,
        type_: 3,
        present: 1,
        dpl,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

fn tss_segment(base: u64) -> kvm_segment {
    kvm_segment {
        base,
        limit: 0x67,
        selector: TSS_SELECTOR,
        type_: 11,
        present: 1,
        dpl: 0,
        db: 0,
        s: 0,
        l: 0,
        g: 0,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

fn gdt_entry(flags: u64, base: u64, limit: u64) -> u64 {
    ((base & 0xff00_0000) << (56 - 24))
        | ((flags & 0x0000_f0ff) << 40)
        | ((limit & 0x000f_0000) << (48 - 16))
        | ((base & 0x00ff_ffff) << 16)
        | (limit & 0x0000_ffff)
}

fn syscall_trampoline(hypercall_instruction: [u8; 3], syscall_frame_address: u64) -> Vec<u8> {
    let mut code = Vec::with_capacity(192);

    store_absolute(&mut code, syscall_frame_address, 0x48, 0x04, 0);
    store_absolute(&mut code, syscall_frame_address, 0x48, 0x3c, 1);
    store_absolute(&mut code, syscall_frame_address, 0x48, 0x34, 2);
    store_absolute(&mut code, syscall_frame_address, 0x48, 0x14, 3);
    store_absolute(&mut code, syscall_frame_address, 0x4c, 0x14, 4);
    store_absolute(&mut code, syscall_frame_address, 0x4c, 0x04, 5);
    store_absolute(&mut code, syscall_frame_address, 0x4c, 0x0c, 6);
    store_absolute(
        &mut code,
        syscall_frame_address,
        0x48,
        0x0c,
        RETURN_RIP_WORD,
    );
    store_absolute(
        &mut code,
        syscall_frame_address,
        0x4c,
        0x1c,
        RETURN_FLAGS_WORD,
    );
    store_absolute(&mut code, syscall_frame_address, 0x48, 0x1c, SAVED_RBX_WORD);

    code.extend_from_slice(&[0x48, 0xc7, 0xc0]);
    code.extend_from_slice(&(VMCALL_SYSCALL_TRANSPORT as u32).to_le_bytes());
    code.extend_from_slice(&[0x48, 0xbb]);
    code.extend_from_slice(&syscall_frame_address.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xc7, 0xc1, 1, 0, 0, 0]);
    code.extend_from_slice(&[0x31, 0xd2, 0x31, 0xf6]);
    code.extend_from_slice(&hypercall_instruction);

    load_absolute(&mut code, syscall_frame_address, 0x48, 0x04, RESULT_WORD);
    load_absolute(&mut code, syscall_frame_address, 0x48, 0x3c, 1);
    load_absolute(&mut code, syscall_frame_address, 0x48, 0x34, 2);
    load_absolute(&mut code, syscall_frame_address, 0x48, 0x14, 3);
    load_absolute(&mut code, syscall_frame_address, 0x4c, 0x14, 4);
    load_absolute(&mut code, syscall_frame_address, 0x4c, 0x04, 5);
    load_absolute(&mut code, syscall_frame_address, 0x4c, 0x0c, 6);
    load_absolute(
        &mut code,
        syscall_frame_address,
        0x48,
        0x0c,
        RETURN_RIP_WORD,
    );
    load_absolute(
        &mut code,
        syscall_frame_address,
        0x4c,
        0x1c,
        RETURN_FLAGS_WORD,
    );
    load_absolute(&mut code, syscall_frame_address, 0x48, 0x1c, SAVED_RBX_WORD);
    // cmp qword ptr [FULL_RETURN_WORD], 0; jne full_return
    code.extend_from_slice(&[0x48, 0x83, 0x3c, 0x25]);
    code.extend_from_slice(
        &frame_word_address(syscall_frame_address, FULL_RETURN_WORD).to_le_bytes(),
    );
    code.extend_from_slice(&[0x00, 0x75, 0x03]);
    // sysretq: RCX becomes RIP and R11 becomes RFLAGS.
    code.extend_from_slice(&[0x48, 0x0f, 0x07]);
    // full_return: consume the request, restore RCX/R11, and IRETQ through
    // the staged frame, as Linux returns to a context SYSRET cannot express.
    // mov qword ptr [FULL_RETURN_WORD], 0
    code.extend_from_slice(&[0x48, 0xc7, 0x04, 0x25]);
    code.extend_from_slice(
        &frame_word_address(syscall_frame_address, FULL_RETURN_WORD).to_le_bytes(),
    );
    code.extend_from_slice(&0_u32.to_le_bytes());
    load_absolute(
        &mut code,
        syscall_frame_address,
        0x48,
        0x0c,
        RETURN_RCX_WORD,
    );
    load_absolute(
        &mut code,
        syscall_frame_address,
        0x4c,
        0x1c,
        RETURN_R11_WORD,
    );
    // mov rsp, IRET frame (sign-extended imm32), then iretq
    code.extend_from_slice(&[0x48, 0xc7, 0xc4]);
    code.extend_from_slice(
        &frame_word_address(syscall_frame_address, IRET_FRAME_WORD).to_le_bytes(),
    );
    code.extend_from_slice(&[0x48, 0xcf]);
    code
}

fn store_absolute(
    code: &mut Vec<u8>,
    syscall_frame_address: u64,
    rex: u8,
    register: u8,
    word: usize,
) {
    code.extend_from_slice(&[rex, 0x89, register, 0x25]);
    code.extend_from_slice(&frame_word_address(syscall_frame_address, word).to_le_bytes());
}

fn load_absolute(
    code: &mut Vec<u8>,
    syscall_frame_address: u64,
    rex: u8,
    register: u8,
    word: usize,
) {
    code.extend_from_slice(&[rex, 0x8b, register, 0x25]);
    code.extend_from_slice(&frame_word_address(syscall_frame_address, word).to_le_bytes());
}

fn frame_word_address(syscall_frame_address: u64, word: usize) -> u32 {
    u32::try_from(frame_word_address_u64(syscall_frame_address, word))
        .expect("syscall frame must fit in an absolute disp32 address")
}

pub fn frame_word_address_u64(syscall_frame_address: u64, word: usize) -> u64 {
    syscall_frame_address + (word * std::mem::size_of::<u64>()) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyscallRequest;

    #[test]
    fn the_fixed_xcr0_readback_refuses_any_other_value_by_name() {
        assert_eq!(FIXED_GUEST_XCR0, 0x7);
        assert!(fixed_xcr0_refusal(FIXED_GUEST_XCR0).is_none());
        // Extra component above YMM, missing YMM, x87 only, and a
        // host-sized Zen 5 value all refuse, naming both values.
        for installed in [0xfu64, 0x207, 0x2e7, 0x3, 0x1, 0] {
            let refusal = fixed_xcr0_refusal(installed).expect("must refuse");
            let Error::UnsupportedCpuidProfile(message) = refusal else {
                panic!("refusal must be the named profile refusal: {refusal:?}");
            };
            assert!(
                message.contains(&format!("{installed:#x}"))
                    && message.contains("not the fixed 0x7")
                    && message.contains("--backend=ptrace"),
                "{message}"
            );
        }
    }

    /// A memory gets the same stack window wherever its pages run, and page
    /// tables only for a virtual machine.
    #[test]
    fn only_a_virtual_machine_gets_page_tables_for_its_windows() {
        let host = Placement::host(Placement::LOWEST_HOST_END).unwrap();
        for (placement, has_tables) in [(Placement::Machine, true), (host, false)] {
            let mut memory = GuestMemory::placed(0, 16 << 20, placement).unwrap();
            let start = map_user_stack_window(&mut memory, 4 * PAGE_SIZE).unwrap();
            assert_eq!(start, placement.user_end() - 4 * PAGE_SIZE);
            let mut tables = vec![0; BOOT_RESERVED_END as usize];
            memory.read_raw(0, &mut tables).unwrap();
            assert_eq!(
                tables.iter().any(|byte| *byte != 0),
                has_tables,
                "{placement:?}"
            );
        }
    }

    /// The memoized hypercall offset and return byte equal a fresh build of
    /// the trampoline for every input, including after the inputs change
    /// back and forth on one thread.
    #[test]
    fn memoized_trampoline_hypercall_matches_a_fresh_build() {
        let fresh = |instruction: [u8; 3], frame: u64, trampoline_address: u64, park: bool| {
            let code = syscall_trampoline(instruction, frame);
            let offset = code
                .windows(instruction.len())
                .position(|window| window == instruction)
                .unwrap();
            let return_offset = offset + instruction.len();
            let byte = if park { 0xf4 } else { code[return_offset] };
            (
                trampoline_address + offset as u64,
                (trampoline_address + return_offset as u64, byte),
            )
        };
        let vmcall = [0x0f, 0x01, 0xc1];
        let vmmcall = [0x0f, 0x01, 0xd9];
        let inputs = [
            (vmcall, 0x7000, 0x5000),
            (vmmcall, 0x7000, 0x5000),
            (vmcall, 0x9_1000, 0x8_2000),
            (vmcall, 0x7000, 0x5000),
            (vmmcall, 0x9_1000, 0x6000),
            (vmmcall, 0x9_1000, 0x6000),
            // This frame address's bytes contain VMCALL, so the first window
            // equal to it lies inside an earlier immediate: a memo that
            // ignored the frame address would return the usual offset.
            (vmcall, 0x00c1_010f, 0x5000),
            (vmcall, 0x7000, 0x5000),
        ];
        // The trampoline address is not part of the memo: the same key at two
        // trampoline addresses, back to back, gives two addresses.
        assert_eq!(
            syscall_hypercall_address(vmcall, 0x5000, 0x7000) + 0x1000,
            syscall_hypercall_address(vmcall, 0x6000, 0x7000)
        );
        for (instruction, frame, trampoline_address) in inputs {
            for park in [false, true] {
                let (hypercall, park_byte) = fresh(instruction, frame, trampoline_address, park);
                assert_eq!(
                    syscall_hypercall_address(instruction, trampoline_address, frame),
                    hypercall
                );
                assert_eq!(
                    syscall_return_park_byte(instruction, trampoline_address, frame, park),
                    park_byte
                );
            }
        }
    }

    #[test]
    fn trampoline_preserves_syscall_return_state() {
        let code = syscall_trampoline([0x0f, 0x01, 0xc1], SYSCALL_FRAME_ADDRESS);

        assert!(code.windows(3).any(|window| window == [0x0f, 0x01, 0xc1]));
        // The SYSRETQ return is taken unless a full return was staged; the
        // full return consumes its request, restores RCX/R11, and IRETQs.
        let full = frame_word_address(SYSCALL_FRAME_ADDRESS, FULL_RETURN_WORD).to_le_bytes();
        let mut tail = vec![0x48, 0x83, 0x3c, 0x25];
        tail.extend_from_slice(&full);
        tail.extend_from_slice(&[0x00, 0x75, 0x03, 0x48, 0x0f, 0x07]);
        tail.extend_from_slice(&[0x48, 0xc7, 0x04, 0x25]);
        tail.extend_from_slice(&full);
        tail.extend_from_slice(&[0, 0, 0, 0, 0x48, 0x8b, 0x0c, 0x25]);
        tail.extend_from_slice(
            &frame_word_address(SYSCALL_FRAME_ADDRESS, RETURN_RCX_WORD).to_le_bytes(),
        );
        tail.extend_from_slice(&[0x4c, 0x8b, 0x1c, 0x25]);
        tail.extend_from_slice(
            &frame_word_address(SYSCALL_FRAME_ADDRESS, RETURN_R11_WORD).to_le_bytes(),
        );
        tail.extend_from_slice(&[0x48, 0xc7, 0xc4]);
        tail.extend_from_slice(
            &frame_word_address(SYSCALL_FRAME_ADDRESS, IRET_FRAME_WORD).to_le_bytes(),
        );
        tail.extend_from_slice(&[0x48, 0xcf]);
        assert!(code.ends_with(&tail));
        assert!(code.len() < THREAD_TSS_OFFSET as usize);
    }

    /// An ordinary syscall return leaves the guest RCX == RIP and R11 ==
    /// RFLAGS, as SYSRET does on Linux. The trampoline reloads RCX from the
    /// frame's return-RIP word and R11 from its return-flags word and, with
    /// only a load of RBX and the full-return test between, executes
    /// SYSRETQ, which sets RIP from RCX and RFLAGS from R11. Staging a
    /// return writes the RIP and RFLAGS it returns to into those two words,
    /// whatever RCX and R11 the staged registers hold, and clears any full
    /// return request.
    #[test]
    fn ordinary_syscall_return_reloads_rcx_and_r11_from_the_return_words() {
        let code = syscall_trampoline([0x0f, 0x01, 0xc1], SYSCALL_FRAME_ADDRESS);
        let mut sysret = Vec::new();
        load_absolute(
            &mut sysret,
            SYSCALL_FRAME_ADDRESS,
            0x48,
            0x0c,
            RETURN_RIP_WORD,
        );
        load_absolute(
            &mut sysret,
            SYSCALL_FRAME_ADDRESS,
            0x4c,
            0x1c,
            RETURN_FLAGS_WORD,
        );
        load_absolute(
            &mut sysret,
            SYSCALL_FRAME_ADDRESS,
            0x48,
            0x1c,
            SAVED_RBX_WORD,
        );
        sysret.extend_from_slice(&[0x48, 0x83, 0x3c, 0x25]);
        sysret.extend_from_slice(
            &frame_word_address(SYSCALL_FRAME_ADDRESS, FULL_RETURN_WORD).to_le_bytes(),
        );
        sysret.extend_from_slice(&[0x00, 0x75, 0x03, 0x48, 0x0f, 0x07]);
        let hypercall = code
            .windows(3)
            .position(|window| window == [0x0f, 0x01, 0xc1])
            .unwrap();
        let at = code
            .windows(sysret.len())
            .position(|window| window == sysret.as_slice())
            .expect("the SYSRETQ return reloads RCX and R11 from the return words");
        assert!(hypercall < at);

        const FRAME: u64 = 0x1000;
        let Ok(kvm) = kvm_ioctls::Kvm::new() else {
            reverie::cargo_layout::report_skip("the staging half: cannot open /dev/kvm");
            return;
        };
        let vm = kvm.create_vm().unwrap();
        let vcpu = Vcpu::Kvm(vm.create_vcpu(0).unwrap());
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        write_u64(
            &mut memory,
            frame_word_address_u64(FRAME, FULL_RETURN_WORD),
            1,
        )
        .unwrap();
        let registers = kvm_bindings::kvm_regs {
            rip: 0x40_1236,
            rflags: 0x246,
            rcx: 0x1122_3344_5566_7788,
            r11: 0x0123_4567_89ab_cdef,
            ..Default::default()
        };
        stage_process_syscall_return(&mut memory, &vcpu, FRAME, registers).unwrap();
        let word = |word: usize| read_u64(&memory, frame_word_address_u64(FRAME, word)).unwrap();
        assert_eq!(word(RETURN_RIP_WORD), registers.rip);
        assert_eq!(word(RETURN_FLAGS_WORD), registers.rflags);
        assert_eq!(word(FULL_RETURN_WORD), 0);
    }

    #[test]
    fn signal_return_requests_iret_only_when_sysret_would_change_registers() {
        const FRAME: u64 = 0x1000;
        let kvm = kvm_ioctls::Kvm::new();
        let Ok(kvm) = kvm else {
            reverie::cargo_layout::report_skip("cannot open /dev/kvm");
            return;
        };
        let vm = kvm.create_vm().unwrap();
        let vcpu = Vcpu::Kvm(vm.create_vcpu(0).unwrap());
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        let word = |memory: &GuestMemory, word: usize| {
            read_u64(memory, frame_word_address_u64(FRAME, word)).unwrap()
        };
        let mut registers = kvm_bindings::kvm_regs {
            rip: 0x40_1000,
            rcx: 0x40_1000,
            rflags: 0x246,
            r11: 0x246,
            rsp: 0x7fff_0000,
            ..Default::default()
        };
        // A SYSRET-shaped context keeps the SYSRET return.
        stage_process_signal_return(&mut memory, &vcpu, FRAME, registers).unwrap();
        assert_eq!(word(&memory, FULL_RETURN_WORD), 0);

        registers.rcx = 0x1122_3344_5566_7788;
        registers.r11 = 0x0123_4567_89ab_cdef;
        stage_process_signal_return(&mut memory, &vcpu, FRAME, registers).unwrap();
        assert_eq!(word(&memory, FULL_RETURN_WORD), 1);
        assert_eq!(word(&memory, RETURN_RCX_WORD), registers.rcx);
        assert_eq!(word(&memory, RETURN_R11_WORD), registers.r11);
        assert_eq!(
            (0..5)
                .map(|index| word(&memory, IRET_FRAME_WORD + index))
                .collect::<Vec<_>>(),
            vec![
                registers.rip,
                u64::from(USER_CODE_SELECTOR),
                registers.rflags,
                registers.rsp,
                u64::from(USER_DATA_SELECTOR),
            ]
        );

        // An ordinary syscall return never reuses that request.
        stage_process_syscall_return(&mut memory, &vcpu, FRAME, registers).unwrap();
        assert_eq!(word(&memory, FULL_RETURN_WORD), 0);
    }

    /// The syscall loop builds its return registers in place from the exit's
    /// registers: they equal what the returning read builds from the same
    /// registers and frame, and the result word is stored. An unreadable
    /// frame is an error that leaves the registers as they were.
    #[test]
    fn return_registers_built_in_place_match_the_returning_read() {
        const FRAME: u64 = 0x1000;
        let mut memory = GuestMemory::new(0, 0x4000).unwrap();
        let request = SyscallRequest::new(
            libc::SYS_getppid as u64,
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        );
        request.write_to(&mut memory, FRAME).unwrap();
        for (word, value) in [
            (RETURN_RIP_WORD, 0x40_1236_u64),
            (RETURN_FLAGS_WORD, 0x246),
            (SAVED_RBX_WORD, 0xbb),
        ] {
            memory
                .write_raw(frame_word_address_u64(FRAME, word), &value.to_le_bytes())
                .unwrap();
        }
        let live = kvm_bindings::kvm_regs {
            rax: u64::MAX,
            rbx: u64::MAX,
            rcx: u64::MAX,
            rdx: u64::MAX,
            rsi: u64::MAX,
            r12: 0x1212,
            r15: 0x1515,
            rsp: 0x7fff_f000,
            rip: 0x5043,
            rflags: 0x2,
            ..Default::default()
        };
        let result_word =
            |memory: &GuestMemory| read_u64(memory, frame_word_address_u64(FRAME, RESULT_WORD));
        for (result, stack_pointer) in [(-7_i64, None), (3, Some(0x7fff_e000))] {
            let expected =
                process_syscall_return_registers(&memory, live, FRAME, result, stack_pointer)
                    .unwrap();
            let mut in_place = live;
            process_syscall_return_registers_storing_result(
                &memory,
                &mut in_place,
                FRAME,
                result,
                stack_pointer,
            )
            .unwrap();
            assert_eq!(in_place, expected);
            assert_eq!(result_word(&memory).unwrap(), result as u64);
        }
        let mut unchanged = live;
        assert!(
            process_syscall_return_registers_storing_result(
                &memory,
                &mut unchanged,
                0x10_0000,
                9,
                None,
            )
            .is_err()
        );
        assert_eq!(unchanged, live);
        assert_eq!(result_word(&memory).unwrap(), 3);
    }

    #[test]
    fn sysret_selectors_do_not_depend_on_cpu_vendor() {
        let base = (STAR >> 48) as u16;
        // 64-bit SYSRET sets CS to (base + 16) | 3. SS is (base + 8) | 3 on
        // Intel and base + 8 on AMD.
        assert_eq!((base + 16) | 3, USER_CODE_SELECTOR);
        assert_eq!((base + 8) | 3, USER_DATA_SELECTOR);
        assert_eq!(base + 8, USER_DATA_SELECTOR);
        assert_eq!((STAR >> 32) as u16, KERNEL_CODE_SELECTOR);
        // SYSCALL loads SS eight above the kernel code selector.
        assert_eq!(KERNEL_CODE_SELECTOR + 8, KERNEL_DATA_SELECTOR);
    }

    #[test]
    fn descriptor_tables_install_exception_gates_and_kernel_stack() {
        let mut memory = GuestMemory::new(0, 0x20_000).unwrap();

        write_descriptor_tables(&mut memory).unwrap();

        let vector = 6_u64;
        let mut gate = [0; IDT_ENTRY_SIZE];
        memory
            .read(IDT_ADDRESS + vector * IDT_ENTRY_SIZE as u64, &mut gate)
            .unwrap();
        let handler = u64::from(u16::from_le_bytes([gate[0], gate[1]]))
            | (u64::from(u16::from_le_bytes([gate[6], gate[7]])) << 16)
            | (u64::from(u32::from_le_bytes([gate[8], gate[9], gate[10], gate[11]])) << 32);
        assert_eq!(
            handler,
            EXCEPTION_STUB_ADDRESS + vector * EXCEPTION_STUB_STRIDE
        );
        assert_eq!(u16::from_le_bytes([gate[2], gate[3]]), KERNEL_CODE_SELECTOR);
        assert_eq!(gate[5], 0x8e);
        let mut breakpoint = [0; IDT_ENTRY_SIZE];
        memory
            .read(IDT_ADDRESS + 3 * IDT_ENTRY_SIZE as u64, &mut breakpoint)
            .unwrap();
        assert_eq!(
            breakpoint[5], 0xee,
            "int3's gate is callable from user mode"
        );

        let mut rsp0 = [0; 8];
        memory.read(TSS_ADDRESS + 4, &mut rsp0).unwrap();
        assert_eq!(u64::from_le_bytes(rsp0), EXCEPTION_STACK_TOP);
        let mut io_map_base = [0; 2];
        memory.read(TSS_ADDRESS + 0x66, &mut io_map_base).unwrap();
        assert_eq!(u16::from_le_bytes(io_map_base), 0x68);
    }

    #[test]
    fn worker_task_state_is_private_within_each_transport() {
        let first_trampoline = THREAD_SYSCALL_AREA_START;
        let first_frame = first_trampoline + PAGE_SIZE;
        let second_trampoline = first_trampoline + THREAD_SYSCALL_AREA_STRIDE;
        let second_frame = second_trampoline + PAGE_SIZE;
        let first = worker_task_state_layout(first_trampoline, first_frame);
        let second = worker_task_state_layout(second_trampoline, second_frame);

        assert_eq!(first.0, first_trampoline + THREAD_TSS_OFFSET);
        assert_eq!(first.1, first_frame + FRAME_SIZE as u64);
        assert_eq!(first.2, second_trampoline);
        assert!(first.2 <= second.0);

        let mut memory = GuestMemory::new(0, 0x20_000).unwrap();
        memory
            .write_raw(first.1, &vec![0xff; (first.2 - first.1) as usize])
            .unwrap();
        write_task_state(&mut memory, first.0, first.1, first.2).unwrap();

        let mut rsp0 = [0; 8];
        memory.read(first.0 + 4, &mut rsp0).unwrap();
        assert_eq!(u64::from_le_bytes(rsp0), first.2);
        assert_eq!(tss_segment(first.0).base, first.0);
        let mut stack_edges = [0xff; 2];
        memory.read(first.1, &mut stack_edges[..1]).unwrap();
        memory.read(first.2 - 1, &mut stack_edges[1..]).unwrap();
        assert_eq!(stack_edges, [0, 0]);
    }

    #[test]
    fn worker_tool_stacks_are_reserved_and_disjoint() {
        let first_top = thread_tool_stack_top(0);
        let second_top = thread_tool_stack_top(1);
        let last_top = thread_tool_stack_top(MAX_GUEST_THREADS as usize - 1);

        assert_eq!(first_top - TOOL_STACK_SIZE, THREAD_TOOL_STACK_AREA_START);
        assert_eq!(second_top - first_top, TOOL_STACK_SIZE);
        assert_eq!(last_top, WINDOW_TABLE_POOL_ADDRESS);
        assert_eq!(
            BOOT_RESERVED_END,
            WINDOW_TABLE_POOL_ADDRESS + WINDOW_TABLE_POOL_PAGES * PAGE_SIZE
        );
    }

    #[test]
    fn page_tables_identity_map_three_gibibytes() {
        let mut memory = GuestMemory::new(0, MAX_IDENTITY_MAP as usize).unwrap();

        write_page_tables(&mut memory).unwrap();

        assert_eq!(read_u64(&memory, PDPT_ADDRESS).unwrap(), 0x4000 | 0x7);
        assert_eq!(read_u64(&memory, PDPT_ADDRESS + 8).unwrap(), 0x9000 | 0x7);
        assert_eq!(read_u64(&memory, PDPT_ADDRESS + 16).unwrap(), 0xe000 | 0x7);
        assert_eq!(
            read_u64(&memory, 0x4000 + 511 * 8).unwrap(),
            0x3fe0_0000 | 0x87
        );
        assert_eq!(read_u64(&memory, 0x9000).unwrap(), 0x4000_0000 | 0x87);
        assert_eq!(
            read_u64(&memory, 0x9000 + 511 * 8).unwrap(),
            0x7fe0_0000 | 0x87
        );
        assert_eq!(read_u64(&memory, 0xe000).unwrap(), 0x8000_0000 | 0x87);
        assert_eq!(
            read_u64(&memory, 0xe000 + 511 * 8).unwrap(),
            0xbfe0_0000 | 0x87
        );
    }

    #[test]
    fn page_zero_table_preserves_every_other_identity_entry() {
        let mut memory = GuestMemory::new(0, MAX_IDENTITY_MAP as usize).unwrap();
        write_page_tables(&mut memory).unwrap();
        assert_eq!(read_u64(&memory, PAGE_DIRECTORY_ADDRESSES[0]).unwrap(), 0x7);
        let mut actual = [0_u8; PAGE_SIZE as usize];
        memory.read_raw(0, &mut actual).unwrap();
        let mut expected = [0_u8; PAGE_SIZE as usize];
        for index in 1..512 {
            let entry = (index as u64 * PAGE_SIZE) | 0x7;
            expected[index * 8..index * 8 + 8].copy_from_slice(&entry.to_le_bytes());
        }
        assert_eq!(actual, expected);
        for (directory_index, address) in PAGE_DIRECTORY_ADDRESSES.into_iter().enumerate() {
            for index in 0..512 {
                let ordinal = directory_index * 512 + index;
                let expected = if ordinal == 0 {
                    0x7
                } else {
                    (ordinal as u64 * LARGE_PAGE_SIZE) | 0x87
                };
                assert_eq!(
                    read_u64(&memory, address + index as u64 * 8).unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn page_zero_table_preserves_neighbor_bootstrap_bytes() {
        let mut memory = GuestMemory::new(0, (LARGE_PAGE_SIZE * 2) as usize).unwrap();
        memory
            .write_raw(0, &vec![0xa5; LARGE_PAGE_SIZE as usize])
            .unwrap();
        write_descriptor_tables(&mut memory).unwrap();
        write_vdso(&mut memory).unwrap();
        let mut before = vec![0; LARGE_PAGE_SIZE as usize];
        memory.read_raw(0, &mut before).unwrap();
        write_page_tables(&mut memory).unwrap();
        let mut after = vec![0; LARGE_PAGE_SIZE as usize];
        memory.read_raw(0, &mut after).unwrap();
        for address in (PAGE_SIZE..LARGE_PAGE_SIZE).step_by(PAGE_SIZE as usize) {
            if address == PML4_ADDRESS
                || address == PDPT_ADDRESS
                || address == PAGE_DIRECTORY_ADDRESSES[0]
            {
                continue;
            }
            let start = address as usize;
            let end = start + PAGE_SIZE as usize;
            assert_eq!(&after[start..end], &before[start..end], "page {address:#x}");
        }
        assert_eq!(read_u64(&memory, 0).unwrap(), 0);
        assert_eq!(
            read_u64(&memory, PAGE_SIZE - 8).unwrap(),
            (511 * PAGE_SIZE) | 0x7
        );
    }

    /// The guest's vDSO page holds the canonical image every backend maps.
    #[test]
    fn the_guest_vdso_is_the_canonical_vdso() {
        let mut memory = GuestMemory::new(0, (VDSO_ADDRESS + PAGE_SIZE) as usize).unwrap();
        write_vdso(&mut memory).unwrap();
        let expected = reverie::vdso::canonical_vdso_image();
        let mut image = vec![0; expected.len()];
        memory.read_raw(VDSO_ADDRESS, &mut image).unwrap();
        assert_eq!(image, expected);
    }

    #[test]
    fn exception_halt_identifies_fault_vector_without_clobbering_registers() {
        let invalid_opcode_rip = EXCEPTION_STUB_ADDRESS + 6 * EXCEPTION_STUB_STRIDE + 1;
        assert_eq!(exception_from_halt(invalid_opcode_rip), Some(6));

        let page_fault_rip = EXCEPTION_STUB_ADDRESS + 14 * EXCEPTION_STUB_STRIDE + 1;
        assert_eq!(exception_from_halt(page_fault_rip), Some(14));
        assert_eq!(exception_from_halt(0x1234), None);
        assert_eq!(exception_stub(), [0xf4]);
    }
}

#[cfg(test)]
mod initial_register_tests {
    use super::*;

    /// Linux zeroes every general-purpose register except `rsp` when it starts a
    /// process. A guest that begins in any other state is in a state Linux never
    /// produces, and it disagrees with the ptrace backend, which observes the
    /// kernel's own register setup.
    ///
    /// This previously regressed specifically on `rbp`, which was seeded with the
    /// stack pointer. Measured against the ptrace backend on the same static
    /// guest, that made `rbp` read as the stack pointer under KVM and 0 under
    /// ptrace at `_start`; every other general-purpose register already agreed.
    #[test]
    fn initial_registers_match_the_linux_process_entry_abi() {
        let entry_point = 0x40_1000;
        let stack_pointer = 0x3fff_c520;
        let regs = initial_guest_registers(entry_point, stack_pointer);

        assert_eq!(regs.rip, entry_point, "rip must be the ELF entry point");
        assert_eq!(regs.rsp, stack_pointer, "rsp must be the initial stack");
        assert_eq!(
            regs.rflags, 0x202,
            "rflags must have the reserved bit and interrupt-enable bit set",
        );

        // Name every remaining general-purpose register explicitly rather than
        // trusting `..Default::default()`. Deriving the expectation from the same
        // default that produces the value would make this assertion agree with
        // any future change instead of discriminating against one.
        let zeroed: [(&str, u64); 14] = [
            ("rax", regs.rax),
            ("rbx", regs.rbx),
            ("rcx", regs.rcx),
            ("rdx", regs.rdx),
            ("rsi", regs.rsi),
            ("rdi", regs.rdi),
            ("rbp", regs.rbp),
            ("r8", regs.r8),
            ("r9", regs.r9),
            ("r10", regs.r10),
            ("r11", regs.r11),
            ("r12", regs.r12),
            ("r13", regs.r13),
            ("r14", regs.r14),
        ];
        for (name, value) in zeroed {
            assert_eq!(
                value, 0,
                "{name} must start zeroed to match the Linux process entry ABI",
            );
        }
        assert_eq!(regs.r15, 0, "r15 must start zeroed");
    }
}
