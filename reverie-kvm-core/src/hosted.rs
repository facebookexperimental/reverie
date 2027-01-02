/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A processor without a virtual machine.
//!
//! The run loops know a guest's processor by its registers, by the frame that
//! the guest's ring 0 leaves at each system call, and by the halt that ends an
//! exception. [`crate::bootstrap`] writes that ring 0 into the guest's memory,
//! and under KVM the processor runs it. [`HostedVcpu`] keeps the registers in
//! plain memory and takes ring 0's few steps itself, in the same guest memory
//! and with the same results. Only the guest's user code really runs, behind
//! [`UserCpu`], which another crate provides.

use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;

use kvm_bindings::KVM_GUESTDBG_ENABLE;
use kvm_bindings::KVM_GUESTDBG_SINGLESTEP;
use kvm_bindings::KVM_GUESTDBG_USE_HW_BP;
use kvm_bindings::Msrs;
use kvm_bindings::kvm_debug_exit_arch;
use kvm_bindings::kvm_fpu;
use kvm_bindings::kvm_guest_debug;
use kvm_bindings::kvm_regs;
use kvm_bindings::kvm_sregs;
use kvm_bindings::kvm_xcrs;
use kvm_bindings::kvm_xsave;
use kvm_ioctls::HypercallExit;
use kvm_ioctls::VcpuExit;

use crate::Error;
use crate::GuestMemory;
use crate::Result;
use crate::bootstrap::CR4_TSD;
use crate::bootstrap::EXCEPTION_STUB_STRIDE;
use crate::bootstrap::FIXED_GUEST_XCR0;
use crate::bootstrap::KERNEL_CODE_SELECTOR;
use crate::bootstrap::KERNEL_DATA_SELECTOR;
use crate::bootstrap::MSR_CSTAR;
use crate::bootstrap::MSR_LSTAR;
use crate::bootstrap::MSR_STAR;
use crate::bootstrap::MSR_SYSCALL_MASK;
use crate::bootstrap::SYSCALL_MASK;
use crate::bootstrap::USER_CODE_SELECTOR;
use crate::bootstrap::USER_DATA_SELECTOR;
use crate::bootstrap::VMCALL_SYSCALL_TRANSPORT;
use crate::bootstrap::code_segment;
use crate::bootstrap::data_segment;
use crate::bootstrap::exception_pushes_error_code;
use crate::bootstrap::frame_word_address_u64;
use crate::bootstrap::syscall_hypercall_address;
use crate::layout::EXCEPTION_STUB_ADDRESS;
use crate::layout::PAGE_SIZE;
use crate::syscall::FRAME_SIZE;
use crate::syscall::FULL_RETURN_WORD;
use crate::syscall::IRET_FRAME_WORD;
use crate::syscall::RESULT_WORD;
use crate::syscall::RETURN_FLAGS_WORD;
use crate::syscall::RETURN_R11_WORD;
use crate::syscall::RETURN_RCX_WORD;
use crate::syscall::RETURN_RIP_WORD;
use crate::syscall::SAVED_RBX_WORD;
use crate::r#unsafe::read_boot_area;
use crate::r#unsafe::write_boot_area;

/// The hypercall instruction in a hosted processor's trampoline. Nothing runs
/// it. Its address says where ring 0 stands.
pub const HYPERCALL_INSTRUCTION: [u8; 3] = [0x0f, 0x01, 0xc1];

/// The MSR whose bit [`CPUID_FAULT_OFFERED`] says that CPUID can be made to
/// fault in user mode.
const MSR_PLATFORM_INFO: u32 = 0xce;
/// The MSR whose bit [`CPUID_FAULT_ENABLED`] makes it fault.
const MSR_MISC_FEATURES_ENABLES: u32 = 0x140;
const CPUID_FAULT_OFFERED: u64 = 1 << 31;
const CPUID_FAULT_ENABLED: u64 = 1 << 0;

/// What KVM_SET_GUEST_DEBUG asks for to run a single instruction.
const SINGLE_STEP: u32 = KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP;
/// The same to run up to an address.
const BREAKPOINT: u32 = KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_USE_HW_BP;
/// The debug register DR7 when the only breakpoint is for running the
/// instruction at DR0. Its bit 10 always reads as one.
const FIRST_BREAKPOINT: u64 = 1 << 10 | 1;
/// The vector of a debug exception.
const DEBUG_EXCEPTION: u32 = 1;

/// The `hlt` that a parked thread's system call returns into.
const HLT: u8 = 0xf4;
/// The flags SYSRET takes from R11. RF and VM are always clear after it.
const SYSRET_FLAGS: u64 = 0x3c_7fd7;
/// The flag bit that always reads as one.
const FIXED_FLAG: u64 = 1 << 1;
/// Carry, parity, adjust, zero, sign and overflow.
const ARITHMETIC_FLAGS: u64 = 0x8d5;
/// Parity and zero: what `xor` of a register with itself leaves.
const ZERO_RESULT_FLAGS: u64 = 0x44;
/// Trap, interrupt, nested task, resume and virtual-8086: an interrupt gate
/// clears them.
const GATE_CLEARS: u64 = 1 << 8 | 1 << 9 | 1 << 14 | 1 << 16 | 1 << 17;
const PAGE_FAULT: u8 = 14;
/// The bit of a page fault's error code that says that the page was there.
const PAGE_PRESENT: u64 = 1 << 0;
const WORD: usize = std::mem::size_of::<u64>();

/// What a guest thread's user code runs from, and stops with.
#[derive(Clone, Copy, Debug, Default)]
pub struct UserState {
    /// The general registers, the instruction pointer and the flags.
    pub registers: kvm_regs,
    /// The FS base.
    pub fs_base: u64,
    /// The GS base.
    pub gs_base: u64,
}

/// What stops a guest, beside system calls and faults.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Traps {
    /// CPUID.
    pub cpuid: bool,
    /// RDTSC and RDTSCP.
    pub timestamp: bool,
    /// How far it may run.
    pub reach: Reach,
}

/// How far a guest may run.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Reach {
    /// As far as it goes.
    #[default]
    Free,
    /// One instruction.
    Step,
    /// Up to the instruction at this address, which doesn't run.
    To(u64),
}

/// Why a guest's user code stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    /// It made a system call: RAX holds the number, and RIP is past the
    /// instruction.
    Syscall,
    /// It took an exception. RIP is where the processor's exception frame has
    /// it.
    Exception {
        /// The exception's vector.
        vector: u8,
        /// The error code, or zero for a vector without one.
        error_code: u64,
        /// The address that a page fault names, or zero.
        address: u64,
    },
    /// The guest touched a page it has mapped, with nothing behind it.
    NothingBehind {
        /// The page fault's error code, present bit clear.
        error_code: u64,
        /// The address it touched.
        address: u64,
    },
    /// The host wanted the thread back. The state is that of an instruction
    /// boundary, and the guest goes on from it.
    Interrupted,
    /// It has run as far as [`Traps::reach`] lets it. RIP is that of its next
    /// instruction.
    Reached,
}

/// Runs one guest thread's user code.
pub trait UserCpu: Send {
    /// Runs the guest from `state` until it stops, and leaves there what it
    /// stopped with.
    ///
    /// The guest must not run, or must be stopped, once the processor's
    /// interrupt ([`UserCpus::user_cpu`]) is nonzero. A signal handler on this
    /// thread sets it, at any time.
    fn run(&mut self, state: &mut UserState, traps: Traps) -> Result<Stop>;

    /// The guest's x87, SSE and YMM state, in the form of `KVM_GET_XSAVE`.
    fn extended_state(&self) -> Result<kvm_xsave>;

    /// Gives the guest the x87, SSE and YMM state of `state`, which has the
    /// form of `KVM_SET_XSAVE`, and every other component its initial state.
    fn set_extended_state(&mut self, state: &kvm_xsave) -> Result<()>;

    /// Gives the guest the state a program starts with.
    fn reset_extended_state(&mut self);

    /// Starts counting the guest's retired conditional branches, or says
    /// this processor can't. Nobody counts until this is called, so a run
    /// without slices pays nothing.
    fn track_branches(&mut self) -> Result<()> {
        Err(crate::Error::UnsupportedHost(
            "this processor doesn't count branches".into(),
        ))
    }

    /// Branches the guest has run since counting started.
    fn branches(&self) -> Option<u64> {
        None
    }
}

/// Makes the processors of a run's guests, for every process and thread.
pub trait UserCpus: Send + Sync {
    /// A processor for a guest thread that runs in `memory`. Its guest doesn't
    /// run while `interrupt` is nonzero.
    fn user_cpu(&self, memory: &GuestMemory, interrupt: Arc<AtomicU8>) -> Result<Box<dyn UserCpu>>;

    /// Whether [`Traps::cpuid`] can be asked for.
    fn traps_cpuid(&self) -> bool;
}

/// A guest thread's processor, whose user code a [`UserCpu`] runs.
pub struct HostedVcpu {
    memory: GuestMemory,
    /// Every call of KVM's interface reaches it through a shared reference.
    /// Only the thread that runs the guest makes them, so nobody waits here.
    processor: Mutex<Processor>,
    /// On the heap, so that its address stays while this moves.
    immediate_exit: Arc<AtomicU8>,
    /// Where KVM's hypercall exit has the place for the hypercall's result.
    hypercall_result: Box<u64>,
    branches: Arc<std::sync::atomic::AtomicU64>,
    counting: Arc<std::sync::atomic::AtomicBool>,
}

/// The registers a hosted processor has, and its user half.
struct Processor {
    registers: kvm_regs,
    special: kvm_sregs,
    xcr0: u64,
    /// `MSR_LSTAR`: where a system call enters ring 0.
    syscall_entry: u64,
    platform_info: u64,
    misc_features: u64,
    traps_cpuid: bool,
    /// How far the guest may run in an entry.
    reach: Reach,
    user: Box<dyn UserCpu>,
    nothing_behind: Option<u64>,
}

/// Where ring 0 left the processor.
enum Return {
    /// At the guest's next user instruction.
    User,
    /// At the halt a parked thread waits at.
    Halt,
}

impl HostedVcpu {
    /// A processor after a reset, for a guest thread that runs in `memory`.
    pub fn new(memory: &GuestMemory, cpus: &dyn UserCpus) -> Result<Self> {
        let immediate_exit = Arc::new(AtomicU8::new(0));
        Ok(Self {
            memory: memory.clone(),
            processor: Mutex::new(Processor {
                registers: kvm_regs::default(),
                special: kvm_sregs::default(),
                xcr0: FIXED_GUEST_XCR0,
                syscall_entry: 0,
                platform_info: 0,
                misc_features: 0,
                traps_cpuid: cpus.traps_cpuid(),
                reach: Reach::Free,
                user: cpus.user_cpu(memory, immediate_exit.clone())?,
                nothing_behind: None,
            }),
            immediate_exit,
            hypercall_result: Box::default(),
            branches: Arc::default(),
            counting: Arc::default(),
        })
    }

    pub fn track_branches(&self) -> Result<()> {
        let result = self
            .processor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .user
            .track_branches();
        if result.is_ok() {
            self.counting
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }
    pub fn branches_handle(
        &self,
    ) -> (
        Arc<std::sync::atomic::AtomicU64>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        (self.branches.clone(), self.counting.clone())
    }
    pub fn branches(&self) -> Option<u64> {
        self.counting
            .load(std::sync::atomic::Ordering::Relaxed)
            .then(|| self.branches.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Runs the guest until the loop has something to do, as `KVM_RUN` does:
    /// first the rest of ring 0's work, if it is at a system call, then the
    /// guest's user code, then ring 0's way to the exit.
    pub(crate) fn run(&mut self) -> Result<VcpuExit<'_>> {
        let processor = self
            .processor
            .get_mut()
            .expect("a hosted processor's state after a panic");
        processor.nothing_behind = None;
        // KVM_RUN begins with the result of the hypercall that ended the one
        // before. Then it returns if the guest is to exit at once. Not even
        // ring 0 goes on in that case.
        let in_ring_0 = processor.special.cs.dpl == 0;
        if in_ring_0 {
            processor.registers.rax = *self.hypercall_result;
        }
        if self.immediate_exit.load(Ordering::Relaxed) != 0 {
            return Err(Error::Kvm(kvm_ioctls::Error::new(libc::EINTR)));
        }
        if in_ring_0 {
            match processor.finish_syscall(&self.memory)? {
                Return::User => {}
                Return::Halt => return Ok(VcpuExit::Hlt),
            }
        }
        let stop = processor.run_user()?;
        if let Some(n) = processor.user.branches() {
            self.branches.store(n, std::sync::atomic::Ordering::Relaxed);
        }
        match stop {
            Stop::Syscall => {
                let frame = processor.begin_syscall(&self.memory)?;
                *self.hypercall_result = 0;
                Ok(VcpuExit::Hypercall(HypercallExit {
                    nr: VMCALL_SYSCALL_TRANSPORT,
                    args: [frame, 1, 0, 0, 0, 0],
                    longmode: 1,
                    ret: &mut self.hypercall_result,
                }))
            }
            Stop::Exception {
                vector,
                error_code,
                address,
            } => {
                processor.take_exception(&self.memory, vector, error_code, address)?;
                Ok(VcpuExit::Hlt)
            }
            Stop::NothingBehind {
                error_code,
                address,
            } => {
                processor.nothing_behind = Some(address);
                processor.take_exception(&self.memory, PAGE_FAULT, error_code, address)?;
                Ok(VcpuExit::Hlt)
            }
            Stop::Interrupted => Err(Error::Kvm(kvm_ioctls::Error::new(libc::EINTR))),
            Stop::Reached => Ok(VcpuExit::Debug(processor.debug_exit())),
        }
    }

    pub(crate) fn immediate_exit(&self) -> NonNull<u8> {
        NonNull::new(self.immediate_exit.as_ptr()).expect("the address of a live byte")
    }

    fn processor(&self) -> MutexGuard<'_, Processor> {
        self.processor
            .lock()
            .expect("a hosted processor's state after a panic")
    }

    pub(crate) fn nothing_behind(&self) -> Option<u64> {
        self.processor().nothing_behind
    }

    pub(crate) fn registers(&self) -> kvm_regs {
        self.processor().registers
    }

    pub(crate) fn set_registers(&self, registers: &kvm_regs) {
        self.processor().registers = *registers;
    }

    pub(crate) fn special_registers(&self) -> kvm_sregs {
        self.processor().special
    }

    pub(crate) fn set_special_registers(&self, special: &kvm_sregs) {
        self.processor().special = *special;
    }

    /// Takes the three things that a run loop asks for on its way to an exact
    /// point of the guest: a single step, one breakpoint, or neither.
    pub(crate) fn set_guest_debug(
        &self,
        debug: &kvm_guest_debug,
    ) -> std::result::Result<(), kvm_ioctls::Error> {
        let [address, .., enabled] = debug.arch.debugreg;
        self.processor().reach = match debug.control {
            0 => Reach::Free,
            SINGLE_STEP => Reach::Step,
            BREAKPOINT if enabled == FIRST_BREAKPOINT => Reach::To(address),
            _ => return Err(kvm_ioctls::Error::new(libc::EINVAL)),
        };
        Ok(())
    }

    pub(crate) fn extended_controls(&self) -> kvm_xcrs {
        let mut xcrs = kvm_xcrs {
            nr_xcrs: 1,
            ..Default::default()
        };
        xcrs.xcrs[0].value = self.processor().xcr0;
        xcrs
    }

    /// Takes exactly the components KVM's guests have. This doesn't limit what
    /// the guest can use: its code runs on the host's processor as that is. The
    /// user half fails where it finds a component in use that isn't among
    /// them.
    pub(crate) fn set_extended_controls(
        &self,
        xcrs: &kvm_xcrs,
    ) -> std::result::Result<(), kvm_ioctls::Error> {
        let only_xcr0 = xcrs.nr_xcrs == 1 && xcrs.xcrs[0].xcr == 0;
        if !only_xcr0 || xcrs.xcrs[0].value != FIXED_GUEST_XCR0 {
            return Err(kvm_ioctls::Error::new(libc::EINVAL));
        }
        self.processor().xcr0 = xcrs.xcrs[0].value;
        Ok(())
    }

    /// Takes the state a program starts with, which is all a loop ever sets
    /// this way. That resets all of it, as on Linux. KVM's call leaves MXCSR and
    /// the upper halves of the YMM registers as the program before had them.
    pub(crate) fn set_fpu(&self, fpu: &kvm_fpu) -> std::result::Result<(), kvm_ioctls::Error> {
        let initial = kvm_fpu {
            fcw: 0x37f,
            mxcsr: 0x1f80,
            ..Default::default()
        };
        if *fpu != initial {
            return Err(kvm_ioctls::Error::new(libc::EINVAL));
        }
        self.processor().user.reset_extended_state();
        Ok(())
    }

    pub(crate) fn extended_state(&self) -> Result<kvm_xsave> {
        self.processor().user.extended_state()
    }

    pub(crate) fn set_extended_state(&self, state: &kvm_xsave) -> Result<()> {
        self.processor().user.set_extended_state(state)
    }

    /// Reads each MSR this processor has, up to the first it lacks, and
    /// returns how many that were, as KVM does.
    pub(crate) fn read_msrs(&self, msrs: &mut Msrs) -> usize {
        let processor = self.processor();
        let entries = msrs.as_mut_slice();
        entries
            .iter_mut()
            .map_while(|entry| {
                entry.data = match entry.index {
                    MSR_LSTAR => processor.syscall_entry,
                    MSR_PLATFORM_INFO => processor.platform_info,
                    MSR_MISC_FEATURES_ENABLES => processor.misc_features,
                    _ => return None,
                };
                Some(())
            })
            .count()
    }

    /// Writes each MSR this processor has, up to the first it lacks, and
    /// returns how many that were, as KVM does.
    pub(crate) fn write_msrs(&self, msrs: &Msrs) -> usize {
        let mut processor = self.processor();
        let entries = msrs.as_slice();
        entries
            .iter()
            .map_while(|entry| {
                match entry.index {
                    MSR_LSTAR => processor.syscall_entry = entry.data,
                    MSR_PLATFORM_INFO => processor.platform_info = entry.data,
                    MSR_MISC_FEATURES_ENABLES => processor.misc_features = entry.data,
                    // The rest of a system call's way into ring 0, which
                    // `crate::bootstrap` makes the same for every guest.
                    MSR_STAR | MSR_CSTAR | MSR_SYSCALL_MASK => {}
                    _ => return None,
                }
                Some(())
            })
            .count()
    }

    pub(crate) fn feature_msr(&self, index: u32) -> Option<u64> {
        (index == MSR_PLATFORM_INFO).then(|| {
            if self.processor().traps_cpuid {
                CPUID_FAULT_OFFERED
            } else {
                0
            }
        })
    }
}

impl Processor {
    /// Runs the guest's user code until it stops.
    fn run_user(&mut self) -> Result<Stop> {
        let mut state = UserState {
            registers: self.registers,
            fs_base: self.special.fs.base,
            gs_base: self.special.gs.base,
        };
        let traps = Traps {
            cpuid: self.misc_features & CPUID_FAULT_ENABLED != 0,
            timestamp: self.special.cr4 & CR4_TSD != 0,
            reach: self.reach,
        };
        let stop = self.user.run(&mut state, traps)?;
        self.registers = state.registers;
        self.special.fs.base = state.fs_base;
        self.special.gs.base = state.gs_base;
        Ok(stop)
    }

    /// What KVM's exit says once the guest has run as far as it may. The debug
    /// status register DR6 names a single step or the first breakpoint.
    fn debug_exit(&self) -> kvm_debug_exit_arch {
        let (dr6, dr7) = match self.reach {
            Reach::To(_) => (1, FIRST_BREAKPOINT),
            Reach::Free | Reach::Step => (1 << 14, 1 << 10),
        };
        kvm_debug_exit_arch {
            exception: DEBUG_EXCEPTION,
            pad: 0,
            pc: self.registers.rip,
            dr6,
            dr7,
        }
    }

    /// The frame of this thread's system calls, which is on the page after
    /// its trampoline.
    fn frame(&self) -> u64 {
        self.syscall_entry + PAGE_SIZE
    }

    /// Where the trampoline goes on after its hypercall.
    fn hypercall_return(&self) -> u64 {
        syscall_hypercall_address(HYPERCALL_INSTRUCTION, self.syscall_entry, self.frame())
            + HYPERCALL_INSTRUCTION.len() as u64
    }

    /// A system call's way from the guest's `syscall` to the trampoline's
    /// hypercall. Returns the address of the frame it leaves.
    fn begin_syscall(&mut self, memory: &GuestMemory) -> Result<u64> {
        let (frame, hypercall_return) = (self.frame(), self.hypercall_return());
        let registers = &mut self.registers;
        let request = [
            registers.rax,
            registers.rdi,
            registers.rsi,
            registers.rdx,
            registers.r10,
            registers.r8,
            registers.r9,
        ];
        write_words(memory, frame, 0, &request)?;
        write_words(
            memory,
            frame,
            RETURN_RIP_WORD,
            &[registers.rip, registers.rflags, registers.rbx],
        )?;
        registers.r11 = registers.rflags;
        registers.rax = VMCALL_SYSCALL_TRANSPORT;
        registers.rbx = frame;
        registers.rcx = 1;
        registers.rdx = 0;
        registers.rsi = 0;
        registers.rip = hypercall_return;
        registers.rflags =
            registers.rflags & !(SYSCALL_MASK | ARITHMETIC_FLAGS) | ZERO_RESULT_FLAGS;
        self.special.cs = code_segment(KERNEL_CODE_SELECTOR, 0);
        self.special.ss = data_segment(KERNEL_DATA_SELECTOR, 0);
        Ok(frame)
    }

    /// The trampoline's way from its hypercall back to the guest.
    fn finish_syscall(&mut self, memory: &GuestMemory) -> Result<Return> {
        let (frame, hypercall_return) = (self.frame(), self.hypercall_return());
        if self.registers.rip != hypercall_return {
            return Err(Error::UnexpectedVcpuExit(format!(
                "a hosted processor in ring 0 at {:#x}, which isn't a system call's return",
                self.registers.rip
            )));
        }
        let mut next = [0];
        read_boot_area(memory, hypercall_return, &mut next)?;
        if next == [HLT] {
            self.registers.rip += next.len() as u64;
            return Ok(Return::Halt);
        }
        let mut bytes = [0; FRAME_SIZE];
        read_boot_area(memory, frame, &mut bytes)?;
        let word = |index: usize| {
            let start = index * WORD;
            u64::from_le_bytes(bytes[start..start + WORD].try_into().expect("eight bytes"))
        };
        let registers = &mut self.registers;
        registers.rax = word(RESULT_WORD);
        registers.rdi = word(1);
        registers.rsi = word(2);
        registers.rdx = word(3);
        registers.r10 = word(4);
        registers.r8 = word(5);
        registers.r9 = word(6);
        registers.rbx = word(SAVED_RBX_WORD);
        if word(FULL_RETURN_WORD) == 0 {
            registers.rcx = word(RETURN_RIP_WORD);
            registers.r11 = word(RETURN_FLAGS_WORD);
            registers.rip = registers.rcx;
            registers.rflags = registers.r11 & SYSRET_FLAGS | FIXED_FLAG;
        } else {
            write_words(memory, frame, FULL_RETURN_WORD, &[0])?;
            registers.rcx = word(RETURN_RCX_WORD);
            registers.r11 = word(RETURN_R11_WORD);
            registers.rip = word(IRET_FRAME_WORD);
            registers.rflags = word(IRET_FRAME_WORD + 2) | FIXED_FLAG;
            registers.rsp = word(IRET_FRAME_WORD + 3);
            let selectors = [word(IRET_FRAME_WORD + 1), word(IRET_FRAME_WORD + 4)];
            if selectors != [USER_CODE_SELECTOR.into(), USER_DATA_SELECTOR.into()] {
                return Err(Error::UnexpectedVcpuExit(format!(
                    "a full return to the segments {selectors:x?}"
                )));
            }
        }
        self.special.cs = code_segment(USER_CODE_SELECTOR, 3);
        self.special.ss = data_segment(USER_DATA_SELECTOR, 3);
        Ok(Return::User)
    }

    /// An exception's way from the guest to the halt of its handler: the
    /// processor pushes its frame on the stack that the task state names.
    fn take_exception(
        &mut self,
        memory: &GuestMemory,
        vector: u8,
        error_code: u64,
        address: u64,
    ) -> Result<()> {
        // The stack of ring 0 is four bytes into the task state.
        let mut top = [0; WORD];
        read_boot_area(memory, self.special.tr.base + 4, &mut top)?;
        let top = u64::from_le_bytes(top) & !0xf;
        // The host may not have the guest's page in its tables just then, for
        // example after another guest's turn. What the guest has mapped
        // doesn't depend on that.
        let has_access = |access| access != libc::PROT_NONE;
        let error_code = match vector {
            PAGE_FAULT if self.nothing_behind == Some(address) => error_code & !PAGE_PRESENT,
            PAGE_FAULT if memory.user_access_at(address).is_some_and(has_access) => {
                error_code | PAGE_PRESENT
            }
            PAGE_FAULT => error_code & !PAGE_PRESENT,
            _ => error_code,
        };
        let registers = &mut self.registers;
        let frame = [
            error_code,
            registers.rip,
            self.special.cs.selector.into(),
            registers.rflags,
            registers.rsp,
            self.special.ss.selector.into(),
        ];
        let frame = &frame[usize::from(!exception_pushes_error_code(vector))..];
        let start = top - (frame.len() * WORD) as u64;
        write_words(memory, start, 0, frame)?;
        if vector == PAGE_FAULT {
            self.special.cr2 = address;
        }
        registers.rsp = start;
        // The handler is one `hlt`, and the processor stops past it.
        registers.rip = EXCEPTION_STUB_ADDRESS + u64::from(vector) * EXCEPTION_STUB_STRIDE + 1;
        registers.rflags &= !GATE_CLEARS;
        self.special.cs = code_segment(KERNEL_CODE_SELECTOR, 0);
        // A change of ring leaves the null selector.
        self.special.ss = data_segment(0, 0);
        Ok(())
    }
}

/// Stores `words` in the boot area, from word `first` of `base` on.
fn write_words(memory: &GuestMemory, base: u64, first: usize, words: &[u64]) -> Result<()> {
    let mut bytes = [0; FRAME_SIZE];
    let bytes = &mut bytes[..words.len() * WORD];
    for (chunk, word) in bytes.as_chunks_mut::<WORD>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    write_boot_area(memory, frame_word_address_u64(base, first), bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::SYSCALL_TRAMPOLINE_ADDRESS;

    /// A guest whose user code is a function of this test.
    struct Code(fn(&mut UserState, Traps) -> Stop);

    impl UserCpu for Code {
        fn run(&mut self, state: &mut UserState, traps: Traps) -> Result<Stop> {
            Ok(self.0(state, traps))
        }

        fn extended_state(&self) -> Result<kvm_xsave> {
            Ok(kvm_xsave::default())
        }

        fn set_extended_state(&mut self, _: &kvm_xsave) -> Result<()> {
            Ok(())
        }

        fn reset_extended_state(&mut self) {}
    }

    impl UserCpus for Code {
        fn user_cpu(&self, _: &GuestMemory, _: Arc<AtomicU8>) -> Result<Box<dyn UserCpu>> {
            Ok(Box::new(Self(self.0)))
        }

        fn traps_cpuid(&self) -> bool {
            false
        }
    }

    /// It must not run.
    const FORBIDDEN: Code = Code(|_, _| panic!("the guest ran"));

    #[test]
    fn an_interrupt_set_before_an_entry_keeps_the_guest_from_running() {
        let memory = GuestMemory::new(0, 0x10000).unwrap();
        let mut vcpu = HostedVcpu::new(&memory, &FORBIDDEN).unwrap();
        vcpu.processor.get_mut().unwrap().special.cs = code_segment(USER_CODE_SELECTOR, 3);
        vcpu.immediate_exit.store(1, Ordering::Relaxed);
        assert!(matches!(
            vcpu.run(),
            Err(Error::Kvm(error)) if error.errno() == libc::EINTR
        ));
    }

    /// The host's page tables lose a guest's pages when another guest runs.
    #[test]
    fn a_page_fault_says_what_the_guest_has_mapped() {
        const TASK_STATE: u64 = 0x1000;
        const STACK_TOP: u64 = 0x3000;
        const WRITE_BY_A_PROGRAM: u64 = 0b110;
        let memory = GuestMemory::new(0, 1 << 24).unwrap();
        let [readable, closed, unmapped, guard] = [0x80_0000, 0x80_1000, 0x80_2000, 0x80_3000];
        for (page, access) in [
            (readable, libc::PROT_READ),
            (closed, libc::PROT_NONE),
            (guard, libc::PROT_READ),
        ] {
            memory
                .map_user_protection(page, PAGE_SIZE, access as u8)
                .unwrap();
        }
        memory.set_user_guards(guard, PAGE_SIZE, true);
        let mut vcpu = HostedVcpu::new(&memory, &FORBIDDEN).unwrap();
        let processor = vcpu.processor.get_mut().unwrap();
        processor.special.tr.base = TASK_STATE;
        write_boot_area(&memory, TASK_STATE + 4, &STACK_TOP.to_le_bytes()).unwrap();
        for (page, present) in [(readable, 1), (closed, 0), (unmapped, 0), (guard, 0)] {
            for host in [0, 1] {
                processor
                    .take_exception(&memory, PAGE_FAULT, WRITE_BY_A_PROGRAM | host, page)
                    .unwrap();
                let mut error_code = [0; WORD];
                read_boot_area(&memory, processor.registers.rsp, &mut error_code).unwrap();
                assert_eq!(
                    u64::from_le_bytes(error_code),
                    WRITE_BY_A_PROGRAM | present,
                    "{page:#x}, which the host says is {host}"
                );
            }
        }
    }

    /// An MSR that nothing stands in for isn't counted as written.
    #[test]
    fn a_write_of_an_unknown_msr_isnt_counted() {
        let memory = GuestMemory::new(0, 0x10000).unwrap();
        let vcpu = HostedVcpu::new(&memory, &FORBIDDEN).unwrap();
        let write = |indices: &[u32]| {
            let entries: Vec<_> = indices
                .iter()
                .map(|&index| kvm_bindings::kvm_msr_entry {
                    index,
                    ..Default::default()
                })
                .collect();
            vcpu.write_msrs(&Msrs::from_entries(&entries).unwrap())
        };
        const KERNEL_GS_BASE: u32 = 0xc000_0102;
        assert_eq!(
            write(&[MSR_STAR, MSR_LSTAR, MSR_CSTAR, MSR_SYSCALL_MASK]),
            4
        );
        assert_eq!(write(&[MSR_LSTAR, KERNEL_GS_BASE, MSR_STAR]), 1);
    }

    /// It makes one system call after another, each with the result of the one
    /// before as its first argument.
    const CALLS: Code = Code(|state, _| {
        state.registers.rdi = state.registers.rax;
        Stop::Syscall
    });

    /// A run loop can still change what the guest gets from its system call
    /// when an interrupt keeps the guest from going on.
    #[test]
    fn an_interrupt_leaves_a_system_call_unfinished() {
        let memory = GuestMemory::new(0, 0x10000).unwrap();
        let mut vcpu = HostedVcpu::new(&memory, &CALLS).unwrap();
        let processor = vcpu.processor.get_mut().unwrap();
        processor.special.cs = code_segment(USER_CODE_SELECTOR, 3);
        processor.syscall_entry = SYSCALL_TRAMPOLINE_ADDRESS;
        let frame = processor.frame();
        assert!(matches!(vcpu.run(), Ok(VcpuExit::Hypercall(_))));
        write_words(&memory, frame, RESULT_WORD, &[1]).unwrap();

        vcpu.immediate_exit.store(1, Ordering::Relaxed);
        assert!(matches!(
            vcpu.run(),
            Err(Error::Kvm(error)) if error.errno() == libc::EINTR
        ));
        assert_eq!(vcpu.special_registers().cs.dpl, 0);
        write_words(&memory, frame, RESULT_WORD, &[2]).unwrap();

        vcpu.immediate_exit.store(0, Ordering::Relaxed);
        assert!(matches!(vcpu.run(), Ok(VcpuExit::Hypercall(_))));
        let mut argument = [0; WORD];
        read_boot_area(&memory, frame_word_address_u64(frame, 1), &mut argument).unwrap();
        assert_eq!(u64::from_le_bytes(argument), 2);
    }

    /// A single step and a breakpoint end as they do on KVM. The rest of its
    /// guest debugging is refused, and changes nothing.
    #[test]
    fn a_guest_runs_as_far_as_kvms_guest_debugging_lets_it() {
        const ADDRESS: u64 = 0x1234;
        let memory = GuestMemory::new(0, 0x10000).unwrap();
        let code = Code(|state, traps| {
            state.registers.rip = match traps.reach {
                Reach::Free => 0,
                Reach::Step => 1,
                Reach::To(address) => address,
            };
            Stop::Reached
        });
        let mut vcpu = HostedVcpu::new(&memory, &code).unwrap();
        vcpu.processor.get_mut().unwrap().special.cs = code_segment(USER_CODE_SELECTOR, 3);
        let debug = |control, enabled| {
            let mut debug = kvm_guest_debug {
                control,
                ..Default::default()
            };
            debug.arch.debugreg[0] = ADDRESS;
            debug.arch.debugreg[7] = enabled;
            debug
        };
        let writes = FIRST_BREAKPOINT | 1 << 16;
        for (control, enabled, stopped) in [
            (SINGLE_STEP, 0, Some((1, 1 << 14))),
            (BREAKPOINT, FIRST_BREAKPOINT, Some((ADDRESS, 1))),
            (BREAKPOINT, writes, None),
            (SINGLE_STEP | BREAKPOINT, FIRST_BREAKPOINT, None),
            (KVM_GUESTDBG_ENABLE, 0, None),
        ] {
            let before = vcpu.processor().reach;
            let asked = vcpu.set_guest_debug(&debug(control, enabled));
            let Some(stopped) = stopped else {
                assert_eq!(asked.unwrap_err().errno(), libc::EINVAL);
                assert_eq!(vcpu.processor().reach, before);
                continue;
            };
            asked.unwrap();
            let exit = vcpu.run();
            assert!(
                matches!(exit, Ok(VcpuExit::Debug(exit)) if (exit.pc, exit.dr6) == stopped),
                "{control:#x}: {exit:?}"
            );
        }
        vcpu.set_guest_debug(&kvm_guest_debug::default()).unwrap();
        assert_eq!(vcpu.processor().reach, Reach::Free);
    }
}
