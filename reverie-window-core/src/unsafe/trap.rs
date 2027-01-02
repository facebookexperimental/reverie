/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Entering a guest on this thread, and getting back out of it.
//!
//! The way in is the kernel's `rt_sigreturn`, given a frame that describes
//! the guest. It loads the whole state at once, so the guest starts with
//! every register its own.
//!
//! The way out is a signal. A seccomp filter looks at the address each system
//! call comes from, and turns a call from the guest's addresses, or from the
//! kernel's fixed `vsyscall` page, which only a guest would call, into
//! `SIGSYS`. The call itself never starts. A fault arrives as its own signal.
//! Either way the kernel saves the guest's state in a frame on this thread's
//! alternate stack and starts `signal_entry` there, which puts the host's
//! thread pointer back before any Rust code or C library code can run, and
//! then returns to the code that entered the guest. That leaves the signal
//! handler without `rt_sigreturn`, which is sound because whoever entered the
//! guest had blocked the signals that stay blocked now, and nothing on the
//! alternate stack is needed once the frame has been copied.
//!
//! Every other signal is blocked while a guest runs, since the host's handler
//! for it would start with a guest's thread pointer. A [`Thread`] keeps them
//! blocked for as long as it is one, and the kernel gives a signal for the
//! whole process to one of its other threads. An [`InterruptibleThread`] does
//! other work between its guests with a signal mask of its own. There, signals
//! that take the thread back from its guest stay open while the guest runs, and
//! come in through [`signal_entry`] too ([`install_interrupt`]).

use std::arch::naked_asm;
use std::cell::Cell;
use std::ffi::c_int;
use std::ffi::c_void;
use std::io;
use std::marker::PhantomData;
use std::mem::offset_of;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::OnceLock;
use std::sync::PoisonError;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use reverie_kvm_core::host_signal::Handler;
use reverie_kvm_core::hosted::Reach;
use reverie_kvm_core::hosted::Traps;
use reverie_signal::altstack::GuestStack;
use reverie_signal::frame::KernelSigset;
use reverie_signal::frame::UCONTEXT_SIZE;
use reverie_signal::frame::Ucontext;

use super::addresses::Addresses;
use super::breakpoint::Breakpoint;
use super::breakpoint::TRAP_PERF;
use crate::Error;
use crate::Result;
use crate::cpu::CODE_SELECTOR;
use crate::cpu::Cpu;
use crate::cpu::ExtendedState;
use crate::window::WINDOW_END;

/// The signals a guest causes itself: a refused system call, and the faults an
/// instruction can raise.
const FAULTS: [c_int; 6] = [
    libc::SIGSYS,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGTRAP,
];
/// The push that another guest's exit or a signal for this task sends
/// ([`super::push`]).
const PUSH: c_int = libc::SIGURG;
/// The signals that stop every guest.
const SIGNALS: [c_int; 7] = {
    let mut signals = [PUSH; 7];
    let mut index = 0;
    while index < FAULTS.len() {
        signals[index] = FAULTS[index];
        index += 1;
    }
    signals
};

/// `si_code` of the `SIGSYS` a seccomp filter raises.
const SYS_SECCOMP: i32 = 1;
/// The audit name of the x86-64 system call table.
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
/// The page where old programs call the kernel for the time.
const VSYSCALL_PAGE: u64 = 0xffff_ffff_ff60_0000;
/// `AT_HWCAP2`: programs may read and write the FS and GS bases.
const HWCAP2_FSGSBASE: libc::c_ulong = 1 << 1;
/// `arch_prctl`: whether the calling thread may run CPUID, which faults
/// otherwise.
const ARCH_SET_CPUID: c_int = 0x1012;
/// The flags a program can change that `rt_sigreturn` doesn't take from its
/// frame, but leaves as its caller has them: nested task and identification.
const CALLER_FLAGS: u64 = 1 << 14 | 1 << 21;
/// The flags of host code: interrupts on, and the bit that always reads as
/// one.
const HOST_FLAGS: u64 = 0x202;
/// The trap flag. With it a program runs one instruction.
const TRAP_FLAG: u64 = 1 << 8;
/// The resume flag. With it a program passes the breakpoint it stands at. The
/// kernel sets it when that breakpoint has stopped it.
const RESUME_FLAG: u64 = 1 << 16;

const PAGE_SIZE: usize = 4096;

/// The size and alignment of a [`Block`].
const BLOCK_SIZE: usize = 64 * 1024;
/// Where in its block a thread's [`Lane`] is: at the end, above the stack.
const LANE: usize = BLOCK_SIZE - size_of::<Lane>().next_multiple_of(64);
/// All blocks lie in the 2^31 bytes from here on, so the upper bits of a stack
/// pointer say whether it is in one. A guest's stack ends where its addresses
/// do, and a guest that goes on writing past that end must find nothing there,
/// as on Linux. So the blocks are far away.
const BLOCKS_START: u64 = 0x7d80_0000_0000;
const BLOCKS_SHIFT: u32 = 31;
/// How many blocks there is room for, and so how many threads can run guests
/// at a time.
const BLOCK_COUNT: u32 = ((1 << BLOCKS_SHIFT) / BLOCK_SIZE) as u32;
const _: () = assert!(BLOCKS_START.trailing_zeros() >= BLOCKS_SHIFT);
const _: () = assert!(BLOCKS_START - WINDOW_END > u32::MAX as u64 * 8);
/// How far above the guests' addresses [`filter_system_calls`] still traps.
/// It looks at the upper half of an address only.
const TRAPPED_ABOVE: usize = 1 << 32;

/// What [`enter_guest`] and [`signal_entry`] tell each other.
#[repr(C)]
struct Lane {
    /// One from the entry into the guest until the signal that ends it.
    in_guest: u64,
    host_stack: u64,
    host_fs: u64,
    host_gs: u64,
    guest_fs: u64,
    guest_gs: u64,
    /// [`HOST_FLAGS`] with the guest's [`CALLER_FLAGS`].
    entry_flags: u64,
    /// The branch counter's descriptor, or -1 when nobody counts.
    perf_fd: i64,
    signal: u64,
    info: *const [u8; 128],
    context: *const [u8; UCONTEXT_SIZE],
}

/// Enters the guest that the kernel-layout `ucontext` at `context` describes
/// and returns when a signal stops it, with the signal noted in `lane`.
///
/// # Safety
///
/// `lane` is this thread's own, [`install`] has run, and the frame's addresses
/// are the guest's, mapped as the guest expects them.
#[unsafe(naked)]
unsafe extern "C" fn enter_guest(lane: *mut Lane, context: *const [u8; UCONTEXT_SIZE]) {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "sub rsp, 8",
        "stmxcsr [rsp]",
        "fnstcw [rsp + 4]",
        "mov [rdi + {host_stack}], rsp",
        "rdfsbase rax",
        "mov [rdi + {host_fs}], rax",
        "rdgsbase rax",
        "mov [rdi + {host_gs}], rax",
        "mov rax, [rdi + {guest_fs}]",
        "mov rcx, [rdi + {guest_gs}]",
        "push qword ptr [rdi + {entry_flags}]",
        "popfq",
        "mov qword ptr [rdi + {in_guest}], 1",
        // The counter starts here, after the one branch that asks whether
        // there is one, so nothing of ours counts on the way in.
        "cmp qword ptr [rdi + {perf_fd}], 0",
        "jl 3f",
        "push rdi",
        "push rsi",
        "push rax",
        "push rcx",
        "mov rdi, [rdi + {perf_fd}]",
        "mov esi, {enable}",
        "xor edx, edx",
        "mov eax, {ioctl}",
        "syscall",
        "pop rcx",
        "pop rax",
        "pop rsi",
        "pop rdi",
        "3:",
        "wrfsbase rax",
        "wrgsbase rcx",
        // The kernel finds the frame from the stack pointer.
        "mov rsp, rsi",
        "mov eax, {sigreturn}",
        "syscall",
        "ud2",
        host_stack = const offset_of!(Lane, host_stack),
        host_fs = const offset_of!(Lane, host_fs),
        host_gs = const offset_of!(Lane, host_gs),
        guest_fs = const offset_of!(Lane, guest_fs),
        guest_gs = const offset_of!(Lane, guest_gs),
        entry_flags = const offset_of!(Lane, entry_flags),
        in_guest = const offset_of!(Lane, in_guest),
        perf_fd = const offset_of!(Lane, perf_fd),
        enable = const 9216,
        ioctl = const libc::SYS_ioctl,
        sigreturn = const libc::SYS_rt_sigreturn,
    )
}

/// The handler of every signal in [`SIGNALS`]. On a guest's signal it goes
/// back to the caller of [`enter_guest`] on the host's stack. Any other is the
/// host's own, and goes to [`host_signal`].
///
/// The kernel starts it with the guest's thread pointer still in place, so
/// until that is gone this can't be Rust. On a thread that runs guests it
/// starts in the thread's [`Block`], and the stack pointer leads to the
/// [`Lane`] there. On any other thread the stack pointer is outside the
/// blocks, and nothing is read through it.
///
/// # Safety
///
/// Only the kernel calls this, as a signal handler.
#[unsafe(naked)]
unsafe extern "C" fn signal_entry() {
    naked_asm!(
        "mov rax, rsp",
        "shr rax, {shift}",
        "cmp rax, {blocks}",
        "jne 2f",
        "mov rax, rsp",
        "and rax, {block}",
        "add rax, {lane}",
        "cmp qword ptr [rax + {in_guest}], 1",
        "jne 2f",
        "mov qword ptr [rax + {in_guest}], 0",
        // The counter stops before anything else here can branch. The two
        // branches that found this lane and this one are the border's own,
        // and the clock takes them back off.
        "cmp qword ptr [rax + {perf_fd}], 0",
        "jl 3f",
        "push rax",
        "push rdi",
        "push rsi",
        "push rdx",
        "mov rdi, [rax + {perf_fd}]",
        "mov esi, {disable}",
        "xor edx, edx",
        "mov eax, {ioctl}",
        "syscall",
        "pop rdx",
        "pop rsi",
        "pop rdi",
        "pop rax",
        "3:",
        // The guest's flags stay with it, alignment check and identification
        // among them.
        "push {flags}",
        "popfq",
        "rdfsbase rcx",
        "mov [rax + {guest_fs}], rcx",
        "rdgsbase rcx",
        "mov [rax + {guest_gs}], rcx",
        "mov rcx, [rax + {host_fs}]",
        "wrfsbase rcx",
        "mov rcx, [rax + {host_gs}]",
        "wrgsbase rcx",
        "mov [rax + {signal}], rdi",
        "mov [rax + {info}], rsi",
        "mov [rax + {context}], rdx",
        "mov rsp, [rax + {host_stack}]",
        "ldmxcsr [rsp]",
        "fldcw [rsp + 4]",
        "add rsp, 8",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        "2:",
        "jmp {host_signal}",
        shift = const BLOCKS_SHIFT,
        blocks = const BLOCKS_START >> BLOCKS_SHIFT,
        block = const -(BLOCK_SIZE as i64),
        lane = const LANE,
        flags = const HOST_FLAGS,
        in_guest = const offset_of!(Lane, in_guest),
        host_stack = const offset_of!(Lane, host_stack),
        host_fs = const offset_of!(Lane, host_fs),
        host_gs = const offset_of!(Lane, host_gs),
        guest_fs = const offset_of!(Lane, guest_fs),
        guest_gs = const offset_of!(Lane, guest_gs),
        signal = const offset_of!(Lane, signal),
        info = const offset_of!(Lane, info),
        context = const offset_of!(Lane, context),
        perf_fd = const offset_of!(Lane, perf_fd),
        disable = const 9217,
        ioctl = const libc::SYS_ioctl,
        host_signal = sym host_signal,
    )
}

/// What this process does with each of [`SIGNALS`] while it runs guests.
fn action() -> libc::sigaction {
    // SAFETY: a zeroed sigaction is a valid value of it.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = signal_entry as *const () as usize;
    // With SA_NODEFER the handler runs with the interrupted mask and
    // every other signal but the faults in it. So nothing that can arrive
    // on its own lands inside the entry, or on this alternate stack while
    // the frame that stopped the guest is still being read from it.
    action.sa_mask = all_but(&FAULTS);
    action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_NODEFER;
    action
}

/// The actions this process had for [`SIGNALS`] before [`install`].
static PREVIOUS: OnceLock<[libc::sigaction; SIGNALS.len()]> = OnceLock::new();

/// The handlers of the signals that take a thread back from its guest, each at
/// its signal's number. The push works without one.
static INTERRUPTS: [OnceLock<Handler>; 65] = [const { OnceLock::new() }; 65];
/// The same signals as the kernel's set of them.
static INTERRUPT_SET: AtomicU64 = AtomicU64::new(1 << (PUSH - 1));

fn interrupt_handler(signal: c_int) -> Option<Handler> {
    INTERRUPTS.get(signal as usize)?.get().copied()
}

/// Makes `signal` take a thread back from the guest it runs, and calls
/// `handler` then. A signal that arrives while the thread runs host code only
/// calls it. This installs `handler` the way reverie-kvm asks for
/// ([`reverie_kvm_core::host_signal::Front`]), once for each signal.
pub(crate) fn install_interrupt(
    signal: c_int,
    handler: Handler,
    flags: c_int,
) -> io::Result<usize> {
    if INTERRUPTS[signal as usize].set(handler).is_err() {
        return Err(io::Error::from_raw_os_error(libc::EBUSY));
    }
    let address = signal_entry as *const () as usize;
    // SAFETY: the action is initialized before the call reads it, and
    // signal_entry follows the signal handler convention.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = address;
        action.sa_flags = flags | libc::SA_SIGINFO | libc::SA_ONSTACK;
        action.sa_mask = all_but(&FAULTS);
        if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    INTERRUPT_SET.fetch_or(1 << (signal - 1), Ordering::Release);
    Ok(address)
}

/// Every signal but those in `open`. The C library leaves out the two that it
/// needs itself.
fn all_but(open: &[c_int]) -> libc::sigset_t {
    // SAFETY: zeros are a valid set, and both calls only write this one.
    unsafe {
        let mut others: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut others);
        for &signal in open {
            libc::sigdelset(&mut others, signal);
        }
        others
    }
}

/// A signal that isn't a guest's has the effect it had before [`install`]: a
/// fault in host code, or what somebody sent to this process. What somebody
/// sent either ends the process, or leaves [`action`] installed, which guests
/// need to come back.
unsafe extern "C" fn host_signal(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    if let Some(handler) = interrupt_handler(signal) {
        handler.function()(signal);
        return;
    }
    if signal == PUSH {
        // A push found this thread in host code. Returning is the whole
        // point: a blocked host call ends with EINTR, and the code around it
        // reads why it was pushed.
        return;
    }
    // SAFETY: the caller gives the signal's own siginfo.
    let fault = unsafe { (*info).si_code } > 0;
    if fault && signal == libc::SIGSYS {
        let message = b"host code made a system call only a guest may make\n";
        // SAFETY: write and abort are async-signal-safe.
        unsafe {
            libc::write(libc::STDERR_FILENO, message.as_ptr().cast(), message.len());
            libc::abort();
        }
    }
    let previous = PREVIOUS
        .get()
        .and_then(|actions| {
            SIGNALS
                .iter()
                .position(|&known| known == signal)
                .map(|index| actions[index].sa_sigaction)
        })
        .unwrap_or(libc::SIG_DFL);
    match previous {
        libc::SIG_DFL => {}
        // Nobody can ignore a fault.
        libc::SIG_IGN if fault => {}
        libc::SIG_IGN => return,
        handler => {
            // SAFETY: this is the handler another part of this process
            // installed for the same signal, called with the kernel's own
            // arguments. A zeroed action is a valid one.
            let now = unsafe {
                let handler: unsafe extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void) =
                    std::mem::transmute(handler);
                handler(signal, info, context);
                let mut now: libc::sigaction = std::mem::zeroed();
                libc::sigaction(signal, std::ptr::null(), &mut now);
                now.sa_sigaction
            };
            // The instruction runs again, with what that handler did about it.
            if fault {
                return;
            }
            // That handler may have put another in the guests' place.
            if now != libc::SIG_DFL {
                // SAFETY: as in `install`.
                unsafe { libc::sigaction(signal, &action(), std::ptr::null_mut()) };
                return;
            }
            // Rust's own handler asks for the default action and returns, so
            // that a fault happens again and ends the process. What somebody
            // sent doesn't come again by itself.
        }
    }
    // The process gets the signal once more, just as it came, with the default
    // action.
    // SAFETY: these are async-signal-safe. The zeroed action is the default
    // one, and the kernel lets a process send itself any siginfo.
    unsafe {
        let default: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, &default, std::ptr::null_mut());
        let (process, thread) = (libc::getpid(), libc::gettid());
        libc::syscall(libc::SYS_rt_tgsigqueueinfo, process, thread, signal, info);
        libc::abort();
    }
}

/// Makes system calls from the guest's addresses, and its faults, come back
/// to this process. Call it once, before this process starts a thread that
/// runs guests: a new thread has its creator's filter.
pub(super) fn install() -> Result<()> {
    // SAFETY: getauxval only reads this process's auxiliary vector.
    if unsafe { libc::getauxval(libc::AT_HWCAP2) } & HWCAP2_FSGSBASE == 0 {
        return Err(Error::Unsupported(
            "a host that keeps programs from setting their thread pointer directly".to_owned(),
        ));
    }
    reserve_blocks()?;
    // SAFETY: a zeroed sigaction is a valid value of it.
    let mut previous: [libc::sigaction; SIGNALS.len()] = unsafe { std::mem::zeroed() };
    let action = action();
    for (signal, previous) in SIGNALS.into_iter().zip(&mut previous) {
        // SAFETY: both pointers name live actions. signal_entry follows the
        // signal handler convention.
        if unsafe { libc::sigaction(signal, &action, previous) } != 0 {
            return Err(Error::last("installing the handler of a guest's signals"));
        }
    }
    if PREVIOUS.set(previous).is_err() {
        return Err(Error::Unsupported(
            "a second installation of the guest's signal handlers".to_owned(),
        ));
    }
    filter_system_calls()
}

/// Installs the seccomp filter, for every thread of this process.
fn filter_system_calls() -> Result<()> {
    // The offsets of the filter's input (`struct seccomp_data`).
    const ARCHITECTURE: u32 = 4;
    const ADDRESS_LOW: u32 = 8;
    const ADDRESS_HIGH: u32 = 12;
    const {
        assert!(
            WINDOW_END.trailing_zeros() >= 32,
            "the filter compares the high half only"
        );
    }
    let statement = |code: u32, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_K | code) as u16,
        jt,
        jf,
        k,
    };
    let load = |offset: u32| statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset);
    let mut program = [
        // No host code makes a 32-bit call, wherever the kernel says it is.
        load(ARCHITECTURE),
        jump(libc::BPF_JEQ, AUDIT_ARCH_X86_64, 0, 6),
        // Everything below the window's end is the guest's. The kernel gives
        // the address after the call, which can be the end itself. This also
        // traps calls from the 4 GiB behind it, where `reserve_blocks` keeps
        // all code out.
        load(ADDRESS_HIGH),
        jump(libc::BPF_JGT, (WINDOW_END >> 32) as u32, 0, 4),
        jump(libc::BPF_JEQ, (VSYSCALL_PAGE >> 32) as u32, 0, 4),
        load(ADDRESS_LOW),
        statement(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, !0xfff),
        jump(libc::BPF_JEQ, VSYSCALL_PAGE as u32, 0, 1),
        statement(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_TRAP),
        statement(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: the program outlives the call, which copies it. Without new
    // privileges the filter can't outlive this process in a more privileged
    // one.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(Error::last("giving up new privileges"));
        }
        if libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC | libc::SECCOMP_FILTER_FLAG_SPEC_ALLOW,
            &program,
        ) != 0
        {
            return Err(Error::last("filtering the guest's system calls"));
        }
    }
    Ok(())
}

/// Why a guest stopped.
#[derive(Clone, Copy, Debug)]
pub enum Trap {
    /// It made the system call with this number.
    Call(u64),
    /// An instruction of its faulted.
    Fault(Fault),
    /// Another task pushed it out of guest code, or out of the queue for the
    /// window. Its processor state is wherever the push found it, and the
    /// caller decides whether that task still exists.
    Pushed,
}

/// A fault as the kernel reported it.
#[derive(Clone, Copy, Debug)]
pub struct Fault {
    /// The signal.
    pub signal: c_int,
    /// Its `si_code`.
    pub code: i32,
    /// Its `si_addr`.
    pub address: u64,
}

impl Fault {
    /// Whether the guest has done nothing wrong, and only ran as far as `reach`
    /// let it.
    pub(crate) fn ends(&self, reach: Reach) -> bool {
        let code = match reach {
            Reach::Free => return false,
            Reach::Step => libc::TRAP_TRACE,
            Reach::To(_) => TRAP_PERF,
        };
        self.signal == libc::SIGTRAP && self.code == code
    }
}

/// The blocks no thread has. There are none before [`reserve_blocks`].
static UNUSED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn unused() -> MutexGuard<'static, Vec<u32>> {
    // Each change is a single push or pop, which a panic can't leave half done.
    UNUSED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps the addresses of all blocks free for them, and the ones right above
/// the guests' free of anything: code there would have its own system calls
/// trapped.
fn reserve_blocks() -> Result<()> {
    for (start, length) in [
        (WINDOW_END, TRAPPED_ABOVE),
        (BLOCKS_START, 1 << BLOCKS_SHIFT),
    ] {
        // SAFETY: MAP_FIXED_NOREPLACE maps nothing where something already is.
        let kept = unsafe {
            libc::mmap(
                std::ptr::with_exposed_provenance_mut(start as usize),
                length,
                libc::PROT_NONE,
                libc::MAP_PRIVATE
                    | libc::MAP_ANONYMOUS
                    | libc::MAP_NORESERVE
                    | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if kept == libc::MAP_FAILED {
            return Err(Error::last("keeping addresses free for signal stacks"));
        }
        kept.expose_provenance();
    }
    *unused() = (0..BLOCK_COUNT).rev().collect();
    Ok(())
}

/// A thread's alternate stack with its [`Lane`] above it, for as long as the
/// thread has this. Its first page stays closed, so a handler that needs more
/// stack than there is faults instead of writing into the block below.
struct Block(u32);

impl Block {
    fn take() -> Result<Self> {
        let block = Self(unused().pop().ok_or_else(|| {
            Error::Unsupported(
                "another thread that runs guests: no signal stack is left".to_owned(),
            )
        })?);
        // SAFETY: the pages are in the addresses `reserve_blocks` keeps, and
        // in a block that no other thread has.
        let opened = unsafe {
            libc::mprotect(
                block.at(PAGE_SIZE),
                BLOCK_SIZE - PAGE_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if opened != 0 {
            return Err(Error::last("opening a signal stack"));
        }
        Ok(block)
    }

    /// The address `offset` bytes into the block.
    fn at(&self, offset: usize) -> *mut c_void {
        let start = BLOCKS_START as usize + self.0 as usize * BLOCK_SIZE;
        std::ptr::with_exposed_provenance_mut(start + offset)
    }

    fn lane(&self) -> *mut Lane {
        self.at(LANE).cast()
    }

    fn stack(&self) -> GuestStack {
        GuestStack {
            sp: self.at(PAGE_SIZE).addr() as u64,
            flags: 0,
            size: (LANE - PAGE_SIZE) as u64,
        }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        unused().push(self.0);
    }
}

/// What a host thread has while it has a [`SignalStack`], which is one at a
/// time. Two of them would end in any order, and the later one would put back
/// the stack of one that is gone. It stays on the thread: signals of another
/// thread don't arrive on this one's stack.
struct Only(PhantomData<*mut ()>);

thread_local! {
    /// Whether this host thread has an [`Only`].
    static TAKEN: Cell<bool> = const { Cell::new(false) };
}

impl Only {
    fn take() -> Result<Self> {
        if TAKEN.replace(true) {
            return Err(Error::Unsupported(
                "making a host thread ready for guests twice".to_owned(),
            ));
        }
        Ok(Self(PhantomData))
    }
}

impl Drop for Only {
    fn drop(&mut self) {
        TAKEN.set(false);
    }
}

/// The alternate stack that the signals of a thread's guests arrive on. It
/// belongs to the thread that made it, which has one at a time.
struct SignalStack {
    block: Block,
    /// The alternate stack this thread had before.
    before: libc::stack_t,
    _only: Only,
}

/// What the signal that stopped a guest said.
struct Stopped {
    signal: c_int,
    info: [u8; 128],
}

impl Stopped {
    /// The four bytes of the kernel's `siginfo_t` at `offset`.
    fn word(&self, offset: usize) -> i32 {
        i32::from_ne_bytes(
            self.info[offset..offset + 4]
                .try_into()
                .expect("four bytes"),
        )
    }

    /// What the guest did.
    fn trap(&self) -> Result<Trap> {
        let signal = self.signal;
        let code = self.word(8);
        let address = u64::from_ne_bytes(self.info[16..24].try_into().expect("eight bytes"));
        if signal == PUSH {
            return Ok(Trap::Pushed);
        }
        if signal != libc::SIGSYS {
            return Ok(Trap::Fault(Fault {
                signal,
                code,
                address,
            }));
        }
        let number = self.word(24) as u32;
        let architecture = self.word(28) as u32;
        if code != SYS_SECCOMP || architecture != AUDIT_ARCH_X86_64 {
            return Err(Error::Unsupported(format!(
                "system call {number} of architecture {architecture:#x} at {address:#x}"
            )));
        }
        Ok(Trap::Call(number.into()))
    }
}

impl SignalStack {
    /// Gives the calling thread one.
    fn new() -> Result<Self> {
        let only = Only::take()?;
        let block = Block::take()?;
        let GuestStack { sp, flags, size } = block.stack();
        let stack = libc::stack_t {
            ss_sp: std::ptr::with_exposed_provenance_mut(sp as usize),
            ss_flags: flags as c_int,
            ss_size: size as usize,
        };
        // SAFETY: zeros are a valid stack_t.
        let mut before: libc::stack_t = unsafe { std::mem::zeroed() };
        // SAFETY: the stack stays this thread's until Drop takes it away.
        if unsafe { libc::sigaltstack(&stack, &mut before) } != 0 {
            return Err(Error::last("setting a signal stack"));
        }
        Ok(Self {
            block,
            before,
            _only: only,
        })
    }

    /// Runs the guest `cpu` in what the guests' addresses show, with the
    /// signal mask `mask`, until a signal stops it. `traps` are on this
    /// thread only while the guest runs: nothing of the host's comes between
    /// them and the guest, not even a look at the clock, which reads the
    /// timestamp counter. The flags that take the guest to the end of its
    /// reach are never in `cpu`. So a guest with a trap flag of its own can't
    /// be stepped.
    fn run(
        &self,
        cpu: &mut Cpu,
        _: &Addresses,
        mask: KernelSigset,
        traps: Traps,
        perf_fd: i64,
    ) -> Result<Stopped> {
        let step = match traps.reach {
            Reach::Step => TRAP_FLAG,
            Reach::Free | Reach::To(_) => 0,
        };
        let breakpoint = match traps.reach {
            Reach::To(address) => Some(Breakpoint::at(address)?),
            Reach::Free | Reach::Step => None,
        };
        cpu.registers.rflags |= step;
        let frame = Aligned(cpu.frame(self.block.stack(), mask));
        cpu.registers.rflags &= !step;
        let lane = self.block.lane();
        // SAFETY: whoever has the guests' addresses has installed the way
        // back. The lane is this thread's, and the frame and the extended
        // state it names live through the call. After it, the kernel's frame
        // is on this thread's alternate stack until the next signal: the
        // ucontext, the siginfo, and the extended state the ucontext names,
        // which is as long as it says.
        let (signal, info) = unsafe {
            (*lane).perf_fd = perf_fd;
            (*lane).guest_fs = cpu.fs_base;
            (*lane).guest_gs = cpu.gs_base;
            (*lane).entry_flags = HOST_FLAGS | cpu.registers.rflags & CALLER_FLAGS;
            let armed = Armed::new(traps)?;
            enter_guest(lane, &frame.0);
            drop(armed);
            drop(breakpoint);
            let registers = Ucontext::decode(*(*lane).context).mcontext;
            let image: *const u8 = std::ptr::with_exposed_provenance(registers.fpstate as usize);
            let length = ExtendedState::image_size(&*image.cast());
            cpu.registers = registers;
            cpu.registers.rflags &= !step;
            cpu.fs_base = (*lane).guest_fs;
            cpu.gs_base = (*lane).guest_gs;
            cpu.extended
                .save(std::slice::from_raw_parts(image, length))?;
            ((*lane).signal as c_int, *(*lane).info)
        };
        let stopped = Stopped { signal, info };
        if signal == libc::SIGTRAP && stopped.word(8) == TRAP_PERF {
            cpu.registers.rflags &= !RESUME_FLAG;
        }
        let takes_back = signal == PUSH || interrupt_handler(signal).is_some();
        if stopped.word(8) <= 0 && !takes_back {
            // SAFETY: both still lie on this thread's alternate stack.
            unsafe {
                let (info, context) = ((*lane).info, (*lane).context);
                host_signal(signal, info.cast_mut().cast(), context.cast_mut().cast());
            }
            return Err(Error::Unsupported(format!(
                "signal {signal}, which somebody sent to a guest's thread"
            )));
        }
        let rip = cpu.registers.rip;
        let entry = enter_guest as *const () as usize as u64;
        if (entry..entry + 256).contains(&rip) {
            return Err(Error::Unsupported(format!(
                "a processor state the kernel refused to enter (signal {signal}, code {})",
                stopped.word(8)
            )));
        }
        // The next entry would take the guest to 64-bit code.
        if cpu.registers.cs != CODE_SELECTOR {
            return Err(Error::Unsupported(format!(
                "a guest in 32-bit code at {rip:#x} (signal {signal})"
            )));
        }
        Ok(stopped)
    }
}

impl Drop for SignalStack {
    fn drop(&mut self) {
        // SAFETY: zeros are a valid stack_t, and the stacks are this thread's
        // own, as the kernel gave them. No handler is running on the block's.
        let restored = unsafe {
            let mut current: libc::stack_t = std::mem::zeroed();
            libc::sigaltstack(std::ptr::null(), &mut current);
            // Where a thread ends, the standard library may have taken the
            // stack from before away by now, and set this one aside for it.
            if current.ss_sp == self.block.at(PAGE_SIZE) {
                libc::sigaltstack(&self.before, std::ptr::null_mut())
            } else {
                0
            }
        };
        // Another thread gets the block next, so no signal may arrive there.
        assert_eq!(restored, 0, "a thread that keeps a signal stack");
    }
}

/// A frame aligned as the kernel aligns one.
#[repr(align(16))]
struct Aligned([u8; UCONTEXT_SIZE]);

/// This host thread's half of running guests: the alternate stack its guests'
/// signals arrive on, and a signal mask that keeps all others away. It belongs
/// to the thread that made it, which has its own stack and mask back once this
/// is dropped. A host thread has one at a time.
pub struct Thread {
    stack: SignalStack,
    /// The signal mask this thread has now, and its guests run with.
    mask: KernelSigset,
    /// The signal mask this thread had before.
    before: libc::sigset_t,
}

impl Thread {
    /// Makes the calling thread one that can run guests.
    pub fn new() -> Result<Self> {
        let stack = SignalStack::new()?;
        let mut mask = all_but(&SIGNALS);
        // SAFETY: zeros are a valid set.
        let mut before: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: every pointer is null or names one of the sets above.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &mask, &mut before);
            // What is really blocked now: the C library leaves out the
            // signals it needs itself.
            libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask);
        }
        Ok(Self {
            stack,
            // SAFETY: the kernel's set is the first bytes of the C library's.
            mask: KernelSigset::from_bytes(unsafe { *std::ptr::from_ref(&mask).cast() }),
            before,
        })
    }

    /// Runs the guest `cpu` in what the guests' addresses show, until it
    /// stops, with `traps` on meanwhile. The caller has blocked the push. The
    /// guest's frame lets it arrive, and the handler blocks it again. Leaving
    /// the handler without rt_sigreturn keeps it blocked until `blocked` is
    /// dropped, on every way out of here. So no push can reuse the alternate
    /// stack while anything is still read from it.
    pub(crate) fn run(
        &self,
        cpu: &mut Cpu,
        addresses: &Addresses,
        traps: Traps,
        blocked: super::push::Blocked,
    ) -> Result<Trap> {
        let _blocked = blocked;
        self.stack.run(cpu, addresses, self.mask, traps, -1)?.trap()
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        // SAFETY: the mask is this thread's own, as the kernel gave it.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.before, std::ptr::null_mut()) };
    }
}

/// A host thread that runs guests between its other work. It keeps its own
/// signal mask, and a signal can take it back from its guest
/// ([`install_interrupt`]).
pub(crate) struct InterruptibleThread(SignalStack);

impl InterruptibleThread {
    /// Makes the calling thread one that can run guests.
    pub(crate) fn new() -> Result<Self> {
        SignalStack::new().map(Self)
    }

    /// Runs the guest `cpu` in what the guests' addresses show, until it
    /// stops, and keeps what `admit` returns until then. It comes back as
    /// [`Trap::Pushed`] if a signal took the thread back instead, or if
    /// `admit` doesn't let the guest run. The guest goes on from `cpu` in
    /// either case.
    pub(crate) fn run<T>(
        &self,
        cpu: &mut Cpu,
        addresses: &Addresses,
        traps: Traps,
        perf_fd: i64,
        admit: impl FnOnce() -> Result<Option<T>>,
    ) -> Result<(Trap, bool)> {
        let quiet = Quiet::new()?;
        // A signal that arrives from here on waits for the guest's mask, and
        // stops the guest at once. `admit` may wait for long, and a signal
        // that came and went meanwhile would be lost.
        let Some(admitted) = admit()? else {
            return Ok((Trap::Pushed, false));
        };
        let stopped = self.0.run(cpu, addresses, guest_mask(), traps, perf_fd)?;
        drop(admitted);
        drop(quiet);
        if let Some(handler) = interrupt_handler(stopped.signal) {
            handler.function()(stopped.signal);
            return Ok((Trap::Pushed, true));
        }
        Ok((stopped.trap()?, true))
    }
}

/// The signals blocked while a guest of an [`InterruptibleThread`] runs: all
/// but those that stop it.
fn guest_mask() -> KernelSigset {
    let mut mask = Quiet::mask();
    let interrupts = INTERRUPT_SET.load(Ordering::Acquire);
    mask.remove_all(KernelSigset::from_bytes(interrupts.to_ne_bytes()));
    mask
}

/// The calling thread with every signal blocked but [`FAULTS`], until this is
/// dropped. That includes the two the C library keeps for itself.
struct Quiet {
    before: [u8; 8],
}

impl Quiet {
    fn new() -> Result<Self> {
        let mut before = [0; 8];
        if !Self::change(&Self::mask().to_bytes(), &mut before) {
            return Err(Error::last("blocking signals for a guest"));
        }
        Ok(Self { before })
    }

    fn mask() -> KernelSigset {
        let mut mask = KernelSigset::from_bytes([0xff; 8]);
        for signal in FAULTS {
            mask.remove(signal);
        }
        mask
    }

    /// Gives this thread the mask `next`, and returns whether that worked.
    fn change(next: &[u8; 8], before: &mut [u8; 8]) -> bool {
        // SAFETY: both pointers name the eight bytes of a kernel signal set.
        unsafe {
            libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_SETMASK,
                next.as_ptr(),
                before.as_mut_ptr(),
                next.len(),
            ) == 0
        }
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        let changed = Self::change(&self.before, &mut [0; 8]);
        assert!(changed, "a thread that keeps its signals blocked");
    }
}

/// The calling thread without the instructions that [`Traps`] names, until
/// this is dropped.
struct Armed(Traps);

impl Armed {
    fn new(traps: Traps) -> Result<Self> {
        // Where the second one fails, dropping this allows the first again.
        let mut armed = Self(Traps::default());
        if traps.cpuid {
            if !Self::allow_cpuid(false) {
                return Err(Error::last("making a guest's CPUID stop it"));
            }
            armed.0.cpuid = true;
        }
        if traps.timestamp {
            if !Self::allow_timestamp(false) {
                return Err(Error::last("making a guest's RDTSC stop it"));
            }
            armed.0.timestamp = true;
        }
        Ok(armed)
    }

    /// Lets this thread run CPUID or not, and returns whether that worked.
    fn allow_cpuid(allowed: bool) -> bool {
        // SAFETY: this only changes which instructions this thread may run.
        unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_CPUID, c_int::from(allowed)) == 0 }
    }

    /// The same for RDTSC and RDTSCP.
    fn allow_timestamp(allowed: bool) -> bool {
        let mode = if allowed {
            libc::PR_TSC_ENABLE
        } else {
            libc::PR_TSC_SIGSEGV
        };
        // SAFETY: as in `allow_cpuid`.
        unsafe { libc::prctl(libc::PR_SET_TSC, mode) == 0 }
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        let timestamp = !self.0.timestamp || Self::allow_timestamp(true);
        let cpuid = !self.0.cpuid || Self::allow_cpuid(true);
        assert!(timestamp && cpuid, "host code that can't read the time");
    }
}

/// Whether this host can make CPUID stop a guest.
pub(crate) fn traps_cpuid() -> bool {
    Armed::allow_cpuid(true)
}

#[cfg(test)]
mod tests {
    use std::arch::asm;
    use std::cell::OnceCell;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicI32;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::push;
    use crate::window::Window;
    use crate::window::WindowGuest;

    /// The blocks and the way out of a guest, which these tests use one at a
    /// time. There is no filter of system calls.
    fn blocks() -> MutexGuard<'static, ()> {
        static TESTS: Mutex<()> = Mutex::new(());
        static INSTALLED: OnceLock<()> = OnceLock::new();
        let tests = TESTS.lock().unwrap_or_else(PoisonError::into_inner);
        INSTALLED.get_or_init(|| {
            reserve_blocks().expect("keep the blocks' addresses");
            actions_from_before();
            for signal in SIGNALS {
                // SAFETY: as in `install`.
                let installed = unsafe { libc::sigaction(signal, &action(), std::ptr::null_mut()) };
                assert_eq!(installed, 0, "signal {signal}");
            }
        });
        tests
    }

    /// A guest that says it runs, in the word RDI names, and then computes for
    /// good.
    #[unsafe(naked)]
    unsafe extern "C" fn computes() {
        naked_asm!("mov dword ptr [rdi], 1", "2: jmp 2b")
    }

    /// A guest whose code is `code`, a function of this program, with
    /// `argument` in RDI. It may make no system call, since nothing here traps
    /// one.
    fn guest(code: unsafe extern "C" fn(), argument: u64) -> Cpu {
        let mut cpu = Cpu::at_entry(code as *const () as u64, 0);
        cpu.registers.rdi = argument;
        cpu
    }

    fn run(thread: &Thread, cpu: &mut Cpu) -> Result<Trap> {
        run_with(thread, cpu, Traps::default())
    }

    fn run_with(thread: &Thread, cpu: &mut Cpu, traps: Traps) -> Result<Trap> {
        thread.run(cpu, &Addresses::unreserved(), traps, push::block())
    }

    /// Runs a guest up to its `ud2`.
    #[track_caller]
    fn run_to_the_end(thread: &Thread, cpu: &mut Cpu) {
        let trap = run(thread, cpu);
        assert!(ended(&trap), "{trap:?}");
    }

    /// Whether a guest stopped at its `ud2`.
    fn ended(trap: &Result<Trap>) -> bool {
        matches!(
            trap,
            Ok(Trap::Fault(Fault {
                signal: libc::SIGILL,
                ..
            }))
        )
    }

    /// Sends `signal` to a thread of this process.
    fn send(thread: i32, signal: c_int) {
        // SAFETY: the call names a thread and a signal by numbers alone.
        let sent = unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), thread, signal) };
        assert_eq!(sent, 0, "signal {signal} to thread {thread}");
    }

    /// The signals that take a thread back from its guest here. The kernel
    /// queues each of them, even if there is one already.
    const TAKES_BACK: [c_int; 2] = [40, 41];

    /// How often each one's handler was called on the thread it was for.
    static CALLS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

    thread_local! {
        /// Whether this is that thread. A handler that still has a guest's
        /// thread pointer doesn't get here.
        static HERE: Cell<bool> = const { Cell::new(false) };
    }

    extern "C" fn take_back(signal: c_int) {
        CALLS[(signal - TAKES_BACK[0]) as usize].fetch_add(HERE.get().into(), Ordering::SeqCst);
    }

    fn calls() -> [u32; 2] {
        [0, 1].map(|index| CALLS[index].load(Ordering::SeqCst))
    }

    /// Makes the calling thread one that those signals take back.
    fn interruptible() -> InterruptibleThread {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            for signal in TAKES_BACK {
                // SAFETY: an atomic and a thread-local without a destructor
                // are all it uses.
                let handler = unsafe { Handler::new(take_back) };
                install_interrupt(signal, handler, 0).expect("install the handler");
                let again = install_interrupt(signal, handler, 0).expect_err("only once");
                assert_eq!(again.raw_os_error(), Some(libc::EBUSY));
            }
        });
        HERE.set(true);
        for calls in &CALLS {
            calls.store(0, Ordering::SeqCst);
        }
        InterruptibleThread::new().expect("make the thread ready for guests")
    }

    /// Enough steps for a second or more, and so a guest that only a signal
    /// stops earlier. If none does, it ends, and its test doesn't hang.
    const MANY: u64 = 1 << 32;

    /// A guest that says it runs, in the word RDI names, computes for as many
    /// steps as RSI says, and ends.
    #[unsafe(naked)]
    unsafe extern "C" fn computes_for_a_while() {
        naked_asm!("mov dword ptr [rdi], 1", "2: dec rsi", "jnz 2b", "ud2",)
    }

    fn for_a_while(ran: &AtomicI32, steps: u64) -> Cpu {
        let mut cpu = guest(computes_for_a_while, ran.as_ptr() as u64);
        cpu.registers.rsi = steps;
        cpu
    }

    /// Runs a guest on a thread that a signal can take back.
    fn run_admitted<T>(
        thread: &InterruptibleThread,
        cpu: &mut Cpu,
        admit: impl FnOnce() -> Result<Option<T>>,
    ) -> Result<Trap> {
        Ok(thread
            .run(cpu, &Addresses::unreserved(), Traps::default(), -1, admit)?
            .0)
    }

    #[unsafe(naked)]
    unsafe extern "C" fn ends() {
        naked_asm!("ud2")
    }

    /// What [`loads_vectors`] loads and [`stores_vectors`] stores: the YMM
    /// registers, an x87 register, and MXCSR.
    #[repr(C)]
    #[derive(Debug, PartialEq)]
    struct Vectors {
        ymm: [[u8; 32]; 16],
        x87: f64,
        mxcsr: u32,
    }

    #[unsafe(naked)]
    unsafe extern "C" fn loads_vectors() {
        naked_asm!(
            ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
            "vmovdqu ymm\\i, [rdi + 32 * \\i]",
            ".endr",
            "fld qword ptr [rdi + {x87}]",
            "ldmxcsr [rdi + {mxcsr}]",
            "ud2",
            x87 = const offset_of!(Vectors, x87),
            mxcsr = const offset_of!(Vectors, mxcsr),
        )
    }

    #[unsafe(naked)]
    unsafe extern "C" fn stores_vectors() {
        naked_asm!(
            ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
            "vmovdqu [rdi + 32 * \\i], ymm\\i",
            ".endr",
            "fstp qword ptr [rdi + {x87}]",
            "stmxcsr [rdi + {mxcsr}]",
            "ud2",
            x87 = const offset_of!(Vectors, x87),
            mxcsr = const offset_of!(Vectors, mxcsr),
        )
    }

    /// Loads a register that only AVX-512 has.
    #[unsafe(naked)]
    unsafe extern "C" fn loads_zmm16() {
        naked_asm!("vmovdqu64 zmm16, [rdi]", "ud2")
    }

    #[unsafe(naked)]
    unsafe extern "C" fn stores_zmm16() {
        naked_asm!("vmovdqu64 [rdi], zmm16", "ud2")
    }

    const DIRECTION: u64 = 1 << 10;
    const NESTED_TASK: u64 = 1 << 14;
    const ALIGNMENT_CHECK: u64 = 1 << 18;
    const IDENTIFICATION: u64 = 1 << 21;

    /// Takes its flags from RSI, and has them in RAX when it goes on after its
    /// stop.
    #[unsafe(naked)]
    unsafe extern "C" fn sets_flags() {
        naked_asm!(
            "mov rsp, rdi",
            "push rsi",
            "popfq",
            "ud2",
            "pushfq",
            "pop rax",
            "ud2",
        )
    }

    /// Has the flags it began with in RAX.
    #[unsafe(naked)]
    unsafe extern "C" fn reads_flags() {
        naked_asm!("mov rsp, rdi", "pushfq", "pop rax", "ud2")
    }

    #[unsafe(naked)]
    unsafe extern "C" fn reads_the_timestamp() {
        naked_asm!("rdtsc", "ud2")
    }

    #[unsafe(naked)]
    unsafe extern "C" fn reads_cpuid() {
        naked_asm!("xor eax, eax", "cpuid", "ud2")
    }

    /// The flags of the calling code.
    fn flags() -> u64 {
        let flags;
        // SAFETY: this only reads the flags, through the stack.
        unsafe { asm!("pushfq", "pop {}", out(reg) flags) };
        flags
    }

    /// Whether the calling thread may run RDTSC, and CPUID.
    fn allowed() -> (bool, bool) {
        /// `arch_prctl`: reads what [`ARCH_SET_CPUID`] sets.
        const ARCH_GET_CPUID: c_int = 0x1011;
        let mut timestamp: c_int = 0;
        // SAFETY: the first call writes the integer it gets, and the second
        // only returns one.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_GET_TSC, &mut timestamp), 0);
            let cpuid = libc::syscall(libc::SYS_arch_prctl, ARCH_GET_CPUID, 0);
            (timestamp == libc::PR_TSC_ENABLE, cpuid == 1)
        }
    }

    /// The signals the calling thread blocks.
    fn blocked() -> Vec<c_int> {
        // SAFETY: a zeroed set is a valid one, and the call only writes it.
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask);
            (1..=64)
                .filter(|&signal| libc::sigismember(&mask, signal) == 1)
                .collect()
        }
    }

    /// The calling thread's alternate stack: its lowest address and its size.
    fn alternate_stack() -> (usize, usize) {
        // SAFETY: zeros are a valid stack_t, and the call only writes it.
        unsafe {
            let mut stack: libc::stack_t = std::mem::zeroed();
            libc::sigaltstack(std::ptr::null(), &mut stack);
            (stack.ss_sp.addr(), stack.ss_size)
        }
    }

    #[test]
    fn a_thread_that_runs_guests_blocks_every_other_signal() {
        let _blocks = blocks();
        let before = (blocked(), alternate_stack());
        let thread = Thread::new().expect("make the thread ready for guests");
        // No process can block the first two. The C library keeps the others
        // for itself.
        let open = [libc::SIGKILL, libc::SIGSTOP, 32, 33];
        let expected: Vec<c_int> = (1..=64)
            .filter(|signal| !SIGNALS.contains(signal) && !open.contains(signal))
            .collect();
        assert_eq!(blocked(), expected);
        // A guest runs with the same mask.
        let guests: Vec<c_int> = (1..=64)
            .filter(|&signal| thread.mask.contains(signal))
            .collect();
        assert_eq!(guests, expected);
        drop(thread);
        assert_eq!((blocked(), alternate_stack()), before);
    }

    #[test]
    fn every_thread_has_a_stack_of_its_own_while_it_runs_guests() {
        let _blocks = blocks();
        let first = Thread::new().expect("make the thread ready for guests");
        let here = alternate_stack();
        let there = std::thread::spawn(|| {
            let _second = Thread::new().expect("make a second thread ready");
            alternate_stack()
        })
        .join()
        .expect("run the second thread");
        for (start, size) in [here, there] {
            assert_eq!(start as u64 >> BLOCKS_SHIFT, BLOCKS_START >> BLOCKS_SHIFT);
            assert!(size > 32 * 1024, "a signal stack of {size} bytes");
        }
        assert_ne!(here.0 / BLOCK_SIZE, there.0 / BLOCK_SIZE);
        drop(first);
        let again = Thread::new().expect("make the thread ready again");
        assert_eq!(alternate_stack(), here, "an unused block is used again");
        drop(again);
    }

    #[test]
    fn a_host_thread_has_one_half_of_running_guests() {
        let _blocks = blocks();
        let before = (blocked(), alternate_stack());
        let first = Thread::new().expect("make the thread ready for guests");
        let with = (blocked(), alternate_stack());
        let second = Thread::new();
        assert!(
            matches!(&second, Err(Error::Unsupported(what)) if what.contains("twice")),
            "a second one on this thread"
        );
        drop(second);
        // The refused one changed nothing, and holds no stack.
        assert_eq!((blocked(), alternate_stack()), with);
        drop(first);
        assert_eq!((blocked(), alternate_stack()), before);
        let again = Thread::new().expect("make the thread ready again");
        assert_eq!(alternate_stack(), with.1, "the same stack again");
        drop(again);
    }

    /// One guest loads every vector register, and another that is given the
    /// same state through KVM's form finds the same in them.
    #[test]
    fn a_guests_vector_registers_survive_kvms_form() {
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let mut fresh = guest(ends, 0);
        run_to_the_end(&thread, &mut fresh);
        let given = Vectors {
            ymm: std::array::from_fn(|index| std::array::from_fn(|byte| (32 * index + byte) as u8)),
            x87: 1.5,
            // Rounds up, and has seen an inexact result.
            mxcsr: 0x5fa0,
        };
        let mut first = guest(
            loads_vectors,
            std::ptr::from_ref(&given).expose_provenance() as u64,
        );
        run_to_the_end(&thread, &mut first);
        let held = first
            .extended
            .to_kvm()
            .expect("x87, SSE and YMM registers only");
        let mut taken = Vectors {
            ymm: [[0; 32]; 16],
            x87: 0.0,
            mxcsr: 0,
        };
        let mut second = guest(
            stores_vectors,
            std::ptr::from_mut(&mut taken).expose_provenance() as u64,
        );
        second
            .extended
            .set_kvm(&held, &fresh.extended)
            .expect("a processor with YMM registers");
        run_to_the_end(&thread, &mut second);
        assert_eq!(taken, given);
    }

    /// KVM's form has no room for AVX-512. The refusal says so, and takes
    /// nothing from the guest, which goes on with its registers.
    #[test]
    fn a_guest_that_uses_avx_512_has_no_kvms_form() {
        if !std::arch::is_x86_feature_detected!("avx512f") {
            reverie::cargo_layout::report_skip("this processor has no AVX-512");
            return;
        }
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let given: [u8; 64] = std::array::from_fn(|byte| byte as u8 + 1);
        let mut cpu = guest(
            loads_zmm16,
            std::ptr::from_ref(&given).expose_provenance() as u64,
        );
        run_to_the_end(&thread, &mut cpu);
        let refused = cpu.extended.to_kvm();
        assert!(
            matches!(&refused, Err(Error::Unsupported(what)) if what.contains("that KVM's guests don't have")),
            "the form has room for it"
        );
        let mut taken = [0_u8; 64];
        cpu.registers.rip = stores_zmm16 as *const () as u64;
        cpu.registers.rdi = std::ptr::from_mut(&mut taken).expose_provenance() as u64;
        run_to_the_end(&thread, &mut cpu);
        assert_eq!(taken, given);
    }

    /// What a stop says lies on the thread's alternate stack until it has been
    /// read, by this process's own handler as well. A push that arrived
    /// before would put its own frame there.
    #[test]
    fn no_push_arrives_before_a_stop_has_been_read() {
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let running = AtomicI32::new(0);
        let here = push::host_tid();
        let stopped = std::thread::scope(|scope| {
            scope.spawn(|| {
                while running.load(Ordering::SeqCst) == 0 {
                    std::thread::yield_now();
                }
                send(here, libc::SIGTRAP);
            });
            run(&thread, &mut guest(computes, running.as_ptr() as u64))
        });
        assert!(
            matches!(&stopped, Err(Error::Unsupported(what)) if what.contains("somebody sent")),
            "{stopped:?}"
        );
        assert_eq!(SEEN.load(Ordering::SeqCst), libc::SIGTRAP);
        assert!(
            !OPEN_FOR_A_PUSH.load(Ordering::SeqCst),
            "a push could arrive"
        );
        assert!(
            !blocked().contains(&libc::SIGURG),
            "a push can arrive again"
        );
    }

    /// How many pushes were sent, and how many had been when the last one
    /// arrived. Two can arrive as one.
    static SENT: AtomicI32 = AtomicI32::new(0);
    static ARRIVED: AtomicI32 = AtomicI32::new(0);

    extern "C" fn arrive(_: c_int) {
        ARRIVED.store(SENT.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// A guest whose thread is in host code when it's pushed.
    struct InHostCode(i32);

    impl WindowGuest for InHostCode {
        fn id(&self) -> i32 {
            self.0
        }

        fn pushed(&self) -> bool {
            false
        }

        fn push(&self) {
            SENT.fetch_add(1, Ordering::SeqCst);
            push::push(self.0);
        }
    }

    /// Host code with alignment check on can't even fail an assertion, so that
    /// flag comes last.
    #[test]
    fn a_guests_flags_stay_with_it() {
        const ALL: u64 = DIRECTION | NESTED_TASK | IDENTIFICATION | ALIGNMENT_CHECK;
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let mut stack = [0_u64; 16];
        let top = stack.as_mut_ptr_range().end as u64;
        for flag in [DIRECTION, NESTED_TASK, IDENTIFICATION, ALIGNMENT_CHECK] {
            let mut cpu = guest(sets_flags, top);
            cpu.registers.rsi = HOST_FLAGS | flag;
            run_to_the_end(&thread, &mut cpu);
            assert_eq!(flags() & ALL, 0, "the host's after {flag:#x}");
            assert_eq!(cpu.registers.rflags & ALL, flag);
            cpu.registers.rip += 2;
            run_to_the_end(&thread, &mut cpu);
            assert_eq!(cpu.registers.rax & ALL, flag, "the guest's own");
            let mut next = guest(reads_flags, top);
            run_to_the_end(&thread, &mut next);
            assert_eq!(next.registers.rax & ALL, 0, "the next guest's");
        }
    }

    /// The processor goes to 32-bit code on a far return to Linux's segment
    /// for it. Nothing is mapped at this address there.
    #[unsafe(naked)]
    unsafe extern "C" fn goes_to_32_bit_code() {
        naked_asm!("mov rsp, rdi", "push 0x23", "push 0x1000", "retfq")
    }

    /// Its instructions start 0, 5, 7, 9 and 11 bytes from here.
    #[unsafe(naked)]
    unsafe extern "C" fn counts_down() {
        naked_asm!(
            "mov ecx, 2",
            "2: dec ecx",
            "jnz 2b",
            "mov [rdi], ecx",
            "ud2",
        )
    }

    /// Runs a guest as far as `reach` says, and returns where it is then.
    #[track_caller]
    fn reaches(thread: &Thread, cpu: &mut Cpu, reach: Reach) -> u64 {
        let traps = Traps {
            reach,
            ..Traps::default()
        };
        let trap = run_with(thread, cpu, traps);
        assert!(
            matches!(&trap, Ok(Trap::Fault(fault)) if fault.ends(reach)),
            "{reach:?}: {trap:?}"
        );
        assert_eq!(cpu.registers.rflags & (TRAP_FLAG | RESUME_FLAG), 0);
        cpu.registers.rip
    }

    #[test]
    fn a_guest_runs_one_instruction_at_a_time() {
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let mut left = 7_u32;
        let mut cpu = guest(counts_down, (&raw mut left).addr() as u64);
        let start = cpu.registers.rip;
        let steps = [0; 6].map(|_| reaches(&thread, &mut cpu, Reach::Step) - start);
        assert_eq!(steps, [5, 7, 5, 7, 9, 11]);
        assert_eq!(left, 0);
        // A fault of the instruction is the guest's own.
        let traps = Traps {
            reach: Reach::Step,
            ..Traps::default()
        };
        let trap = run_with(&thread, &mut cpu, traps);
        assert!(ended(&trap), "{trap:?}");
        assert_eq!(cpu.registers.rflags & TRAP_FLAG, 0);
    }

    /// What it pushes and pops on the way has no trace of that either.
    #[test]
    fn a_guest_stops_before_the_instruction_it_may_run_to() {
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let mut stack = [0_u64; 16];
        let mut cpu = guest(reads_flags, stack.as_mut_ptr_range().end as u64);
        let pop = cpu.registers.rip + 4;
        // The second time it's there already.
        for _ in 0..2 {
            assert_eq!(reaches(&thread, &mut cpu, Reach::To(pop)), pop);
            assert_eq!(cpu.registers.rax, 0);
        }
        run_to_the_end(&thread, &mut cpu);
        assert_eq!(cpu.registers.rax & (TRAP_FLAG | RESUME_FLAG), 0);
        assert_ne!(cpu.registers.rax, 0);
    }

    #[test]
    fn a_guest_in_32_bit_code_is_refused_by_name() {
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let mut stack = [0_u64; 16];
        let top = stack.as_mut_ptr_range().end as u64;
        let trap = run(&thread, &mut guest(goes_to_32_bit_code, top));
        assert!(
            matches!(&trap, Err(Error::Unsupported(what)) if what.contains("32-bit code at 0x1000")),
            "{trap:?}"
        );
    }

    #[test]
    fn only_a_guest_goes_without_an_instruction() {
        let _blocks = blocks();
        let thread = Thread::new().expect("make the thread ready for guests");
        let before = allowed();
        let timestamp = Traps {
            timestamp: true,
            ..Traps::default()
        };
        let cpuid = Traps {
            cpuid: true,
            ..Traps::default()
        };
        let cases: [(unsafe extern "C" fn(), _, _); 2] = [
            (reads_the_timestamp, timestamp, true),
            (reads_cpuid, cpuid, traps_cpuid()),
        ];
        for (code, traps, possible) in cases {
            let mut cpu = guest(code, 0);
            let trap = run_with(&thread, &mut cpu, traps);
            let expected = match &trap {
                Ok(Trap::Fault(fault)) => possible && fault.signal == libc::SIGSEGV,
                Err(Error::Host { .. }) => !possible,
                _ => false,
            };
            assert!(expected, "{traps:?}: {trap:?}");
            assert_eq!(allowed(), before, "the host after {traps:?}");
            // The same instruction runs if nobody asked for it.
            run_to_the_end(&thread, &mut cpu);
        }
    }

    /// What its thread does next may be a host call that a signal interrupts.
    #[test]
    fn a_push_arrives_before_the_turn_ends() {
        let _blocks = blocks();
        // SAFETY: zeros are a valid sigaction, and the handler only stores.
        let before = unsafe {
            let mut arrives: libc::sigaction = std::mem::zeroed();
            arrives.sa_sigaction = arrive as *const () as usize;
            let mut before = std::mem::zeroed();
            assert_eq!(libc::sigaction(libc::SIGURG, &arrives, &mut before), 0);
            before
        };
        let window = Window::unreserved();
        let guest: Arc<dyn WindowGuest> = Arc::new(InHostCode(push::host_tid()));
        let other: Arc<dyn WindowGuest> = Arc::new(InHostCode(0));
        let mut late = 0;
        for round in 0..50 {
            let start = std::time::Instant::now();
            let sent = SENT.load(Ordering::SeqCst);
            let turn = window.turn(&guest).expect("a free window");
            std::thread::scope(|scope| {
                scope.spawn(|| window.turn(&other).is_some());
                while SENT.load(Ordering::SeqCst) == sent {
                    assert!(start.elapsed().as_secs() < 60, "no push");
                }
                for _ in 0..round * 8 {
                    std::hint::spin_loop();
                }
                drop(turn);
                let arrived = ARRIVED.load(Ordering::SeqCst);
                late += u32::from(arrived != SENT.load(Ordering::SeqCst));
            });
        }
        // SAFETY: this is the action from above.
        unsafe { libc::sigaction(libc::SIGURG, &before, std::ptr::null_mut()) };
        assert_eq!(late, 0, "pushes that arrived after the turn");
    }

    /// Both handlers are called, and the guest hasn't run a single
    /// instruction. It goes on later as if nothing had been.
    #[test]
    fn a_signal_that_comes_while_a_guest_waits_stops_it_at_once() {
        let _blocks = blocks();
        let before = blocked();
        let thread = interruptible();
        let ran = AtomicI32::new(0);
        let mut cpu = for_a_while(&ran, MANY);
        let trap = run_admitted(&thread, &mut cpu, || {
            for signal in TAKES_BACK {
                send(push::host_tid(), signal);
            }
            assert_eq!(calls(), [0, 0], "they wait for the guest");
            Ok(Some(()))
        });
        assert!(matches!(trap, Ok(Trap::Pushed)), "{trap:?}");
        assert_eq!(calls(), [1, 1]);
        assert_eq!(ran.load(Ordering::SeqCst), 0, "the guest ran");
        let start = computes_for_a_while as *const () as u64;
        assert_eq!(cpu.registers.rip, start);
        assert_eq!(blocked(), before);
        cpu.registers.rsi = 1;
        let trap = run_admitted(&thread, &mut cpu, || Ok(Some(())));
        assert!(ended(&trap), "{trap:?}");
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }

    /// Another thread wants this one back again and again, at any moment of a
    /// guest's entry, its run and its stop. It leaves word each time before it
    /// sends the signal, as a run loop's interrupt does. Every second guest
    /// computes until it's stopped, and the others end about then.
    #[test]
    fn no_signal_is_lost_in_a_crowd() {
        const SIGNALS: u32 = 20_000;
        let _blocks = blocks();
        let thread = interruptible();
        let here = push::host_tid();
        let (ran, expected) = (AtomicI32::new(0), AtomicU32::new(0));
        let wanted = AtomicBool::new(false);
        let mut lost = None;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for number in 1..=SIGNALS {
                    while expected.load(Ordering::SeqCst) < number {
                        std::hint::spin_loop();
                    }
                    for _ in 0..number % 97 * 8 {
                        std::hint::spin_loop();
                    }
                    wanted.store(true, Ordering::SeqCst);
                    send(here, TAKES_BACK[0]);
                }
            });
            for number in 1..=SIGNALS {
                expected.store(number, Ordering::SeqCst);
                let steps = if number % 2 == 0 { MANY } else { 1000 };
                let trap = loop {
                    let mut cpu = for_a_while(&ran, steps);
                    let trap = run_admitted(&thread, &mut cpu, || {
                        Ok((!wanted.load(Ordering::SeqCst)).then_some(()))
                    });
                    if wanted.swap(false, Ordering::SeqCst) {
                        break trap;
                    }
                };
                if steps == MANY && !matches!(trap, Ok(Trap::Pushed)) {
                    lost = Some((number, trap));
                    // The other thread sends the rest now, and ends.
                    expected.store(SIGNALS, Ordering::SeqCst);
                    break;
                }
            }
        });
        assert!(lost.is_none(), "a guest that went on: {lost:?}");
        assert_eq!(calls(), [SIGNALS, 0]);
    }

    /// The push has no handler. Whoever wants the window gets it.
    #[test]
    fn a_push_stops_a_guest_and_calls_nobody() {
        let _blocks = blocks();
        let thread = interruptible();
        let ran = AtomicI32::new(0);
        let mut cpu = for_a_while(&ran, MANY);
        let trap = run_admitted(&thread, &mut cpu, || {
            push::push(push::host_tid());
            Ok(Some(()))
        });
        assert!(matches!(trap, Ok(Trap::Pushed)), "{trap:?}");
        assert_eq!(ran.load(Ordering::SeqCst), 0, "the guest ran");
        assert_eq!(calls(), [0, 0]);
    }

    #[test]
    fn a_guest_that_isnt_admitted_doesnt_run() {
        let _blocks = blocks();
        let before = blocked();
        let thread = interruptible();
        let ran = AtomicI32::new(0);
        let mut cpu = for_a_while(&ran, 1);
        let trap = run_admitted(&thread, &mut cpu, || Ok(None::<()>));
        assert!(matches!(trap, Ok(Trap::Pushed)), "{trap:?}");
        assert_eq!(blocked(), before);
        let trap = run_admitted(&thread, &mut cpu, || {
            Err::<Option<()>, _>(Error::Unsupported("a window that is gone".to_owned()))
        });
        assert!(matches!(trap, Err(Error::Unsupported(_))), "{trap:?}");
        assert_eq!(blocked(), before);
        assert_eq!(ran.load(Ordering::SeqCst), 0, "the guest ran");
    }

    /// A guest's turn ends after the guest has stopped and before a signal can
    /// arrive. So a push sent during the turn finds its thread here.
    #[test]
    fn what_admitted_a_guest_lasts_until_it_has_stopped() {
        struct Admitted<'a> {
            ran: &'a AtomicI32,
            end: &'a Cell<Option<(i32, bool)>>,
        }

        impl Drop for Admitted<'_> {
            fn drop(&mut self) {
                let quiet = blocked().contains(&PUSH);
                self.end.set(Some((self.ran.load(Ordering::SeqCst), quiet)));
            }
        }

        let _blocks = blocks();
        let thread = interruptible();
        let (ran, end) = (AtomicI32::new(0), Cell::new(None));
        let trap = run_admitted(&thread, &mut for_a_while(&ran, 1), || {
            let ran = &ran;
            Ok(Some(Admitted { ran, end: &end }))
        });
        assert!(ended(&trap), "{trap:?}");
        assert_eq!(end.get(), Some((1, true)));
    }

    /// A thread may keep its half for as long as it lives. By the time its
    /// locals go, the stack it had before is gone.
    #[test]
    fn a_thread_that_ends_has_no_signal_stack() {
        /// Where the thread's alternate stack was at the very end.
        static LEFT: AtomicUsize = AtomicUsize::new(usize::MAX);
        struct Last;

        impl Drop for Last {
            fn drop(&mut self) {
                LEFT.store(alternate_stack().0, Ordering::SeqCst);
            }
        }

        thread_local! {
            static KEPT: OnceCell<InterruptibleThread> = const { OnceCell::new() };
            static LAST: OnceCell<Last> = const { OnceCell::new() };
        }

        let _blocks = blocks();
        let runs_guests = || {
            // A thread's locals go in the opposite order.
            LAST.with(|last| assert!(last.set(Last).is_ok()));
            KEPT.with(|kept| assert!(kept.set(interruptible()).is_ok()));
            alternate_stack()
        };
        let [first, second] = [(); 2].map(|()| {
            let stack = std::thread::spawn(runs_guests).join().expect("the thread");
            assert_eq!(LEFT.swap(usize::MAX, Ordering::SeqCst), 0);
            stack
        });
        assert_eq!(first, second, "an unused block is used again");
    }

    /// Code of this process there would have its system calls trapped.
    #[test]
    fn nothing_else_can_be_mapped_where_the_filter_traps() {
        let _blocks = blocks();
        let end = WINDOW_END as usize;
        for address in [end, end + (1 << 31), end + (1 << 32) - PAGE_SIZE] {
            // SAFETY: MAP_FIXED_NOREPLACE maps nothing where something already
            // is.
            let page = unsafe {
                libc::mmap(
                    std::ptr::with_exposed_provenance_mut(address),
                    PAGE_SIZE,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            let error = std::io::Error::last_os_error().raw_os_error();
            assert_eq!(page, libc::MAP_FAILED, "{address:#x} was free");
            assert_eq!(error, Some(libc::EEXIST));
        }
    }

    extern "C" fn trapped(_: c_int) {
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(2) };
    }

    /// The kernel tells the filter the address after a call, which for this
    /// one is the window's end.
    #[test]
    fn a_call_in_the_last_two_bytes_of_the_window_traps() {
        const PAGE: usize = 4096;
        // SAFETY: the child only makes system calls, in a page that it maps
        // where there was none. It never comes back from there.
        let status = unsafe {
            let child = libc::fork();
            if child == 0 {
                let page = libc::mmap(
                    std::ptr::with_exposed_provenance_mut(WINDOW_END as usize - PAGE),
                    PAGE,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                );
                if page == libc::MAP_FAILED {
                    libc::_exit(3);
                }
                let call = page.byte_add(PAGE - 2);
                call.cast::<[u8; 2]>().write([0x0f, 0x05]);
                libc::mprotect(page, PAGE, libc::PROT_READ | libc::PROT_EXEC);
                libc::signal(libc::SIGSYS, trapped as *const () as usize);
                if filter_system_calls().is_err() {
                    libc::_exit(4);
                }
                std::arch::asm!(
                    "jmp {call}",
                    call = in(reg) call,
                    in("rax") libc::SYS_exit_group,
                    in("rdi") 1,
                    options(noreturn),
                );
            }
            assert!(child > 0, "fork: {}", std::io::Error::last_os_error());
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            status
        };
        assert!(libc::WIFEXITED(status), "status {status:#x}");
        assert_eq!(libc::WEXITSTATUS(status), 2, "1 is the call's own");
    }

    /// The signal that reached the handler from before.
    static SEEN: AtomicI32 = AtomicI32::new(0);
    /// Whether a push could arrive while that handler ran.
    static OPEN_FOR_A_PUSH: AtomicBool = AtomicBool::new(true);

    extern "C" fn see(signal: c_int, _: *mut libc::siginfo_t, _: *mut c_void) {
        // SAFETY: a zeroed set is a valid one, and both calls are
        // async-signal-safe.
        let blocked = unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask);
            libc::sigismember(&mask, libc::SIGURG) == 1
        };
        OPEN_FOR_A_PUSH.store(!blocked, Ordering::SeqCst);
        SEEN.store(signal, Ordering::SeqCst);
    }

    extern "C" fn see_and_ignore(signal: c_int, _: *mut libc::siginfo_t, _: *mut c_void) {
        SEEN.store(signal, Ordering::SeqCst);
        // SAFETY: signal is async-signal-safe.
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }

    /// Does what Rust's own handler does.
    extern "C" fn ask_for_the_default(signal: c_int, _: *mut libc::siginfo_t, _: *mut c_void) {
        // SAFETY: signal is async-signal-safe.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }

    /// Makes these the actions from before: a handler for `SIGTRAP`, one that
    /// puts another action in its place for `SIGILL`, one like Rust's for
    /// `SIGSEGV`, none for `SIGBUS`, and `SIGFPE` ignored.
    fn actions_from_before() {
        PREVIOUS.get_or_init(|| {
            SIGNALS.map(|signal| {
                // SAFETY: zeros are a valid value of a sigaction.
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = match signal {
                    libc::SIGTRAP => see as *const () as usize,
                    libc::SIGILL => see_and_ignore as *const () as usize,
                    libc::SIGSEGV => ask_for_the_default as *const () as usize,
                    libc::SIGFPE => libc::SIG_IGN,
                    _ => libc::SIG_DFL,
                };
                action
            })
        });
    }

    /// Guests can't go on in a process without [`action`], so a signal that
    /// somebody sent ends the process or leaves that action alone.
    #[test]
    fn a_signal_somebody_sent_never_takes_the_handler_from_guests() {
        actions_from_before();
        let cases = [
            ("a handler", libc::SIGTRAP, Some(true)),
            ("a handler that leaves another", libc::SIGILL, Some(true)),
            ("ignored", libc::SIGFPE, Some(false)),
            ("the default action", libc::SIGBUS, None),
            ("a handler that asks for it", libc::SIGSEGV, None),
        ];
        for (before, signal, goes_on) in cases {
            // SAFETY: the child only makes async-signal-safe calls, and
            // signal_entry follows the handler convention.
            let status = unsafe {
                let child = libc::fork();
                if child == 0 {
                    libc::prctl(libc::PR_SET_DUMPABLE, 0);
                    libc::sigaction(signal, &action(), std::ptr::null_mut());
                    libc::raise(signal);
                    let mut now: libc::sigaction = std::mem::zeroed();
                    libc::sigaction(signal, std::ptr::null(), &mut now);
                    let kept = now.sa_sigaction == action().sa_sigaction
                        && now.sa_flags & libc::SA_ONSTACK != 0;
                    let seen = SEEN.load(Ordering::SeqCst) == signal;
                    libc::_exit(i32::from(kept) | i32::from(seen) << 1);
                }
                assert!(child > 0, "fork: {}", std::io::Error::last_os_error());
                let mut status = 0;
                assert_eq!(libc::waitpid(child, &mut status, 0), child);
                status
            };
            match goes_on {
                Some(seen) => {
                    assert!(libc::WIFEXITED(status), "{before}: status {status:#x}");
                    let expected = 1 | i32::from(seen) << 1;
                    assert_eq!(libc::WEXITSTATUS(status), expected, "{before}");
                }
                None => {
                    assert!(libc::WIFSIGNALED(status), "{before}: status {status:#x}");
                    assert_eq!(libc::WTERMSIG(status), signal, "{before}");
                }
            }
        }
    }

    /// The way in from a signal has to leave a host thread's stack alone. Here
    /// that stack is the lower half of an aligned block whose upper half,
    /// where a guest's thread has its lane, can't be read.
    #[test]
    fn a_signal_on_another_thread_goes_to_the_handler_from_before() {
        let _blocks = blocks();
        std::thread::spawn(|| {
            // SAFETY: the stack lies in a mapping made for it, which outlives
            // its use, and signal_entry follows the handler convention.
            unsafe {
                let mapping = libc::mmap(
                    std::ptr::null_mut(),
                    2 * BLOCK_SIZE,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                assert_ne!(mapping, libc::MAP_FAILED);
                let stack = libc::stack_t {
                    ss_sp: mapping.byte_add(mapping.align_offset(BLOCK_SIZE)),
                    ss_flags: 0,
                    ss_size: BLOCK_SIZE / 2,
                };
                let open = libc::PROT_READ | libc::PROT_WRITE;
                assert_eq!(libc::mprotect(stack.ss_sp, stack.ss_size, open), 0);
                let mut stack_before: libc::stack_t = std::mem::zeroed();
                assert_eq!(libc::sigaltstack(&stack, &mut stack_before), 0);
                let mut action_before: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGTRAP, &action(), &mut action_before);
                libc::raise(libc::SIGTRAP);
                libc::sigaction(libc::SIGTRAP, &action_before, std::ptr::null_mut());
                libc::sigaltstack(&stack_before, std::ptr::null_mut());
                libc::munmap(mapping, 2 * BLOCK_SIZE);
            }
        })
        .join()
        .expect("run the other thread");
        assert_eq!(SEEN.load(Ordering::SeqCst), libc::SIGTRAP);
    }
}
