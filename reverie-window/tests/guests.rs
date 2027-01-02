/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Programs written for these tests, run as guests and natively.
//!
//! Each of them is this test binary itself: with [`GUEST`] in its environment
//! it runs one of [`GUESTS`] instead of the tests. So the tests need no
//! compiler where they run, and a guest is a function next to its test.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

use std::arch::asm;
use std::arch::naked_asm;
use std::arch::x86_64::__cpuid_count;
use std::arch::x86_64::_xgetbv;
use std::collections::HashMap;
use std::ffi::c_int;
use std::ffi::c_void;
use std::io;
use std::io::BufRead;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::mem::offset_of;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::ExitStatus;
use std::process::Stdio;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;
use std::time::Instant;

use reverie_window_core::window::WINDOW_END;

const RUNNER: &str = env!("CARGO_BIN_EXE_reverie-window");

/// The environment variable that names the guest this binary is to be.
const GUEST: &str = "REVERIE_WINDOW_TEST_GUEST";

/// The guests by name.
const GUESTS: &[(&str, fn())] = &[
    ("registers", registers),
    ("handlers", handlers),
    ("faults", faults),
    ("stack", stack),
    ("deep", deep),
    ("guards", guards),
    ("children", children),
    ("exits", exits),
    ("links", links),
    ("orphans", orphans),
    ("echoes", echoes),
    ("spin", spin),
];

/// The C library calls this before `main`, and so before the test harness
/// starts any thread.
#[used]
#[unsafe(link_section = ".init_array")]
static BE_A_GUEST: extern "C" fn() = be_a_guest;

extern "C" fn be_a_guest() {
    let Ok(name) = std::env::var(GUEST) else {
        return;
    };
    let (_, guest) = GUESTS
        .iter()
        .find(|(known, _)| *known == name)
        .expect("find the guest");
    guest();
    std::process::exit(0);
}

/// This binary as the guest `name`, run natively.
fn native(name: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("find this binary"));
    command.env(GUEST, name).stdin(Stdio::null());
    command
}

/// This binary as the guest `name`, run by the runner.
fn guest(name: &str) -> Command {
    let mut command = Command::new(RUNNER);
    command
        .arg("--")
        .arg(native(name).get_program())
        .env(GUEST, name)
        .stdin(Stdio::null());
    command
}

/// Runs the guest `name` both ways. It checks what it can itself, and ends
/// well only if all of it holds. The rest it prints, and both runs must print
/// the same. The runner names a refused system call in its error output, so
/// equal runs are also runs without one.
#[track_caller]
fn runs_as_natively(name: &str) {
    let native = native(name).output().expect("run natively");
    assert!(native.status.success(), "{native:?}");
    assert!(!native.stdout.is_empty(), "{native:?}");
    assert_eq!(guest(name).output().expect("run as a guest"), native);
}

/// Every register a program can use, but for the stack pointer and the thread
/// pointers.
#[derive(Clone)]
#[repr(C, align(64))]
struct Registers {
    /// RAX, RBX, RCX, RDX, RSI, RDI, RBP, and R8 to R15.
    general: [u64; 15],
    flags: u64,
    /// The extended state in the processor's `XSAVE` layout.
    extended: [u8; 4096],
}

const RAX: usize = 0;
const RCX: usize = 2;
const RDX: usize = 3;
const RSI: usize = 4;
const RDI: usize = 5;
const R11: usize = 10;
const R12: usize = 11;

/// The carry, parity, adjust, zero, sign, direction and overflow flags, and
/// the two that are always set.
const FLAGS: u64 = 0xcd5 | 0x202;
/// Makes the processor check the alignment of every access.
const ALIGNMENT_CHECK: u64 = 1 << 18;

/// The extended state's legacy part: x87 and SSE.
const LEGACY_COMPONENTS: u64 = 0b11;
/// The two components of MPX, which some Intel processors have and Linux has
/// given up. A test can't fill them, as their control register keeps only some
/// of its bits.
const BOUNDS: Range<u32> = 3..5;
/// The component with the rights to pages that have a protection key.
const PROTECTION_KEYS: u32 = 9;
/// The rights a program starts with: no access with any key but the first,
/// which all pages have.
const STARTING_RIGHTS: u32 = 0x5555_5554;
/// Where the 16 XMM registers are in the extended state.
const XMM: Range<usize> = 160..416;

/// Where each component past the legacy part is in the extended state, for
/// those the kernel has switched on. MPX is left out, and so are AMX tiles,
/// which a program has to ask for.
fn components() -> impl Iterator<Item = (u32, Range<usize>)> {
    // SAFETY: the kernel has switched XSAVE on wherever programs may set
    // their thread pointer, which the runner needs.
    let enabled = unsafe { _xgetbv(0) };
    (2..17)
        .filter(move |component| enabled & 1 << component != 0 && !BOUNDS.contains(component))
        .map(|component| {
            let layout = __cpuid_count(0xd, component);
            let start = layout.ebx as usize;
            (component, start..start + layout.eax as usize)
        })
}

impl Registers {
    /// A different value in every register, and others for every `seed`.
    fn filled(seed: u64) -> Self {
        let mut registers = Self {
            general: std::array::from_fn(|index| {
                (0x0101_0101_0101_0101 * (index as u64 + 1)) ^ (seed << 32)
            }),
            flags: FLAGS,
            extended: [0; 4096],
        };
        let image = &mut registers.extended;
        let fill = |bytes: &mut [u8], salt: usize| {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = (seed as usize + salt * 41 + index * 7) as u8;
            }
        };
        // x87: every exception masked, lower precision, rounding toward zero,
        // and all eight registers in use, each ten bytes long.
        image[0..2].copy_from_slice(&0x0e7f_u16.to_le_bytes());
        image[4] = 0xff;
        for index in 0..8 {
            fill(&mut image[32 + 16 * index..][..10], index);
        }
        // SSE: every exception masked and noted, rounding toward zero.
        image[24..28].copy_from_slice(&0x7fbf_u32.to_le_bytes());
        fill(&mut image[XMM], 8);
        let mut present = LEGACY_COMPONENTS;
        for (component, place) in components() {
            present |= 1 << component;
            if component == PROTECTION_KEYS {
                // Another right every other time, for a key that no page has.
                let rights = STARTING_RIGHTS ^ (seed as u32 & 1) << 2;
                image[place][..4].copy_from_slice(&rights.to_le_bytes());
            } else {
                fill(&mut image[place], component as usize);
            }
        }
        image[512..520].copy_from_slice(&present.to_le_bytes());
        registers
    }

    /// Loads all of these registers, makes the system call they ask for, and
    /// checks that it gave `result` and changed nothing that a system call
    /// has to leave alone. `handled` makes the changes that the guest's own
    /// signal handler makes meanwhile.
    fn call(&self, result: u64, handled: impl FnOnce(&mut Self)) {
        let mut after = Self {
            general: [0; 15],
            flags: 0,
            extended: [0; 4096],
        };
        let all = u64::from_le_bytes(self.extended[512..520].try_into().expect("eight bytes"));
        // SAFETY: both point to live registers. The state is one the
        // processor can load, and the system call touches no memory that Rust
        // knows of but what its arguments name.
        let next = unsafe { round_trip(self, &mut after, all) };
        let mut expected = self.clone();
        expected.general[RAX] = result;
        // The processor's `syscall` instruction keeps these two there.
        expected.general[RCX] = next;
        expected.general[R11] = self.flags;
        handled(&mut expected);
        assert_eq!(after.general, expected.general);
        assert_eq!(after.flags, expected.flags);
        // Its MXCSR_MASK says what the processor can do, and isn't state.
        for place in [0..28, 32..416]
            .into_iter()
            .chain(components().map(|(_, place)| place))
        {
            assert_eq!(
                after.extended[place.clone()],
                expected.extended[place.clone()],
                "the extended state at {place:?}"
            );
        }
    }
}

/// Loads `before`, makes the system call it asks for, and stores every
/// register in `after`, with the extended state components `components`.
/// Returns the address after the system call instruction.
#[unsafe(naked)]
unsafe extern "C" fn round_trip(
    before: *const Registers,
    after: *mut Registers,
    components: u64,
) -> u64 {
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
        "push rdx",
        "push rsi",
        "mov eax, edx",
        "shr rdx, 32",
        "xrstor64 [rdi + {extended}]",
        "push qword ptr [rdi + {flags}]",
        "mov rax, [rdi]",
        "mov rbx, [rdi + 8]",
        "mov rcx, [rdi + 16]",
        "mov rdx, [rdi + 24]",
        "mov rsi, [rdi + 32]",
        "mov rbp, [rdi + 48]",
        "mov r8, [rdi + 56]",
        "mov r9, [rdi + 64]",
        "mov r10, [rdi + 72]",
        "mov r11, [rdi + 80]",
        "mov r12, [rdi + 88]",
        "mov r13, [rdi + 96]",
        "mov r14, [rdi + 104]",
        "mov r15, [rdi + 112]",
        "mov rdi, [rdi + 40]",
        "popfq",
        "syscall",
        "2:",
        "push rax",
        "mov rax, [rsp + 8]",
        "mov [rax + 8], rbx",
        "mov [rax + 16], rcx",
        "mov [rax + 24], rdx",
        "mov [rax + 32], rsi",
        "mov [rax + 40], rdi",
        "mov [rax + 48], rbp",
        "mov [rax + 56], r8",
        "mov [rax + 64], r9",
        "mov [rax + 72], r10",
        "mov [rax + 80], r11",
        "mov [rax + 88], r12",
        "mov [rax + 96], r13",
        "mov [rax + 104], r14",
        "mov [rax + 112], r15",
        "pop qword ptr [rax]",
        "pushfq",
        "pop qword ptr [rax + {flags}]",
        "push 0x202",
        "popfq",
        "pop rcx",
        "pop rdx",
        "mov eax, edx",
        "shr rdx, 32",
        "xsave64 [rcx + {extended}]",
        "fninit",
        "ldmxcsr [rsp]",
        "fldcw [rsp + 4]",
        "add rsp, 8",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "lea rax, [rip + 2b]",
        "ret",
        flags = const offset_of!(Registers, flags),
        extended = const offset_of!(Registers, extended),
    )
}

/// Makes system calls with every register in use. Half of the calls make the
/// host copy memory, for which it uses vector registers itself.
fn registers() {
    let sink = std::fs::File::create("/dev/null").expect("open the sink");
    let bytes = [7_u8; 3000];
    let own = [0_u64, 0x5eed];
    // SAFETY: nothing else in this program uses the GS base.
    unsafe {
        libc::syscall(libc::SYS_arch_prctl, 0x1001 /* ARCH_SET_GS */, &own)
    };
    for round in 0..200 {
        let mut before = Registers::filled(round);
        before.flags |= ALIGNMENT_CHECK;
        if round % 2 == 0 {
            before.general[RAX] = libc::SYS_getpid as u64;
            before.call(std::process::id().into(), |_| {});
        } else {
            before.general[RAX] = libc::SYS_write as u64;
            before.general[RDI] = sink.as_raw_fd() as u64;
            before.general[RSI] = bytes.as_ptr() as u64;
            before.general[RDX] = bytes.len() as u64;
            before.call(bytes.len() as u64, |_| {});
        }
    }
    let through_gs: u64;
    // SAFETY: the GS base is the address of `own`.
    unsafe { asm!("mov {}, gs:[8]", out(reg) through_gs, options(nostack, readonly)) };
    assert_eq!(through_gs, own[1]);
    println!("registers kept");
}

#[test]
fn a_system_call_leaves_every_register_alone() {
    runs_as_natively("registers");
}

/// The signal of a push takes a thread out of its guest wherever that is, and
/// the guest goes on with all it had. So that guest, which looks at every
/// register of its own, notices none of them.
#[test]
fn a_push_leaves_every_register_alone() {
    // Runs it and pushes its thread every now and then, if asked to. Returns
    // how often the guest was entered.
    let entries = |pushes: bool| -> usize {
        let mut command = Command::new(RUNNER);
        command
            .args(["--counts", "--"])
            .arg(native("registers").get_program())
            .env(GUEST, "registers")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut runner = Running(command.spawn().expect("start the runner"));
        while pushes && runner.0.try_wait().expect("ask for the runner").is_none() {
            if let Some(thread) = runner.find_guests_thread() {
                let thread = thread.file_name().and_then(|name| name.to_str());
                let thread: libc::pid_t =
                    thread.and_then(|name| name.parse().ok()).expect("its id");
                // SAFETY: the runner is this test's own child, and hasn't been
                // waited for. At worst the thread is gone.
                unsafe { libc::syscall(libc::SYS_tgkill, runner.pid(), thread, libc::SIGURG) };
            }
            // The guest gets somewhere before the next one.
            std::thread::sleep(Duration::from_micros(50));
        }
        let (mut output, mut counts) = (String::new(), String::new());
        let (stdout, stderr) = (runner.0.stdout.take(), runner.0.stderr.take());
        stdout
            .expect("its output")
            .read_to_string(&mut output)
            .expect("read its output");
        stderr
            .expect("its counts")
            .read_to_string(&mut counts)
            .expect("read its counts");
        assert!(
            runner.0.wait().expect("wait for the runner").success(),
            "{counts}"
        );
        assert_eq!(output, "registers kept\n");
        let counts = counts
            .strip_prefix("reverie-window: ")
            .expect("only the counts");
        let (entries, _) = counts.split_once(" entries").expect("a number of entries");
        entries.parse().expect("a number")
    };
    let undisturbed = entries(false);
    let mut more = 0;
    for _ in 0..100 {
        more += entries(true).saturating_sub(undisturbed);
        if more >= 20 {
            return;
        }
    }
    panic!("only {more} pushes found the guest running");
}

/// How often [`use_every_register`] ran.
static HANDLED: AtomicU64 = AtomicU64::new(0);

/// This thread's protection key rights, where the processor has them.
fn key_rights() -> Option<u32> {
    let keys = components().any(|(component, _)| component == PROTECTION_KEYS);
    keys.then(|| {
        let rights: u32;
        // SAFETY: a program may read them where the kernel has switched them
        // on.
        unsafe {
            asm!("rdpkru", in("ecx") 0, out("eax") rights, out("edx") _, options(nomem, nostack))
        };
        rights
    })
}

/// What a handler does here first: it finds the rights that programs start
/// with, and uses every register for something else.
fn use_every_register() {
    assert!(key_rights().is_none_or(|rights| rights == STARTING_RIGHTS));
    let round = HANDLED.fetch_add(1, SeqCst);
    let mut other = Registers::filled(round + 1001);
    other.general[RAX] = libc::SYS_getpid as u64;
    other.call(std::process::id().into(), |_| {});
}

/// A handler that changes two registers in the frame it returns to.
extern "C" fn change_the_frame(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    use_every_register();
    // SAFETY: the kernel gives a handler these two, and the frame's extended
    // state starts with the legacy part.
    unsafe {
        assert_eq!((*info).si_signo, signal);
        assert_eq!((*info).si_code, libc::SI_USER);
        assert_eq!((*info).si_pid() as u32, std::process::id());
        let machine = &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext;
        machine.gregs[libc::REG_R12 as usize] ^= 1;
        (*machine.fpregs)._xmm[3].element[0] ^= 1;
    }
    let mark = 0_u8;
    assert!(alternate_stack().contains(&(&raw const mark as usize)));
}

/// A handler whose frame then holds no extended state.
extern "C" fn drop_the_state(_: c_int, _: *mut libc::siginfo_t, context: *mut c_void) {
    use_every_register();
    // SAFETY: the kernel gives a handler its frame.
    unsafe { (*context.cast::<libc::ucontext_t>()).uc_mcontext.fpregs = std::ptr::null_mut() };
}

/// This thread's alternate signal stack.
fn alternate_stack() -> Range<usize> {
    // SAFETY: zeros are a valid stack_t, and the call only writes it.
    let stack = unsafe {
        let mut stack: libc::stack_t = std::mem::zeroed();
        libc::sigaltstack(std::ptr::null(), &mut stack);
        stack
    };
    stack.ss_sp as usize..stack.ss_sp as usize + stack.ss_size
}

/// Makes `handler` the handler of `signal`, on an alternate stack.
fn handle(signal: c_int, handler: extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void)) {
    if alternate_stack().is_empty() {
        let stack = Box::leak(vec![0_u8; 128 * 1024].into_boxed_slice());
        let stack = libc::stack_t {
            ss_sp: stack.as_mut_ptr().cast(),
            ss_flags: 0,
            ss_size: stack.len(),
        };
        // SAFETY: the stack is never used for anything else.
        assert_eq!(
            unsafe { libc::sigaltstack(&stack, std::ptr::null_mut()) },
            0
        );
    }
    // SAFETY: a zeroed action is a valid one, and the handler has the type
    // that SA_SIGINFO asks for.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as *const () as usize;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        assert_eq!(libc::sigaction(signal, &action, std::ptr::null_mut()), 0);
    }
}

/// Sends itself signals with every register in use.
fn handlers() {
    let sending = |signal: c_int, round: u64| {
        let mut before = Registers::filled(round);
        before.general[RAX] = libc::SYS_kill as u64;
        before.general[RDI] = std::process::id().into();
        before.general[RSI] = signal as u64;
        before
    };
    handle(libc::SIGUSR1, change_the_frame);
    for round in 0..50 {
        sending(libc::SIGUSR1, round).call(0, |expected| {
            expected.general[R12] ^= 1;
            expected.extended[XMM][3 * 16] ^= 1;
        });
    }
    // The program then goes on with the state that programs start with.
    handle(libc::SIGUSR2, drop_the_state);
    sending(libc::SIGUSR2, 51).call(0, |expected| {
        let image = &mut expected.extended;
        image[..416].fill(0);
        image[..2].copy_from_slice(&0x37f_u16.to_le_bytes());
        image[24..28].copy_from_slice(&0x1f80_u32.to_le_bytes());
        for (component, place) in components() {
            image[place.clone()].fill(0);
            if component == PROTECTION_KEYS {
                image[place][..4].copy_from_slice(&STARTING_RIGHTS.to_le_bytes());
            }
        }
    });
    println!("{} signals handled", HANDLED.load(SeqCst));
}

#[test]
fn a_handler_returns_to_the_registers_in_its_frame() {
    runs_as_natively("handlers");
}

/// Where a faulting instruction is, and where its program goes on.
static FAULT: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Says what a fault's handler is told, and goes on after the instruction.
extern "C" fn skip_the_fault(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    // SAFETY: the kernel gives a handler these two.
    let (code, address, registers) = unsafe {
        (
            (*info).si_code,
            (*info).si_addr() as u64,
            &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext.gregs,
        )
    };
    let [instruction, next] = &FAULT;
    let address = if address == instruction.load(SeqCst) {
        "the instruction".to_owned()
    } else {
        format!("{address:#x}")
    };
    println!(
        "signal {signal}, code {code}, at {address}, processor exception {}",
        registers[libc::REG_TRAPNO as usize]
    );
    registers[libc::REG_RIP as usize] = next.load(SeqCst) as i64;
}

/// Opens the page a write failed in, so that the write works the second time.
extern "C" fn open_the_page(signal: c_int, info: *mut libc::siginfo_t, _: *mut c_void) {
    // SAFETY: the page at the address is this guest's own.
    unsafe {
        println!("signal {signal}, code {}", (*info).si_code);
        let page = (*info).si_addr().map_addr(|address| address & !0xfff);
        assert_eq!(
            libc::mprotect(page, 4096, libc::PROT_READ | libc::PROT_WRITE),
            0
        );
    }
}

/// Runs an instruction that faults, with its and the next one's address in
/// [`FAULT`].
macro_rules! faulting {
    ($instruction:literal) => {
        // SAFETY: the instruction faults, and the handler goes on after it.
        unsafe {
            asm!(
                "lea {address}, [rip + 2f]",
                "mov [{fault}], {address}",
                "lea {address}, [rip + 3f]",
                "mov [{fault} + 8], {address}",
                "2:",
                $instruction,
                "3:",
                address = out(reg) _,
                fault = in(reg) FAULT.as_ptr(),
                in("rax") (1_u64 << 63) | 0x10,
                in("rcx") 0,
                in("rdx") 0,
            )
        }
    };
}

/// Makes every kind of fault a program can, and handles each.
fn faults() {
    for signal in [libc::SIGSEGV, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP] {
        handle(signal, skip_the_fault);
    }
    faulting!("mov ecx, dword ptr [0x10]");
    faulting!("mov ecx, dword ptr [rax]");
    faulting!("hlt");
    faulting!("ud2");
    faulting!("div ecx");
    faulting!("int3");
    handle(libc::SIGSEGV, open_the_page);
    // SAFETY: the mapping is new, and the write to it faults and is made
    // again once the handler has opened the page.
    let written = unsafe {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let page = libc::mmap(std::ptr::null_mut(), 8192, libc::PROT_READ, flags, -1, 0);
        assert_ne!(page, libc::MAP_FAILED);
        let place = page.cast::<u32>().add(1030);
        assert_eq!(place.read_volatile(), 0);
        place.write_volatile(77);
        place.read_volatile()
    };
    println!("then wrote {written}");
}

#[test]
fn a_guest_handles_its_own_faults() {
    runs_as_natively("faults");
}

/// Asks the C library where this thread's stack is. For a program's first
/// thread it looks that up in `/proc/self/maps`.
fn stack() {
    let (mut start, mut size) = (std::ptr::null_mut(), 0);
    // SAFETY: zeros are a valid attribute object to fill in, and the calls
    // write nothing else but the two values.
    unsafe {
        let mut attributes: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(
            libc::pthread_getattr_np(libc::pthread_self(), &mut attributes),
            0
        );
        assert_eq!(
            libc::pthread_attr_getstack(&attributes, &mut start, &mut size),
            0
        );
        libc::pthread_attr_destroy(&mut attributes);
    }
    let mark = 0_u8;
    let stack = start as usize..start as usize + size;
    assert!(stack.contains(&(&raw const mark as usize)), "{stack:x?}");
    println!("this stack is where the C library says");
}

#[test]
fn a_guest_finds_its_own_stack() {
    runs_as_natively("stack");
}

/// The code of the last fault that [`go_on`] handled.
static CODE: AtomicU64 = AtomicU64::new(0);

/// Goes on after a read that faulted.
extern "C" fn go_on(_: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    // SAFETY: the kernel gives a handler these two.
    unsafe {
        CODE.store((*info).si_code as u64, SeqCst);
        let registers = &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext.gregs;
        registers[libc::REG_RIP as usize] = FAULT[1].load(SeqCst) as i64;
    }
}

/// The word at `address`, or the code of the fault if it can't be read.
fn read_at(address: usize) -> Result<u64, u64> {
    CODE.store(0, SeqCst);
    let mut word: u64;
    // SAFETY: this reads an integer, and a fault only skips the read.
    unsafe {
        asm!(
            "lea {word}, [rip + 2f]",
            "mov [{fault} + 8], {word}",
            "mov {word}, [{address}]",
            "2:",
            word = out(reg) word,
            address = in(reg) address,
            fault = in(reg) FAULT.as_ptr(),
        )
    };
    match CODE.load(SeqCst) {
        0 => Ok(word),
        code => Err(code),
    }
}

/// Makes a system call with the stack pointer at `stack`.
///
/// # Safety
///
/// Nothing may use the stack at `stack` or below it, and the call must be
/// sound with these arguments.
unsafe fn call_at(stack: usize, number: libc::c_long, arguments: [usize; 3]) -> isize {
    let result: isize;
    // SAFETY: the caller answers for the stack and for the call.
    unsafe {
        asm!(
            "xchg rsp, {stack}",
            "syscall",
            "mov rsp, {stack}",
            stack = inout(reg) stack => _,
            inlateout("rax") number as isize => result,
            in("rdi") arguments[0],
            in("rsi") arguments[1],
            in("rdx") arguments[2],
            lateout("rcx") _,
            lateout("r11") _,
        )
    };
    result
}

/// Where the stack was when [`note_the_stack`] ran.
static STACK: AtomicU64 = AtomicU64::new(0);

extern "C" fn note_the_stack(_: c_int) {
    let mark = 0_u8;
    STACK.store(&raw const mark as u64, SeqCst);
}

/// Uses more and more of its stack, and some that its limit doesn't allow.
fn deep() {
    const MIB: usize = 1 << 20;
    const STEP: usize = 128 * 1024;
    let limit = |size: usize| {
        // SAFETY: both calls only use this limit, and zeros are one.
        unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_STACK, &mut limit), 0);
            limit.rlim_cur = size as libc::rlim_t;
            assert_eq!(libc::setrlimit(libc::RLIMIT_STACK, &limit), 0);
        }
    };
    let mark = 0_u8;
    let here = &raw const mark as usize;
    handle(libc::SIGSEGV, go_on);
    limit(8 * MIB);
    println!("7 MiB down: {:?}", read_at(here - 7 * MIB));
    println!("9 MiB down: {:?}", read_at(here - 9 * MIB));
    limit(64 * MIB);
    println!(
        "9 MiB down, as its limit allows: {:?}",
        read_at(here - 9 * MIB)
    );
    println!("66 MiB down: {:?}", read_at(here - 66 * MIB));
    // A limit in the middle of a step, counted from the end of the stack.
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read the mappings");
    let stack: Vec<usize> = maps
        .lines()
        .find(|line| line.ends_with("[stack]"))
        .expect("find the stack")
        .split(['-', ' '])
        .take(2)
        .map(|address| usize::from_str_radix(address, 16).expect("read an address"))
        .collect();
    let [start, end] = stack[..] else {
        panic!("a mapping from {stack:x?}")
    };
    println!("it is mapped that far: {}", start <= here - 9 * MIB);
    let lowest = ((here - 20 * MIB) & !(STEP - 1)) + STEP / 2;
    limit(end - lowest);
    println!("just within a limit: {:?}", read_at(lowest + 8192));
    println!("just past it: {:?}", read_at(lowest - 8));
    limit(64 * MIB);

    // The kernel writes to stack the program hasn't touched yet, for a system
    // call and for a signal, whose frame reaches below the next step.
    let (input, mut output) = io::pipe().expect("make a pipe");
    output.write_all(b"written").expect("fill the pipe");
    let buffer = here - 30 * MIB;
    // SAFETY: nothing uses the stack that far down. The read writes there, and
    // the signal's handler runs there.
    unsafe {
        let arguments = [input.as_raw_fd() as usize, buffer, 7];
        let read = call_at(buffer, libc::SYS_read, arguments);
        let text = read_at(buffer).map(u64::to_le_bytes);
        println!("{read} bytes read 30 MiB down: {text:?}");
        libc::signal(libc::SIGUSR1, note_the_stack as *const () as usize);
        let stack = ((here - 40 * MIB) & !(STEP - 1)) + 64;
        let arguments = [std::process::id() as usize, libc::SIGUSR1 as usize, 0];
        let sent = call_at(stack, libc::SYS_kill, arguments);
        let below = stack as u64 - STACK.load(SeqCst);
        println!("{sent}, and the handler ran there: {}", below < MIB as u64);

        // A function that calls no other may have its buffer below the stack
        // pointer, where the next step begins.
        output.write_all(b"written").expect("fill the pipe again");
        let stack = (here - 45 * MIB) & !(STEP - 1);
        let arguments = [input.as_raw_fd() as usize, stack - 128, 7];
        let read = call_at(stack, libc::SYS_read, arguments);
        let text = read_at(stack - 128).map(u64::to_le_bytes);
        println!("{read} bytes read into the red zone: {text:?}");
    }

    // A page closed at the lower end of the stack stays one when it grows.
    let low = (here - 50 * MIB) & !(STEP - 1);
    println!("50 MiB down: {:?}", read_at(low));
    let protect = |protection: c_int| {
        let place = std::ptr::with_exposed_provenance_mut(low);
        // SAFETY: nothing uses the stack that far down.
        assert_eq!(unsafe { libc::mprotect(place, 4096, protection) }, 0);
    };
    protect(libc::PROT_NONE);
    println!("a closed page: {:?}", read_at(low));
    println!("below it: {:?}", read_at(low - 8));
    protect(libc::PROT_READ | libc::PROT_WRITE);
    // SAFETY: as above.
    unsafe { std::ptr::with_exposed_provenance_mut::<u64>(low).write_volatile(7) };
    println!("open again: {:?}", read_at(low));
    println!("below it: {:?}", read_at(low - 8));
    protect(libc::PROT_NONE);
    // What the program gives back comes again when it's touched, and empty.
    let given = low + 4096;
    // SAFETY: as above.
    unsafe {
        std::ptr::with_exposed_provenance_mut::<u64>(given).write_volatile(8);
        let place = std::ptr::with_exposed_provenance_mut(given);
        assert_eq!(libc::munmap(place, 4096), 0);
    }
    println!("given back: {:?}", read_at(given));
    println!("the closed page below: {:?}", read_at(low));
}

#[test]
fn a_stack_grows_as_far_as_its_limit() {
    runs_as_natively("deep");
}

/// How the guest `guards` ends where the kernel has no guard pages.
const NO_GUARDS: i32 = 3;

/// Touches a page that it has put a guard on, and has the kernel read it.
fn guards() {
    // `madvise` has these since Linux 6.13.
    const INSTALL: c_int = 102;
    const REMOVE: c_int = 103;
    const PAGE: usize = 4096;
    handle(libc::SIGSEGV, go_on);
    // SAFETY: the mapping is new.
    let start = unsafe {
        let access = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let pages = libc::mmap(std::ptr::null_mut(), 3 * PAGE, access, flags, -1, 0);
        assert_ne!(pages, libc::MAP_FAILED);
        pages.cast::<u8>().write_bytes(7, 3 * PAGE);
        pages.expose_provenance()
    };
    let guard = start + PAGE;
    let advise = |advice: c_int| {
        let page = std::ptr::with_exposed_provenance_mut(guard);
        // SAFETY: nothing but the reads below uses the page.
        unsafe { libc::madvise(page, PAGE, advice) }
    };
    let around = || [guard - 8, guard, guard + PAGE].map(read_at);
    let (open, closed) = (Ok(u64::from_ne_bytes([7; 8])), Err(1));

    if advise(INSTALL) != 0 {
        std::process::exit(NO_GUARDS);
    }
    assert_eq!(around(), [open, closed, open]);
    let (_input, output) = io::pipe().expect("make a pipe");
    // SAFETY: the kernel reads one byte there, or refuses to.
    let written = unsafe {
        let page = std::ptr::with_exposed_provenance(guard);
        libc::write(output.as_raw_fd(), page, 1)
    };
    let error = io::Error::last_os_error().raw_os_error();
    assert_eq!((written, error), (-1, Some(libc::EFAULT)));

    // The mapping changes, and a child gets a copy of it. The guard stays.
    let place = std::ptr::with_exposed_provenance_mut(start);
    // SAFETY: nothing writes to these pages any more.
    assert_eq!(
        unsafe { libc::mprotect(place, 3 * PAGE, libc::PROT_READ) },
        0
    );
    assert_eq!(around(), [open, closed, open]);
    let Some(child) = fork() else {
        assert_eq!(around(), [open, closed, open]);
        std::process::exit(0);
    };
    assert_eq!(exit_status(child), Some(0));

    assert_eq!(advise(REMOVE), 0);
    assert_eq!(around(), [open, Ok(0), open]);
}

#[test]
fn a_guest_cannot_touch_a_guard_page() {
    let ends_well = |mut command: Command| {
        let output = command.output().expect("run it");
        assert!(output.status.success(), "{output:?}");
    };
    ends_well(guest("guards"));
    // An older kernel has none to check the guest's expectations with.
    let status = native("guards").status().expect("run it natively");
    if status.code() != Some(NO_GUARDS) {
        ends_well(native("guards"));
    }
}

/// Starts a `vfork` child that stores `value` and exits with it.
#[unsafe(naked)]
unsafe extern "C" fn vfork_and_store(place: *mut u32, value: u32) -> libc::pid_t {
    naked_asm!(
        // The child runs on this stack too, and so leaves it alone.
        "mov r8, rdi",
        "mov eax, {vfork}",
        "syscall",
        "test eax, eax",
        "jnz 2f",
        "mov [r8], esi",
        "mov edi, esi",
        "mov eax, {exit}",
        "syscall",
        "2:",
        "ret",
        vfork = const libc::SYS_vfork,
        exit = const libc::SYS_exit,
    )
}

/// Waits for the child `pid`, and returns how it ended.
fn wait_for(pid: libc::pid_t) -> io::Result<ExitStatus> {
    let mut status = 0;
    loop {
        // SAFETY: the call only writes the status.
        if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
            return Ok(ExitStatus::from_raw(status));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Waits for the child `pid`, and returns its exit status.
fn exit_status(pid: libc::pid_t) -> Option<i32> {
    wait_for(pid).expect("wait for the child").code()
}

/// Starts children that share this program's memory, and one that has a copy.
fn children() {
    let output = Command::new("/bin/echo")
        .arg("a program in a child")
        .output()
        .expect("run a program");
    print!("{}", String::from_utf8_lossy(&output.stdout));
    // The C library's child says through the memory it shares with its parent
    // why it couldn't run the program.
    let error = Command::new("/no/such/program")
        .spawn()
        .expect_err("run a program that isn't there");
    println!("{error}");

    let mut place = 1_u32;
    // SAFETY: the child only stores to the place and exits, and this program
    // goes on after that.
    let child = unsafe { vfork_and_store(&mut place, 5) };
    // SAFETY: the place is live. The compiler can't know that it changed.
    let stored = unsafe { (&raw const place).read_volatile() };
    println!("vfork: {stored}, exit {:?}", exit_status(child));

    // SAFETY: this program has one thread.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: the place is live.
        unsafe { (&raw mut place).write_volatile(9) };
        std::process::exit(6);
    }
    let exit = exit_status(child);
    // SAFETY: as above.
    let stored = unsafe { (&raw const place).read_volatile() };
    println!("fork: {stored}, exit {exit:?}");
}

#[test]
fn a_child_has_its_parents_memory_or_a_copy_of_it() {
    runs_as_natively("children");
}

/// The process the last `SIGCHLD` was about.
static ENDED: AtomicU64 = AtomicU64::new(0);

/// Says what a parent is told about a child's end.
extern "C" fn a_child_ended(_: c_int, info: *mut libc::siginfo_t, _: *mut c_void) {
    // SAFETY: the kernel gives a handler this, and the signal is a SIGCHLD.
    let (code, pid, status) = unsafe { ((*info).si_code, (*info).si_pid(), (*info).si_status()) };
    ENDED.store(pid as u64, SeqCst);
    println!("told: code {code}, status {status}");
}

/// Starts a child that does nothing but `end`, and returns once it has ended.
fn a_child_that(end: fn()) {
    // SAFETY: this program has one thread.
    let child = unsafe { libc::fork() };
    if child == 0 {
        end();
        unreachable!("the child has ended");
    }
    println!("waited: {:?}", wait_for(child));
    println!("told about it: {}", ENDED.load(SeqCst) == child as u64);
}

/// Has children while it handles `SIGCHLD`, blocks it, and ignores it.
fn exits() {
    handle(libc::SIGCHLD, a_child_ended);
    a_child_that(|| std::process::exit(3));
    // SAFETY: the signal has its default action, which ends the child.
    a_child_that(|| unsafe {
        libc::raise(libc::SIGTERM);
    });

    let block = |how| {
        // SAFETY: zeros are a valid set to initialize, and the calls touch
        // nothing else.
        unsafe {
            let mut signals: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut signals);
            libc::sigaddset(&mut signals, libc::SIGCHLD);
            assert_eq!(libc::sigprocmask(how, &signals, std::ptr::null_mut()), 0);
        }
    };
    block(libc::SIG_BLOCK);
    a_child_that(|| std::process::exit(4));
    block(libc::SIG_UNBLOCK);
    println!("unblocked");

    // SAFETY: this only sets the signal's action.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    a_child_that(|| std::process::exit(5));
}

/// The handler runs before the wait that finds the child returns, and the
/// child of a parent that ignores the signal leaves nothing to wait for.
#[test]
fn a_parent_is_told_when_its_child_ends() {
    runs_as_natively("exits");
}

/// Starts a child process, and returns its pid, or nothing in the child.
fn fork() -> Option<libc::pid_t> {
    // SAFETY: this program has one thread.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "{}", io::Error::last_os_error());
    (child != 0).then_some(child)
}

/// Waits until `parent` isn't this process's parent any more, and says so.
fn orphaned(who: &str, parent: u32) {
    let mut left = 10_000;
    while std::os::unix::process::parent_id() == parent {
        assert!(left > 0, "{who} never got another parent");
        left -= 1;
        std::thread::sleep(Duration::from_millis(1));
    }
    println!("{who} is an orphan");
}

/// Waits until every other end of `pipe` is closed.
fn closed(mut pipe: io::PipeReader) {
    assert_eq!(pipe.read(&mut [0]).expect("read a pipe"), 0);
}

/// Has children that end and leave children of their own behind.
fn orphans() {
    // One that has ended already when its parent does.
    let Some(parent) = fork() else {
        let Some(child) = fork() else {
            std::process::exit(7);
        };
        // SAFETY: zeros are a valid siginfo_t to write to. The child stays
        // one to wait for.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let options = libc::WEXITED | libc::WNOWAIT;
            let waited = libc::waitid(libc::P_PID, child as u32, &mut info, options);
            assert_eq!((waited, info.si_status()), (0, 7));
        }
        std::process::exit(1);
    };
    println!("left a dead child: {:?}", exit_status(parent));

    // One that lives on, and then leaves a child behind itself.
    let (go_on, go) = io::pipe().expect("make a pipe");
    let (ended, end) = io::pipe().expect("make a pipe");
    let Some(parent) = fork() else {
        let parent = std::process::id();
        if fork().is_none() {
            drop(go);
            closed(go_on);
            orphaned("the child", parent);
            let child = std::process::id();
            if fork().is_none() {
                orphaned("its child", child);
            }
        }
        std::process::exit(2);
    };
    println!("left a living child: {:?}", exit_status(parent));
    drop((go, end));
    closed(ended);
    // SAFETY: the call writes nothing.
    let other = unsafe { libc::waitpid(-1, std::ptr::null_mut(), 0) };
    println!("nobody else: {other}, {}", io::Error::last_os_error());

    // One that outlives this program.
    let parent = std::process::id();
    if fork().is_none() {
        orphaned("the last child", parent);
        return;
    }
    println!("done");
}

/// Linux gives a process whose parent ends to an init, which waits for it.
/// The run goes on until all of them have ended.
#[test]
fn a_child_that_outlives_its_parent_goes_on() {
    runs_as_natively("orphans");
}

/// Reads the links Linux keeps for a process, by every name they have.
fn links() {
    let file = std::fs::File::open("/etc/passwd").expect("open a file");
    let own = std::process::id();
    for (what, link) in [
        ("program", "/proc/self/exe".to_owned()),
        ("program", "//proc/./thread-self//exe".to_owned()),
        ("program", format!("/proc/{own}/exe")),
        ("directory", "/proc/self/cwd".to_owned()),
        ("input", "/dev/fd/0".to_owned()),
        ("file", format!("/proc/self/fd/{}", file.as_raw_fd())),
        ("no file", "/proc/self/fd/999".to_owned()),
    ] {
        println!("{what}: {:?}", std::fs::read_link(link));
    }
    let program = Command::new("/bin/readlink")
        .arg("/proc/self/exe")
        .output()
        .expect("run a program");
    print!("another: {}", String::from_utf8_lossy(&program.stdout));

    let mut text = [0_u8; 8];
    for (place, size) in [
        (text.as_mut_ptr(), 4),
        (text.as_mut_ptr(), 0),
        (std::ptr::null_mut(), 4),
    ] {
        // SAFETY: the kernel writes at most `size` bytes, or refuses the
        // address.
        let read = unsafe { libc::readlink(c"/proc/self/exe".as_ptr(), place.cast(), size) };
        let error = (read < 0).then(io::Error::last_os_error);
        println!("{size} bytes of it: {read} {error:?}");
    }
    println!("they are {text:?}");
}

#[test]
fn a_guest_reads_the_links_linux_keeps_for_it() {
    runs_as_natively("links");
}

/// Computes without end, and never makes a system call again.
fn spin() {
    println!("ready");
    loop {
        std::hint::spin_loop();
    }
}

/// A runner that doesn't outlive its test.
struct Running(Child);

impl Running {
    /// Starts one whose guest computes, and waits until it does.
    fn spinning() -> Self {
        let mut command = guest("spin");
        // SAFETY: both calls may be made between fork and exec, and zeros are a
        // limit.
        unsafe {
            command.pre_exec(|| {
                // Some of these runners end by a signal that dumps core. A
                // limit of 1 keeps even a program from getting the dump. Where
                // the limit is lower already, it can't be raised to that.
                let mut limit: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(libc::RLIMIT_CORE, &mut limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
                limit.rlim_max = limit.rlim_max.min(1);
                limit.rlim_cur = limit.rlim_max;
                match libc::setrlimit(libc::RLIMIT_CORE, &limit) {
                    0 => Ok(()),
                    _ => Err(io::Error::last_os_error()),
                }
            })
        };
        let mut runner = Self(
            command
                .stdout(Stdio::piped())
                .spawn()
                .expect("start the runner"),
        );
        let mut line = String::new();
        BufReader::new(runner.0.stdout.take().expect("the runner's output"))
            .read_line(&mut line)
            .expect("read the guest's line");
        assert_eq!(line, "ready\n");
        runner
    }

    fn pid(&self) -> libc::pid_t {
        self.0.id() as libc::pid_t
    }

    /// The thread that runs the guest, as a directory in `/proc`.
    fn guests_thread(&self) -> PathBuf {
        self.find_guests_thread().expect("find the guest's thread")
    }

    /// What `/proc` says of that thread.
    fn status(&self) -> String {
        std::fs::read_to_string(self.guests_thread().join("status"))
            .expect("read the status of the guest's thread")
    }

    /// Sends `signal` to that thread.
    fn signal_guests_thread(&self, signal: c_int) {
        let thread: libc::pid_t = self
            .guests_thread()
            .file_name()
            .and_then(|name| name.to_str()?.parse().ok())
            .expect("read the thread's id");
        // SAFETY: the runner is this test's own child, and hasn't been waited
        // for, and the thread is the runner's.
        let sent = unsafe { libc::syscall(libc::SYS_tgkill, self.pid(), thread, signal) };
        assert_eq!(sent, 0);
    }

    /// The thread that runs the guest, if there is one.
    fn find_guests_thread(&self) -> Option<PathBuf> {
        std::fs::read_dir(format!("/proc/{}/task", self.pid()))
            .expect("list the runner's threads")
            .map(|task| task.expect("read a thread's entry").path())
            .find(|task| {
                std::fs::read_to_string(task.join("comm")).is_ok_and(|name| name == "guest-1\n")
            })
    }

    /// The signal that ends it, which it has had already. A minute without an
    /// end means it won't come.
    fn ending(&mut self) -> Option<c_int> {
        for _ in 0..6000 {
            if let Some(status) = self.0.try_wait().expect("wait for the runner") {
                return status.signal();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
}

/// The signals that a thread doesn't block, by its `status` in `/proc`.
fn open_signals(status: &str) -> Vec<c_int> {
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigBlk:"))
        .expect("find its signal mask");
    let blocked = u64::from_str_radix(mask.trim(), 16).expect("read its signal mask");
    (1..=64)
        .filter(|signal| blocked & 1 << (signal - 1) == 0)
        .collect()
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A signal for the runner must not interrupt a guest: its handler would start
/// on the guest's stack, with the guest's thread pointer. It still reaches the
/// runner.
#[test]
fn a_guest_gets_no_signal_of_the_runners() {
    let mut runner = Running::spinning();
    let expected = [
        libc::SIGILL,
        libc::SIGTRAP,
        libc::SIGBUS,
        libc::SIGFPE,
        libc::SIGKILL,
        libc::SIGSEGV,
        libc::SIGSTOP,
        // What takes a thread out of its guest.
        libc::SIGURG,
        libc::SIGSYS,
        // The C library needs these two for itself.
        32,
        33,
    ];
    assert_eq!(open_signals(&runner.status()), expected);

    // SAFETY: the runner is this test's own child, and hasn't been waited for.
    assert_eq!(unsafe { libc::kill(runner.pid(), libc::SIGTERM) }, 0);
    assert_eq!(runner.ending(), Some(libc::SIGTERM));
}

/// Gives back each line it reads.
fn echoes() {
    for line in io::stdin().lines() {
        println!("{}", line.expect("read a line"));
    }
}

/// How often a thread has gone to sleep, once it sleeps.
fn naps(runner: &Running) -> u64 {
    loop {
        let status = runner.status();
        if status.contains("State:\tS") {
            let naps = status
                .lines()
                .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
                .expect("find how often it slept");
            return naps.trim().parse().expect("read how often it slept");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The signal of a push also has to reach a thread whose guest waits in a
/// system call, where it ends the host's call. Nobody wants this guest back,
/// so it waits again, and gets what it waited for.
#[test]
fn a_push_isnt_kept_from_a_guest_that_waits() {
    let mut command = guest("echoes");
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut runner = Running(command.spawn().expect("start the runner"));
    let mut input = runner.0.stdin.take().expect("the guest's input");
    let mut output = BufReader::new(runner.0.stdout.take().expect("the guest's output"));
    let mut echo = |line: &str| {
        input.write_all(line.as_bytes()).expect("write a line");
        let mut back = String::new();
        output.read_line(&mut back).expect("read it back");
        assert_eq!(back, line);
    };
    echo("a line\n");
    // It waits for another line, which doesn't come.
    let before = naps(&runner);
    let status = runner.status();
    assert!(open_signals(&status).contains(&libc::SIGURG), "{status}");
    runner.signal_guests_thread(libc::SIGURG);
    let start = Instant::now();
    while naps(&runner) == before {
        assert!(start.elapsed().as_secs() < 60, "it sleeps through a push");
    }
    echo("another line\n");
}

/// The runner handles the signals of faults, its own and its guests'. One that
/// somebody sent is no fault, and ends the runner as it would any program.
#[test]
fn a_fault_signal_somebody_sent_ends_the_runner() {
    for signal in [libc::SIGTRAP, libc::SIGSEGV, libc::SIGSYS] {
        let mut runner = Running::spinning();
        // SAFETY: as above.
        assert_eq!(unsafe { libc::kill(runner.pid(), signal) }, 0);
        assert_eq!(runner.ending(), Some(signal), "sent to the process");

        let mut runner = Running::spinning();
        runner.signal_guests_thread(signal);
        assert_eq!(runner.ending(), Some(signal), "sent to the guest's thread");
    }
}

/// The system calls of a program and its threads, as the kernel sees them.
#[derive(Debug, Default)]
struct Calls {
    /// Calls from an address a guest can have that a seccomp filter refused.
    refused: usize,
    /// Calls from such an address that the kernel carried out.
    carried_out: usize,
    /// New processes, and programs run after the first.
    processes: usize,
}

/// Runs `command` to its end, and has the kernel stop it at every system call.
fn watch(command: &mut Command) -> Calls {
    const GUEST_ADDRESSES: Range<u64> = 0..WINDOW_END;
    const VSYSCALL_PAGE: Range<u64> = 0xffff_ffff_ff60_0000..0xffff_ffff_ff60_1000;
    const OPTIONS: c_int = libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACEEXEC
        | libc::PTRACE_O_EXITKILL;

    // SAFETY: the closure only makes a system call, which may run between
    // fork and exec.
    unsafe {
        command.pre_exec(|| match libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    let first = command
        .stdout(Stdio::null())
        .spawn()
        .expect("start the program")
        .id() as libc::pid_t;
    let mut calls = Calls::default();
    // The threads seen so far, each with whether it is in a system call that
    // came from a guest's address.
    let mut threads = HashMap::new();
    let mut ended = None;
    loop {
        let mut status = 0;
        // SAFETY: this only writes the status. It waits for no child of
        // another test, which runs on a thread of its own.
        let thread = unsafe { libc::waitpid(-1, &mut status, libc::__WALL | libc::__WNOTHREAD) };
        if thread == -1 {
            break;
        }
        if !libc::WIFSTOPPED(status) {
            // Its last call ended it, and so was carried out.
            calls.carried_out += usize::from(threads.remove(&thread) == Some(true));
            if thread == first {
                ended = Some(ExitStatus::from_raw(status));
            }
            continue;
        }
        let signal = libc::WSTOPSIG(status);
        let mut deliver = 0;
        // SAFETY: the thread is stopped and this thread traces it. Every
        // pointer is to a live value of the type the request asks for.
        unsafe {
            if let std::collections::hash_map::Entry::Vacant(new) = threads.entry(thread) {
                // Stopped after its exec, or where its creator made it.
                new.insert(false);
                if thread == first {
                    assert_ne!(
                        libc::ptrace(libc::PTRACE_SETOPTIONS, thread, 0, OPTIONS),
                        -1
                    );
                }
            } else if signal == libc::SIGTRAP | 0x80 {
                let mut info: libc::ptrace_syscall_info = std::mem::zeroed();
                let size = size_of_val(&info);
                let got = libc::ptrace(libc::PTRACE_GET_SYSCALL_INFO, thread, size, &mut info);
                assert_ne!(got, -1, "{}", io::Error::last_os_error());
                if info.op == libc::PTRACE_SYSCALL_INFO_ENTRY {
                    let address = info.instruction_pointer;
                    let guests =
                        GUEST_ADDRESSES.contains(&address) || VSYSCALL_PAGE.contains(&address);
                    calls.carried_out += usize::from(threads.insert(thread, guests) == Some(true));
                }
            } else if status >> 16 != 0 {
                // A new thread is none of these.
                calls.processes += usize::from(status >> 16 != libc::PTRACE_EVENT_CLONE);
            } else {
                if signal == libc::SIGSYS && threads.insert(thread, false) == Some(true) {
                    calls.refused += 1;
                }
                deliver = signal;
            }
            libc::ptrace(libc::PTRACE_SYSCALL, thread, 0, deliver);
        }
    }
    let ended = ended.expect("the program's end");
    assert!(ended.success(), "{ended:?}");
    calls
}

/// The kernel itself says where each system call comes from and what becomes
/// of it. The same programs run natively show that this way of watching sees
/// a call that gets through, and a process that is started.
#[test]
fn no_system_call_of_a_guest_reaches_the_kernel() {
    for name in ["registers", "children"] {
        let calls = watch(&mut guest(name));
        assert!(calls.refused > 200, "{name}: {calls:?}");
        assert_eq!((calls.carried_out, calls.processes), (0, 0), "{name}");
    }
    let calls = watch(&mut native("registers"));
    assert_eq!((calls.refused, calls.processes), (0, 0));
    assert!(calls.carried_out >= 200, "{calls:?}");
    assert!(watch(&mut native("children")).processes >= 3);
}
