/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! New unsafe operations, each behind a safe API. Older sites still live
//! beside the code that uses them, and the unsafe census holds their
//! count where it is.

/// Guest test helpers for the alternate-stack delivery case. These run
/// in a test guest, where the "guest" is this crate's own fixture.
#[doc(hidden)]
pub mod guest_altstack {
    /// One `sigaltstack` call with owned buffers: its result, negative
    /// errno included, and the old-stack image it wrote.
    pub fn sigaltstack(requested: Option<[u8; 24]>) -> (i64, [u8; 24]) {
        let mut old = [0xff_u8; 24];
        // SAFETY: both pointers name live owned buffers of exactly the
        // kernel stack_t size, or are null where the call allows it.
        let result = unsafe {
            libc::syscall(
                libc::SYS_sigaltstack,
                requested
                    .as_ref()
                    .map_or(core::ptr::null(), |bytes| bytes.as_ptr()),
                old.as_mut_ptr(),
            )
        };
        let result = if result == 0 {
            0
        } else {
            -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap())
        };
        (result, old)
    }

    /// A zeroed sigaction, and one marked getppid delivery call.
    pub fn default_action() -> libc::sigaction {
        // SAFETY: an all-zero sigaction is SIG_DFL with no flags or mask.
        unsafe { core::mem::zeroed() }
    }

    /// The delivery marker call the counter tool watches for.
    pub fn deliver(marker: usize) -> i64 {
        // SAFETY: getppid takes no memory operands; the marker rides in
        // a register the Tool reads.
        unsafe { libc::syscall(libc::SYS_getppid, marker) }
    }
}

// This package's unsafe module: raw calls behind safe APIs, so new unsafe
// doesn't spread through production and guest code.

/// The lifecycle guest's counted loops and signal handlers, defined in
/// assembly in the guest itself. Nothing here calls a handler; the kernel
/// does. The loops touch only their own stack and the descriptors their
/// arguments name.
#[cfg(target_arch = "x86_64")]
pub mod lifecycle_clock {
    use core::arch::global_asm;
    use std::sync::atomic::AtomicI32;
    pub const CLOCK_ALARM_HANDLER_BRANCHES: u64 = 300;
    // Every symbol below needs `.global` beside `.hidden`: hidden alone
    // leaves a local symbol, which no other codegen unit can name, so an
    // optimized build that partitions the referencing Rust code away from
    // this assembly fails to link. Hidden still keeps them out of the
    // image's dynamic table.
    // The clock modes' counted loops. Each makes `calls` raw getpid syscalls;
    // before each, an inner loop retires exactly `branches` conditional branches
    // (`dec`/`jnz`, `branches` >= 1), and after each but the last the outer
    // `jnz` retires one more. So between two consecutive getpid syscalls the
    // guest retires exactly `branches + 1` conditional branches, and nothing
    // else runs in user mode. The prctl form also makes a raw
    // `prctl(PR_TASK_PERF_EVENTS_DISABLE)` and `prctl(PR_TASK_PERF_EVENTS_ENABLE)`
    // after each getpid (no conditional branch), and returns the last result of
    // each, packed as `disable << 32 | enable` (low 32 bits of each).
    global_asm!(
        r#"
    .text
    .p2align 4
    .global reverie_liteinst_lifecycle_clock_spin
    .type reverie_liteinst_lifecycle_clock_spin,@function
    .hidden reverie_liteinst_lifecycle_clock_spin
reverie_liteinst_lifecycle_clock_spin:
    mov r8, rsi
2:
    mov r9, rdi
3:
    dec r9
    jnz 3b
    mov eax, {getpid}
    syscall
    dec r8
    jnz 2b
    ret
    .size reverie_liteinst_lifecycle_clock_spin, .-reverie_liteinst_lifecycle_clock_spin

    .p2align 4
    .global reverie_liteinst_lifecycle_clock_spin_prctl
    .type reverie_liteinst_lifecycle_clock_spin_prctl,@function
    .hidden reverie_liteinst_lifecycle_clock_spin_prctl
reverie_liteinst_lifecycle_clock_spin_prctl:
    push rbx
    push r12
    mov r8, rsi
    mov r12, rdi
2:
    mov r9, r12
3:
    dec r9
    jnz 3b
    mov eax, {getpid}
    syscall
    mov eax, {prctl}
    mov edi, {disable}
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    syscall
    mov ebx, eax
    shl rbx, 32
    mov eax, {prctl}
    mov edi, {enable}
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    syscall
    mov eax, eax
    or rbx, rax
    dec r8
    jnz 2b
    mov rax, rbx
    pop r12
    pop rbx
    ret
    .size reverie_liteinst_lifecycle_clock_spin_prctl, .-reverie_liteinst_lifecycle_clock_spin_prctl

    // The CPUID form: the same loops with a CPUID (leaf 0) in place of each
    // getpid, so each sample comes from the subscribed instruction's
    // callback (CPUID faulting, the instruction-fault entry).
    .p2align 4
    .global reverie_liteinst_lifecycle_clock_spin_cpuid
    .type reverie_liteinst_lifecycle_clock_spin_cpuid,@function
    .hidden reverie_liteinst_lifecycle_clock_spin_cpuid
reverie_liteinst_lifecycle_clock_spin_cpuid:
    push rbx
    mov r8, rsi
    mov r10, rdi
2:
    mov r9, r10
3:
    dec r9
    jnz 3b
    xor eax, eax
    xor ecx, ecx
    cpuid
    dec r8
    jnz 2b
    pop rbx
    ret
    .size reverie_liteinst_lifecycle_clock_spin_cpuid, .-reverie_liteinst_lifecycle_clock_spin_cpuid

    // The SIGALRM form: each iteration makes a getpid (whose callback
    // commits a SIGALRM, delivered as the call completes, so the guest
    // handler below runs before the next instruction), then the counted loop
    // and a second getpid. The handler retires exactly {alarm} conditional
    // branches and makes its own getpid. So consecutive samples differ by
    // {alarm} (the handler), then `branches` (the loop; the handler's `ret`
    // and the delivery's return retire none), then 1 (the outer `jnz`).
    .p2align 4
    .global reverie_liteinst_lifecycle_clock_alarm
    .type reverie_liteinst_lifecycle_clock_alarm,@function
    .hidden reverie_liteinst_lifecycle_clock_alarm
reverie_liteinst_lifecycle_clock_alarm:
    push rbx
    push r12
    mov r12, rsi
    mov rbx, rdi
2:
    mov eax, {getpid}
    syscall
    mov r9, rbx
3:
    dec r9
    jnz 3b
    mov eax, {getpid}
    syscall
    dec r12
    jnz 2b
    pop r12
    pop rbx
    ret
    .size reverie_liteinst_lifecycle_clock_alarm, .-reverie_liteinst_lifecycle_clock_alarm

    // The guest's SIGALRM handler for the SIGALRM form: caller-saved
    // registers only, as a C handler.
    .p2align 4
    .global reverie_liteinst_lifecycle_clock_alarm_handler
    .type reverie_liteinst_lifecycle_clock_alarm_handler,@function
    .hidden reverie_liteinst_lifecycle_clock_alarm_handler
reverie_liteinst_lifecycle_clock_alarm_handler:
    mov r8, {alarm}
2:
    dec r8
    jnz 2b
    mov eax, {getpid}
    syscall
    ret
    .size reverie_liteinst_lifecycle_clock_alarm_handler, .-reverie_liteinst_lifecycle_clock_alarm_handler

    // The same handler with a `dup2(CLOCK_DUP_SOURCE, CLOCK_DUP_TARGET)`
    // before its getpid (no conditional branch): with the target the
    // runtime counter's number, the runtime moves the counter while the
    // handler runs.
    .p2align 4
    .global reverie_liteinst_lifecycle_clock_alarm_dup_handler
    .type reverie_liteinst_lifecycle_clock_alarm_dup_handler,@function
    .hidden reverie_liteinst_lifecycle_clock_alarm_dup_handler
reverie_liteinst_lifecycle_clock_alarm_dup_handler:
    mov r8, {alarm}
2:
    dec r8
    jnz 2b
    mov eax, {dup2}
    mov edi, dword ptr [rip + {dup_source}]
    mov esi, dword ptr [rip + {dup_target}]
    syscall
    mov eax, {getpid}
    syscall
    ret
    .size reverie_liteinst_lifecycle_clock_alarm_dup_handler, .-reverie_liteinst_lifecycle_clock_alarm_dup_handler
"#,
        getpid = const libc::SYS_getpid,
        prctl = const libc::SYS_prctl,
        disable = const libc::PR_TASK_PERF_EVENTS_DISABLE,
        enable = const libc::PR_TASK_PERF_EVENTS_ENABLE,
        alarm = const CLOCK_ALARM_HANDLER_BRANCHES,
        dup2 = const libc::SYS_dup2,
        dup_source = sym CLOCK_DUP_SOURCE,
        dup_target = sym CLOCK_DUP_TARGET,
    );

    /// The `dup2` the SIGALRM dup form's handler makes: from the guest's own
    /// descriptor onto the runtime counter's current number.
    pub static CLOCK_DUP_SOURCE: AtomicI32 = AtomicI32::new(-1);
    pub static CLOCK_DUP_TARGET: AtomicI32 = AtomicI32::new(-1);

    unsafe extern "C" {
        fn reverie_liteinst_lifecycle_clock_spin(branches: u64, calls: u64);
        fn reverie_liteinst_lifecycle_clock_spin_prctl(branches: u64, calls: u64) -> u64;
        fn reverie_liteinst_lifecycle_clock_spin_cpuid(branches: u64, calls: u64);
        fn reverie_liteinst_lifecycle_clock_alarm(branches: u64, iterations: u64);
        fn reverie_liteinst_lifecycle_clock_alarm_handler(signal: libc::c_int);
        fn reverie_liteinst_lifecycle_clock_alarm_dup_handler(signal: libc::c_int);
    }
    pub fn spin(branches: u64, calls: u64) {
        // SAFETY: as the module docs.
        unsafe { reverie_liteinst_lifecycle_clock_spin(branches, calls) }
    }
    pub fn spin_prctl(branches: u64, calls: u64) -> u64 {
        // SAFETY: as the module docs.
        unsafe { reverie_liteinst_lifecycle_clock_spin_prctl(branches, calls) }
    }
    pub fn spin_cpuid(branches: u64, calls: u64) {
        // SAFETY: as the module docs.
        unsafe { reverie_liteinst_lifecycle_clock_spin_cpuid(branches, calls) }
    }
    pub fn alarm(branches: u64, iterations: u64) {
        // SAFETY: as the module docs.
        unsafe { reverie_liteinst_lifecycle_clock_alarm(branches, iterations) }
    }
    pub fn alarm_handler() -> usize {
        reverie_liteinst_lifecycle_clock_alarm_handler as *const () as usize
    }
    pub fn alarm_dup_handler() -> usize {
        reverie_liteinst_lifecycle_clock_alarm_dup_handler as *const () as usize
    }
}

/// Which counted SIGALRM handler to install.
#[cfg(target_arch = "x86_64")]
pub enum AlarmHandler {
    Plain,
    Dup,
}
/// Installs one of the counted SIGALRM handlers, or returns the kernel's
/// refusal as an error the caller asserts on.
#[cfg(target_arch = "x86_64")]
pub fn sigalrm(which: AlarmHandler) -> std::io::Result<()> {
    let handler = match which {
        AlarmHandler::Plain => lifecycle_clock::alarm_handler(),
        AlarmHandler::Dup => lifecycle_clock::alarm_dup_handler(),
    };
    // SAFETY: a zeroed action is the documented empty action; the call
    // reads only this local and writes nothing (old is null).
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler;
    if unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Opens a disabled user-mode instruction counter for this thread, or the
/// negative errno.
pub fn perf_event_open() -> i64 {
    let mut attr = [0_u8; 64];
    attr[..4].copy_from_slice(&0_u32.to_ne_bytes());
    attr[4..8].copy_from_slice(&64_u32.to_ne_bytes());
    attr[8..16].copy_from_slice(&1_u64.to_ne_bytes());
    // PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING, so a
    // multiplexed counter's count can be scaled by the time it really ran.
    attr[32..40].copy_from_slice(&3_u64.to_ne_bytes());
    attr[40..48].copy_from_slice(&(1_u64 | (1 << 5) | (1 << 6)).to_ne_bytes());
    // SAFETY: fixed number, the kernel reads the live local attribute block.
    unsafe { libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), 0, -1, -1, 8_u64) }
}

/// Reads a counter's count, time enabled and time running with `readv`.
pub fn read_counter(fd: i64) -> (isize, [u64; 3]) {
    let mut words = [0_u64; 3];
    let vector = libc::iovec {
        iov_base: (&raw mut words).cast(),
        iov_len: 24,
    };
    // SAFETY: one vector naming this live local.
    let read = unsafe { libc::readv(fd as libc::c_int, &vector, 1) };
    (read, words)
}

pub fn enable_counter(fd: i64) -> libc::c_int {
    counter_ioctl(fd, 0x2400)
}
pub fn disable_counter(fd: i64) -> libc::c_int {
    counter_ioctl(fd, 0x2401)
}
fn counter_ioctl(fd: i64, request: u64) -> libc::c_int {
    // SAFETY: numeric operands, no pointer argument.
    unsafe { libc::ioctl(fd as libc::c_int, request as _, 0) }
}
pub fn dup(fd: libc::c_int) -> libc::c_int {
    // SAFETY: numeric only.
    unsafe { libc::dup(fd) }
}
pub fn exit(code: libc::c_int) -> ! {
    // SAFETY: never returns.
    unsafe { libc::_exit(code) }
}
/// Waits for one child; returns (result, exit status).
pub fn wait_child(child: libc::pid_t) -> (libc::c_int, libc::c_int) {
    // SAFETY: zeroed siginfo is a valid out-parameter; waitid fills it.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result =
        unsafe { libc::waitid(libc::P_PID, child as libc::id_t, &mut info, libc::WEXITED) };
    // SAFETY: waitid filled the siginfo when it succeeded.
    (result, unsafe { info.si_status() })
}

/// Installs a guest seccomp filter that answers ioctl with an errno, or
/// fakes success with SECCOMP_RET_ERRNO|0, and allows everything else.
pub fn ioctl_filter(errno: i32) {
    let filter = [
        libc::sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: libc::SYS_ioctl as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | errno as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: the program is this live local; no-new-privs first, as a guest would.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                &program as *const libc::sock_fprog
            ),
            0,
            "{}",
            std::io::Error::last_os_error()
        );
    }
}

/// What the lifecycle fixture does to the runtime's own clock counter.
pub enum ClockCounterAttack {
    /// Take its number with a guest `dup2`, as a guest would.
    TakeNumber,
    /// Close it through the trusted gate, behind the runtime's back.
    CloseBehindRuntime,
}

/// The runtime's bound clock counter, captured while it was live. The number
/// stays private, so safe code can't name a descriptor someone else owns;
/// capturing after a loss gives `None`, and a number captured before one
/// still names only that counter.
pub struct ClockCounter(libc::c_int);

impl ClockCounter {
    pub fn capture() -> Option<Self> {
        let fd = reverie_inguest::trap::paused_clock_descriptor();
        (fd >= 0).then_some(Self(fd))
    }

    /// Runs one fixture attack and returns the kernel's answer.
    pub fn attack(self, attack: ClockCounterAttack) -> i64 {
        match attack {
            // SAFETY: the guest's own call on the number the runtime
            // published for its counter, which the runtime moves first.
            ClockCounterAttack::TakeNumber => unsafe {
                libc::dup2(libc::STDERR_FILENO, self.0) as i64
            },
            // SAFETY: numeric operand through the trusted gate, naming only
            // that counter. The next boundary ends the run by name, so no
            // Rust owner ever uses the closed number.
            ClockCounterAttack::CloseBehindRuntime => unsafe {
                reverie_inguest::trap::raw_syscall6(libc::SYS_close, [self.0 as u64, 0, 0, 0, 0, 0])
            },
        }
    }
}

/// Guest fixture helpers for the fixed-gate inherited-filter cases. Each is
/// one fixed call whose buffers live here or in the caller's exclusive
/// slice, so safe code can't make the kernel touch Rust memory beyond what
/// the argument already names.
#[doc(hidden)]
pub mod guest_fixed_gates {
    /// Keeps Linux from dumping this process's core if it dies by a signal:
    /// a core limit of 1 aborts even a piped core_pattern (fs/coredump.c
    /// `coredump_pipe`). `PR_SET_DUMPABLE` 0 would not do, because it makes
    /// the process's own `/proc/self/auxv` unreadable to it.
    pub fn refuse_core_dumps() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the kernel fills this live local and touches nothing else.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) },
            0
        );
        // Only the soft limit moves, and never above the hard one: a host
        // whose hard limit is 0 refuses an unprivileged raise. A soft limit
        // of 0 still reaches a piped core_pattern, so that host may dump a
        // core anyway; refusing to run there would be worse.
        limit.rlim_cur = limit.rlim_max.min(1);
        // SAFETY: the kernel reads this live local and writes nothing.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) }, 0);
    }

    /// Loads `program` as a seccomp filter of the process's own, after
    /// `PR_SET_NO_NEW_PRIVS`, as an unprivileged sandbox does. The filter is
    /// irreversible, which is the fixture's point; it isn't unsound, since
    /// the kernel copies the program before returning.
    pub fn load_filter(program: &mut [libc::sock_filter]) {
        let filter = libc::sock_fprog {
            len: u16::try_from(program.len()).expect("seccomp program fits the kernel's length"),
            filter: program.as_mut_ptr(),
        };
        // SAFETY: numeric prctl, then the kernel reads the live program
        // named by this local descriptor and nothing else.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(
                libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &filter),
                0
            );
        }
    }

    /// This process's seccomp filter count, if it can be read.
    pub fn seccomp_filter_count() -> Option<u64> {
        // SAFETY: the scan issues raw syscalls through the trusted gate and
        // touches only its own buffers.
        unsafe { reverie_inguest::guest::sigalrm::seccomp_filter_count() }
    }

    /// The runtime's own getpid, through its trusted gate.
    pub fn runtime_getpid() -> i64 {
        // SAFETY: no operands, so the kernel touches no Rust memory, and
        // the call returns through its original stack.
        unsafe { reverie_inguest::trap::raw_syscall6(libc::SYS_getpid, [0; 6]) }
    }

    /// One write through the runtime's trusted gate, which no filter of the
    /// runtime's traps.
    pub fn gate_write(descriptor: i32, bytes: &[u8]) -> i64 {
        // SAFETY: the kernel reads the live slice, whose length is given.
        unsafe {
            reverie_inguest::trap::raw_syscall6(
                libc::SYS_write,
                [
                    descriptor as u64,
                    bytes.as_ptr() as u64,
                    bytes.len() as u64,
                    0,
                    0,
                    0,
                ],
            )
        }
    }

    /// One guest `mkdir`, with the kernel's result.
    pub fn mkdir(name: &std::ffi::CString) -> libc::c_int {
        // SAFETY: a CString holds its only NUL at the end, so the kernel
        // reads the name inside it.
        unsafe { libc::mkdir(name.as_ptr(), 0o700) }
    }

    /// One guest `getppid`, through libc as guest code makes it.
    pub fn guest_getppid() -> i64 {
        // SAFETY: no memory operands.
        unsafe { libc::syscall(libc::SYS_getppid) }
    }
}

/// Guest test helper for the protection-key signal-gate rows.
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub mod guest_rseq {
    /// Unregisters glibc's rseq area for this thread, when it registered one.
    ///
    /// Linux kills a thread that denies key 0 with rseq registered when it next
    /// has to update that area, on a signal or after a context switch.
    /// In-guest backends deliver a signal for every trapped call, so they kill
    /// it at its first syscall. A fixture that denies key 0 therefore unregisters
    /// first, as the memory-access and xstate fixtures already do. The area
    /// stays unregistered, since the rows that need this end the process.
    pub fn unregister() {
        // SAFETY: both names are NUL-terminated literals, and a missing symbol
        // answers null rather than touching memory.
        let offset = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"__rseq_offset".as_ptr()) };
        let size = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"__rseq_size".as_ptr()) };
        // glibc before 2.35 exports neither symbol and registers no rseq area.
        assert_eq!(
            offset.is_null(),
            size.is_null(),
            "glibc exports only one of its rseq symbols"
        );
        let size = if size.is_null() {
            0
        } else {
            // SAFETY: glibc exports __rseq_size as a live u32, and the null
            // case took the other branch.
            unsafe { *size.cast::<u32>() }
        };
        if size == 0 {
            return;
        }
        // __rseq_size is the supported feature size (20 on glibc here), not the
        // registered ABI length, which occupies the 32-byte aligned struct.
        assert!(size <= 32, "unsupported rseq registration size {size}");
        let mut fs_base = 0usize;
        // SAFETY: ARCH_GET_FS writes one usize into the live buffer named.
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_arch_prctl, 0x1003, &mut fs_base) },
            0
        );
        // SAFETY: glibc exports __rseq_offset as a live isize, checked above.
        let area = fs_base.wrapping_add_signed(unsafe { *offset.cast::<isize>() });
        // SAFETY: area names this thread's own registered rseq area, at the
        // 32-byte ABI length and signature glibc registered it with.
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_rseq, area, 32, 1, 0x5305_3053u32) },
            0
        );
    }
}
