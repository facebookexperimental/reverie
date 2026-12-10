#[cfg(feature = "allocator-fixture")]
#[path = "../lifecycle_guest/mapping_routes.rs"]
mod mapping_routes;

#[path = "../lifecycle_guest/shared_handler.rs"]
mod shared_handler;

use core::arch::global_asm;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;

use reverie::CpuIdResult;
use reverie::Errno;
use reverie::Error;
use reverie::ExitStatus;
use reverie::GlobalRPC;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Signal;
use reverie::Subscription;
use reverie::Tid;
use reverie::TimerSchedule;
use reverie::Tool;
use reverie::syscalls::MemoryAccess;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;

const FAST_CALLS: u64 = 8;
const RPC_GETPID: u64 = 1;
const RPC_CLOCK_GETTIME: u64 = 2;
const RPC_GETTIMEOFDAY: u64 = 3;
const RPC_FORK: u64 = 4;
const RPC_CLOSE_RANGE: u64 = 5;
const RPC_BLOCKING: u64 = 6;
/// Parks the sending process: the coordinator never answers it.
const RPC_PARK: u64 = 7;
/// Makes the coordinator's tool report a backend failure, once a process is
/// parked.
const RPC_FAIL: u64 = 8;
/// Set by the `backend-failure` mode: the next getppid callback sends
/// `RPC_PARK`, and the next getpid callback sends `RPC_FAIL`.
static PARK_ON_GETPPID: AtomicBool = AtomicBool::new(false);
static FAIL_ON_GETPID: AtomicBool = AtomicBool::new(false);
/// Set by the `blocking-global-rpc` mode: the next getpid callback probes
/// `blocking_global_rpc` from inside the callback, outside its own send_rpc.
static PROBE_BLOCKING_RPC: AtomicBool = AtomicBool::new(false);
/// The probe's outcome: 1 when both calls behaved as required.
static BLOCKING_RPC_OK: AtomicU64 = AtomicU64::new(0);
/// Set before `install_tool` by the mode that checks a Tool sees the guest's
/// descriptor-closing calls; the Tool then subscribes to `close` and
/// `close_range` too.
static SUBSCRIBE_CLOSES: AtomicBool = AtomicBool::new(false);
/// Set before `install_tool` by the `self-signal-deaths` mode: the Tool then
/// subscribes to CPUID too.
static SUBSCRIBE_CPUID: AtomicBool = AtomicBool::new(false);
/// The next CPUID callback sends the guest SIGTERM.
static FATAL_CPUID: AtomicBool = AtomicBool::new(false);
/// A thread start sends the starting thread SIGTERM (set across a fork, so
/// the child's start sends it).
static FATAL_THREAD_START: AtomicBool = AtomicBool::new(false);
/// The post-exec callback records that it ran and ignores SIGTERM (the
/// `root-startup-signal` mode).
static IGNORE_SIGTERM_AT_POST_EXEC: AtomicBool = AtomicBool::new(false);
/// The SIGTERM signal callback replaces SIGTERM with SIGALRM (the
/// `sigalrm-replacement` mode).
/// Filter probes: 1/2 install from syscall inject/tail; 3/4 from signal inject/tail.
static FILTER_PROBE_CONTEXT: AtomicU64 = AtomicU64::new(0);
static REPLACE_SIGTERM_WITH_SIGALRM: AtomicBool = AtomicBool::new(false);
/// The SIGALRM signal callback installs the guest's SIGALRM handler, with
/// the handler, flags and restorer in `CALLBACK_ALARM_ACTION`, and records
/// the injection's result in `CALLBACK_ALARM_INSTALL` (the
/// `sigalrm-installed-by-callback` mode).
static INSTALL_SIGALRM_IN_CALLBACK: AtomicBool = AtomicBool::new(false);
static CALLBACK_ALARM_ACTION: [AtomicU64; 3] =
    [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static CALLBACK_ALARM_INSTALL: AtomicI64 = AtomicI64::new(i64::MIN);
/// Set by the `self-signal-deaths` mode: the SIGFPE and SIGBUS signal
/// callbacks abandon a SIGKILL injection and then try an effect.
static ABANDONED_EFFECTS: AtomicBool = AtomicBool::new(false);
/// Set by the `exit-observations` mode: the exit callbacks report every
/// exit, not only signal deaths.
static REPORT_ALL_EXITS: AtomicBool = AtomicBool::new(false);
/// The exit callback drains the public refused-creation set first, as
/// a Tool reporting through that channel would, then reports the exit.
static DRAIN_REFUSED_ON_EXIT: AtomicBool = AtomicBool::new(false);
/// The `raise-sigbus` case's page, mapped shared before the child forks, so
/// the parent sees what the child's Tool wrote: word 0 is what the SIGBUS
/// callback wrote through guest memory, and words 1 and 2 the errno of its
/// two writes after it abandoned a SIGKILL injection (0 if made).
static SHARED_PAGE: AtomicUsize = AtomicUsize::new(0);
/// The `clone3-flip` mode's shared page: words 0 to 10 are a clone3 record
/// that a flipper process keeps switching between a plain fork and the same
/// record with `set_tid_size` 1 (which Linux refuses with EINVAL); word 64
/// counts the children the SIGFPE callback's injected clone3 created; word
/// 65 stops the flipper.
static FLIP_PAGE: AtomicUsize = AtomicUsize::new(0);
const FLIP_CREATED_WORD: usize = 64;
const FLIP_STOP_WORD: usize = 65;
/// Tags the one RPC a process sends at `exit_group` with its count of Tool
/// callbacks, so the host can compare the backend's dispatch counts with the
/// callbacks the Tool actually made.
const RPC_CALLBACK_COUNT: u64 = 1 << 32;
/// Lifecycle observations, one RPC each, recorded in one ordered stream by
/// the host: `lifecycle_event(tag, pid, value)` puts the tag in the top byte,
/// the process or thread id in bits 16 to 47, and the value in the low 16
/// bits. The other RPCs of this fixture never set the top byte.
const EVENT_SIGNAL: u64 = 1; // handle_signal_event: the signal shown
const EVENT_EXIT_THREAD: u64 = 2; // on_exit_thread, signal deaths: raw wait status
const EVENT_EXIT_PROCESS: u64 = 3; // on_exit_process, signal deaths: raw wait status
const EVENT_TGKILL_RETURNED: u64 = 4; // the tgkill handler after its injection: the result
const EVENT_POST_EXEC: u64 = 5; // handle_post_exec ran (root-startup mode)
const EVENT_AFTER_SIGKILL: u64 = 6; // Tool code after its own SIGKILL injection: must never run

fn lifecycle_event(tag: u64, pid: i32, value: u64) -> u64 {
    (tag << 56) | ((pid as u32 as u64) << 16) | (value & 0xffff)
}
static FORCE_WAIT_RESTART: AtomicBool = AtomicBool::new(true);
static READ_CALLS: AtomicUsize = AtomicUsize::new(0);
/// This process's Tool callbacks, one per guest entry: a callback that asks
/// for a restart is re-run for the same entry and is not counted again.
/// Counted in memory, because a counting syscall would itself be trapped and
/// change what is being measured. The fixture's processes are single-threaded.
static CALLBACKS: AtomicU64 = AtomicU64::new(0);
/// Makes the next `getpid` callback call the `getppid` stub, a Tool syscall
/// that reaches a site an earlier guest call patched.
static NESTED_GETPPID: AtomicBool = AtomicBool::new(false);
const TIMER_ACCEPTED: i64 = 0;
const TIMER_NOT_ERRNO: i64 = -1;
const TIMER_NOT_PROBED: i64 = -2;
static PROBE_TIMERS: AtomicBool = AtomicBool::new(false);
static SET_TIMER_OUTCOME: AtomicI64 = AtomicI64::new(TIMER_NOT_PROBED);
static SET_TIMER_PRECISE_OUTCOME: AtomicI64 = AtomicI64::new(TIMER_NOT_PROBED);

global_asm!(
    r#"
    .text
    .p2align 4
    .global reverie_liteinst_lifecycle_getpid
    .hidden reverie_liteinst_lifecycle_getpid
    .type reverie_liteinst_lifecycle_getpid,@function
reverie_liteinst_lifecycle_getpid:
    .cfi_startproc
    mov eax, 39
    .global reverie_liteinst_lifecycle_getpid_site
    .hidden reverie_liteinst_lifecycle_getpid_site
reverie_liteinst_lifecycle_getpid_site:
    syscall
    nop
    nop
    nop
    ret
    .cfi_endproc
    .size reverie_liteinst_lifecycle_getpid, .-reverie_liteinst_lifecycle_getpid

    .p2align 4
    .global reverie_liteinst_lifecycle_read
    .hidden reverie_liteinst_lifecycle_read
    .type reverie_liteinst_lifecycle_read,@function
reverie_liteinst_lifecycle_read:
    .cfi_startproc
    xor eax, eax
    mov edi, -1
    xor esi, esi
    xor edx, edx
    syscall
    nop
    nop
    nop
    ret
    .cfi_endproc
    .size reverie_liteinst_lifecycle_read, .-reverie_liteinst_lifecycle_read

    .p2align 4
    .global reverie_liteinst_lifecycle_getppid
    .hidden reverie_liteinst_lifecycle_getppid
    .type reverie_liteinst_lifecycle_getppid,@function
reverie_liteinst_lifecycle_getppid:
    .cfi_startproc
    mov eax, 110
    .global reverie_liteinst_lifecycle_getppid_site
    .hidden reverie_liteinst_lifecycle_getppid_site
reverie_liteinst_lifecycle_getppid_site:
    syscall
    nop
    nop
    nop
    ret
    .cfi_endproc
    .size reverie_liteinst_lifecycle_getppid, .-reverie_liteinst_lifecycle_getppid

    .p2align 4
    .global reverie_liteinst_lifecycle_fork
    .hidden reverie_liteinst_lifecycle_fork
    .type reverie_liteinst_lifecycle_fork,@function
reverie_liteinst_lifecycle_fork:
    .cfi_startproc
    mov eax, 57
    .global reverie_liteinst_lifecycle_fork_site
    .hidden reverie_liteinst_lifecycle_fork_site
reverie_liteinst_lifecycle_fork_site:
    syscall
    nop
    nop
    nop
    ret
    .cfi_endproc
    .size reverie_liteinst_lifecycle_fork, .-reverie_liteinst_lifecycle_fork
"#
);

unsafe extern "C" {
    fn reverie_liteinst_lifecycle_getpid() -> i64;
    fn reverie_liteinst_lifecycle_read() -> i64;
    fn reverie_liteinst_lifecycle_getppid() -> i64;
    fn reverie_liteinst_lifecycle_fork() -> i64;
    static reverie_liteinst_lifecycle_getpid_site: u8;
    static reverie_liteinst_lifecycle_getppid_site: u8;
    static reverie_liteinst_lifecycle_fork_site: u8;
}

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
static CLOCK_DUP_SOURCE: AtomicI32 = AtomicI32::new(-1);
static CLOCK_DUP_TARGET: AtomicI32 = AtomicI32::new(-1);

unsafe extern "C" {
    fn reverie_liteinst_lifecycle_clock_spin(branches: u64, calls: u64);
    fn reverie_liteinst_lifecycle_clock_spin_prctl(branches: u64, calls: u64) -> u64;
    fn reverie_liteinst_lifecycle_clock_spin_cpuid(branches: u64, calls: u64);
    fn reverie_liteinst_lifecycle_clock_alarm(branches: u64, iterations: u64);
    fn reverie_liteinst_lifecycle_clock_alarm_handler(signal: libc::c_int);
    fn reverie_liteinst_lifecycle_clock_alarm_dup_handler(signal: libc::c_int);
}

/// The conditional branches the SIGALRM form's guest handler retires.
const CLOCK_ALARM_HANDLER_BRANCHES: u64 = 300;

/// The clock modes: while `CLOCK_RECORDING` is set, the getpid callback (and
/// the CPUID callback) records `Guest::read_clock` here (in this process's
/// memory, which the guest then reads) and answers 0 (or the processor's own
/// CPUID), instead of its usual work. With `CLOCK_DELIVER_SIGALRM` set, every
/// third getpid sample (0, 3, 6, ...) also commits a SIGALRM for the guest.
const CLOCK_SAMPLE_CAPACITY: usize = 4096;
static CLOCK_RECORDING: AtomicBool = AtomicBool::new(false);
static CLOCK_DELIVER_SIGALRM: AtomicBool = AtomicBool::new(false);
static CLOCK_SAMPLE_COUNT: AtomicUsize = AtomicUsize::new(0);
static CLOCK_READ_FAILURES: AtomicU64 = AtomicU64::new(0);
static CLOCK_SAMPLES: [AtomicU64; CLOCK_SAMPLE_CAPACITY] =
    [const { AtomicU64::new(0) }; CLOCK_SAMPLE_CAPACITY];

/// Records one clock sample from a callback, and returns its index.
fn record_clock_sample(clock: Result<u64, Error>) -> Option<usize> {
    match clock {
        Ok(clock) => {
            let index = CLOCK_SAMPLE_COUNT.fetch_add(1, Ordering::Relaxed);
            if let Some(slot) = CLOCK_SAMPLES.get(index) {
                slot.store(clock, Ordering::Relaxed);
            }
            Some(index)
        }
        Err(_) => {
            CLOCK_READ_FAILURES.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// The counted loop a clock batch runs.
#[derive(Clone, Copy)]
enum ClockLoop {
    /// A raw getpid after each loop.
    Getpid,
    /// A raw getpid and the guest's own perf-events prctls after each loop.
    Prctl,
    /// A CPUID after each loop, sampled by the CPUID callback.
    Cpuid,
}

/// Runs one counted batch and prints its deltas: `clock <label>
/// branches=<b> calls=<n> exact=<e>/<d> min=<m> max=<x> first=<s>
/// failures=<f>[ prctl=<disable>,<enable>]`, where `exact` counts the deltas
/// between consecutive samples that equal `branches + 1` and `first` is the
/// first sample itself.
fn clock_batch(label: &str, branches: u64, calls: u64, form: ClockLoop) {
    start_clock_recording();
    let prctl_results = match form {
        ClockLoop::Getpid => {
            unsafe { reverie_liteinst_lifecycle_clock_spin(branches, calls) };
            None
        }
        ClockLoop::Prctl => {
            Some(unsafe { reverie_liteinst_lifecycle_clock_spin_prctl(branches, calls) })
        }
        ClockLoop::Cpuid => {
            unsafe { reverie_liteinst_lifecycle_clock_spin_cpuid(branches, calls) };
            None
        }
    };
    CLOCK_RECORDING.store(false, Ordering::Relaxed);
    let prctl_label = prctl_results
        .map(|packed| {
            format!(
                " prctl={},{}",
                (packed >> 32) as u32 as i32,
                packed as u32 as i32
            )
        })
        .unwrap_or_default();
    report_clock_batch(label, branches, |_| branches + 1, &prctl_label);
}

fn start_clock_recording() {
    CLOCK_SAMPLE_COUNT.store(0, Ordering::Relaxed);
    CLOCK_READ_FAILURES.store(0, Ordering::Relaxed);
    CLOCK_RECORDING.store(true, Ordering::Relaxed);
}

/// Prints the `clock` line for the samples just recorded; `expected(i)` is
/// the exact delta between samples `i` and `i + 1`.
fn report_clock_batch(label: &str, branches: u64, expected: impl Fn(usize) -> u64, extra: &str) {
    let count = CLOCK_SAMPLE_COUNT
        .load(Ordering::Relaxed)
        .min(CLOCK_SAMPLE_CAPACITY);
    let samples: Vec<u64> = CLOCK_SAMPLES[..count]
        .iter()
        .map(|slot| slot.load(Ordering::Relaxed))
        .collect();
    let deltas: Vec<u64> = samples
        .windows(2)
        .map(|pair| pair[1].wrapping_sub(pair[0]))
        .collect();
    let exact = deltas
        .iter()
        .enumerate()
        .filter(|(index, delta)| **delta == expected(*index))
        .count();
    let min = deltas.iter().min().copied().unwrap_or(0);
    let max = deltas.iter().max().copied().unwrap_or(0);
    let first = samples.first().copied().unwrap_or(0);
    let failures = CLOCK_READ_FAILURES.load(Ordering::Relaxed);
    println!(
        "clock {label} branches={branches} calls={count} exact={exact}/{} min={min} max={max} \
         first={first} failures={failures}{extra}",
        deltas.len()
    );
}

/// `clock-first`: the first clock sample after installation, at a fixed
/// point (the first raw getpid after `install_tool` returns), for the test
/// that requires it to be the same in every run.
fn clock_first() {
    clock_batch("first", 1, 2, ClockLoop::Getpid);
}

/// `clock-cpuid`: the counted loops sampled by the CPUID callback.
fn clock_cpuid() {
    for branches in [1, 17, 1000] {
        clock_batch("cpuid", branches, 1000, ClockLoop::Cpuid);
    }
}

/// `clock-sigalrm`: the counted loops with a guest SIGALRM handler of known
/// branch count delivered in between (see the SIGALRM form's comment).
fn clock_sigalrm() {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = reverie_liteinst_lifecycle_clock_alarm_handler as *const () as usize;
    // glibc's sigaction adds SA_RESTORER with its own `__restore_rt`.
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    for branches in [7, 1000] {
        start_clock_recording();
        CLOCK_DELIVER_SIGALRM.store(true, Ordering::Relaxed);
        unsafe { reverie_liteinst_lifecycle_clock_alarm(branches, 300) };
        CLOCK_DELIVER_SIGALRM.store(false, Ordering::Relaxed);
        CLOCK_RECORDING.store(false, Ordering::Relaxed);
        let pattern = [CLOCK_ALARM_HANDLER_BRANCHES, branches, 1];
        report_clock_batch(
            "sigalrm",
            branches,
            |index| pattern[index % 3],
            &format!(" handler={CLOCK_ALARM_HANDLER_BRANCHES}"),
        );
    }
}

/// Opens a perf event of the guest's own (user-mode instructions of this
/// thread), created disabled; the descriptor, or the negative errno.
fn open_guest_perf_event() -> i64 {
    // perf_event_attr at PERF_ATTR_SIZE_VER0 (64 bytes): type, size, config,
    // then the flag word at byte 40 (disabled bit 0, exclude_kernel bit 5,
    // exclude_hv bit 6).
    let mut attr = [0_u8; 64];
    attr[0..4].copy_from_slice(&0_u32.to_ne_bytes()); // PERF_TYPE_HARDWARE
    attr[4..8].copy_from_slice(&64_u32.to_ne_bytes());
    attr[8..16].copy_from_slice(&1_u64.to_ne_bytes()); // PERF_COUNT_HW_INSTRUCTIONS
    attr[40..48].copy_from_slice(&(1_u64 | (1 << 5) | (1 << 6)).to_ne_bytes());
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            attr.as_ptr(),
            0,
            -1,
            -1,
            8_u64, // PERF_FLAG_FD_CLOEXEC
        )
    };
    if fd < 0 {
        -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        fd
    }
}

/// The guest event's count, read with `readv` (this fixture's Tool answers
/// `read` itself).
fn guest_perf_event_count(fd: i64) -> u64 {
    let mut count = 0_u64;
    let vector = libc::iovec {
        iov_base: (&raw mut count).cast(),
        iov_len: 8,
    };
    let read = unsafe { libc::readv(fd as libc::c_int, &vector, 1) };
    assert_eq!(read, 8, "{}", std::io::Error::last_os_error());
    count
}

/// `clock-guest-event`: a perf event of the guest's own across the paused
/// clock's boundaries. It stays at 0 while the guest keeps it disabled; while
/// the guest enables it, it counts over 500 and then 1,000 runtime round
/// trips (twice the work, so about twice the count: a pause the runtime made
/// task-wide would freeze it at the first entry); and it stops again when the
/// guest disables it: the runtime's pause and resume reach only its own
/// counter. Prints `guest-event open=<fd or errno> disabled=<count>
/// enabled-500=<delta> enabled-1000=<delta> disabled-again-delta=<delta>`.
fn clock_guest_event() {
    let fd = open_guest_perf_event();
    if fd < 0 {
        println!("guest-event open={fd}");
        return;
    }
    clock_batch("guest-event", 17, 500, ClockLoop::Getpid);
    let disabled = guest_perf_event_count(fd);
    assert_eq!(
        unsafe { libc::ioctl(fd as libc::c_int, 0x2400 as _, 0) }, // PERF_EVENT_IOC_ENABLE
        0
    );
    clock_batch("guest-event", 17, 500, ClockLoop::Getpid);
    let after_500 = guest_perf_event_count(fd);
    clock_batch("guest-event", 17, 1000, ClockLoop::Getpid);
    let after_1500 = guest_perf_event_count(fd);
    assert_eq!(
        unsafe { libc::ioctl(fd as libc::c_int, 0x2401 as _, 0) }, // PERF_EVENT_IOC_DISABLE
        0
    );
    let enabled = guest_perf_event_count(fd);
    clock_batch("guest-event", 17, 500, ClockLoop::Getpid);
    let again = guest_perf_event_count(fd);
    println!(
        "guest-event open=ok disabled={disabled} enabled-500={} enabled-1000={} \
         disabled-again-delta={}",
        after_500 - disabled,
        after_1500 - after_500,
        again - enabled
    );
}

/// `clock-sigalrm-dup`: the SIGALRM form, once per iteration, with a handler
/// that first `dup2`s a descriptor of the guest's own onto the runtime
/// counter's current number, so the runtime moves the counter while the
/// handler runs. Consecutive samples must still differ by exactly the
/// handler's branches and then the loop's: the pause after the handler finds
/// the counter at its new number. Prints a `clock sigalrm-dup` line with
/// `moves=<iterations whose dup2 moved the counter>`.
fn clock_sigalrm_dup() {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = reverie_liteinst_lifecycle_clock_alarm_dup_handler as *const () as usize;
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    let source = unsafe { libc::dup(libc::STDERR_FILENO) };
    assert!(source >= 0, "{}", std::io::Error::last_os_error());
    CLOCK_DUP_SOURCE.store(source, Ordering::Relaxed);
    const ITERATIONS: u64 = 50;
    const BRANCHES: u64 = 1000;
    let (mut exact, mut deltas, mut moves, mut failures) = (0_u64, 0_u64, 0_u64, 0_u64);
    let (mut min, mut max) = (u64::MAX, 0_u64);
    for _ in 0..ITERATIONS {
        let before = reverie_inguest::trap::paused_clock_descriptor();
        CLOCK_DUP_TARGET.store(before, Ordering::Relaxed);
        start_clock_recording();
        CLOCK_DELIVER_SIGALRM.store(true, Ordering::Relaxed);
        unsafe { reverie_liteinst_lifecycle_clock_alarm(BRANCHES, 1) };
        CLOCK_DELIVER_SIGALRM.store(false, Ordering::Relaxed);
        CLOCK_RECORDING.store(false, Ordering::Relaxed);
        if reverie_inguest::trap::paused_clock_descriptor() != before {
            moves += 1;
        }
        failures += CLOCK_READ_FAILURES.load(Ordering::Relaxed);
        let count = CLOCK_SAMPLE_COUNT.load(Ordering::Relaxed);
        if count != 3 {
            failures += 1;
            continue;
        }
        let samples: Vec<u64> = CLOCK_SAMPLES[..3]
            .iter()
            .map(|slot| slot.load(Ordering::Relaxed))
            .collect();
        for (delta, expected) in [
            (
                samples[1].wrapping_sub(samples[0]),
                CLOCK_ALARM_HANDLER_BRANCHES,
            ),
            (samples[2].wrapping_sub(samples[1]), BRANCHES),
        ] {
            deltas += 1;
            exact += u64::from(delta == expected);
            min = min.min(delta);
            max = max.max(delta);
        }
    }
    println!(
        "clock sigalrm-dup branches={BRANCHES} calls={} exact={exact}/{deltas} min={min} \
         max={max} first=0 failures={failures} handler={CLOCK_ALARM_HANDLER_BRANCHES} \
         moves={moves}",
        ITERATIONS * 3
    );
}

/// Loop sizes of the clock modes, and getpid calls per size.
const CLOCK_BRANCHES: [u64; 5] = [1, 2, 17, 1000, 100_000];
const CLOCK_CALLS: u64 = 2000;

/// `clock-exact`: every delta of every size must be exact.
fn clock_exact() {
    for branches in CLOCK_BRANCHES {
        clock_batch("exact", branches, CLOCK_CALLS, ClockLoop::Getpid);
    }
}

/// `clock-exact-fork`: a batch before a fork, then batches in the child
/// (its own clock, from its own counter) and, once it has exited, in the
/// parent.
fn clock_exact_fork() {
    clock_batch("parent-before", 17, 500, ClockLoop::Getpid);
    let child = fork_or_panic();
    if child == 0 {
        for branches in [3, 1000] {
            clock_batch("child", branches, 1000, ClockLoop::Getpid);
        }
        unsafe { libc::_exit(0) };
    }
    // waitid, not wait4: this fixture's Tool answers wait4 itself.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::waitid(libc::P_PID, child as libc::id_t, &mut info, libc::WEXITED) },
        0
    );
    assert_eq!(unsafe { info.si_status() }, 0);
    for branches in [3, 1000] {
        clock_batch("parent-after", branches, 1000, ClockLoop::Getpid);
    }
}

/// `clock-exact-prctl`: the guest's own perf-events prctls between the
/// counted loops; neither may stop or start the runtime's clock.
fn clock_exact_prctl() {
    for branches in [5, 1000] {
        clock_batch("prctl", branches, 1000, ClockLoop::Prctl);
    }
}

#[derive(Default)]
struct LifecycleGlobal {
    total: AtomicU64,
}

#[reverie::global_tool]
impl GlobalTool for LifecycleGlobal {
    type Request = u64;
    type Response = ();
    type Config = ();

    async fn receive_rpc(&self, _from: Tid, event: u64) {
        self.total.fetch_add(event, Ordering::Relaxed);
    }
}

/// A global state no Tool in this process uses: `blocking_global_rpc` must
/// refuse it.
#[derive(Default)]
struct UnusedGlobal;

#[reverie::global_tool]
impl GlobalTool for UnusedGlobal {
    type Request = u64;
    type Response = ();
    type Config = ();

    async fn receive_rpc(&self, _from: Tid, _event: u64) {}
}

#[derive(Default)]
struct LifecycleTool;

#[reverie::tool]
impl Tool for LifecycleTool {
    type GlobalState = LifecycleGlobal;
    type ThreadState = ();

    fn subscriptions(_config: &()) -> Subscription {
        let mut subscriptions: Subscription = [
            Sysno::getpid,
            Sysno::getppid,
            Sysno::clock_gettime,
            Sysno::gettimeofday,
            Sysno::fork,
            Sysno::clone,
            Sysno::wait4,
            Sysno::read,
            Sysno::exit,
            Sysno::exit_group,
            Sysno::tgkill,
        ]
        .into_iter()
        .chain(
            SUBSCRIBE_CLOSES
                .load(Ordering::Relaxed)
                .then_some([Sysno::close, Sysno::close_range])
                .into_iter()
                .flatten(),
        )
        .collect();
        if SUBSCRIBE_CPUID.load(Ordering::Relaxed) {
            subscriptions.cpuid();
        }
        subscriptions
    }

    /// Sends the starting thread SIGTERM when `FATAL_THREAD_START` is set.
    async fn handle_thread_start<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Error> {
        if FATAL_THREAD_START.load(Ordering::Relaxed) {
            send_self(guest, libc::SIGTERM).await;
        }
        Ok(())
    }

    /// Records that it ran and ignores SIGTERM, when
    /// `IGNORE_SIGTERM_AT_POST_EXEC` is set.
    async fn handle_post_exec<G: Guest<Self>>(&self, guest: &mut G) -> Result<(), Errno> {
        if IGNORE_SIGTERM_AT_POST_EXEC.load(Ordering::Relaxed) {
            let pid = guest.pid().as_raw();
            guest
                .send_rpc(lifecycle_event(EVENT_POST_EXEC, pid, 0))
                .await;
            let ignore = [libc::SIG_IGN as u64, 0, 0, 0];
            let result = unsafe {
                reverie_inguest::trap::raw_syscall6(
                    libc::SYS_rt_sigaction,
                    [libc::SIGTERM as u64, ignore.as_ptr() as u64, 0, 8, 0, 0],
                )
            };
            assert_eq!(result, 0);
        }
        Ok(())
    }

    /// Answers with the processor's own CPUID, after sending the guest
    /// SIGTERM when `FATAL_CPUID` is set.
    async fn handle_cpuid_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        eax: u32,
        ecx: u32,
    ) -> Result<CpuIdResult, Errno> {
        if CLOCK_RECORDING.load(Ordering::Relaxed) {
            record_clock_sample(guest.read_clock());
        }
        if FATAL_CPUID.swap(false, Ordering::Relaxed) {
            send_self(guest, libc::SIGTERM).await;
        }
        // Inside a Tool callback the instruction runs natively.
        let native = core::arch::x86_64::__cpuid_count(eax, ecx);
        Ok(CpuIdResult {
            eax: native.eax,
            ebx: native.ebx,
            ecx: native.ecx,
            edx: native.edx,
        })
    }

    /// Counts the timer events and records the clock at the latest. It
    /// closes an open kick window ([`KICK_WINDOWS_ON`]). In `timer-rearm` it
    /// also records the guest's progress since the last event and arms the
    /// timer again, which opens the next window.
    async fn handle_timer_event<G: Guest<Self>>(&self, guest: &mut G) {
        TIMER_EVENTS.fetch_add(1, Ordering::Relaxed);
        let clock = guest.read_clock();
        if let Ok(clock) = clock {
            TIMER_EVENT_CLOCK.store(clock, Ordering::Relaxed);
        }
        close_kick_window(clock.as_ref().ok().copied());
        if TIMER_REARM_LEFT.load(Ordering::Relaxed) > 0 {
            let now = clock.as_ref().copied().unwrap_or(0);
            let step = now.wrapping_sub(TIMER_REARM_LAST.swap(now, Ordering::Relaxed));
            TIMER_REARM_MIN_STEP.fetch_min(step, Ordering::Relaxed);
            if guest
                .set_timer(TimerSchedule::Rcbs(TIMER_REARM_RCBS))
                .is_ok()
            {
                if KICK_WINDOWS_ON.load(Ordering::Relaxed) {
                    // The clock stays paused for the whole callback.
                    open_kick_window(clock.as_ref().ok().copied());
                }
                TIMER_REARMS.fetch_add(1, Ordering::Relaxed);
                TIMER_REARM_LEFT.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        CALLBACKS.fetch_add(1, Ordering::Relaxed);
        if KICK_WINDOW_OPEN.load(Ordering::Relaxed) {
            close_kick_window(guest.read_clock().ok());
        }
        if syscall.number() == Sysno::getpid && TIMER_AT_SYSCALL.load(Ordering::Relaxed) {
            if guest.set_timer(TimerSchedule::Rcbs(2)).is_ok() {
                TIMER_AT_SYSCALL_ARMED.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(0);
        }
        if syscall.number() == Sysno::getpid {
            let rcbs = TIMER_ARM_RCBS.swap(0, Ordering::Relaxed);
            if rcbs != 0 {
                // `set_timer_precise` is not delivered: probe it first, so its
                // refusal cannot disturb the timer armed below.
                TIMER_PRECISE_OUTCOME.store(
                    timer_outcome(guest.set_timer_precise(TimerSchedule::Rcbs(rcbs))),
                    Ordering::Relaxed,
                );
                let now = guest.read_clock().unwrap_or(0);
                let armed = guest.set_timer(TimerSchedule::Rcbs(rcbs));
                if armed.is_ok() && KICK_WINDOWS_ON.load(Ordering::Relaxed) {
                    open_kick_window(guest.read_clock().ok());
                }
                if let Err(error) = &armed
                    && error.to_string().contains("kick counter could not count")
                {
                    TIMER_ARM_LOST_KICK.store(true, Ordering::Relaxed);
                }
                TIMER_ARM_OUTCOME.store(timer_outcome(armed), Ordering::Relaxed);
                TIMER_TARGET_SEEN.store(now + rcbs, Ordering::Relaxed);
                TIMER_KICK_NUMBER.store(
                    reverie_inguest::trap::paused_kick_descriptor(),
                    Ordering::Relaxed,
                );
                if TIMER_PENDING_KICK.swap(false, Ordering::Relaxed) {
                    // The kick, raised on this thread from Tool code: held
                    // while the callback runs, also across a call that
                    // installs a mask.
                    let pid = guest.pid().as_raw();
                    let tid = guest.tid().as_raw();
                    unsafe {
                        reverie_inguest::trap::raw_syscall6(
                            libc::SYS_tgkill,
                            [
                                pid as u64,
                                tid as u64,
                                reverie_inguest::trap::TIMER_KICK_SIGNAL as u64,
                                0,
                                0,
                                0,
                            ],
                        )
                    };
                    let empty = (&raw const TIMER_EMPTY_SET) as usize;
                    let result = guest
                        .inject(
                            reverie::syscalls::RtSigprocmask::new()
                                .with_how(libc::SIG_SETMASK)
                                .with_set(reverie::syscalls::Addr::from_raw(empty))
                                .with_oldset(reverie::syscalls::AddrMut::from_raw(0))
                                .with_sigsetsize(core::mem::size_of::<u64>()),
                        )
                        .await;
                    TIMER_MASK_RESULT.store(
                        result.unwrap_or_else(|errno| -i64::from(errno.into_raw())),
                        Ordering::Relaxed,
                    );
                }
                if TIMER_QUEUE_POLL_ERR.swap(false, Ordering::Relaxed)
                    && TIMER_ARM_OUTCOME.load(Ordering::Relaxed) == TIMER_ACCEPTED
                {
                    // A SIGSTKFLT queued on this thread from Tool code while
                    // the timer is armed, with the fields perf's own signal
                    // carries for a kick it put in its error state: `si_code`
                    // POLL_ERR, `si_band` POLLERR, `si_fd` the kick's number.
                    // Linux lets a thread queue any `si_code` to itself
                    // (kernel/signal.c `do_rt_tgsigqueueinfo` refuses one of 0
                    // or more only for another thread). Held while the
                    // callback runs, as the kick above is.
                    let signal = reverie_inguest::trap::TIMER_KICK_SIGNAL;
                    let band = i64::from(libc::POLLERR);
                    let kick = reverie_inguest::trap::paused_kick_descriptor();
                    let mut info = [0_u8; 128];
                    info[0..4].copy_from_slice(&signal.to_ne_bytes());
                    info[8..12].copy_from_slice(&TIMER_POLL_ERR.to_ne_bytes());
                    info[16..24].copy_from_slice(&band.to_ne_bytes());
                    info[24..28].copy_from_slice(&kick.to_ne_bytes());
                    let pid = guest.pid().as_raw();
                    let tid = guest.tid().as_raw();
                    let queued = unsafe {
                        reverie_inguest::trap::raw_syscall6(
                            libc::SYS_rt_tgsigqueueinfo,
                            [
                                pid as u64,
                                tid as u64,
                                signal as u64,
                                info.as_ptr() as u64,
                                0,
                                0,
                            ],
                        )
                    };
                    TIMER_QUEUE_RESULT.store(queued, Ordering::Relaxed);
                }
                if TIMER_DELIVER_SIGALRM.swap(false, Ordering::Relaxed) {
                    // Delivered as this getpid completes (the SIGALRM form):
                    // in `timer-kick-sigalrm` with the kick raised above
                    // still pending; in `timer-bridge`, which raises no
                    // kick, with only the timer armed above.
                    let mut info = [0_u8; 128];
                    info[0..4].copy_from_slice(&libc::SIGALRM.to_ne_bytes());
                    info[8..12].copy_from_slice(&0x80_i32.to_ne_bytes());
                    let event = reverie::SignalEvent::new(
                        libc::SIGALRM,
                        info,
                        reverie::SignalTarget::Process { pid: guest.pid() },
                    )
                    .expect("a SIGALRM event");
                    guest
                        .defer_signal_delivery(event)
                        .await
                        .expect("the SIGALRM form's delivery");
                }
                return Ok(4321);
            }
        }
        if syscall.number() == Sysno::getpid && CLOCK_RECORDING.load(Ordering::Relaxed) {
            let index = record_clock_sample(guest.read_clock());
            if CLOCK_DELIVER_SIGALRM.load(Ordering::Relaxed) && index.is_some_and(|i| i % 3 == 0) {
                let rcbs = CLOCK_ARM_TIMER_RCBS.load(Ordering::Relaxed);
                if rcbs != 0 && guest.set_timer(TimerSchedule::Rcbs(rcbs)).is_ok() {
                    CLOCK_TIMER_ARMED.fetch_add(1, Ordering::Relaxed);
                }
                // Delivered as this getpid completes, before the guest's next
                // instruction (the SIGALRM form).
                let mut info = [0_u8; 128];
                info[0..4].copy_from_slice(&libc::SIGALRM.to_ne_bytes());
                info[8..12].copy_from_slice(&0x80_i32.to_ne_bytes());
                let event = reverie::SignalEvent::new(
                    libc::SIGALRM,
                    info,
                    reverie::SignalTarget::Process { pid: guest.pid() },
                )
                .expect("a SIGALRM event");
                guest
                    .defer_signal_delivery(event)
                    .await
                    .expect("the SIGALRM form's delivery");
            }
            return Ok(0);
        }
        let filter_context = FILTER_PROBE_CONTEXT.load(Ordering::Relaxed);
        if syscall.number() == Sysno::getpid && matches!(filter_context, 1 | 2) {
            send_self(guest, libc::SIGTERM).await;
            inject_exit_killing_filter(guest, filter_context == 2).await?;
            panic!("staged filter installation returned");
        }
        if syscall.number() == Sysno::getpid && PROBE_BLOCKING_RPC.swap(false, Ordering::Relaxed) {
            probe_blocking_global_rpc();
        }
        if syscall.number() == Sysno::getppid && PARK_ON_GETPPID.swap(false, Ordering::Relaxed) {
            // Never answered: this process stays parked until the run ends.
            guest.send_rpc(RPC_PARK).await;
        }
        if syscall.number() == Sysno::getpid && FAIL_ON_GETPID.swap(false, Ordering::Relaxed) {
            guest.send_rpc(RPC_FAIL).await;
        }
        if syscall.number() == Sysno::wait4 {
            if FORCE_WAIT_RESTART.swap(false, Ordering::Relaxed) {
                return Err(restart_same_entry());
            }
            return Ok(4242);
        }
        if syscall.number() == Sysno::getpid && PROBE_TIMERS.swap(false, Ordering::Relaxed) {
            let outcome = timer_outcome(guest.set_timer(TimerSchedule::Rcbs(1)));
            SET_TIMER_OUTCOME.store(outcome, Ordering::Relaxed);
            let outcome = timer_outcome(guest.set_timer_precise(TimerSchedule::Rcbs(1)));
            SET_TIMER_PRECISE_OUTCOME.store(outcome, Ordering::Relaxed);
        }
        let output = TOOL_OUTPUT.load(Ordering::Relaxed);
        if syscall.number() == Sysno::getppid && output >= 0 {
            // Tool code writes to its reserved descriptor through its own syscall.
            let socket = reverie_liteinst::tool_output_fd().expect("a reserved Tool output socket");
            if FILL_TOOL_OUTPUT.load(Ordering::Relaxed) {
                // Queue a message without waiting, until the socket is full.
                let sent =
                    unsafe { libc::send(socket, b"fill\n".as_ptr().cast(), 5, libc::MSG_DONTWAIT) };
                if sent == 5 {
                    TOOL_OUTPUT_FILLED.fetch_add(1, Ordering::Relaxed);
                } else {
                    let error = std::io::Error::last_os_error();
                    assert_eq!(error.raw_os_error(), Some(libc::EAGAIN), "{error}");
                    FILL_TOOL_OUTPUT.store(false, Ordering::Relaxed);
                }
            } else {
                let written = unsafe { libc::write(socket, b"tool\n".as_ptr().cast(), 5) };
                assert_eq!(written, 5, "{}", std::io::Error::last_os_error());
            }
        }
        if syscall.number() == Sysno::read {
            if READ_CALLS.fetch_add(1, Ordering::Relaxed) < 2 {
                return Err(restart_same_entry());
            }
            return Ok(4243);
        }
        let event = match syscall.number() {
            Sysno::getpid => RPC_GETPID,
            Sysno::clock_gettime => RPC_CLOCK_GETTIME,
            Sysno::gettimeofday => RPC_GETTIMEOFDAY,
            Sysno::fork | Sysno::clone => RPC_FORK,
            Sysno::wait4 => unreachable!("wait4 is handled before event classification"),
            Sysno::close_range => RPC_CLOSE_RANGE,
            Sysno::getppid | Sysno::close | Sysno::exit | Sysno::exit_group | Sysno::tgkill => 0,
            number => panic!("unexpected lifecycle fixture syscall {number}"),
        };
        if event != 0 {
            guest.send_rpc(event).await;
        }
        if event == RPC_GETPID && NESTED_GETPPID.swap(false, Ordering::Relaxed) {
            unsafe { reverie_liteinst_lifecycle_getppid() };
        }
        if syscall.number() == Sysno::exit_group {
            guest
                .send_rpc(RPC_CALLBACK_COUNT | CALLBACKS.load(Ordering::Relaxed))
                .await;
        }
        match syscall {
            // The fixture only proves that ptrace syscallized the vDSO call
            // and the in-guest Tool received it. Zeroed outputs are sufficient.
            Syscall::ClockGettime(_) | Syscall::Gettimeofday(_) => Ok(0),
            Syscall::Fork(_) => Ok(inject_fork(guest, syscall).await?),
            Syscall::Clone(clone) if clone.flags().bits() & libc::CLONE_VM == 0 => {
                Ok(inject_fork(guest, syscall).await?)
            }
            Syscall::Tgkill(tgkill) if tgkill.sig() == libc::SIGIO => {
                // Stages a SIGKILL in a future it abandons after one poll,
                // then returns: the staged SIGKILL must still end the guest.
                poll_once(send_self(guest, libc::SIGKILL));
                Ok(0)
            }
            Syscall::Tgkill(tgkill) => {
                // Records that the handler goes on after its injection. For
                // SIGPROF it also sends the guest SIGKILL after forwarding the
                // guest's own signal, then tries a fork and returns an error:
                // neither may happen, because the SIGKILL ends the guest. For
                // SIGXFSZ it also sends SIGUSR1, which the SIGXFSZ signal
                // callback sends again while the first is still waiting.
                let result = guest.inject(syscall).await;
                if tgkill.sig() == libc::SIGPROF {
                    send_self(guest, libc::SIGKILL).await;
                    let pid = guest.pid().as_raw();
                    guest
                        .send_rpc(lifecycle_event(EVENT_AFTER_SIGKILL, pid, 0))
                        .await;
                    let _ = inject_fork(guest, Syscall::Fork(reverie::syscalls::Fork::new())).await;
                    return Err(Errno::EPERM.into());
                }
                if tgkill.sig() == libc::SIGXFSZ {
                    send_self(guest, libc::SIGUSR1).await;
                }
                let value = result.unwrap_or_else(|errno| -i64::from(errno.into_raw()));
                let pid = guest.pid().as_raw();
                guest
                    .send_rpc(lifecycle_event(EVENT_TGKILL_RETURNED, pid, value as u64))
                    .await;
                Ok(result?)
            }
            _ => Ok(guest.inject(syscall).await?),
        }
    }

    /// Records the signal, then, to show that the host decides a death only
    /// after this callback: ignores SIGUSR1 and blocks SIGUSR2 before letting
    /// either be delivered, and suppresses SIGHUP.
    async fn handle_signal_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        signal: Signal,
    ) -> Result<Option<Signal>, Errno> {
        let pid = guest.pid().as_raw();
        guest
            .send_rpc(lifecycle_event(EVENT_SIGNAL, pid, signal as u64))
            .await;
        let filter_context = FILTER_PROBE_CONTEXT.load(Ordering::Relaxed);
        if signal == Signal::SIGTERM && matches!(filter_context, 3 | 4) {
            inject_exit_killing_filter(guest, filter_context == 4).await?;
            panic!("signal callback filter installation returned");
        }
        match signal {
            Signal::SIGUSR1 => {
                let ignore = [libc::SIG_IGN as u64, 0, 0, 0];
                let result = unsafe {
                    reverie_inguest::trap::raw_syscall6(
                        libc::SYS_rt_sigaction,
                        [signal as u64, ignore.as_ptr() as u64, 0, 8, 0, 0],
                    )
                };
                assert_eq!(result, 0);
            }
            Signal::SIGUSR2 => {
                let bit = 1_u64 << (libc::SIGUSR2 - 1);
                let result = unsafe {
                    reverie_inguest::trap::raw_syscall6(
                        libc::SYS_rt_sigprocmask,
                        [libc::SIG_BLOCK as u64, (&raw const bit) as u64, 0, 8, 0, 0],
                    )
                };
                assert_eq!(result, 0);
            }
            Signal::SIGHUP => return Ok(None),
            Signal::SIGVTALRM => {
                // Sends SIGKILL from the callback; the rest of the callback
                // (recording, then suppressing this signal) must never run.
                send_self(guest, libc::SIGKILL).await;
                guest
                    .send_rpc(lifecycle_event(EVENT_AFTER_SIGKILL, pid, 0))
                    .await;
                return Ok(None);
            }
            Signal::SIGSTKFLT => {
                // Ends the callback with a tail injection of SIGKILL.
                guest
                    .tail_inject(
                        reverie::syscalls::Tgkill::new()
                            .with_tgid(pid)
                            .with_tid(guest.tid().as_raw())
                            .with_sig(libc::SIGKILL),
                    )
                    .await;
            }
            Signal::SIGPWR => {
                // A tail injection of a call that does not end the guest:
                // there is no guest syscall for it to resolve.
                guest.tail_inject(reverie::syscalls::Getpid::new()).await;
            }
            Signal::SIGXFSZ => {
                // Sends SIGUSR1 again while the handler's is still waiting,
                // then suppresses SIGXFSZ.
                send_self(guest, libc::SIGUSR1).await;
                return Ok(None);
            }
            Signal::SIGINT => {
                // Stages a SIGKILL in a future it abandons, then tries a
                // write: the write must never be made.
                poll_once(send_self(guest, libc::SIGKILL));
                let message = b"after-abandoned-sigkill\n";
                let _ = guest
                    .inject(
                        reverie::syscalls::Write::new()
                            .with_fd(libc::STDERR_FILENO)
                            .with_buf(reverie::syscalls::Addr::from_ptr(message.as_ptr()))
                            .with_len(message.len()),
                    )
                    .await;
                return Ok(None);
            }
            Signal::SIGQUIT => {
                // Stages a SIGKILL in a future it abandons, then suppresses
                // SIGQUIT: the staged SIGKILL must still end the guest.
                poll_once(send_self(guest, libc::SIGKILL));
                return Ok(None);
            }
            Signal::SIGXCPU => {
                // A plain fork from a signal callback: refused before it is
                // made.
                let _ = inject_fork(guest, Syscall::Fork(reverie::syscalls::Fork::new())).await;
            }
            Signal::SIGTERM if REPLACE_SIGTERM_WITH_SIGALRM.load(Ordering::Relaxed) => {
                return Ok(Some(Signal::SIGALRM));
            }
            Signal::SIGFPE if ABANDONED_EFFECTS.load(Ordering::Relaxed) => {
                // Stages a SIGKILL in a future it abandons, then awaits a
                // coordinator request the coordinator never answers
                // (RPC_PARK): the request must never be sent, and the
                // staged SIGKILL must still end the guest.
                poll_once(send_self(guest, libc::SIGKILL));
                guest.send_rpc(RPC_PARK).await;
                return Ok(None);
            }
            Signal::SIGBUS if ABANDONED_EFFECTS.load(Ordering::Relaxed) => {
                // Writes the shared page through a memory handle, abandons a
                // SIGKILL injection, then writes again through that handle
                // and through a new one: neither later write may be made.
                let page = SHARED_PAGE.load(Ordering::Relaxed);
                let word = reverie::syscalls::AddrMut::<u64>::from_raw(page).unwrap();
                let mut before = guest.memory();
                before
                    .write_value(word, &1_u64)
                    .expect("a write before the injection");
                poll_once(send_self(guest, libc::SIGKILL));
                let old_handle = before.write_value(word, &2_u64);
                let new_handle = guest.memory().write_value(word, &3_u64);
                // Reported by direct stores, outside the guest interface.
                let errno = |result: Result<(), Errno>| {
                    result.err().map_or(0, |errno| errno.into_raw() as u64)
                };
                let words = page as *mut u64;
                unsafe {
                    words.add(1).write_volatile(errno(old_handle));
                    words.add(2).write_volatile(errno(new_handle));
                }
                return Ok(None);
            }
            Signal::SIGFPE if FLIP_PAGE.load(Ordering::Relaxed) != 0 => {
                // The changing record must not be read: process creation
                // outside a syscall handler is refused by syscall number.
                let page = FLIP_PAGE.load(Ordering::Relaxed);
                let created = unsafe { &*((page as *const AtomicU64).add(FLIP_CREATED_WORD)) };
                let clone3 = Syscall::from_raw(
                    Sysno::clone3,
                    reverie::syscalls::SyscallArgs::new(page, 88, 0, 0, 0, 0),
                );
                if let Ok(child) = guest.inject(clone3).await
                    && child > 0
                {
                    created.fetch_add(1, Ordering::SeqCst);
                }
                return Ok(None);
            }
            Signal::SIGALRM if INSTALL_SIGALRM_IN_CALLBACK.load(Ordering::Relaxed) => {
                // Installs the guest's SIGALRM handler (kept virtual), then
                // lets the guest's own SIGALRM be delivered: refused by name
                // before anything is sent. If the installation failed, the
                // signal is suppressed, so the guest goes on and reports it.
                let action = [
                    CALLBACK_ALARM_ACTION[0].load(Ordering::Relaxed),
                    CALLBACK_ALARM_ACTION[1].load(Ordering::Relaxed),
                    CALLBACK_ALARM_ACTION[2].load(Ordering::Relaxed),
                    0,
                ];
                let installed = guest
                    .inject(Syscall::from_raw(
                        Sysno::rt_sigaction,
                        reverie::syscalls::SyscallArgs::new(
                            libc::SIGALRM as usize,
                            action.as_ptr() as usize,
                            0,
                            8,
                            0,
                            0,
                        ),
                    ))
                    .await;
                let result = installed.unwrap_or_else(|errno| -i64::from(errno.into_raw()));
                CALLBACK_ALARM_INSTALL.store(result, Ordering::Relaxed);
                if result != 0 {
                    return Ok(None);
                }
            }
            _ => {}
        }
        Ok(Some(signal))
    }

    async fn on_exit_thread<G: GlobalRPC<Self::GlobalState>>(
        &self,
        tid: Tid,
        global_state: &G,
        _thread_state: (),
        exit_status: ExitStatus,
    ) -> Result<(), Error> {
        if REPORT_ALL_EXITS.load(Ordering::Relaxed)
            || matches!(
                exit_status,
                ExitStatus::Signaled(..) | ExitStatus::SignaledRaw(..)
            )
        {
            global_state
                .send_rpc(lifecycle_event(
                    EVENT_EXIT_THREAD,
                    tid.as_raw(),
                    exit_status.into_raw() as u64,
                ))
                .await;
        }
        Ok(())
    }

    async fn on_exit_process<G: GlobalRPC<Self::GlobalState>>(
        self,
        pid: Pid,
        global_state: &G,
        exit_status: ExitStatus,
    ) -> Result<(), Error> {
        if DRAIN_REFUSED_ON_EXIT.load(Ordering::Relaxed) {
            // The real exit callback takes the public set here, before
            // the runtime submits the statistics report through its
            // own channel; the observation below proves it ran.
            let taken = reverie_inguest::guest::protect::take_refused_process_creations();
            assert!(
                taken.fork,
                "the draining exit callback must observe the refused fork: {taken:?}"
            );
            global_state
                .send_rpc(lifecycle_event(
                    EVENT_EXIT_PROCESS,
                    pid.as_raw(),
                    exit_status.into_raw() as u64,
                ))
                .await;
            return Ok(());
        }
        if REPORT_ALL_EXITS.load(Ordering::Relaxed)
            || matches!(
                exit_status,
                ExitStatus::Signaled(..) | ExitStatus::SignaledRaw(..)
            )
        {
            global_state
                .send_rpc(lifecycle_event(
                    EVENT_EXIT_PROCESS,
                    pid.as_raw(),
                    exit_status.into_raw() as u64,
                ))
                .await;
        }
        Ok(())
    }
}

/// Polls `future` once with a no-op waker and drops it: a Tool abandoning an
/// injection's future after its first poll.
fn poll_once<F: core::future::Future>(future: F) {
    let mut future = core::pin::pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    let _ = future.as_mut().poll(&mut context);
}

/// Sends `signal` to the calling thread through a Tool injection; the
/// injection must report success.
async fn send_self<G: Guest<LifecycleTool>>(guest: &mut G, signal: libc::c_int) {
    let sent = guest
        .inject(
            reverie::syscalls::Tgkill::new()
                .with_tgid(guest.pid().as_raw())
                .with_tid(guest.tid().as_raw())
                .with_sig(signal),
        )
        .await;
    assert_eq!(sent, Ok(0), "the Tool's tgkill of signal {signal}");
}

/// Asks the driver to re-run this callback for the same guest entry, which the
/// re-run counts again.
fn restart_same_entry() -> Error {
    CALLBACKS.fetch_sub(1, Ordering::Relaxed);
    Errno::ERESTARTSYS.into()
}

/// A new process's callback count starts with the one callback it returns
/// from, which the backend also counts as the child's own first event.
async fn inject_fork<G: Guest<LifecycleTool>>(
    guest: &mut G,
    syscall: Syscall,
) -> Result<i64, Error> {
    let result = guest.inject(syscall).await?;
    if result == 0 {
        CALLBACKS.store(1, Ordering::Relaxed);
    }
    Ok(result)
}

/// Encodes a timer request's result so the guest can report it after the hook.
fn timer_outcome(result: Result<(), Error>) -> i64 {
    match result {
        Ok(()) => TIMER_ACCEPTED,
        Err(error) => error
            .into_errno()
            .map_or(TIMER_NOT_ERRNO, |errno| i64::from(errno.into_raw())),
    }
}

fn timer_label(outcome: i64) -> String {
    match outcome {
        TIMER_ACCEPTED => "accepted".to_owned(),
        TIMER_NOT_ERRNO => "non-errno-error".to_owned(),
        TIMER_NOT_PROBED => "not-probed".to_owned(),
        errno if errno == i64::from(libc::ENOSYS) => "ENOSYS".to_owned(),
        errno => format!("errno-{errno}"),
    }
}

/// Bootstrap bytes the lifecycle tests pass to `*_preload_data` launches.
const LIFECYCLE_TOOL_DATA: &[u8] = b"lifecycle";
/// Set by the tests of the `*_preload_data` launchers. It makes the fixture
/// fail unless it received its coordinator through the bootstrap descriptor,
/// so those tests cannot pass through the environment branch.
const EXPECT_BOOTSTRAP_ENV: &str = "REVERIE_LITEINST_LIFECYCLE_EXPECT_BOOTSTRAP";

fn install_tool() {
    if std::env::var_os(EXPECT_BOOTSTRAP_ENV).is_some() {
        let environ = std::fs::read("/proc/self/environ").unwrap();
        let entry = format!("{}=", reverie_liteinst::COORDINATOR_ENV);
        assert!(
            !environ
                .split(|byte| *byte == 0)
                .any(|variable| variable.starts_with(entry.as_bytes())),
            "a bootstrap launch put {} in the initial environment",
            reverie_liteinst::COORDINATOR_ENV
        );
    }
    let coordinator = match std::env::var_os(reverie_liteinst::COORDINATOR_ENV) {
        Some(coordinator) => std::path::PathBuf::from(coordinator),
        // A `*_preload_data` launch passes the coordinator in an inherited
        // bootstrap descriptor instead of the environment.
        None => {
            // SAFETY: main starts before application-created threads.
            let bootstrap = unsafe { reverie_liteinst::take_preload_bootstrap() }
                .unwrap()
                .expect("lifecycle fixture requires a LiteInst coordinator");
            assert_eq!(bootstrap.tool_data, LIFECYCLE_TOOL_DATA);
            bootstrap.coordinator
        }
    };
    // SAFETY: main starts before application-created threads and installs once.
    unsafe { reverie_liteinst::install_tool_quiescent::<LifecycleTool>(coordinator) }.unwrap();
}

/// Sets every standard signal this process inherited as ignored back to its
/// default action. The self-signal cases are signals' default actions, but an
/// ignored disposition survives exec: a parent started by Python ignores
/// SIGPIPE and SIGXFSZ (ci-hub's validation is), and a shell may ignore SIGINT
/// or SIGQUIT for the jobs it starts. Inherited, SIGXFSZ's raise delivered
/// nothing (<https://github.com/rrnewton/reverie/issues/987>). A case that wants
/// a signal ignored sets that itself; handlers are left alone.
fn undo_inherited_ignores() {
    for signal in 1..32 {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
        let queried = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
        if queried == 0 && current.sa_sigaction == libc::SIG_IGN {
            assert_ne!(
                unsafe { libc::signal(signal, libc::SIG_DFL) },
                libc::SIG_ERR
            );
        }
    }
}

fn fork_or_panic() -> libc::pid_t {
    let child = unsafe { libc::fork() };
    assert_ne!(
        child,
        -1,
        "fork failed: {}",
        std::io::Error::last_os_error()
    );
    child
}

fn root_exits_first(marker: &Path) -> ! {
    if fork_or_panic() == 0 {
        std::thread::sleep(Duration::from_millis(150));
        std::fs::write(marker, b"descendant-finished\n").unwrap();
        unsafe { libc::_exit(0) };
    }
    unsafe { libc::_exit(23) }
}

fn signaled_descendant(pid_file: &Path) -> ! {
    if fork_or_panic() == 0 {
        std::fs::write(pid_file, format!("{}\n", std::process::id())).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        unsafe {
            libc::raise(libc::SIGTERM);
            libc::_exit(127);
        }
    }
    unsafe { libc::_exit(29) }
}

/// Each child sends itself a signal and the parent prints how it ended
/// (`<label> pid=<pid> status=<raw wait status>`):
/// - `abort` (a `tgkill`, which the Tool subscribes to) with this process's
///   core limit, and with a core limit of 1 (no core);
/// - `kill` of the child's own pid, which the Tool does not subscribe to,
///   with SIGTERM and SIGKILL;
/// - `raise` of SIGUSR1, SIGUSR2 and SIGHUP, whose deaths the Tool's signal
///   callback undoes (ignored, blocked, suppressed), so each of those
///   children exits with its own code: 41, 42 (SIGUSR2 then pending) and 43
///   (SIGHUP not pending);
/// - `raise` of SIGVTALRM, whose signal callback sends SIGKILL and suppresses
///   SIGVTALRM, and of SIGPROF, whose tgkill handler forwards it and then
///   sends SIGKILL: both children die by SIGKILL;
/// - a CPUID whose instruction callback sends SIGTERM, and a fork child
///   whose thread-start callback sends SIGTERM: both die by SIGTERM;
/// - an `abort` in a child whose admitted seccomp filter refuses
///   `rt_sigpending`: this excluded case takes the raw path and dies by
///   SIGABRT without signal or exit callbacks.
fn self_signal_deaths() {
    SUBSCRIBE_CPUID.store(true, Ordering::Relaxed);
    install_tool();
    fn pending(signal: libc::c_int) -> bool {
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe { libc::sigpending(&mut set) == 0 && libc::sigismember(&set, signal) == 1 }
    }
    ABANDONED_EFFECTS.store(true, Ordering::Relaxed);
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);
    SHARED_PAGE.store(page as usize, Ordering::Relaxed);
    let cases: [(&str, fn()); 23] = [
        ("abort", || unsafe { libc::abort() }),
        ("abort-core-limit-1", || unsafe {
            let one = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_CORE, &one), 0);
            libc::abort()
        }),
        ("kill-sigterm", || unsafe {
            libc::kill(libc::getpid(), libc::SIGTERM);
        }),
        ("kill-sigkill", || unsafe {
            libc::kill(libc::getpid(), libc::SIGKILL);
        }),
        ("raise-sigusr1", || unsafe {
            let sent = libc::raise(libc::SIGUSR1);
            libc::_exit(if sent == 0 { 41 } else { 40 });
        }),
        ("raise-sigusr2", || unsafe {
            let sent = libc::raise(libc::SIGUSR2);
            libc::_exit(if sent == 0 && pending(libc::SIGUSR2) {
                42
            } else {
                40
            });
        }),
        ("raise-sighup", || unsafe {
            let sent = libc::raise(libc::SIGHUP);
            libc::_exit(if sent == 0 && !pending(libc::SIGHUP) {
                43
            } else {
                40
            });
        }),
        ("raise-sigvtalrm", || unsafe {
            libc::raise(libc::SIGVTALRM);
        }),
        ("raise-sigprof", || unsafe {
            libc::raise(libc::SIGPROF);
        }),
        ("cpuid-sigterm", || {
            FATAL_CPUID.store(true, Ordering::Relaxed);
            std::hint::black_box(core::arch::x86_64::__cpuid(std::hint::black_box(0)));
        }),
        // FATAL_THREAD_START is set around this child's fork, below.
        ("thread-start-sigterm", || {}),
        ("abort-pending-unreadable", || unsafe {
            deny_rt_sigpending();
            libc::abort()
        }),
        ("raise-sigstkflt", || unsafe {
            libc::raise(libc::SIGSTKFLT);
        }),
        ("raise-sigpwr", || unsafe {
            libc::raise(libc::SIGPWR);
        }),
        ("raise-sigxfsz", || unsafe {
            let sent = libc::raise(libc::SIGXFSZ);
            libc::_exit(if sent == 0 { 48 } else { 40 });
        }),
        ("raise-sigint", || unsafe {
            libc::raise(libc::SIGINT);
        }),
        ("raise-sigquit", || unsafe {
            libc::raise(libc::SIGQUIT);
        }),
        ("raise-sigio", || unsafe {
            libc::raise(libc::SIGIO);
        }),
        ("raise-sigxcpu", || unsafe {
            libc::raise(libc::SIGXCPU);
        }),
        ("raise-sigfpe", || unsafe {
            libc::raise(libc::SIGFPE);
        }),
        ("raise-sigbus", || unsafe {
            libc::raise(libc::SIGBUS);
        }),
        // SIGTRAP's kernel action is LiteInst's guard router, which gives
        // every SIGTRAP but the runtime's own breakpoints the guest's action:
        // here SIG_DFL, so the raise ends the process.
        ("raise-sigtrap", || unsafe {
            libc::raise(libc::SIGTRAP);
        }),
        // The guest ignores SIGTRAP itself (its action replaces the router):
        // the raise is discarded and the child goes on.
        ("raise-sigtrap-ignored", || unsafe {
            assert_ne!(libc::signal(libc::SIGTRAP, libc::SIG_IGN), libc::SIG_ERR);
            let sent = libc::raise(libc::SIGTRAP);
            libc::_exit(if sent == 0 { 45 } else { 40 });
        }),
    ];
    for (label, end) in cases {
        let thread_start = label == "thread-start-sigterm";
        FATAL_THREAD_START.store(thread_start, Ordering::Relaxed);
        let child = fork_or_panic();
        if child == 0 {
            undo_inherited_ignores();
            end();
            unsafe { libc::_exit(99) };
        }
        FATAL_THREAD_START.store(false, Ordering::Relaxed);
        // The wait4 callback returns a fixture value; wait through the
        // trusted gate instead.
        let mut status = -1i32;
        loop {
            let waited = unsafe {
                reverie_inguest::trap::raw_syscall6(
                    libc::SYS_wait4,
                    [child as u64, (&mut status as *mut i32) as u64, 0, 0, 0, 0],
                )
            };
            if waited == -i64::from(libc::EINTR) {
                continue;
            }
            assert_eq!(waited, i64::from(child));
            break;
        }
        if label == "raise-sigbus" {
            // What reached the shared page, and the errno of each write the
            // SIGBUS callback tried after it abandoned its SIGKILL.
            let words = page as *const u64;
            let [written, old_handle, new_handle] =
                [0, 1, 2].map(|index| unsafe { words.add(index).read_volatile() });
            println!(
                "{label} pid={child} status={status:#x} shared={written} refused={old_handle},{new_handle}"
            );
            continue;
        }
        println!("{label} pid={child} status={status:#x}");
    }
}

/// Forks two children (one exiting normally, one by SIGABRT) that are
/// reported like the self-signal-deaths cases; with REPORT_ALL_EXITS
/// the root's own normal exit is reported too.
fn exit_observations() {
    REPORT_ALL_EXITS.store(true, Ordering::Relaxed);
    install_tool();
    let cases: [(&str, fn()); 2] = [
        ("exit-normal", || unsafe { libc::_exit(3) }),
        ("exit-abort", || unsafe { libc::abort() }),
    ];
    for (label, run) in cases {
        let child = fork_or_panic();
        if child == 0 {
            run();
            unsafe { libc::_exit(70) }
        }
        let status = wait_raw(child);
        println!("{label} pid={child} status={status:#x}");
    }
}

/// The root installs a guest SIGALRM handler (kept virtual: the run admits
/// SIGALRM handlers), then raises SIGTERM, which the signal callback
/// replaces with SIGALRM: refused as a Tool error before anything is sent,
/// so the handler never runs. Prints the `sigaction` result, and a line from
/// the handler or after `raise` only if they happen.
fn sigalrm_replacement() {
    install_tool();
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_alarm as *const () as usize;
    let installed = unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) };
    println!("sigaction={installed}");
    REPLACE_SIGTERM_WITH_SIGALRM.store(true, Ordering::Relaxed);
    unsafe { libc::raise(libc::SIGTERM) };
    println!("raise returned");
}

/// The guest SIGALRM handler of the SIGALRM modes: prints that it ran.
extern "C" fn on_alarm(_: libc::c_int) {
    let message = b"alarm-handler-ran\n";
    unsafe { libc::write(libc::STDOUT_FILENO, message.as_ptr().cast(), message.len()) };
}

/// The root installs a guest SIGALRM handler (kept virtual: the run admits
/// SIGALRM handlers) and resets SIGALRM to its default, which reports the
/// accepted handler's flags and restorer; then it raises SIGALRM, which the
/// default action would make fatal. The SIGALRM signal callback installs the
/// same handler again and lets the guest's SIGALRM be delivered: refused as a
/// Tool error before anything is sent, so the handler never runs. Prints the
/// two `sigaction` results, and a line from the handler or after `raise`
/// only if they happen.
fn sigalrm_installed_by_callback() {
    install_tool();
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_alarm as *const () as usize;
    let installed = unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) };
    let default: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut accepted: libc::sigaction = unsafe { std::mem::zeroed() };
    let reset = unsafe { libc::sigaction(libc::SIGALRM, &default, &mut accepted) };
    println!("sigaction={installed} reset={reset}");
    CALLBACK_ALARM_ACTION[0].store(accepted.sa_sigaction as u64, Ordering::Relaxed);
    CALLBACK_ALARM_ACTION[1].store(accepted.sa_flags as u64, Ordering::Relaxed);
    CALLBACK_ALARM_ACTION[2].store(
        accepted
            .sa_restorer
            .map_or(0, |restorer| restorer as usize as u64),
        Ordering::Relaxed,
    );
    INSTALL_SIGALRM_IN_CALLBACK.store(true, Ordering::Relaxed);
    unsafe { libc::raise(libc::SIGALRM) };
    println!(
        "raise returned install={}",
        CALLBACK_ALARM_INSTALL.load(Ordering::Relaxed)
    );
}

/// The clone3 trials of the `clone3-flip` mode.
const FLIP_TRIALS: usize = 64;

/// Waits for `child` through the trusted gate (the wait4 callback returns a
/// fixture value) and returns its raw wait status.
fn wait_raw(child: libc::pid_t) -> i32 {
    let mut status = -1i32;
    loop {
        let waited = unsafe {
            reverie_inguest::trap::raw_syscall6(
                libc::SYS_wait4,
                [child as u64, (&mut status as *mut i32) as u64, 0, 0, 0, 0],
            )
        };
        if waited == -i64::from(libc::EINTR) {
            continue;
        }
        assert_eq!(waited, i64::from(child));
        return status;
    }
}

/// A shared clone3 record kept changing by a peer. Each trial's signal
/// callback injects clone3 outside a syscall handler: refused by number
/// before reading the record or creating a child. Guest clone3 races remain
/// main's behavior and are deliberately not exercised as a fixed capability.
fn clone3_flip() {
    install_tool();
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);
    let words = page.cast::<AtomicU64>();
    let word = |index: usize| unsafe { &*words.add(index) };
    word(4).store(libc::SIGCHLD as u64, Ordering::SeqCst);
    let flipper = fork_or_panic();
    if flipper == 0 {
        while word(FLIP_STOP_WORD).load(Ordering::Relaxed) == 0 {
            word(9).fetch_xor(1, Ordering::Relaxed);
        }
        unsafe { libc::_exit(0) };
    }
    FLIP_PAGE.store(page as usize, Ordering::Relaxed);
    let mut statuses = std::collections::BTreeMap::<i32, usize>::new();
    for _ in 0..FLIP_TRIALS {
        let child = fork_or_panic();
        if child == 0 {
            unsafe {
                libc::raise(libc::SIGFPE);
                libc::_exit(99);
            }
        }
        *statuses.entry(wait_raw(child)).or_default() += 1;
    }
    FLIP_PAGE.store(0, Ordering::Relaxed);
    let created = word(FLIP_CREATED_WORD).load(Ordering::SeqCst);
    word(FLIP_STOP_WORD).store(1, Ordering::SeqCst);
    assert_eq!(wait_raw(flipper), 0);
    let statuses: Vec<String> = statuses
        .iter()
        .map(|(status, count)| format!("{status:#x}x{count}"))
        .collect();
    println!(
        "trials={FLIP_TRIALS} statuses={} created={created}",
        statuses.join(",")
    );
}

/// A filter which kills on exit_group; status 125 from the refusal proves
/// this filter was never installed. The control mode installs the same
/// filter and dies by SIGSYS when it tries exit_group.
fn exit_killing_filter() -> [libc::sock_filter; 4] {
    [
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
            k: libc::SYS_exit_group as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_KILL_PROCESS,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ]
}

async fn inject_exit_killing_filter<G: Guest<LifecycleTool>>(
    guest: &mut G,
    tail: bool,
) -> Result<(), Errno> {
    let mut filter = exit_killing_filter();
    // x86-64 sock_fprog: u16 length with padding, then a pointer. Keep
    // pointer bits in integers so the fixture future remains Send.
    let program = [filter.len() as u64, filter.as_mut_ptr() as u64];
    let call = Syscall::from_raw(
        Sysno::seccomp,
        reverie::syscalls::SyscallArgs::new(
            libc::SECCOMP_SET_MODE_FILTER as usize,
            0,
            (&raw const program) as usize,
            0,
            0,
            0,
        ),
    );
    if tail {
        guest.tail_inject(call).await;
    }
    guest.inject(call).await?;
    Ok(())
}

/// Guest-filter paths admitted only without a creation hook or virtual
/// SIGALRM-handler admission. Hermit may refuse guest filters independently.
fn self_signal_filter_probe(mode: &str) {
    install_tool();
    // Establish initial lifecycle state before installing a filter.
    unsafe { reverie_liteinst_lifecycle_getpid() };
    unsafe { assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0) };
    match mode {
        "filter-denied-self-kill" => {
            unsafe { deny_syscall(libc::SYS_kill, libc::EPERM) };
            let result = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            println!("kill={result} errno={errno} survived");
        }
        "filter-permissive-self-death" => {
            assert_eq!(allow_all_seccomp_filter(), 0);
            unsafe { libc::raise(libc::SIGTERM) };
            panic!("filtered SIGTERM survived");
        }
        "filter-exit-control" => {
            let mut filter = exit_killing_filter();
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            unsafe {
                assert_eq!(
                    libc::syscall(
                        libc::SYS_seccomp,
                        libc::SECCOMP_SET_MODE_FILTER,
                        0,
                        &program
                    ),
                    0
                );
                libc::syscall(libc::SYS_exit_group, 0);
            }
            panic!("exit-killing filter did not kill");
        }
        "filter-after-staged-inject" | "filter-after-staged-tail" => {
            FILTER_PROBE_CONTEXT.store(
                if mode.ends_with("tail") { 2 } else { 1 },
                Ordering::Relaxed,
            );
            unsafe { reverie_liteinst_lifecycle_getpid() };
            panic!("staged filter probe survived");
        }
        "filter-in-signal-inject" | "filter-in-signal-tail" => {
            FILTER_PROBE_CONTEXT.store(
                if mode.ends_with("tail") { 4 } else { 3 },
                Ordering::Relaxed,
            );
            unsafe { libc::raise(libc::SIGTERM) };
            panic!("signal filter probe survived");
        }
        _ => unreachable!(),
    }
}

/// The root process's thread-start callback sends it SIGTERM, and its
/// post-exec callback would ignore SIGTERM: the SIGTERM must end the process
/// before the post-exec callback runs, as a tracer delivers it when the thread
/// resumes from its start. Prints a line only if it survives.
fn root_startup_signal() {
    FATAL_THREAD_START.store(true, Ordering::Relaxed);
    IGNORE_SIGTERM_AT_POST_EXEC.store(true, Ordering::Relaxed);
    install_tool();
    // The first syscall after the install starts the root thread in the Tool.
    unsafe { reverie_liteinst_lifecycle_getpid() };
    println!("root-startup-signal survived");
}

/// Installs a seccomp filter that makes `rt_sigpending` fail with EPERM and
/// allows every other call.
unsafe fn deny_rt_sigpending() {
    unsafe { deny_syscall(libc::SYS_rt_sigpending, libc::EPERM) }
}

/// Installs a seccomp filter that makes the call `number` fail with `errno`
/// and allows every other call, as a guest would.
unsafe fn deny_syscall(number: i64, errno: i32) {
    let filter = [
        // A = seccomp_data.nr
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
            k: number as u32,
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
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                &program as *const libc::sock_fprog,
            ),
            0,
            "{}",
            std::io::Error::last_os_error()
        );
    }
}

fn fast_path() {
    let mut expected = None;
    for _ in 0..FAST_CALLS {
        let observed = unsafe { reverie_liteinst_lifecycle_getpid() };
        assert_eq!(*expected.get_or_insert(observed), observed);
    }
    let address = core::ptr::addr_of!(reverie_liteinst_lifecycle_getpid_site) as usize as u64;
    let traps = reverie_liteinst::reverie_liteinst_site_trap_count(address);
    let hooks = reverie_liteinst::reverie_liteinst_site_hook_count(address);
    println!("calls={FAST_CALLS} traps={traps} hooks={hooks}");
    assert_eq!(traps, 1);
    assert_eq!(hooks, FAST_CALLS);
}

/// Returns this process's `TracerPid` from procfs; zero means no ptrace attach.
///
/// Reads with `pread`: the fixture Tool answers `read` itself.
fn tracer_pid() -> u64 {
    let fd = unsafe { libc::open(c"/proc/self/status".as_ptr(), libc::O_RDONLY) };
    assert!(fd >= 0, "open: {}", std::io::Error::last_os_error());
    let mut status = vec![0u8; 64 * 1024];
    let mut len = 0;
    loop {
        let read = unsafe {
            libc::pread(
                fd,
                status[len..].as_mut_ptr().cast(),
                status.len() - len,
                len as libc::off_t,
            )
        };
        assert!(read >= 0, "pread: {}", std::io::Error::last_os_error());
        if read == 0 {
            break;
        }
        len += read as usize;
        assert!(len < status.len(), "procfs status filled the buffer");
    }
    assert_eq!(unsafe { libc::close(fd) }, 0);
    std::str::from_utf8(&status[..len])
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .expect("procfs status has a TracerPid line")
        .trim()
        .parse()
        .unwrap()
}

fn patching_off() {
    let mut expected = None;
    for _ in 0..FAST_CALLS {
        let observed = unsafe { reverie_liteinst_lifecycle_getpid() };
        assert_eq!(*expected.get_or_insert(observed), observed);
    }
    // The vDSO fast paths must trap too. The fixture Tool answers both calls
    // with 0 and writes nothing, so the sentinels survive only if the Tool,
    // not the kernel or an unpatched vDSO, ran every call.
    assert_ne!(
        unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) },
        0,
        "the fixture needs a vDSO"
    );
    for _ in 0..FAST_CALLS {
        let mut time = libc::timespec {
            tv_sec: -1,
            tv_nsec: -1,
        };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) },
            0
        );
        assert_eq!((time.tv_sec, time.tv_nsec), (-1, -1));
        let mut day = libc::timeval {
            tv_sec: -1,
            tv_usec: -1,
        };
        assert_eq!(
            unsafe { libc::gettimeofday(&mut day, core::ptr::null_mut()) },
            0
        );
        assert_eq!((day.tv_sec, day.tv_usec), (-1, -1));
    }
    let address = core::ptr::addr_of!(reverie_liteinst_lifecycle_getpid_site) as usize as u64;
    // Read every counter before procfs and stdout add their own syscalls.
    let traps = reverie_liteinst::reverie_liteinst_site_trap_count(address);
    let hooks = reverie_liteinst::reverie_liteinst_site_hook_count(address);
    let fallback_getpid =
        reverie_liteinst::reverie_liteinst_fallback_syscall_count(libc::SYS_getpid);
    let fallback_clock_gettime =
        reverie_liteinst::reverie_liteinst_fallback_syscall_count(libc::SYS_clock_gettime);
    let fallback_gettimeofday =
        reverie_liteinst::reverie_liteinst_fallback_syscall_count(libc::SYS_gettimeofday);
    let tracer = tracer_pid();
    println!(
        "calls={FAST_CALLS} traps={traps} hooks={hooks} fallback_getpid={fallback_getpid} \
         fallback_clock_gettime={fallback_clock_gettime} \
         fallback_gettimeofday={fallback_gettimeofday} tracer_pid={tracer}"
    );
}

fn timer_refused() {
    PROBE_TIMERS.store(true, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    println!(
        "set_timer={} set_timer_precise={}",
        timer_label(SET_TIMER_OUTCOME.load(Ordering::Relaxed)),
        timer_label(SET_TIMER_PRECISE_OUTCOME.load(Ordering::Relaxed)),
    );
}

// The timer modes' spin: exactly `branches` conditional branches and no
// syscall (rdi = branches >= 1).
global_asm!(
    r#"
    .text
    .p2align 4
    .type reverie_liteinst_lifecycle_timer_spin,@function
    .hidden reverie_liteinst_lifecycle_timer_spin
reverie_liteinst_lifecycle_timer_spin:
    mov rcx, rdi
2:
    dec rcx
    jnz 2b
    ret
    .size reverie_liteinst_lifecycle_timer_spin, .-reverie_liteinst_lifecycle_timer_spin
"#
);

// `timer-at-syscall`'s loop (rdi = iterations >= 1): a trapped getpid, then
// exactly two conditional branches, the second immediately before the next
// getpid. r8 counts, since `syscall` overwrites rcx and r11.
global_asm!(
    r#"
    .text
    .p2align 4
    .type reverie_liteinst_lifecycle_timer_at_syscall,@function
    .hidden reverie_liteinst_lifecycle_timer_at_syscall
reverie_liteinst_lifecycle_timer_at_syscall:
    mov r8, rdi
    xor r9d, r9d
2:
    mov eax, {getpid}
    syscall
    test r9, r9
    jnz 3f
    dec r8
    jnz 2b
3:
    ret
    .size reverie_liteinst_lifecycle_timer_at_syscall, .-reverie_liteinst_lifecycle_timer_at_syscall
"#,
    getpid = const libc::SYS_getpid,
);

unsafe extern "C" {
    fn reverie_liteinst_lifecycle_timer_spin(branches: u64);
    fn reverie_liteinst_lifecycle_timer_at_syscall(iterations: u64);
}

/// `timer-at-syscall`: every getpid callback arms a timer for 2 branches.
static TIMER_AT_SYSCALL: AtomicBool = AtomicBool::new(false);
static TIMER_AT_SYSCALL_ARMED: AtomicU64 = AtomicU64::new(0);

/// The timer modes: the next getpid callback arms `Guest::set_timer` for
/// `TIMER_ARM_RCBS` branches when that is nonzero (after probing
/// `set_timer_precise`), and records the target; with `TIMER_PENDING_KICK` it
/// then raises the kick on its own thread and injects a call that installs a
/// signal mask.
static TIMER_ARM_RCBS: AtomicU64 = AtomicU64::new(0);
static TIMER_PENDING_KICK: AtomicBool = AtomicBool::new(false);
static TIMER_ARM_OUTCOME: AtomicI64 = AtomicI64::new(TIMER_NOT_PROBED);
static TIMER_PRECISE_OUTCOME: AtomicI64 = AtomicI64::new(TIMER_NOT_PROBED);
static TIMER_TARGET_SEEN: AtomicU64 = AtomicU64::new(0);
static TIMER_EVENTS: AtomicU64 = AtomicU64::new(0);
static TIMER_EVENT_CLOCK: AtomicU64 = AtomicU64::new(0);
static TIMER_MASK_RESULT: AtomicI64 = AtomicI64::new(i64::MIN);
static TIMER_EMPTY_SET: u64 = 0;
/// The same getpid callback, after its `set_timer` call, also defers a
/// SIGALRM to the guest's handler, delivered as the getpid completes:
/// `timer-kick-sigalrm` sets this with `TIMER_PENDING_KICK`, so the kick that
/// callback raised is still pending then, and `timer-bridge` sets it alone,
/// with no kick raised.
static TIMER_DELIVER_SIGALRM: AtomicBool = AtomicBool::new(false);
/// The `timer-kick-sigalrm` handler's runs, and the stale kicks it saw.
static KICK_SIGALRM_RUNS: AtomicU64 = AtomicU64::new(0);
static KICK_STALE_IN_HANDLER: AtomicU64 = AtomicU64::new(u64::MAX);

/// `timer-kick`: a timer armed for 1,000,000 branches, then 5,000,000
/// branches with no syscall: the kick fires inside the spin and the Tool's
/// timer callback runs there, at a clock at or past the target. Then the
/// same spin with no timer armed: nothing fires. Prints `timer armed=<label>
/// precise=<label> target=<t> events=<n> at=<clock> unarmed-events=<n>
/// due=<n> stale=<n>`.
fn timer_kick() {
    TIMER_ARM_RCBS.store(1_000_000, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    unsafe { reverie_liteinst_lifecycle_timer_spin(5_000_000) };
    unsafe { reverie_liteinst_lifecycle_getpid() };
    let events = TIMER_EVENTS.load(Ordering::Relaxed);
    let at = TIMER_EVENT_CLOCK.load(Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_timer_spin(5_000_000) };
    unsafe { reverie_liteinst_lifecycle_getpid() };
    let unarmed = TIMER_EVENTS.load(Ordering::Relaxed) - events;
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    println!(
        "timer armed={} precise={} target={} events={events} at={at} unarmed-events={unarmed} \
         due={due} stale={stale}",
        timer_label(TIMER_ARM_OUTCOME.load(Ordering::Relaxed)),
        timer_label(TIMER_PRECISE_OUTCOME.load(Ordering::Relaxed)),
        TIMER_TARGET_SEEN.load(Ordering::Relaxed),
    );
}

/// `timer-pending-kick`: a getpid callback arms a timer far ahead, raises
/// the kick on this thread itself (held: the callback is runtime code) and
/// injects `rt_sigprocmask(SIG_SETMASK, {})`, a call that installs a mask;
/// the getpid is answered first, and the kick, delivered as the guest
/// resumes, is judged stale. Prints `pending-kick answered=<result>
/// mask=<result> events=<n> due=<n> stale=<n>`.
fn timer_pending_kick() {
    TIMER_PENDING_KICK.store(true, Ordering::Relaxed);
    TIMER_ARM_RCBS.store(1 << 40, Ordering::Relaxed);
    let answered = unsafe { reverie_liteinst_lifecycle_getpid() };
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    println!(
        "pending-kick answered={answered} mask={} events={} due={due} stale={stale}",
        TIMER_MASK_RESULT.load(Ordering::Relaxed),
        TIMER_EVENTS.load(Ordering::Relaxed),
    );
}

/// `timer-at-syscall`: 20,000 trapped getpids, each of whose callbacks arms a
/// timer for the 2 branches that follow, the second of which is the last
/// instruction but one before the next getpid. Every timer overflows: its kick
/// either interrupts the guest before that getpid (due: the timer callback
/// runs) or, with the interrupt's skid, is still pending when the getpid traps,
/// is held while the runtime handles it, and is judged stale after (the
/// callback cancelled the timer and armed the next). Prints `timer-at-syscall
/// iterations=<n> armed=<n> events=<n> due=<n> stale=<n>`.
fn timer_at_syscall() {
    const ITERATIONS: u64 = 20_000;
    TIMER_AT_SYSCALL.store(true, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_timer_at_syscall(ITERATIONS) };
    TIMER_AT_SYSCALL.store(false, Ordering::Relaxed);
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    println!(
        "timer-at-syscall iterations={ITERATIONS} armed={} events={} due={due} stale={stale}",
        TIMER_AT_SYSCALL_ARMED.load(Ordering::Relaxed),
        TIMER_EVENTS.load(Ordering::Relaxed),
    );
}

/// The `timer-kick-sigalrm` guest handler: counts its runs and records how
/// many kicks were judged stale before it ran (two atomic loads).
extern "C" fn timer_kick_sigalrm_handler(_signal: libc::c_int) {
    KICK_SIGALRM_RUNS.fetch_add(1, Ordering::Relaxed);
    let (_, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    KICK_STALE_IN_HANDLER.store(stale, Ordering::Relaxed);
}

/// `timer-kick-sigalrm`: as `timer-pending-kick`, and the same getpid
/// callback also defers a SIGALRM to the guest's handler, so the SIGALRM and
/// the held kick are both pending as the getpid completes. The SIGALRM goes
/// first (the lower number); its trampoline holds the kick, which arrives
/// only after the handler has returned, and is judged stale. Prints
/// `kick-sigalrm answered=<r> runs=<n> stale-in-handler=<n> due=<n>
/// stale=<n>`.
fn timer_kick_sigalrm() {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = timer_kick_sigalrm_handler as *const () as usize;
    // glibc's sigaction adds SA_RESTORER with its own `__restore_rt`.
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    TIMER_PENDING_KICK.store(true, Ordering::Relaxed);
    TIMER_DELIVER_SIGALRM.store(true, Ordering::Relaxed);
    TIMER_ARM_RCBS.store(1 << 40, Ordering::Relaxed);
    let answered = unsafe { reverie_liteinst_lifecycle_getpid() };
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    println!(
        "kick-sigalrm answered={answered} runs={} stale-in-handler={} due={due} stale={stale}",
        KICK_SIGALRM_RUNS.load(Ordering::Relaxed),
        KICK_STALE_IN_HANDLER.load(Ordering::Relaxed),
    );
}

// The long SIGALRM handler of `clock-sigalrm-timer`: as the SIGALRM form's
// handler, with {long} conditional branches before its getpid.
global_asm!(
    r#"
    .text
    .p2align 4
    .type reverie_liteinst_lifecycle_clock_long_alarm_handler,@function
    .hidden reverie_liteinst_lifecycle_clock_long_alarm_handler
reverie_liteinst_lifecycle_clock_long_alarm_handler:
    mov r8, {long}
2:
    dec r8
    jnz 2b
    mov eax, {getpid}
    syscall
    ret
    .size reverie_liteinst_lifecycle_clock_long_alarm_handler, .-reverie_liteinst_lifecycle_clock_long_alarm_handler
"#,
    getpid = const libc::SYS_getpid,
    long = const CLOCK_LONG_ALARM_HANDLER_BRANCHES,
);

unsafe extern "C" {
    fn reverie_liteinst_lifecycle_clock_long_alarm_handler(signal: libc::c_int);
}

/// The conditional branches `clock-sigalrm-timer`'s long handler retires:
/// enough to span several timer interrupts (ticks) at any clock rate.
const CLOCK_LONG_ALARM_HANDLER_BRANCHES: u64 = 4_000_000;

/// With the SIGALRM form, every getpid that commits a SIGALRM also arms
/// `Guest::set_timer` for this many branches first (0: none).
static CLOCK_ARM_TIMER_RCBS: AtomicU64 = AtomicU64::new(0);
/// The timers those getpids armed.
static CLOCK_TIMER_ARMED: AtomicU64 = AtomicU64::new(0);

/// `clock-sigalrm-timer`: the SIGALRM form with a long guest handler
/// ([`CLOCK_LONG_ALARM_HANDLER_BRANCHES`]), and a timer armed for 2 branches
/// at every getpid that commits the SIGALRM. The timer kick is held while
/// the handler runs, so its counter keeps overflowing there: a clock that
/// shared it would be throttled by Linux and lose branches. Every delta must
/// still be exact. Prints a `clock sigalrm-timer` line, then
/// `sigalrm-timer timer=2 armed=<n> due=<n> stale=<n>`.
fn clock_sigalrm_timer() {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = reverie_liteinst_lifecycle_clock_long_alarm_handler as *const () as usize;
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    const BRANCHES: u64 = 1000;
    start_clock_recording();
    CLOCK_ARM_TIMER_RCBS.store(2, Ordering::Relaxed);
    CLOCK_DELIVER_SIGALRM.store(true, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_clock_alarm(BRANCHES, 20) };
    CLOCK_DELIVER_SIGALRM.store(false, Ordering::Relaxed);
    CLOCK_ARM_TIMER_RCBS.store(0, Ordering::Relaxed);
    CLOCK_RECORDING.store(false, Ordering::Relaxed);
    let pattern = [CLOCK_LONG_ALARM_HANDLER_BRANCHES, BRANCHES, 1];
    report_clock_batch(
        "sigalrm-timer",
        BRANCHES,
        |index| pattern[index % 3],
        &format!(" handler={CLOCK_LONG_ALARM_HANDLER_BRANCHES}"),
    );
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    println!(
        "sigalrm-timer timer=2 armed={} due={due} stale={stale}",
        CLOCK_TIMER_ARMED.load(Ordering::Relaxed)
    );
}

/// `timer-rearm`: how many more times the timer callback arms the timer
/// again, for `TIMER_REARM_RCBS` branches, and what it saw.
static TIMER_REARM_LEFT: AtomicU64 = AtomicU64::new(0);
const TIMER_REARM_RCBS: u64 = 6;
static TIMER_REARMS: AtomicU64 = AtomicU64::new(0);
static TIMER_REARM_LAST: AtomicU64 = AtomicU64::new(0);
static TIMER_REARM_MIN_STEP: AtomicU64 = AtomicU64::new(u64::MAX);

/// `timer-rearm`: a getpid arms a timer for 6 branches, and each timer
/// callback arms it again for 6, 10,000 times in all, while the guest spins
/// with no syscall. Each callback must find the guest progressed by at least
/// the period since the last (a kick that counted 6 or more runtime branches
/// at every return would expire before the guest ran at all), and every arm
/// opens a kick window ([`KICK_WINDOWS_ON`]) that the next callback closes, so
/// the kick's count is compared with the clock's across each of the 10,000.
/// Prints `timer-rearm armed=<n> events=<n> min-step=<n> due=<n> stale=<n>`
/// and the windows' `kick-*` fields ([`kick_window_fields`]).
fn timer_rearm() {
    const TIMERS: u64 = 10_000;
    KICK_WINDOWS_ON.store(true, Ordering::Relaxed);
    TIMER_REARM_LEFT.store(TIMERS - 1, Ordering::Relaxed);
    TIMER_ARM_RCBS.store(TIMER_REARM_RCBS, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    TIMER_REARM_LAST.store(
        TIMER_TARGET_SEEN.load(Ordering::Relaxed) - TIMER_REARM_RCBS,
        Ordering::Relaxed,
    );
    unsafe { reverie_liteinst_lifecycle_timer_spin(100_000_000) };
    TIMER_REARM_LEFT.store(0, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    println!(
        "timer-rearm armed={} events={} min-step={} due={due} stale={stale} {}",
        TIMER_REARMS.load(Ordering::Relaxed) + 1,
        TIMER_EVENTS.load(Ordering::Relaxed),
        TIMER_REARM_MIN_STEP.load(Ordering::Relaxed),
        kick_window_fields(),
    );
}

/// The kick windows of `timer-rearm` and `timer-bridge`, while
/// `KICK_WINDOWS_ON`. A window opens where a Tool callback has just armed the
/// timer: it records the kick's number (the boundaries' kick word, which the
/// arm set), the kick's count and the clock, both paused. It closes at the
/// next Tool callback of any kind, which reads the kick's count again, at the
/// number recorded (that callback has already cancelled the timer, so the
/// word is -1 there), and the clock. The clock and the kick count the same
/// event, and every runtime boundary pauses and resumes the two next to each
/// other, with only unconditional instructions between their ioctls, so
/// across a window the kick's delta equals the clock's exactly, whatever the
/// interrupt's skid: both count the guest's branches up to the same pause. A
/// conditional branch of the runtime's inside the kick's pause and resume
/// shows as a kick delta above the clock's (long); a kick that stopped
/// counting while the clock ran, as one below it (short).
static KICK_WINDOWS_ON: AtomicBool = AtomicBool::new(false);
static KICK_WINDOW_OPEN: AtomicBool = AtomicBool::new(false);
static KICK_WINDOW_FD: AtomicI32 = AtomicI32::new(-1);
static KICK_WINDOW_COUNT: AtomicU64 = AtomicU64::new(0);
static KICK_WINDOW_CLOCK: AtomicU64 = AtomicU64::new(0);
/// `timer-bridge`'s handler runs when the open window opened.
static KICK_WINDOW_RUNS: AtomicU64 = AtomicU64::new(0);
/// The windows closed, and how each compared: exact, short or long (see
/// [`KICK_WINDOWS_ON`]), or unread when the kick or the clock could not be
/// read; and the windows that held exactly one run of `timer-bridge`'s
/// SIGALRM handler (bridged).
static KICK_WINDOWS: AtomicU64 = AtomicU64::new(0);
static KICK_WINDOWS_EXACT: AtomicU64 = AtomicU64::new(0);
static KICK_WINDOWS_SHORT: AtomicU64 = AtomicU64::new(0);
static KICK_WINDOWS_LONG: AtomicU64 = AtomicU64::new(0);
static KICK_WINDOWS_UNREAD: AtomicU64 = AtomicU64::new(0);
static KICK_WINDOWS_BRIDGED: AtomicU64 = AtomicU64::new(0);
/// The first window that was not exact: its index, kick delta and clock
/// delta (`u64::MAX` for a delta not read).
static KICK_WINDOW_MISMATCHED: AtomicBool = AtomicBool::new(false);
static KICK_WINDOW_FIRST_MISMATCH: [AtomicU64; 3] = [const { AtomicU64::new(u64::MAX) }; 3];

/// The timer kick's cumulative count, read once from its descriptor `fd`
/// through the runtime's trusted gate, from a Tool callback, where the kick
/// is paused; `None` when the read does not return the count (a pinned event
/// in Linux's error state reads as end of file).
fn paused_kick_count(fd: i32) -> Option<u64> {
    if fd < 0 {
        return None;
    }
    let mut count = 0_u64;
    let read = unsafe {
        reverie_inguest::trap::raw_syscall6(
            libc::SYS_read,
            [fd as u64, (&raw mut count) as u64, 8, 0, 0, 0],
        )
    };
    (read == 8).then_some(count)
}

/// Opens a kick window ([`KICK_WINDOWS_ON`]) for the timer the calling Tool
/// callback has just armed, at the paused clock `clock`. A window that cannot
/// be opened is tallied at once, as unread.
fn open_kick_window(clock: Option<u64>) {
    let fd = reverie_inguest::trap::paused_kick_descriptor();
    match (paused_kick_count(fd), clock) {
        (Some(count), Some(clock)) => {
            KICK_WINDOW_FD.store(fd, Ordering::Relaxed);
            KICK_WINDOW_COUNT.store(count, Ordering::Relaxed);
            KICK_WINDOW_CLOCK.store(clock, Ordering::Relaxed);
            KICK_WINDOW_RUNS.store(
                TIMER_BRIDGE_HANDLER_RUNS.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            KICK_WINDOW_OPEN.store(true, Ordering::Relaxed);
        }
        _ => tally_kick_window(None, false),
    }
}

/// Closes the open kick window, if any, at a Tool callback that finds the
/// paused clock at `clock`.
fn close_kick_window(clock: Option<u64>) {
    if !KICK_WINDOW_OPEN.swap(false, Ordering::Relaxed) {
        return;
    }
    let deltas = paused_kick_count(KICK_WINDOW_FD.load(Ordering::Relaxed))
        .zip(clock)
        .map(|(count, clock)| {
            (
                count.wrapping_sub(KICK_WINDOW_COUNT.load(Ordering::Relaxed)),
                clock.wrapping_sub(KICK_WINDOW_CLOCK.load(Ordering::Relaxed)),
            )
        });
    let runs = TIMER_BRIDGE_HANDLER_RUNS
        .load(Ordering::Relaxed)
        .wrapping_sub(KICK_WINDOW_RUNS.load(Ordering::Relaxed));
    tally_kick_window(deltas, runs == 1);
}

/// Tallies one window: `deltas` is its (kick delta, clock delta), or `None`
/// when either could not be read; `bridged` when it held exactly one run of
/// `timer-bridge`'s handler.
fn tally_kick_window(deltas: Option<(u64, u64)>, bridged: bool) {
    let index = KICK_WINDOWS.fetch_add(1, Ordering::Relaxed);
    if bridged {
        KICK_WINDOWS_BRIDGED.fetch_add(1, Ordering::Relaxed);
    }
    let tally = match deltas {
        Some((kick, clock)) if kick == clock => {
            KICK_WINDOWS_EXACT.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Some((kick, clock)) if kick < clock => &KICK_WINDOWS_SHORT,
        Some(_) => &KICK_WINDOWS_LONG,
        None => &KICK_WINDOWS_UNREAD,
    };
    tally.fetch_add(1, Ordering::Relaxed);
    if !KICK_WINDOW_MISMATCHED.swap(true, Ordering::Relaxed) {
        let (kick, clock) = deltas.unwrap_or((u64::MAX, u64::MAX));
        for (slot, value) in KICK_WINDOW_FIRST_MISMATCH.iter().zip([index, kick, clock]) {
            slot.store(value, Ordering::Relaxed);
        }
    }
}

/// The kick windows' tally as the `kick-*` fields of a mode's line:
/// `kick-windows=<n> kick-exact=<n> kick-short=<n> kick-long=<n>
/// kick-unread=<n> kick-bridged=<n> kick-first-mismatch=<none or
/// index:kick-delta/clock-delta>`.
fn kick_window_fields() -> String {
    let first = if KICK_WINDOW_MISMATCHED.load(Ordering::Relaxed) {
        let [index, kick, clock] = KICK_WINDOW_FIRST_MISMATCH
            .each_ref()
            .map(|slot| slot.load(Ordering::Relaxed));
        format!("{index}:{kick}/{clock}")
    } else {
        "none".to_owned()
    };
    format!(
        "kick-windows={} kick-exact={} kick-short={} kick-long={} kick-unread={} kick-bridged={} \
         kick-first-mismatch={first}",
        KICK_WINDOWS.load(Ordering::Relaxed),
        KICK_WINDOWS_EXACT.load(Ordering::Relaxed),
        KICK_WINDOWS_SHORT.load(Ordering::Relaxed),
        KICK_WINDOWS_LONG.load(Ordering::Relaxed),
        KICK_WINDOWS_UNREAD.load(Ordering::Relaxed),
        KICK_WINDOWS_BRIDGED.load(Ordering::Relaxed),
    )
}

// `timer-bridge`'s guest SIGALRM handler: counts its run (a locked add, no
// branch), then retires exactly {short} conditional branches and returns,
// with no syscall. Caller-saved registers only, as a C handler.
global_asm!(
    r#"
    .text
    .p2align 4
    .type reverie_liteinst_lifecycle_timer_bridge_handler,@function
    .hidden reverie_liteinst_lifecycle_timer_bridge_handler
reverie_liteinst_lifecycle_timer_bridge_handler:
    lock inc qword ptr [rip + {runs}]
    mov r8, {short}
2:
    dec r8
    jnz 2b
    ret
    .size reverie_liteinst_lifecycle_timer_bridge_handler, .-reverie_liteinst_lifecycle_timer_bridge_handler
"#,
    runs = sym TIMER_BRIDGE_HANDLER_RUNS,
    short = const TIMER_BRIDGE_HANDLER_BRANCHES,
);

unsafe extern "C" {
    fn reverie_liteinst_lifecycle_timer_bridge_handler(signal: libc::c_int);
}

/// The runs of `timer-bridge`'s SIGALRM handler.
static TIMER_BRIDGE_HANDLER_RUNS: AtomicU64 = AtomicU64::new(0);

/// The conditional branches `timer-bridge`'s handler retires: fewer than the
/// timer's period, so the kick, which the trampoline holds while the handler
/// runs, cannot overflow there. (A held kick that overflows goes on
/// overflowing, once a period, and Linux throttles a sampling event that
/// overflows too often in one tick: the kick would then stop counting while
/// the clock runs on. That is the case the long-handler test covers for the
/// clock, and no window here is meant to contain it.)
const TIMER_BRIDGE_HANDLER_BRANCHES: u64 = 3;
const _: () = assert!(TIMER_BRIDGE_HANDLER_BRANCHES < TIMER_REARM_RCBS);

/// The kick windows `timer-bridge` opens, one per SIGALRM.
const TIMER_BRIDGE_WINDOWS: u64 = 100;

/// `timer-bridge`: the kick windows ([`KICK_WINDOWS_ON`]) across the SIGALRM
/// bridge, [`TIMER_BRIDGE_WINDOWS`] times. A getpid's callback arms a timer
/// for 6 branches, which opens a window, and commits a SIGALRM, delivered as
/// the getpid completes: the handler retires 3 branches with the kick
/// resumed and held, and once the trampoline has returned the kick overflows
/// 3 guest branches later, inside a spin with no syscall; its timer callback
/// closes the window. So each window spans the getpid's resume, the
/// trampoline's entry, the bridge's resume and pause around the guest's
/// handler, and the trampoline's return, and in each the kick must count
/// exactly what the clock counts. Prints `timer-bridge windows=<n> runs=<n>
/// events=<n> due=<n> stale=<n>` and the windows' `kick-*` fields
/// ([`kick_window_fields`]).
fn timer_bridge() {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = reverie_liteinst_lifecycle_timer_bridge_handler as *const () as usize;
    // glibc's sigaction adds SA_RESTORER with its own `__restore_rt`.
    assert_eq!(
        unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    KICK_WINDOWS_ON.store(true, Ordering::Relaxed);
    for window in 0..TIMER_BRIDGE_WINDOWS {
        TIMER_DELIVER_SIGALRM.store(true, Ordering::Relaxed);
        TIMER_ARM_RCBS.store(TIMER_REARM_RCBS, Ordering::Relaxed);
        unsafe { reverie_liteinst_lifecycle_getpid() };
        // Spin until this window's own timer event arrives: the kick's signal
        // is asynchronous, so it can come after the next getpid has begun, and
        // that stop cancels the timer. Bounded, so a kick that never comes
        // fails the test by name, at its events assertion.
        let mut steps = 0_u32;
        while TIMER_EVENTS.load(Ordering::Relaxed) <= window && steps < 100_000 {
            unsafe { reverie_liteinst_lifecycle_timer_spin(1_000) };
            steps += 1;
        }
    }
    unsafe { reverie_liteinst_lifecycle_getpid() };
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    println!(
        "timer-bridge windows={TIMER_BRIDGE_WINDOWS} runs={} events={} due={due} stale={stale} {}",
        TIMER_BRIDGE_HANDLER_RUNS.load(Ordering::Relaxed),
        TIMER_EVENTS.load(Ordering::Relaxed),
        kick_window_fields(),
    );
}

/// The descriptor of the kick when a getpid last armed the timer.
static TIMER_KICK_NUMBER: AtomicI32 = AtomicI32::new(-1);

/// `timer-dup`: a getpid arms a timer far ahead, which shows the kick's
/// number; the guest then `dup2`s a descriptor of its own onto that number (a
/// trapped call, so a stop, which cancels the timer), and the runtime answers
/// by moving the kick (`clock::relocate_rcb_counter`); a second getpid arms a
/// timer for 1,000,000 branches on the kick at its new number, which must fire
/// in the 5,000,000 branches that follow. Prints `timer-dup kick=<number>
/// dup=<result> moved-to=<number> armed=<label> events=<n> at=<clock>
/// target=<t>`.
fn timer_dup() {
    let source = unsafe { libc::dup(libc::STDERR_FILENO) };
    assert!(source >= 0, "{}", std::io::Error::last_os_error());
    TIMER_ARM_RCBS.store(1 << 40, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    let kick = TIMER_KICK_NUMBER.load(Ordering::Relaxed);
    let duplicated = unsafe { libc::dup2(source, kick) };
    TIMER_ARM_RCBS.store(1_000_000, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    let moved = TIMER_KICK_NUMBER.load(Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_timer_spin(5_000_000) };
    unsafe { reverie_liteinst_lifecycle_getpid() };
    println!(
        "timer-dup kick={kick} dup={duplicated} moved-to={moved} armed={} events={} at={} \
         target={}",
        timer_label(TIMER_ARM_OUTCOME.load(Ordering::Relaxed)),
        TIMER_EVENTS.load(Ordering::Relaxed),
        TIMER_EVENT_CLOCK.load(Ordering::Relaxed),
        TIMER_TARGET_SEEN.load(Ordering::Relaxed),
    );
}

/// Opens a pinned branch counter of the guest's own (user-mode branches of
/// this thread, enabled); the descriptor, or the negative errno. Branch
/// events take the general counters the runtime's counter and kick use.
fn open_pinned_branch_event() -> i64 {
    // perf_event_attr at PERF_ATTR_SIZE_VER0 (64 bytes): type, size, config,
    // then the flag word at byte 40 (pinned bit 2, exclude_kernel bit 5,
    // exclude_hv bit 6).
    let mut attr = [0_u8; 64];
    attr[0..4].copy_from_slice(&0_u32.to_ne_bytes()); // PERF_TYPE_HARDWARE
    attr[4..8].copy_from_slice(&64_u32.to_ne_bytes());
    attr[8..16].copy_from_slice(&4_u64.to_ne_bytes()); // PERF_COUNT_HW_BRANCH_INSTRUCTIONS
    attr[40..48].copy_from_slice(&((1_u64 << 2) | (1 << 5) | (1 << 6)).to_ne_bytes());
    let fd = unsafe { libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), 0, -1, -1, 8_u64) };
    if fd < 0 {
        -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        fd
    }
}

/// Before installation, on one CPU: opens pinned branch counters of the
/// guest's own until one is in Linux's error state (its read is end of file:
/// the PMU is full), then closes that one and one more. The runtime's clock,
/// created next, takes the one counter left; its kick, armed later, finds
/// none. (Opened after installation, through the runtime, a counter would
/// take the clock's while the clock is paused.) Returns how many stay open,
/// or `None` when no counter went into the error state.
fn fill_pmu_but_one() -> Option<usize> {
    let mut cpus: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_SET(0, &mut cpus) };
    assert_eq!(
        unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &cpus) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    let mut events = Vec::new();
    for _ in 0..64 {
        let fd = open_pinned_branch_event();
        if fd < 0 {
            return None;
        }
        let mut count = 0_u64;
        let read = unsafe { libc::read(fd as libc::c_int, (&raw mut count).cast(), 8) };
        if read == 0 {
            unsafe { libc::close(fd as libc::c_int) };
            let spare = events.pop()?;
            unsafe { libc::close(spare as libc::c_int) };
            return Some(events.len());
        }
        events.push(fd);
    }
    None
}

/// `timer-pmu-occupied`: with the PMU filled but one counter
/// ([`fill_pmu_but_one`]), the clock counts and a getpid arms a timer for
/// 1,000 branches; when the guest resumes, the kick finds no counter. Linux
/// puts it in its error state and signals `POLL_ERR`; the runtime must name
/// the loss and deliver the armed timer, not judge the kick stale again at
/// every return. A second getpid then arms again, which must fail by name.
/// Prints `pmu-occupied guest-events=<n> filled=<0|1> armed=<label>
/// events=<n> rearm=<label> rearm-names-kick=<0|1> kick-lost=<0|1>
/// clock-lost=<0|1>`.
fn timer_pmu_occupied(filled: Option<usize>) {
    let events = filled.unwrap_or(0);
    let filled = filled.is_some();
    TIMER_ARM_RCBS.store(1_000, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    unsafe { reverie_liteinst_lifecycle_timer_spin(1_000_000) };
    let first = TIMER_ARM_OUTCOME.load(Ordering::Relaxed);
    TIMER_ARM_RCBS.store(1_000, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    println!(
        "pmu-occupied guest-events={} filled={} armed={} events={} rearm={} rearm-names-kick={} \
         kick-lost={} clock-lost={}",
        events,
        u8::from(filled),
        timer_label(first),
        TIMER_EVENTS.load(Ordering::Relaxed),
        timer_label(TIMER_ARM_OUTCOME.load(Ordering::Relaxed)),
        u8::from(TIMER_ARM_LOST_KICK.load(Ordering::Relaxed)),
        u8::from(reverie_inguest::trap::paused_kick_lost()),
        u8::from(reverie_inguest::trap::paused_clock_lost()),
    );
}

/// Whether a getpid's timer arm failed with the lost kick's own error.
static TIMER_ARM_LOST_KICK: AtomicBool = AtomicBool::new(false);

/// `timer-queued-poll-err`: the next getpid callback that arms a timer, once
/// the arm is accepted, also queues a SIGSTKFLT on its own thread with
/// `si_code` [`TIMER_POLL_ERR`], and records `rt_tgsigqueueinfo`'s result
/// (`i64::MIN`: not queued).
static TIMER_QUEUE_POLL_ERR: AtomicBool = AtomicBool::new(false);
static TIMER_QUEUE_RESULT: AtomicI64 = AtomicI64::new(i64::MIN);

/// `POLL_ERR`, the `si_code` of perf's signal for a pinned event it put in
/// its error state (include/uapi/asm-generic/siginfo.h).
const TIMER_POLL_ERR: libc::c_int = 4;

/// `timer-queued-poll-err`: a getpid callback arms a timer far ahead and
/// queues a SIGSTKFLT on this thread itself, from Tool code, with the fields
/// perf's own signal carries for a kick in Linux's error state (held: the
/// callback is runtime code); the getpid is answered first, and the signal,
/// delivered as the guest resumes, must be judged as an ordinary kick, stale:
/// the kick still counts, and only a kick in that error state makes a
/// `POLL_ERR` signal its loss. A second getpid then arms a timer for
/// 1,000,000 branches, which must fire in the 5,000,000 branches that follow.
/// Prints `queued-poll-err armed=<label> queued=<result> answered=<result>
/// events=<n> due=<n> stale=<n> kick-lost=<0|1> rearm=<label>
/// rearm-events=<n> at=<clock> target=<t>`.
fn timer_queued_poll_err() {
    TIMER_QUEUE_POLL_ERR.store(true, Ordering::Relaxed);
    TIMER_ARM_RCBS.store(1 << 40, Ordering::Relaxed);
    let answered = unsafe { reverie_liteinst_lifecycle_getpid() };
    let armed = TIMER_ARM_OUTCOME.load(Ordering::Relaxed);
    let events = TIMER_EVENTS.load(Ordering::Relaxed);
    let (due, stale) = reverie_inguest::guest::clock::timer_kick_counts();
    let kick_lost = reverie_inguest::trap::paused_kick_lost();
    TIMER_ARM_RCBS.store(1_000_000, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    unsafe { reverie_liteinst_lifecycle_timer_spin(5_000_000) };
    unsafe { reverie_liteinst_lifecycle_getpid() };
    println!(
        "queued-poll-err armed={} queued={} answered={answered} events={events} due={due} \
         stale={stale} kick-lost={} rearm={} rearm-events={} at={} target={}",
        timer_label(armed),
        TIMER_QUEUE_RESULT.load(Ordering::Relaxed),
        u8::from(kick_lost),
        timer_label(TIMER_ARM_OUTCOME.load(Ordering::Relaxed)),
        TIMER_EVENTS.load(Ordering::Relaxed) - events,
        TIMER_EVENT_CLOCK.load(Ordering::Relaxed),
        TIMER_TARGET_SEEN.load(Ordering::Relaxed),
    );
}

fn restart_wait4() {
    let waited = unsafe { libc::waitpid(-1, core::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(waited, 4242, "wait4 callback was not restarted");
    println!("wait4-restart-ok");
}

fn restart_read() {
    let result = unsafe { reverie_liteinst_lifecycle_read() };
    let calls = READ_CALLS.load(Ordering::Relaxed);
    println!("read-result={result} calls={calls}");
    assert_eq!(result, 4243, "read callback was not restarted");
    assert_eq!(calls, 3, "read callback did not restart repeatedly");
}

fn fallback_fork_stats() {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    // mov eax, SYS_fork; syscall; ret, with the syscall at the page end.
    let entry = unsafe { mapping.cast::<u8>().add(page - 8) };
    unsafe {
        std::ptr::copy_nonoverlapping([0xb8, 57, 0, 0, 0, 0x0f, 0x05, 0xc3].as_ptr(), entry, 8)
    };
    assert_eq!(
        unsafe { libc::mprotect(mapping, page, libc::PROT_READ | libc::PROT_EXEC) },
        0
    );
    let site = unsafe { entry.add(5) } as u64;
    let fork: unsafe extern "C" fn() -> i64 = unsafe { std::mem::transmute(entry) };
    install_tool();
    let child = unsafe { fork() };
    assert!(child >= 0, "fork failed: {child}");
    assert_eq!(reverie_liteinst::reverie_liteinst_site_hook_count(site), 0);
    assert_eq!(reverie_liteinst::reverie_liteinst_site_trap_count(site), 1);
    assert_eq!(
        reverie_liteinst::reverie_liteinst_fallback_syscall_count(libc::SYS_fork),
        1
    );
    if child == 0 {
        unsafe { libc::_exit(0) };
    }
    // The wait4 callback deliberately returns a fixture value in other modes.
    // Use the trusted gate here to observe this actual child's completion.
    let mut status = -1i32;
    loop {
        let waited = unsafe {
            reverie_inguest::trap::raw_syscall6(
                libc::SYS_wait4,
                [child as u64, (&mut status as *mut i32) as u64, 0, 0, 0, 0],
            )
        };
        if waited == -i64::from(libc::EINTR) {
            continue;
        }
        assert_eq!(waited, child);
        break;
    }
    assert_eq!(status, 0);
    println!("fallback fork stats: child=finished");
}

fn site_counts(site: *const u8) -> (u64, u64) {
    let address = site as usize as u64;
    (
        reverie_liteinst::reverie_liteinst_site_trap_count(address),
        reverie_liteinst::reverie_liteinst_site_hook_count(address),
    )
}

fn nested_hook() {
    let site = core::ptr::addr_of!(reverie_liteinst_lifecycle_getppid_site);
    // The guest's own call traps once and patches the site.
    unsafe { reverie_liteinst_lifecycle_getppid() };
    NESTED_GETPPID.store(true, Ordering::Relaxed);
    unsafe { reverie_liteinst_lifecycle_getpid() };
    assert!(!NESTED_GETPPID.load(Ordering::Relaxed));
    let (traps, hooks) = site_counts(site);
    println!("nested getppid traps={traps} hooks={hooks}");
    assert_eq!((traps, hooks), (1, 2));
}

/// Run with process forks refused (the launcher sets the fork switch off):
/// the runtime answers `fork` itself with `ENOTSUP`, so no child exists, and
/// the process's exit report must name the refused kind.
fn refused_fork_stats() {
    // SAFETY: `SYS_fork` takes no arguments and no pointers, so the call
    // itself cannot form an invalid reference. This mode runs only with
    // the runtime's fork refusal installed (the launcher sets the fork
    // switch off), so the expected result is -1/ENOTSUP and no child is
    // created. If that invariant is broken and a child is created, it
    // reaches only the async-signal-safe `_exit` below before touching
    // any Rust runtime state; the parent then fails the refusal assert.
    let child = unsafe { libc::syscall(libc::SYS_fork) };
    if child == 0 {
        // SAFETY: `_exit` is async-signal-safe and is the forked child's
        // first and only call; it runs no destructors or stdio flush.
        unsafe { libc::_exit(101) };
    }
    let errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(child, -1, "fork was not refused: {child}");
    assert_eq!(
        errno,
        Some(libc::ENOTSUP),
        "fork refused with another errno"
    );
    println!("refused fork stats: fork=ENOTSUP");
}

fn hooked_fork_stats() {
    let site = core::ptr::addr_of!(reverie_liteinst_lifecycle_fork_site);
    // The first call traps, installs the hook and forks inside it.
    let child = unsafe { reverie_liteinst_lifecycle_fork() };
    assert!(child >= 0, "fork failed: {child}");
    let (traps, hooks) = site_counts(site);
    if child == 0 {
        // The child's counts were reset, then given back the one hook entry
        // it returns from.
        assert_eq!((traps, hooks), (0, 1));
        unsafe { libc::_exit(0) };
    }
    assert_eq!((traps, hooks), (1, 1));
    let mut status = -1i32;
    loop {
        let waited = unsafe {
            reverie_inguest::trap::raw_syscall6(
                libc::SYS_wait4,
                [child as u64, (&mut status as *mut i32) as u64, 0, 0, 0, 0],
            )
        };
        if waited == -i64::from(libc::EINTR) {
            continue;
        }
        assert_eq!(waited, child);
        break;
    }
    assert_eq!(status, 0);
    println!("hooked fork stats: child=finished");
}

/// The fixture Tool's reserved output descriptor, in mode `tool-output-fd`.
static TOOL_OUTPUT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
/// While set, the fixture Tool's `getppid` callback queues `fill` on its output
/// socket without waiting, and clears this once the socket is full.
static FILL_TOOL_OUTPUT: AtomicBool = AtomicBool::new(false);
/// How many `fill` messages the fixture Tool queued.
static TOOL_OUTPUT_FILLED: AtomicU64 = AtomicU64::new(0);

/// Reserves one end of a `SOCK_SEQPACKET` pair as the Tool's output descriptor,
/// before the Tool is installed, as a Tool's constructor would, and returns the
/// reserved number and the guest's own other end. A regular file (`path`) is
/// refused first.
fn reserve_tool_output_fd(path: &std::ffi::OsStr) -> (libc::c_int, libc::c_int) {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::create(path).unwrap();
    // SAFETY: main runs before any application thread, and before install_tool.
    let refused =
        unsafe { reverie_liteinst::reserve_tool_output_fd(file.as_raw_fd(), b"retired\n") };
    assert_eq!(
        refused.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
        "a regular file must be refused"
    );
    // The refused descriptor is still the caller's.
    assert_ne!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) }, -1);
    drop(file);

    let mut pair = [-1; 2];
    let created = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    assert_eq!(created, 0, "{}", std::io::Error::last_os_error());
    let [original, peer] = pair;
    // SAFETY: as above.
    let reserved =
        unsafe { reverie_liteinst::reserve_tool_output_fd(original, b"retired\n") }.unwrap();
    assert!(reserved >= 1025, "reserved {reserved}");
    TOOL_OUTPUT.store(reserved, Ordering::Relaxed);
    // The original number is closed, so the guest's descriptors are unchanged.
    assert_eq!(unsafe { libc::fcntl(original, libc::F_GETFD) }, -1);
    (reserved, peer)
}

/// The last creation the runtime reported to the hook, and how many it reported.
static CREATION_RESULT: AtomicI64 = AtomicI64::new(0);
static CREATION_IDENTITY: AtomicU64 = AtomicU64::new(0);
static CREATIONS: AtomicU64 = AtomicU64::new(0);

fn record_creation(creation: reverie_liteinst::PhysicalCreation) -> std::io::Result<()> {
    use reverie_liteinst::PhysicalCreation;
    let (result, identity) = match creation {
        PhysicalCreation::Created {
            pid,
            birth_identity,
        } => (i64::from(pid), birth_identity),
        PhysicalCreation::Failed { errno } => (-i64::from(errno), 0),
        PhysicalCreation::Refused { .. } => (i64::MIN, 0),
    };
    CREATION_RESULT.store(result, Ordering::Relaxed);
    CREATION_IDENTITY.store(identity, Ordering::Relaxed);
    CREATIONS.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Registers `hook`. Where the kernel has no pidfs (before Linux 6.9) the
/// runtime refuses the hook, which is the correct behaviour there: say so and
/// let the mode end, so the test can require that refusal.
fn register_creation_hook(hook: reverie_liteinst::PhysicalCreationHook) -> bool {
    match reverie_liteinst::set_physical_creation_hook(hook) {
        Ok(()) => true,
        Err(reverie_liteinst::CreationHookError::PidfsUnavailable) => {
            println!("creation hook refused: pidfs unavailable");
            false
        }
        Err(other) => panic!("creation hook not registered: {other:?}"),
    }
}

/// Fails only for a creation that produced a child with an identity, after
/// saying so with a raw write, so that the test can tell a hook error after a
/// real creation from any refusal (both end the process with status 125).
fn fail_after_creation(creation: reverie_liteinst::PhysicalCreation) -> std::io::Result<()> {
    if let reverie_liteinst::PhysicalCreation::Created {
        pid,
        birth_identity,
    } = creation
        && pid > 0
        && birth_identity != 0
    {
        let line = b"created, hook failing\n";
        unsafe { libc::write(1, line.as_ptr().cast(), line.len()) };
        return Err(std::io::Error::other("refused"));
    }
    let line = b"not a creation\n";
    unsafe { libc::write(1, line.as_ptr().cast(), line.len()) };
    Ok(())
}

/// Writes which refusal the runtime reported, with a raw write: the process
/// ends with status 125 as soon as the hook returns.
fn print_refusal(creation: reverie_liteinst::PhysicalCreation) -> std::io::Result<()> {
    use reverie_liteinst::CreationRefusal;
    use reverie_liteinst::PhysicalCreation;
    let line: &[u8] = match creation {
        PhysicalCreation::Refused {
            refusal: CreationRefusal::ArgumentsUnreadable,
            child: None,
        } => b"refused: arguments unreadable, no child\n",
        PhysicalCreation::Refused {
            refusal: CreationRefusal::ArgumentsUnreadable,
            child: Some(reverie_liteinst::RefusedChild { killed: false, .. }),
        } => b"refused: arguments unreadable, child not killed\n",
        PhysicalCreation::Refused { .. } => b"refused: another refusal\n",
        _ => b"not refused\n",
    };
    unsafe { libc::write(1, line.as_ptr().cast(), line.len()) };
    Ok(())
}

/// A page-aligned mapping of two pages: the first readable and writable,
/// the second with `second`.
fn two_pages(second: libc::c_int) -> *mut u8 {
    let pages = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            8192,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(pages, libc::MAP_FAILED);
    let pages = pages.cast::<u8>();
    assert_eq!(
        unsafe { libc::mprotect(pages.add(4096).cast(), 4096, second) },
        0
    );
    pages
}

/// Installs an allow-all seccomp filter as a guest would, returning the raw
/// syscall result.
fn allow_all_seccomp_filter() -> i64 {
    let mut allow = libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    };
    let program = libc::sock_fprog {
        len: 1,
        filter: &raw mut allow,
    };
    unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0,
            &raw const program,
        )
    }
}

/// A clone3 whose record is `size` bytes at `record`, from the guest's view.
fn raw_clone3(record: *const u8, size: usize) -> i64 {
    unsafe { libc::syscall(libc::SYS_clone3, record, size) }
}

/// The descriptors of this process that are pidfds.
fn pidfd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
        .filter(|target| target.to_string_lossy().contains("pidfd"))
        .count()
}

/// With a creation hook registered, every creation form reaches it once, in
/// the parent, with the child's pid and the pidfs inode of the child: the
/// same inode a pidfd opened on the not-yet-reaped child reports. No
/// transient pidfd is left in the parent's table, and legacy clone's
/// CLONE_PARENT_SETTID output still reaches the guest.
fn creation_identity() {
    let check = |form: &str, child: libc::pid_t, before: u64| {
        assert!(child > 0, "{form}: {}", std::io::Error::last_os_error());
        assert_eq!(
            CREATIONS.load(Ordering::Relaxed),
            before + 1,
            "{form}: one report"
        );
        assert_eq!(
            CREATION_RESULT.load(Ordering::Relaxed),
            i64::from(child),
            "{form}"
        );
        assert_eq!(
            pidfd_count(),
            0,
            "{form}: a transient pidfd was left behind"
        );
        // The child has exited but is not reaped yet (its SIGCHLD is default),
        // so a pidfd opened now names the same process.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) } as libc::c_int;
        assert!(
            pidfd >= 0,
            "{form}: pidfd_open: {}",
            std::io::Error::last_os_error()
        );
        let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(pidfd, &mut metadata) }, 0);
        assert_eq!(
            CREATION_IDENTITY.load(Ordering::Relaxed),
            metadata.st_ino,
            "{form}: the reported birth identity"
        );
        unsafe { libc::close(pidfd) };
        // waitid, not wait4: this fixture's Tool answers wait4 itself.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::waitid(libc::P_PID, child as libc::id_t, &mut info, libc::WEXITED) },
            0,
            "{form}: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(unsafe { info.si_status() }, 0, "{form}");
    };
    let exit_child = || unsafe { libc::syscall(libc::SYS_exit_group, 0) };
    let mut identities = Vec::new();

    let before = CREATIONS.load(Ordering::Relaxed);
    let child = unsafe { libc::syscall(libc::SYS_fork) } as libc::pid_t;
    if child == 0 {
        exit_child();
    }
    // Let the child reach its exit before the pidfd_open check.
    std::thread::sleep(std::time::Duration::from_millis(50));
    check("fork", child, before);
    identities.push(CREATION_IDENTITY.load(Ordering::Relaxed));

    let before = CREATIONS.load(Ordering::Relaxed);
    let child = unsafe { libc::syscall(libc::SYS_vfork) } as libc::pid_t;
    if child == 0 {
        exit_child();
    }
    check("vfork", child, before);
    identities.push(CREATION_IDENTITY.load(Ordering::Relaxed));

    let before = CREATIONS.load(Ordering::Relaxed);
    let mut parent_tid: libc::pid_t = 0;
    let flags = (libc::SIGCHLD | libc::CLONE_PARENT_SETTID) as u64;
    let child = unsafe {
        libc::syscall(
            libc::SYS_clone,
            flags,
            0u64,
            &raw mut parent_tid,
            0u64,
            0u64,
        )
    } as libc::pid_t;
    if child == 0 {
        exit_child();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(parent_tid, child, "clone: CLONE_PARENT_SETTID");
    check("clone", child, before);
    identities.push(CREATION_IDENTITY.load(Ordering::Relaxed));

    let before = CREATIONS.load(Ordering::Relaxed);
    let mut clone_args = [0u64; 8];
    clone_args[4] = libc::SIGCHLD as u64;
    let child = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            clone_args.as_mut_ptr(),
            std::mem::size_of_val(&clone_args),
        )
    } as libc::pid_t;
    if child == 0 {
        exit_child();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    check("clone3", child, before);
    identities.push(CREATION_IDENTITY.load(Ordering::Relaxed));

    // Each child has its own identity, and none is missing.
    let mut distinct = identities.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert!(
        distinct.len() == 4 && !distinct.contains(&0),
        "identities {identities:?}"
    );

    // A failed clone3 reaches the hook with the errno Linux's own copy of
    // the record returns, and creates no child.
    let failed = |form: &str, record: *const u8, size: usize, errno: i32| {
        let before = CREATIONS.load(Ordering::Relaxed);
        let child = raw_clone3(record, size);
        if child == 0 {
            exit_child();
        }
        assert_eq!(
            (child, std::io::Error::last_os_error().raw_os_error()),
            (-1, Some(errno)),
            "{form}"
        );
        assert_eq!(CREATIONS.load(Ordering::Relaxed), before + 1, "{form}");
        assert_eq!(
            CREATION_RESULT.load(Ordering::Relaxed),
            -i64::from(errno),
            "{form}"
        );
    };
    // 96 bytes with a nonzero byte past the 88 Linux knows: E2BIG.
    let mut long = [0u64; 12];
    long[4] = libc::SIGCHLD as u64;
    long[11] = 1;
    failed("nonzero tail", long.as_ptr().cast(), 96, libc::E2BIG);
    // More than a page: E2BIG before anything is read.
    failed("oversized", long.as_ptr().cast(), 4097, libc::E2BIG);
    // Linux checks a long record's tail before copying its first 88 bytes,
    // in ascending order. A 300-byte record whose tail runs from a readable
    // page into an inaccessible one: EFAULT if the readable part of the tail
    // is zero, E2BIG if it holds a nonzero byte, which Linux reaches first.
    let pages = two_pages(libc::PROT_NONE);
    let record = unsafe { pages.add(4096 - 200) };
    unsafe { *record.add(32).cast::<u64>() = libc::SIGCHLD as u64 };
    failed("unreadable tail", record, 300, libc::EFAULT);
    unsafe { *record.add(150) = 1 };
    failed("nonzero tail before a fault", record, 300, libc::E2BIG);

    println!("creation identity: ok");
}

/// Synchronous Tool code inside a callback, outside the callback's own
/// send_rpc, reaches the coordinator through the process's connection with
/// `blocking_global_rpc`; a global state that is not the installed Tool's is
/// refused without sending. The getpid callback runs the probe.
/// A child makes the coordinator's tool report a backend failure while its
/// parent is parked in a request the tool never answers. The run must end
/// with that failure; without it, the parent would wait forever.
fn backend_failure() {
    let child = unsafe { libc::syscall(libc::SYS_fork) };
    if child == 0 {
        FAIL_ON_GETPID.store(true, Ordering::Relaxed);
        unsafe { libc::syscall(libc::SYS_getpid) };
        unsafe { libc::syscall(libc::SYS_exit_group, 0) };
    }
    PARK_ON_GETPPID.store(true, Ordering::Relaxed);
    unsafe { libc::syscall(libc::SYS_getppid) };
    println!("the parked request was answered");
}

fn blocking_global_rpc() {
    PROBE_BLOCKING_RPC.store(true, Ordering::Relaxed);
    unsafe { libc::getpid() };
    assert_eq!(BLOCKING_RPC_OK.load(Ordering::Relaxed), 1);
    println!("blocking global rpc: ok");
}

/// Run by the getpid callback for the `blocking-global-rpc` mode.
fn probe_blocking_global_rpc() {
    let sent = reverie_liteinst::blocking_global_rpc::<LifecycleGlobal>(RPC_BLOCKING);
    let refused = reverie_liteinst::blocking_global_rpc::<UnusedGlobal>(RPC_BLOCKING);
    let ok = sent.is_ok()
        && refused
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::InvalidInput);
    BLOCKING_RPC_OK.store(u64::from(ok), Ordering::Relaxed);
}

/// A guest `close_range` over every descriptor from 3 up, a fresh pipe's
/// included. The range covers the coordinator connection and any reserved Tool output
/// socket, so the runtime once handled it before Tool dispatch; now the Tool
/// sees it (its callback reports it to the global) and forwards it, and the
/// runtime spares its own descriptors at physical execution. Both pipe ends
/// close, and a later getpid still reaches the coordinator.
fn close_range_through_tool() {
    let mut pipe = [0; 2];
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    // From 3 up: past stdio, and over the coordinator connection, which the
    // runtime opened before the pipe at a lower number.
    let closed = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
    assert_eq!(closed, 0, "{}", std::io::Error::last_os_error());
    for end in pipe {
        assert_eq!(unsafe { libc::fcntl(end, libc::F_GETFD) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
    }
    // The coordinator connection survived: this call's RPC reaches it.
    unsafe { libc::getpid() };
    println!("close range through tool: ok");
}

/// The guest tries to close, replace, write, query, truncate, extend and map the
/// Tool's reserved output descriptor, to reach it with high bits set in a
/// descriptor argument, to open, create over or truncate it through procfs, and
/// to close it with `close_range`; every attempt fails or is a no-op. Then the
/// Tool's own write (its `getppid` callback sends `tool`) reaches the guest's
/// end of the pair as the only message.
fn tool_output_fd(reserved: libc::c_int, peer: libc::c_int) {
    let link = || std::fs::read_link(format!("/proc/self/fd/{reserved}")).unwrap();
    let before = link();
    let errno = || std::io::Error::last_os_error().raw_os_error();
    unsafe {
        // Not open as far as the guest knows: close fails as on such a number.
        assert_eq!(libc::close(reserved), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(libc::write(reserved, b"guest".as_ptr().cast(), 5), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(libc::fcntl(reserved, libc::F_GETFD), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        // Socket operations: a daemon shutting down every inherited socket
        // must not silence the Tool.
        assert_eq!(libc::shutdown(reserved, libc::SHUT_RDWR), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(libc::send(reserved, b"guest".as_ptr().cast(), 5, 0), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        let mut kind: libc::c_int = 0;
        let mut kind_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        assert_eq!(
            libc::getsockopt(
                reserved,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&raw mut kind).cast(),
                &mut kind_len,
            ),
            -1
        );
        assert_eq!(errno(), Some(libc::EBADF));
        // The kernel reads descriptor arguments as 32 bits; high bits must not
        // carry an operation past the protection.
        let aliased = i64::from(reserved) | (1 << 32);
        assert_eq!(
            libc::syscall(libc::SYS_write, aliased, b"guest".as_ptr(), 5),
            -1
        );
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(libc::syscall(libc::SYS_close, aliased), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        // Operations on the file itself.
        assert_eq!(libc::ftruncate(reserved, 0), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(libc::fallocate(reserved, 0, 0, 4096), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        let mapping = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            reserved,
            0,
        );
        assert_eq!(mapping, libc::MAP_FAILED);
        assert_eq!(errno(), Some(libc::EBADF));
        // A socket cannot be reopened, created over or truncated by name.
        for alias in [
            format!("/proc/self/fd/{reserved}"),
            format!("/dev/fd/{reserved}"),
        ] {
            let path = std::ffi::CString::new(alias).unwrap();
            assert_eq!(
                libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_TRUNC),
                -1
            );
            assert_eq!(libc::creat(path.as_ptr(), 0o600), -1);
            assert_eq!(libc::truncate(path.as_ptr(), 0), -1);
        }
    }
    // A dup2 or dup3 onto the number succeeds, as if it were free; the socket
    // moves to another number, which the Tool keeps using.
    let relocated = unsafe {
        assert_eq!(libc::dup2(libc::STDOUT_FILENO, reserved), reserved);
        let moved = reverie_liteinst::tool_output_fd().unwrap();
        assert!(moved != reserved && moved >= 1025, "moved to {moved}");
        assert_eq!(libc::dup3(libc::STDOUT_FILENO, moved, 0), moved);
        let again = reverie_liteinst::tool_output_fd().unwrap();
        assert!(
            again != moved && again != reserved && again >= 1025,
            "moved to {again}"
        );
        // A dup that Linux refuses (a source that is not open, including a
        // closed number right above the socket, or bad flags) fails the same
        // way, and nothing moves.
        let closed = again + 1;
        assert_eq!(libc::fcntl(closed, libc::F_GETFD), -1);
        for source in [-1, closed] {
            assert_eq!(libc::dup2(source, again), -1);
            assert_eq!(errno(), Some(libc::EBADF));
            assert_eq!(reverie_liteinst::tool_output_fd(), Some(again));
            assert_eq!(libc::fcntl(closed, libc::F_GETFD), -1);
        }
        assert_eq!(libc::dup3(libc::STDOUT_FILENO, again, libc::O_NONBLOCK), -1);
        assert_eq!(errno(), Some(libc::EINVAL));
        assert_eq!(reverie_liteinst::tool_output_fd(), Some(again));
        again
    };
    // Calls that name a number the guest has closed fail as Linux fails them,
    // also when the socket has since moved into that number.
    let relocated = unsafe {
        let stale = libc::fcntl(libc::STDOUT_FILENO, libc::F_DUPFD_CLOEXEC, 1025);
        assert!(stale >= 1025 && stale != relocated, "free number {stale}");
        assert_eq!(libc::close(stale), 0);
        assert_eq!(libc::dup2(libc::STDOUT_FILENO, relocated), relocated);
        assert_eq!(reverie_liteinst::tool_output_fd(), Some(stale));
        assert_eq!(libc::close(relocated), 0);
        stale
    };
    closed_number_calls_fail(relocated);
    let socket_link = || std::fs::read_link(format!("/proc/self/fd/{relocated}")).unwrap();
    assert_eq!(socket_link(), before);
    unsafe { libc::getppid() };
    // The Tool's message is the only one the guest's end receives.
    let mut message = [0u8; 64];
    let mut receive = || unsafe {
        let received = libc::recv(
            peer,
            message.as_mut_ptr().cast(),
            message.len(),
            libc::MSG_DONTWAIT,
        );
        (received > 0).then(|| message[..received as usize].to_vec())
    };
    assert_eq!(receive().as_deref(), Some(&b"tool\n"[..]));
    assert_eq!(receive(), None);
    // The guest's own end of the pair is the one descriptor above stderr it
    // keeps; every other one, the socket's number included, is closed.
    let peer_u = peer as u64;
    unsafe {
        assert_eq!(
            libc::syscall(libc::SYS_close_range, 3u64, peer_u - 1, 0u32),
            0
        );
        assert_eq!(
            libc::syscall(libc::SYS_close_range, peer_u + 1, u32::MAX, 0u32),
            0
        );
        let aliased_first = (peer_u + 1) | (1 << 32);
        assert_eq!(
            libc::syscall(libc::SYS_close_range, aliased_first, u32::MAX, 0u32),
            0
        );
    }
    assert_eq!(socket_link(), before);
    // With the descriptor table full, a dup onto the socket's number still
    // succeeds: the runtime has nowhere to move the socket, so it sends the
    // retirement message and gives the socket up. The socket's queue is full
    // first, and a forked child holding the socket too reads the guest's end
    // only once the dup has had time to begin, so the message has to wait for
    // room and no end-of-file can stand in for it.
    FILL_TOOL_OUTPUT.store(true, Ordering::Relaxed);
    while FILL_TOOL_OUTPUT.load(Ordering::Relaxed) {
        unsafe { libc::getppid() };
    }
    let filled = TOOL_OUTPUT_FILLED.load(Ordering::Relaxed);
    assert!(filled > 0);
    let reader = fork_or_panic();
    if reader == 0 {
        std::thread::sleep(Duration::from_millis(300));
        let wait = libc::timeval {
            tv_sec: 3,
            tv_usec: 0,
        };
        let mut message = [0u8; 64];
        let received = |message: &mut [u8; 64]| unsafe {
            let received = libc::recv(peer, message.as_mut_ptr().cast(), message.len(), 0);
            (received > 0).then(|| message[..received as usize].to_vec())
        };
        let complete = unsafe {
            libc::setsockopt(
                peer,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const wait).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            ) == 0
        } && (0..filled)
            .all(|_| received(&mut message).as_deref() == Some(&b"fill\n"[..]))
            && received(&mut message).as_deref() == Some(&b"retired\n"[..]);
        unsafe { libc::_exit(if complete { 0 } else { 1 }) };
    }
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: relocated as libc::rlim_t + 1,
            rlim_max: libc::RLIM_INFINITY,
        };
        let mut previous = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut previous), 0);
        let lowered = libc::rlimit {
            rlim_max: previous.rlim_max,
            ..limit
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &lowered), 0);
        while libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) >= 0 {}
        assert_eq!(errno(), Some(libc::EMFILE));
        assert_eq!(libc::dup2(libc::STDOUT_FILENO, relocated), relocated);
        assert_eq!(reverie_liteinst::tool_output_fd(), None);
        assert_eq!(
            libc::syscall(libc::SYS_close_range, peer_u + 1, u32::MAX, 0u32),
            0
        );
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &previous), 0);
        let mut status = -1i32;
        loop {
            let waited = reverie_inguest::trap::raw_syscall6(
                libc::SYS_wait4,
                [reader as u64, (&raw mut status) as u64, 0, 0, 0, 0],
            );
            if waited == -i64::from(libc::EINTR) {
                continue;
            }
            assert_eq!(waited, i64::from(reader));
            break;
        }
        assert_eq!(
            status, 0,
            "the reader must receive every fill, then the retirement"
        );
    }
    assert_eq!(receive(), None);
    println!("tool output fd: protected");
}

/// Calls that name `socket`, the Tool output socket's number, in a register
/// argument behave as Linux treats a number the guest has not opened:
/// `epoll_ctl` and `epoll_wait` (after its `EINVAL` count check), `sendfile`'s
/// input, `timerfd_gettime` and `inotify_add_watch` fail with `EBADF`.
fn closed_number_calls_fail(socket: libc::c_int) {
    let errno = || std::io::Error::last_os_error().raw_os_error();
    unsafe {
        let mut pipe = [-1; 2];
        assert_eq!(libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC), 0);
        assert_eq!(libc::write(pipe[1], b"x".as_ptr().cast(), 1), 1);
        let epoll = libc::epoll_create1(libc::EPOLL_CLOEXEC);
        assert!(epoll >= 0);
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: 0,
        };
        assert_eq!(
            libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, socket, &mut event),
            -1
        );
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(libc::epoll_wait(socket, &mut event, 1, 0), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(libc::epoll_wait(socket, &mut event, 0, 0), -1);
        assert_eq!(errno(), Some(libc::EINVAL));
        assert_eq!(libc::sendfile(pipe[1], socket, std::ptr::null_mut(), 1), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        let mut timer: libc::itimerspec = std::mem::zeroed();
        assert_eq!(libc::timerfd_gettime(socket, &mut timer), -1);
        assert_eq!(errno(), Some(libc::EBADF));
        assert_eq!(
            libc::inotify_add_watch(socket, c"/".as_ptr(), libc::IN_ACCESS),
            -1
        );
        assert_eq!(errno(), Some(libc::EBADF));
        for fd in [pipe[0], pipe[1], epoll] {
            assert_eq!(libc::close(fd), 0);
        }
    }
}

/// Reports whether the kernel randomizes this process's address space.
fn address_randomization() {
    let personality = unsafe { libc::personality(0xffff_ffff) };
    assert_ne!(personality, -1, "{}", std::io::Error::last_os_error());
    let disabled = personality as libc::c_ulong & libc::ADDR_NO_RANDOMIZE as libc::c_ulong != 0;
    println!(
        "address randomization={}",
        if disabled { "disabled" } else { "enabled" }
    );
}

/// Selects the pkey fixture's explicit injection (1), tail injection (2), or
/// unsubscribed original-call forwarding (0). Other lifecycle modes never use it.
static PKEY_PROBE_ROUTE: AtomicU64 = AtomicU64::new(0);
static PKEY_COMPOSE_ENABLED: AtomicBool = AtomicBool::new(false);
static PKEY_COMPOSE_KEYS: [AtomicI64; 2] = [AtomicI64::new(-1), AtomicI64::new(-1)];
static PKEY_INSTRUCTION_RESULT: AtomicI64 = AtomicI64::new(i64::MIN);

#[derive(Default)]
struct PkeyProbeTool;

#[reverie::tool]
impl Tool for PkeyProbeTool {
    type GlobalState = LifecycleGlobal;
    type ThreadState = u64;

    fn init_thread_state(&self, _child: Tid, parent: Option<(Tid, &u64)>) -> u64 {
        // Injected fork never returns zero into the old callback: the backend
        // constructs this child state and attributes its fork entry to it.
        // Count that entry once, without inheriting the parent's history.
        u64::from(parent.is_some())
    }

    fn subscriptions(_config: &()) -> Subscription {
        let mut subscriptions: Subscription =
            [Sysno::getpid, Sysno::fork, Sysno::wait4, Sysno::exit_group]
                .into_iter()
                .collect();
        if PKEY_PROBE_ROUTE.load(Ordering::Relaxed) != 0 {
            for number in [Sysno::pkey_alloc, Sysno::pkey_free, Sysno::pkey_mprotect] {
                subscriptions.syscall(number);
            }
        }
        if PKEY_PROBE_ROUTE.load(Ordering::Relaxed) == 4 {
            subscriptions.cpuid();
        }
        subscriptions
    }

    async fn handle_cpuid_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        eax: u32,
        ecx: u32,
    ) -> Result<CpuIdResult, Errno> {
        let result = guest.inject(reverie::syscalls::PkeyAlloc::new()).await;
        PKEY_INSTRUCTION_RESULT.store(
            result.unwrap_or_else(|errno| -i64::from(errno.into_raw())),
            Ordering::Relaxed,
        );
        let native = core::arch::x86_64::__cpuid_count(eax, ecx);
        Ok(CpuIdResult {
            eax: native.eax,
            ebx: native.ebx,
            ecx: native.ecx,
            edx: native.edx,
        })
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        *guest.thread_state_mut() += 1;
        match syscall.number() {
            Sysno::pkey_alloc if PKEY_COMPOSE_ENABLED.swap(false, Ordering::Relaxed) => {
                // Rewrite the guest's invalid original call, allocate two keys
                // with different rights, interleave errors, then override only
                // the final scalar result. All allocation effects must persist.
                let first = guest
                    .inject(reverie::syscalls::PkeyAlloc::new().with_access_rights(2))
                    .await?;
                PKEY_COMPOSE_KEYS[0].store(first, Ordering::Relaxed);
                assert_eq!(
                    guest
                        .inject(reverie::syscalls::PkeyAlloc::new().with_flags(1))
                        .await,
                    Err(Errno::EINVAL)
                );
                let second = guest
                    .inject(reverie::syscalls::PkeyAlloc::new().with_access_rights(3))
                    .await?;
                PKEY_COMPOSE_KEYS[1].store(second, Ordering::Relaxed);
                assert_eq!(
                    guest
                        .inject(reverie::syscalls::PkeyAlloc::new().with_access_rights(4))
                        .await,
                    Err(Errno::EINVAL)
                );
                assert!(guest.inject(reverie::syscalls::Getpid::new()).await? > 0);
                Ok(424242)
            }
            Sysno::pkey_alloc | Sysno::pkey_free | Sysno::pkey_mprotect => {
                match PKEY_PROBE_ROUTE.load(Ordering::Relaxed) {
                    1 | 3 | 4 => Ok(guest.inject(syscall).await?),
                    2 => guest.tail_inject(syscall).await,
                    _ => unreachable!("forward-control pkey calls are not subscribed"),
                }
            }
            Sysno::getpid => {
                guest.send_rpc(RPC_GETPID).await;
                Ok(guest.inject(syscall).await?)
            }
            Sysno::fork => Ok(guest.inject(syscall).await?),
            Sysno::wait4 => Ok(guest.inject(syscall).await?),
            Sysno::exit_group => {
                let callbacks = *guest.thread_state_mut();
                guest.send_rpc(RPC_CALLBACK_COUNT | callbacks).await;
                guest.tail_inject(syscall).await
            }
            number => unreachable!("unexpected pkey fixture syscall {number}"),
        }
    }
}

global_asm!(
    r#"
    .text
    .p2align 6
    .global reverie_liteinst_pkey_probe_call
    .hidden reverie_liteinst_pkey_probe_call
    .type reverie_liteinst_pkey_probe_call,@function
reverie_liteinst_pkey_probe_call:
    .cfi_startproc
    mov rax, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov r10, r8
    xor r8d, r8d
    xor r9d, r9d
    .global reverie_liteinst_pkey_probe_site
    .hidden reverie_liteinst_pkey_probe_site
reverie_liteinst_pkey_probe_site:
    syscall
    nop
    nop
    nop
    ret
    .cfi_endproc
    .size reverie_liteinst_pkey_probe_call, .-reverie_liteinst_pkey_probe_call
"#
);

unsafe extern "C" {
    fn reverie_liteinst_pkey_probe_call(
        number: i64,
        arg0: u64,
        arg1: u64,
        arg2: u64,
        arg3: u64,
    ) -> i64;
    static reverie_liteinst_pkey_probe_site: u8;
}

fn pkey_probe_pkru() -> u32 {
    let value: u32;
    unsafe {
        core::arch::asm!("rdpkru", in("ecx") 0_u32, out("eax") value, out("edx") _, options(nostack, nomem, preserves_flags));
    }
    value
}

fn pkey_probe_set_pkru(value: u32) {
    unsafe {
        core::arch::asm!("wrpkru", "lfence", in("eax") value, in("ecx") 0_u32, in("edx") 0_u32, options(nostack, preserves_flags));
    }
}

fn pkey_probe_call(number: i64, args: [u64; 4]) -> i64 {
    unsafe { reverie_liteinst_pkey_probe_call(number, args[0], args[1], args[2], args[3]) }
}

fn pkey_probe_hardware() -> u32 {
    let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
    println!(
        "pkey hardware: leaf7_ecx={:#x} ospke={}",
        leaf7.ecx,
        leaf7.ecx & 16 != 0
    );
    if leaf7.ecx & 16 == 0 {
        println!("pkey hardware unmeasured: OSPKE unavailable");
        std::process::exit(77);
    }
    let xcr0 = unsafe { core::arch::x86_64::_xgetbv(0) };
    assert_ne!(xcr0 & 512, 0, "XCR0 has no PKRU component");
    let original = pkey_probe_pkru();
    println!("pkey hardware: xcr0={xcr0:#x} initial_pkru={original:#x}");
    original
}

/// The same scalar observations before installation and under each Tool route.
/// Failed comparisons are counted, so a failing allocation does not erase the
/// remaining predeclared rows. The first keyed access has its own real wait status.
fn pkey_permission_effects(mode: &str) {
    use std::io::Write;

    let original = pkey_probe_hardware();
    let core_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core_limit) },
        0
    );
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);
    unsafe { page.cast::<u64>().write_volatile(0x1234) };

    if mode != "pkey-native" {
        let route = match mode {
            "pkey-forward" => 0,
            "pkey-inject" => 1,
            "pkey-tail" => 2,
            _ => unreachable!(),
        };
        PKEY_PROBE_ROUTE.store(route, Ordering::Relaxed);
        let coordinator = std::env::var_os(reverie_liteinst::COORDINATOR_ENV)
            .expect("pkey Tool fixture requires a coordinator");
        unsafe {
            reverie_liteinst::install_tool_quiescent::<PkeyProbeTool>(std::path::PathBuf::from(
                coordinator,
            ))
        }
        .unwrap();
        for _ in 0..FAST_CALLS {
            assert!(unsafe { reverie_liteinst_lifecycle_getpid() } > 0);
        }
    }

    let mut failures = 0;
    let mut invalid = |label: &str, number: i64, args: [u64; 4]| {
        let before = pkey_probe_pkru();
        let result = pkey_probe_call(number, args);
        let after = pkey_probe_pkru();
        let ok = result == -i64::from(libc::EINVAL) && before == after;
        println!("invalid {label}: result={result} before={before:#x} after={after:#x} ok={ok}");
        failures += usize::from(!ok);
    };
    // An error primes the marked site before any successful allocation, so a
    // patching-on run tests allocations on a genuinely installed hook.
    invalid("flags", libc::SYS_pkey_alloc, [1, 0, 0, 0]);
    invalid("rights", libc::SYS_pkey_alloc, [0, 4, 0, 0]);
    invalid("free", libc::SYS_pkey_free, [u64::MAX, 0, 0, 0]);

    for rights in 0..4_u64 {
        // Setup before the tested call: only key0 carries fixture/runtime data.
        // There is no compensating WRPKRU after the allocation.
        pkey_probe_set_pkru(0x5555_5554);
        let before = pkey_probe_pkru();
        let key = pkey_probe_call(libc::SYS_pkey_alloc, [0, rights, 0, 0]);
        let after = pkey_probe_pkru();
        assert!((1..16).contains(&key), "pkey allocation unavailable: {key}");
        let shift = 2 * key as u32;
        let key_mask = 3_u32 << shift;
        let expected = (before & !key_mask) | ((rights as u32) << shift);
        let other_bits_equal = before & !key_mask == after & !key_mask;
        let ok = after == expected;
        println!(
            "allocation rights={rights} key={key} before={before:#x} after={after:#x} expected={expected:#x} other_bits_equal={other_bits_equal} ok={ok}"
        );
        failures += usize::from(!ok);
        let freed = pkey_probe_call(libc::SYS_pkey_free, [key as u64, 0, 0, 0]);
        let after_free = pkey_probe_pkru();
        let ok = freed == 0 && after_free == after;
        println!(
            "free rights={rights} result={freed} before={after:#x} after={after_free:#x} ok={ok}"
        );
        failures += usize::from(!ok);
    }

    pkey_probe_set_pkru(0x5555_5554);
    let before = pkey_probe_pkru();
    let key = pkey_probe_call(libc::SYS_pkey_alloc, [0, 0, 0, 0]);
    let after = pkey_probe_pkru();
    assert!(
        (1..16).contains(&key),
        "first-access key unavailable: {key}"
    );
    let expected = before & !(3 << (2 * key as u32));
    failures += usize::from(after != expected);
    let assigned = pkey_probe_call(
        libc::SYS_pkey_mprotect,
        [
            page as u64,
            4096,
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            key as u64,
        ],
    );
    let after_mprotect = pkey_probe_pkru();
    println!(
        "first_access key={key} before={before:#x} after_alloc={after:#x} expected={expected:#x} mprotect={assigned} after_mprotect={after_mprotect:#x}"
    );
    assert_eq!(assigned, 0);
    failures += usize::from(after_mprotect != after);
    std::io::stdout().flush().unwrap();
    let child = unsafe { libc::syscall(libc::SYS_fork) };
    assert!(child >= 0, "first-access fork failed");
    if child == 0 {
        // The first read/write of the keyed mapping, with actual resumed rights.
        let child_pkru = pkey_probe_pkru();
        println!("first_access child_pkru={child_pkru:#x} inherited_pkru={after_mprotect:#x}");
        std::io::stdout().flush().unwrap();
        let value = unsafe { page.cast::<u64>().read_volatile() };
        unsafe { page.cast::<u64>().write_volatile(value + 1) };
        let status = if child_pkru != after_mprotect {
            88
        } else if value == 0x1234 {
            0
        } else {
            87
        };
        unsafe { libc::syscall(libc::SYS_exit_group, status) };
        unreachable!();
    }
    let mut status = -1;
    loop {
        let waited = unsafe { libc::syscall(libc::SYS_wait4, child, &mut status, 0, 0) };
        if waited == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        assert_eq!(waited, child, "first-access wait failed");
        break;
    }
    println!(
        "first_access status={status:#x} signal={} exit={}",
        if libc::WIFSIGNALED(status) {
            libc::WTERMSIG(status)
        } else {
            0
        },
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        }
    );
    failures += usize::from(status != 0);
    assert_eq!(
        pkey_probe_call(libc::SYS_pkey_free, [key as u64, 0, 0, 0]),
        0
    );
    assert_eq!(unsafe { libc::munmap(page, 4096) }, 0);
    if mode != "pkey-native" {
        let site = std::ptr::addr_of!(reverie_liteinst_pkey_probe_site) as u64;
        println!(
            "pkey marked_site traps={} hooks={}",
            reverie_liteinst::reverie_liteinst_site_trap_count(site),
            reverie_liteinst::reverie_liteinst_site_hook_count(site)
        );
    }
    println!(
        "pkey complete mode={mode} allocations=4 invalid=3 first_access=1 failures={failures}"
    );
    pkey_probe_set_pkru(original);
    std::process::exit(if failures == 0 { 0 } else { 86 });
}

/// A syscall at the last three bytes of a private executable mapping cannot
/// install an eight-byte patch. Its actual syscall event owns saved guest PKRU.
struct PkeyOwnedCall {
    mapping: *mut libc::c_void,
    call: unsafe extern "C" fn(i64, u64, u64) -> i64,
    site: u64,
}

impl PkeyOwnedCall {
    fn new() -> Self {
        let code: &[u8] = &[
            0x48, 0x89, 0xf8, // mov rax, rdi
            0x48, 0x89, 0xf7, // mov rdi, rsi
            0x48, 0x89, 0xd6, // mov rsi, rdx
            0x31, 0xd2, // xor edx, edx
            0x45, 0x31, 0xd2, // xor r10d, r10d
            0x45, 0x31, 0xc0, // xor r8d, r8d
            0x45, 0x31, 0xc9, // xor r9d, r9d
            0x0f, 0x05, 0xc3, // syscall; ret at mapping end
        ];
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        let entry = unsafe { mapping.cast::<u8>().add(4096 - code.len()) };
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), entry, code.len()) };
        assert_eq!(
            unsafe { libc::mprotect(mapping, 4096, libc::PROT_READ | libc::PROT_EXEC) },
            0
        );
        Self {
            mapping,
            call: unsafe {
                std::mem::transmute::<*mut u8, unsafe extern "C" fn(i64, u64, u64) -> i64>(entry)
            },
            site: unsafe { mapping.cast::<u8>().add(4093) } as u64,
        }
    }

    fn call(&self, number: i64, first: u64, second: u64) -> i64 {
        unsafe { (self.call)(number, first, second) }
    }
}

impl Drop for PkeyOwnedCall {
    fn drop(&mut self) {
        assert_eq!(unsafe { libc::munmap(self.mapping, 4096) }, 0);
    }
}

fn install_pkey_probe(route: u64) {
    PKEY_PROBE_ROUTE.store(route, Ordering::Relaxed);
    let coordinator = std::env::var_os(reverie_liteinst::COORDINATOR_ENV)
        .expect("pkey Tool fixture requires a coordinator");
    unsafe {
        reverie_liteinst::install_tool_quiescent::<PkeyProbeTool>(std::path::PathBuf::from(
            coordinator,
        ))
    }
    .unwrap();
    for _ in 0..FAST_CALLS {
        assert!(unsafe { reverie_liteinst_lifecycle_getpid() } > 0);
    }
}

fn pkey_alloc_boundary(mode: &str) {
    let original = pkey_probe_hardware();
    let owned = PkeyOwnedCall::new();
    let expected_key = owned.call(libc::SYS_pkey_alloc, 0, 0);
    assert!((1..16).contains(&expected_key));
    assert_eq!(owned.call(libc::SYS_pkey_free, expected_key as u64, 0), 0);
    pkey_probe_set_pkru(original);
    let route = match mode {
        "pkey-refusal-forward" => 0,
        "pkey-refusal-inject" => 1,
        "pkey-refusal-tail" => 2,
        "pkey-instruction-refusal" => 4,
        _ => unreachable!(),
    };
    install_pkey_probe(route);
    let before = pkey_probe_pkru();
    if route == 4 {
        std::hint::black_box(core::arch::x86_64::__cpuid_count(0, 0));
        let result = PKEY_INSTRUCTION_RESULT.load(Ordering::Relaxed);
        let after = pkey_probe_pkru();
        println!("instruction inject: result={result} before={before:#x} after={after:#x}");
        assert_eq!(result, -i64::from(libc::EOPNOTSUPP));
        assert_eq!(after, before);
    } else {
        // Harmless warmup installs this exact shared site before pkey_alloc.
        assert!(pkey_probe_call(libc::SYS_getppid, [0; 4]) > 0);
        let site = std::ptr::addr_of!(reverie_liteinst_pkey_probe_site) as u64;
        assert_eq!(reverie_liteinst::reverie_liteinst_site_trap_count(site), 1);
        assert_eq!(reverie_liteinst::reverie_liteinst_site_hook_count(site), 1);
        for rights in 0..4 {
            let result = pkey_probe_call(libc::SYS_pkey_alloc, [0, rights, 0, 0]);
            let after = pkey_probe_pkru();
            println!(
                "installed refusal rights={rights} result={result} before={before:#x} after={after:#x}"
            );
            assert_eq!(result, -i64::from(libc::EOPNOTSUPP));
            assert_eq!(after, before);
        }
        println!(
            "refusal marked_site traps={} hooks={}",
            reverie_liteinst::reverie_liteinst_site_trap_count(site),
            reverie_liteinst::reverie_liteinst_site_hook_count(site)
        );
        assert_eq!(reverie_liteinst::reverie_liteinst_site_hook_count(site), 5);
    }
    // A separate actual owned-PKRU event observes the kernel's next free key.
    // If any refused allocation consumed a key, it cannot return expected_key.
    let observed_key = owned.call(libc::SYS_pkey_alloc, 0, 0);
    let after_control = pkey_probe_pkru();
    assert!(
        (1..16).contains(&observed_key),
        "owned allocation unavailable: {observed_key}"
    );
    let expected_pkru = before & !(3 << (2 * observed_key as u32));
    println!(
        "no key consumed: expected={expected_key} observed={observed_key} pkru={after_control:#x} expected_pkru={expected_pkru:#x}"
    );
    assert_eq!(observed_key, expected_key);
    assert_eq!(after_control, expected_pkru);
    assert_eq!(owned.call(libc::SYS_pkey_free, observed_key as u64, 0), 0);
    println!(
        "owned control_site traps={} hooks={}",
        reverie_liteinst::reverie_liteinst_site_trap_count(owned.site),
        reverie_liteinst::reverie_liteinst_site_hook_count(owned.site)
    );
    assert_eq!(
        reverie_liteinst::reverie_liteinst_site_hook_count(owned.site),
        0
    );
    if route != 4 {
        assert_eq!(
            reverie_liteinst::reverie_liteinst_site_trap_count(owned.site),
            2
        );
    }
    pkey_probe_set_pkru(original);
    println!(
        "pkey boundary complete mode={mode}: refusal measured; native installed parity remains unsupported"
    );
}

fn pkey_alloc_composition() {
    let original = pkey_probe_hardware();
    install_pkey_probe(3);
    let before = pkey_probe_pkru();
    PKEY_COMPOSE_ENABLED.store(true, Ordering::Relaxed);
    let result = pkey_probe_call(libc::SYS_pkey_alloc, [1, 4, 0, 0]);
    let after = pkey_probe_pkru();
    let first = PKEY_COMPOSE_KEYS[0].load(Ordering::Relaxed);
    let second = PKEY_COMPOSE_KEYS[1].load(Ordering::Relaxed);
    assert!((1..16).contains(&first));
    assert!((1..16).contains(&second));
    assert_ne!(first, second);
    let first_shift = 2 * first as u32;
    let second_shift = 2 * second as u32;
    let mask = (3 << first_shift) | (3 << second_shift);
    let expected = (before & !mask) | (2 << first_shift) | (3 << second_shift);
    println!(
        "composition scalar={result} first={first} second={second} before={before:#x} after={after:#x} expected={expected:#x} other_bits_equal={}",
        before & !mask == after & !mask
    );
    assert_eq!(result, 424242);
    assert_eq!(after, expected);
    for key in [first, second] {
        assert_eq!(
            pkey_probe_call(libc::SYS_pkey_free, [key as u64, 0, 0, 0]),
            0
        );
        assert_eq!(pkey_probe_pkru(), after);
    }
    pkey_probe_set_pkru(original);
    println!(
        "pkey composition complete: two rewritten allocations, two errors, final scalar override; rights preserved"
    );
}

/// The variable through which a test has this guest bound its own CPU time,
/// in whole seconds ([`bound_own_cpu_time`]).
const GUEST_CPU_SECONDS_ENV: &str = "REVERIE_LITEINST_LIFECYCLE_GUEST_CPU_SECONDS";

/// Bounds this process's CPU time by the seconds in
/// [`GUEST_CPU_SECONDS_ENV`], when that is set: `RLIMIT_CPU` with the soft
/// limit equal to the hard one, so Linux sends SIGKILL there
/// (kernel/time/posix-cpu-timers.c `check_process_timers` tests the hard
/// limit first). A run that cannot finish, such as a timer kick that expires
/// in runtime code at every return or a kick in Linux's error state judged
/// stale at every return, runs no guest code that could notice; this kernel
/// bound ends it inside the guest, and the test fails by name instead of
/// hanging. Neither limit is raised above what the process already has. Set
/// first, before installation, with plain libc calls.
fn bound_own_cpu_time() {
    let Some(seconds) = std::env::var_os(GUEST_CPU_SECONDS_ENV) else {
        return;
    };
    let seconds: libc::rlim_t = seconds
        .to_str()
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or_else(|| panic!("{GUEST_CPU_SECONDS_ENV} is not whole seconds: {seconds:?}"));
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_CPU, &mut limit) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    let bounded = libc::rlimit {
        rlim_cur: seconds.min(limit.rlim_cur),
        rlim_max: seconds.min(limit.rlim_max),
    };
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_CPU, &bounded) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
}

pub fn main() {
    bound_own_cpu_time();
    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    let mode = arguments.next().expect("missing lifecycle fixture mode");
    if mode == "shared-handler-owner" || mode == "shared-handler-duplicate" {
        assert!(
            arguments.next().is_none(),
            "unexpected shared-handler argument"
        );
        shared_handler::run(mode == "shared-handler-duplicate");
        return;
    }
    #[cfg(feature = "rpc-io-fixture")]
    if let Some(mode) = mode.to_str()
        && matches!(
            mode,
            "shared-handler-rpc-io"
                | "shared-handler-memory-io"
                | "shared-handler-tool-syscall"
                | "shared-handler-outside-shared"
                | "shared-handler-outside-liteinst"
        )
    {
        assert!(arguments.next().is_none(), "unexpected RPC I/O argument");
        shared_handler::run_rpc_io(mode);
        return;
    }
    #[cfg(feature = "allocator-fixture")]
    if mode == "mapping-routes" {
        let route = arguments.next().expect("missing mapping route");
        let operation = arguments.next().expect("missing mapping operation");
        assert!(arguments.next().is_none(), "unexpected mapping argument");
        mapping_routes::run(
            route.to_str().expect("UTF8 route"),
            operation.to_str().expect("UTF8 operation"),
        );
        return;
    }
    if let Some(mode) = mode.to_str() {
        if matches!(
            mode,
            "pkey-refusal-forward"
                | "pkey-refusal-inject"
                | "pkey-refusal-tail"
                | "pkey-instruction-refusal"
        ) {
            pkey_alloc_boundary(mode);
            return;
        }
        if mode == "pkey-composition" {
            pkey_alloc_composition();
            return;
        }
    }
    if let Some(mode) = mode.to_str()
        && matches!(
            mode,
            "pkey-native" | "pkey-forward" | "pkey-inject" | "pkey-tail"
        )
    {
        pkey_permission_effects(mode);
        return;
    }
    if let Some(mode) = mode.to_str()
        && matches!(
            mode,
            "filter-denied-self-kill"
                | "filter-permissive-self-death"
                | "filter-exit-control"
                | "filter-after-staged-inject"
                | "filter-after-staged-tail"
                | "filter-in-signal-inject"
                | "filter-in-signal-tail"
        )
    {
        self_signal_filter_probe(mode);
        return;
    }
    if mode == "exit-observations" {
        exit_observations();
        return;
    }
    if mode == "self-signal-deaths" {
        self_signal_deaths();
        return;
    }
    if mode == "root-startup-signal" {
        root_startup_signal();
        return;
    }
    if mode == "sigalrm-replacement" {
        sigalrm_replacement();
        return;
    }
    if mode == "sigalrm-installed-by-callback" {
        sigalrm_installed_by_callback();
        return;
    }
    if mode == "clone3-flip" {
        clone3_flip();
        return;
    }
    if mode == "fallback-fork-stats" {
        fallback_fork_stats();
        return;
    }
    if mode == "clock-first" {
        // The first sample right after installation: nothing of main's own
        // runs between install_tool's return and the counted getpid.
        install_tool();
        clock_first();
        return;
    }
    if mode == "clock-cpuid" {
        SUBSCRIBE_CPUID.store(true, Ordering::Relaxed);
        install_tool();
        clock_cpuid();
        return;
    }
    if mode == "creation-hook-fails" {
        install_tool();
        if !register_creation_hook(fail_after_creation) {
            return;
        }
        let child = unsafe { libc::syscall(libc::SYS_fork) };
        if child == 0 {
            unsafe { libc::syscall(libc::SYS_exit_group, 0) };
        }
        // The runtime ends this process before the fork returns here.
        println!("creation hook failure did not end the process");
        return;
    }
    if mode == "guest-filter-after-hook" {
        // With a hook registered, the guest cannot attach a filter, and
        // creations keep working.
        install_tool();
        if !register_creation_hook(record_creation) {
            return;
        }
        let refused = allow_all_seccomp_filter();
        let errno = std::io::Error::last_os_error().raw_os_error();
        let child = unsafe { libc::syscall(libc::SYS_fork) } as libc::pid_t;
        if child == 0 {
            unsafe { libc::syscall(libc::SYS_exit_group, 0) };
        }
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let waited =
            unsafe { libc::waitid(libc::P_PID, child as libc::id_t, &mut info, libc::WEXITED) };
        println!(
            "filter={refused} errno={errno:?} created={} waited={waited}",
            CREATION_RESULT.load(Ordering::Relaxed) == i64::from(child) && child > 0
        );
        return;
    }
    if mode == "creation-write-only-args" {
        install_tool();
        if !register_creation_hook(print_refusal) {
            return;
        }
        // The 88 bytes Linux copies first are readable; the rest of a
        // 200-byte record is in a write-only page, which Linux's own read
        // can read but the runtime's process_vm_readv cannot.
        let pages = two_pages(libc::PROT_WRITE);
        let record = unsafe { pages.add(4096 - 88) };
        unsafe { *record.add(32).cast::<u64>() = libc::SIGCHLD as u64 };
        let child = raw_clone3(record, 200);
        if child == 0 {
            unsafe { libc::syscall(libc::SYS_exit_group, 0) };
        }
        // The runtime ends this process before the clone3 returns here.
        println!("refused creation returned {child}");
        return;
    }
    if mode == "creation-identity" {
        install_tool();
        if !register_creation_hook(record_creation) {
            return;
        }
        creation_identity();
        return;
    }
    if mode == "blocking-global-rpc" {
        install_tool();
        blocking_global_rpc();
        return;
    }
    if mode == "backend-failure" {
        install_tool();
        backend_failure();
        return;
    }
    if mode == "close-range-through-tool" {
        SUBSCRIBE_CLOSES.store(true, Ordering::Relaxed);
        install_tool();
        close_range_through_tool();
        return;
    }
    if mode == "tool-output-fd" {
        let (reserved, peer) =
            reserve_tool_output_fd(&arguments.next().expect("missing scratch path"));
        install_tool();
        tool_output_fd(reserved, peer);
        return;
    }
    if mode == "timer-pmu-occupied" {
        let filled = fill_pmu_but_one();
        install_tool();
        timer_pmu_occupied(filled);
        return;
    }
    install_tool();

    match mode.to_str() {
        Some("root-exits-first") => {
            root_exits_first(Path::new(&arguments.next().expect("missing marker path")))
        }
        Some("signaled-descendant") => signaled_descendant(Path::new(
            &arguments.next().expect("missing child pid path"),
        )),
        Some("fast-path") => fast_path(),
        Some("patching-off") => patching_off(),
        Some("timer-refused") => timer_refused(),
        Some("timer-kick") => timer_kick(),
        Some("timer-pending-kick") => timer_pending_kick(),
        Some("timer-kick-sigalrm") => timer_kick_sigalrm(),
        Some("timer-at-syscall") => timer_at_syscall(),
        Some("timer-rearm") => timer_rearm(),
        Some("timer-bridge") => timer_bridge(),
        Some("timer-dup") => timer_dup(),
        Some("timer-queued-poll-err") => timer_queued_poll_err(),
        Some("clock-sigalrm-timer") => clock_sigalrm_timer(),
        Some("clock-exact") => clock_exact(),
        Some("clock-exact-fork") => clock_exact_fork(),
        Some("clock-exact-prctl") => clock_exact_prctl(),
        Some("clock-sigalrm") => clock_sigalrm(),
        Some("clock-guest-event") => clock_guest_event(),
        Some("clock-sigalrm-dup") => clock_sigalrm_dup(),
        Some("restart-wait4") => restart_wait4(),
        Some("restart-read") => restart_read(),
        Some("nested-hook") => nested_hook(),
        Some("hooked-fork-stats") => hooked_fork_stats(),
        Some("refused-fork-stats") => refused_fork_stats(),
        Some("refused-fork-drain-stats") => {
            DRAIN_REFUSED_ON_EXIT.store(true, Ordering::Relaxed);
            refused_fork_stats()
        }
        Some("address-randomization") => address_randomization(),
        _ => panic!("unknown lifecycle fixture mode {mode:?}"),
    }
}
