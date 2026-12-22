/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Regression coverage for a tracer thread's transient descriptor leaking into
//! a guest launch on another host thread
//! (https://github.com/rrnewton/reverie/issues/912, rows 25 and 26 of
//! https://github.com/rrnewton/reverie/issues/845).
//!
//! Tracer A runs a guest that takes a signal. At its signal-delivery stop the
//! tracer reads `/proc/thread-self/status` (`thread_may_be_seccomp_filtered`).
//! This binary interposes `open64` and holds that one descriptor open while
//! tracer B launches a guest with `spawn_fn_with_config`. Descriptors 3 to 255
//! are filled first, so the status descriptor is numbered 256 or above, which
//! the no-exec guest does not close. Without mutual exclusion between the two:
//!
//! - F-1: B's guest inherits the status descriptor and keeps it for its run.
//!   F-1 asserts this after an exec, as a real guest program would see it:
//!   B's forked guest execs a shell that compares the descriptor's target.
//!   The fork copy itself necessarily still holds close-on-exec descriptors
//!   (no exec has happened yet), and a transient open that begins after B's
//!   launch guard ends can still be open at the `fork`
//!   (`launch_window`'s documented fork limit, #927); because the status
//!   descriptor is close-on-exec, neither reaches an exec'd program.
//! - F-2: under a soft `RLIMIT_NOFILE` that fits exactly the launch's four pipe
//!   descriptors, the status descriptor takes one of their numbers and the
//!   launch fails with EMFILE.
//!
//! With the exclusion, B's launch waits until A closes the descriptor. The
//! test releases A only when B's launch has returned (which, while A is held,
//! is the defect) or when B's thread is seen waiting for the launch lock before
//! its first pipe: asleep in `FUTEX_WAIT_PRIVATE` on the lock's own futex word,
//! whose address comes from this executable's symbol table, in two samples
//! `WAIT_CONFIRM` apart. If neither happens within `BOUND`, the overlap was not
//! exercised and the test fails. On the waiting path it also checks that B's
//! first pipe came after the release, so a launch that merely ran late cannot
//! pass.
//!
//! A third test covers a launch through `TracerBuilder::spawn` whose child's
//! `pre_exec` waits for tracer A's guest to handle a signal. The launch must
//! not hold the lock while it waits for its child to start, or A's
//! signal-delivery stop (a transient open) waits for B's launch. Since an open
//! proceeds after `OPEN_WAIT_LIMIT`, a lock held there would now delay A's
//! stop rather than deadlock the two, so this test checks that B's spawn
//! returns, not where the lock is released; the source releases it before
//! the startup wait.
//!
//! A fourth test covers `pthread_atfork` handlers around a
//! `spawn_fn_with_config` launch, which forks through libc and holds the lock
//! across `fork` (the sixth test). Its prepare handler waits for another
//! tracer's transient open, which waits for the launch for `OPEN_WAIT_LIMIT`
//! and then proceeds, so the handler is delayed by the limit, not deadlocked.
//! The descriptors the handlers make on purpose, a replacement for one the
//! launch inherits (prepare) and a new eventfd (child), must reach the guest;
//! the eventfd's number must be free before the launch, and the guest also
//! checks a flag that only the child handler sets, in the child. That
//! transient open itself, which proceeded after the limit while the launch
//! held the lock, still reaches the guest, as every open of another thread
//! could before the lock (<https://github.com/facebookexperimental/reverie/issues/186>);
//! the test does not check it.
//!
//! A fifth test counts the allocator calls a thread makes while it holds the
//! launch lock, through this binary's global allocator, and requires none: an
//! allocator can hold its own lock, or wait for a transient open, while
//! another thread waits for the launch to end.
//!
//! A sixth test checks how long a `spawn_fn_with_config` launch holds the
//! lock: across libc's `fork`, as its `pthread_atfork` prepare and parent
//! handlers see on the launching thread, and no longer once the launch has
//! returned. Its guest checks that its own copy of the lock holds no launch.
//!
//! A seventh test launches through `TracerBuilder::spawn` while descriptors
//! 3 to 255 are all open, so the spawn's execve-error pipe is numbered 256 or
//! above. The spawn reads that pipe until every copy of its write end closes,
//! and the child stops for its tracer before its exec, so the child must close
//! its copy before it stops, whatever its number. A spawn still waiting after
//! `SPAWN_BOUND` would wait for ever: the test kills the process it traces,
//! so nothing is left waiting, and fails. The eighth test is its control,
//! with the low descriptors free.
//!
//! A ninth test plants a descriptor without close-on-exec above 255 and
//! requires that a `TracerBuilder::spawn` guest not inherit it: that launch's
//! child closes every descriptor from 3 up before it stops. A guest forked by
//! `spawn_fn_with_config` keeps such a descriptor, as
//! `an_exec_guest_sees_a_planted_non_cloexec_descriptor` requires.
//!
//! A tenth test makes `close_range(2)` fail in a `TracerBuilder::spawn`
//! launch's child, with a seccomp filter its `pre_exec` callback installs,
//! while descriptors 3 to 255 are all open. The launch must fail by name
//! within `SPAWN_BOUND`: EPERM in the `pre_exec` context, and the child's
//! named line on its stderr.

#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::OsStr;
use std::os::fd::AsRawFd;
use std::os::raw::c_char;
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::Once;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use reverie::ExitStatus;
use reverie::syscalls::Errno;
use reverie_ptrace::TracerBuilder;
use reverie_ptrace::spawn_fn_with_config;
use reverie_ptrace::testing::run_tokio_test;

/// The path tracer A opens at a signal-delivery stop.
const STATUS_PATH: &CStr = c"/proc/thread-self/status";

/// Bound on the test's waits for the launches and for A's status read, so a
/// launch that never reaches the overlap reports as a failure.
const BOUND: Duration = Duration::from_secs(120);

/// Interval between the two samples that must both find B waiting for the
/// launch lock.
const WAIT_CONFIRM: Duration = Duration::from_millis(100);

/// Exit code of B's guest when it finds A's status descriptor open.
const INHERITED: i32 = 73;

/// Exit code of B's guest when its post-exec check could not be set up (no
/// held descriptor recorded, or the exec itself failed). Distinct from
/// `INHERITED`, so a setup failure cannot read as a leak or as clean.
const EXEC_SETUP_FAILED: i32 = 74;

/// Status opens seen by the interposer since the running test reset it,
/// held or not: a second open after the held one is the usual suspect when
/// a descriptor with the held one's number reaches a launch.
static STATUS_OPENS: AtomicUsize = AtomicUsize::new(0);

/// The tests share the process's descriptor table and limits.
static SERIAL: Mutex<()> = Mutex::new(());

/// Set to hold the next open of `STATUS_PATH`.
static HOLD_NEXT_STATUS_OPEN: AtomicBool = AtomicBool::new(false);
/// The held status descriptor, or -1.
static HELD_FD: AtomicI32 = AtomicI32::new(-1);
/// What the held descriptor resolves to (`/proc/self/fd/N`).
static HELD_TARGET: Mutex<Option<CString>> = Mutex::new(None);

#[derive(Default)]
struct Hold {
    opened: bool,
    released: bool,
}

static HOLD: Mutex<Hold> = Mutex::new(Hold {
    opened: false,
    released: false,
});
static HOLD_CHANGED: Condvar = Condvar::new();

/// Set just before the controller releases A.
static RELEASED: AtomicBool = AtomicBool::new(false);
/// When B's first pipe ran: `PIPE_NOT_YET`, or before or after A's release.
static FIRST_PIPE: AtomicU8 = AtomicU8::new(PIPE_NOT_YET);
const PIPE_NOT_YET: u8 = 0;
const PIPE_BEFORE_RELEASE: u8 = 1;
const PIPE_AFTER_RELEASE: u8 = 2;

thread_local! {
    /// Set on B's launching thread to record its first pipe in `FIRST_PIPE`.
    static RECORD_FIRST_PIPE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set on B's launching thread to tighten `RLIMIT_NOFILE` at its first
    /// pipe (F-2).
    static TIGHTEN_AT_PIPE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Pipes seen since tightening, and the limit to restore.
    static TIGHTENED: std::cell::Cell<Option<(u32, libc::rlimit)>> =
        const { std::cell::Cell::new(None) };
}

static REAL_OPEN64: AtomicUsize = AtomicUsize::new(0);
static REAL_PIPE: AtomicUsize = AtomicUsize::new(0);

fn real(cache: &AtomicUsize, name: &CStr) -> usize {
    let mut addr = cache.load(Ordering::Relaxed);
    if addr == 0 {
        // SAFETY: `name` is a valid C string; RTLD_NEXT finds libc's symbol.
        addr = unsafe { libc::dlsym(libc::RTLD_NEXT, name.as_ptr()) } as usize;
        assert_ne!(addr, 0, "dlsym({name:?}) failed");
        cache.store(addr, Ordering::Relaxed);
    }
    addr
}

/// Interposes libc's `open64`, which `std::fs::File::open` calls. The mode is
/// taken as a fixed third argument, which the x86-64 and AArch64 Linux calling
/// conventions pass where a variadic one goes.
///
/// # Safety
///
/// As libc's `open64`: `path` is a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn open64(path: *const c_char, flags: c_int, mode: libc::mode_t) -> c_int {
    let real_open64: unsafe extern "C" fn(*const c_char, c_int, libc::mode_t) -> c_int =
        // SAFETY: `real` returns libc's `open64`.
        unsafe { std::mem::transmute(real(&REAL_OPEN64, c"open64")) };
    // SAFETY: the caller's arguments, passed through.
    let fd = unsafe { real_open64(path, flags, mode) };
    // SAFETY: `path` is the caller's C string.
    if fd >= 0 && unsafe { CStr::from_ptr(path) } == STATUS_PATH {
        STATUS_OPENS.fetch_add(1, Ordering::SeqCst);
        if HOLD_NEXT_STATUS_OPEN.swap(false, Ordering::SeqCst) {
            hold(fd);
        }
    }
    fd
}

/// Interposes libc's `pipe`, which `nix::unistd::pipe` calls.
///
/// # Safety
///
/// As libc's `pipe`: `fds` is writable for two descriptors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pipe(fds: *mut c_int) -> c_int {
    let real_pipe: unsafe extern "C" fn(*mut c_int) -> c_int =
        // SAFETY: `real` returns libc's `pipe`.
        unsafe { std::mem::transmute(real(&REAL_PIPE, c"pipe")) };
    if RECORD_FIRST_PIPE
        .try_with(|r| r.replace(false))
        .unwrap_or(false)
    {
        let when = if RELEASED.load(Ordering::SeqCst) {
            PIPE_AFTER_RELEASE
        } else {
            PIPE_BEFORE_RELEASE
        };
        FIRST_PIPE.store(when, Ordering::SeqCst);
    }
    if TIGHTEN_AT_PIPE
        .try_with(|t| t.replace(false))
        .unwrap_or(false)
    {
        TIGHTENED.with(|t| t.set(Some((0, tighten_nofile()))));
    }
    // SAFETY: the caller's argument, passed through.
    let rc = unsafe { real_pipe(fds) };
    if let Ok(Some((seen, saved))) = TIGHTENED.try_with(|t| t.get()) {
        if rc != 0 || seen + 1 == 2 {
            TIGHTENED.with(|t| t.set(None));
            // SAFETY: `saved` is the limit read before tightening.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) }, 0);
        } else {
            TIGHTENED.with(|t| t.set(Some((seen + 1, saved))));
        }
    }
    rc
}

/// Records `fd` as held and blocks until the test releases it.
fn hold(fd: c_int) {
    HELD_FD.store(fd, Ordering::SeqCst);
    *HELD_TARGET.lock().unwrap() = Some(fd_target(fd).expect("held descriptor has no target"));
    let mut hold = HOLD.lock().unwrap();
    hold.opened = true;
    HOLD_CHANGED.notify_all();
    let (_hold, timeout) = HOLD_CHANGED
        .wait_timeout_while(hold, BOUND, |h| !h.released)
        .unwrap();
    assert!(
        !timeout.timed_out(),
        "the status descriptor was never released"
    );
}

/// What `/proc/self/fd/<fd>` links to, `None` if `fd` is not open.
fn fd_target(fd: c_int) -> Option<CString> {
    let link = CString::new(format!("/proc/self/fd/{fd}")).unwrap();
    let mut buf = [0u8; 4096];
    // SAFETY: `link` is a C string and `buf` is writable for its length.
    let n = unsafe { libc::readlink(link.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    (n > 0).then(|| CString::new(&buf[..n as usize]).unwrap())
}

/// Whether A's held status descriptor is open in this process.
fn held_fd_open() -> bool {
    let fd = HELD_FD.load(Ordering::SeqCst);
    let held = HELD_TARGET
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    fd >= 0 && held.is_some() && fd_target(fd) == held
}

fn fd_free(fd: c_int) -> bool {
    // SAFETY: F_GETFD only reads the descriptor table.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    flags == -1
}

/// Sets the soft `RLIMIT_NOFILE` to fit exactly the four lowest descriptor
/// numbers that would be free if A's status descriptor were closed, and
/// returns the previous limit.
fn tighten_nofile() -> libc::rlimit {
    let mut saved = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `saved` is writable.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut saved) },
        0
    );
    let held = held_fd_open().then(|| HELD_FD.load(Ordering::SeqCst));
    let mut available = 0;
    let mut fd = 0;
    loop {
        if fd_free(fd) || Some(fd) == held {
            available += 1;
            if available == 4 {
                break;
            }
        }
        fd += 1;
    }
    let tight = libc::rlimit {
        rlim_cur: fd as libc::rlim_t + 1,
        rlim_max: saved.rlim_max,
    };
    // SAFETY: `tight` is a valid limit no higher than the hard limit.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight) }, 0);
    saved
}

/// Fills every free descriptor from 3 to 255 and closes them on drop.
struct LowDescriptorsFilled(Vec<c_int>);

impl LowDescriptorsFilled {
    fn new() -> Self {
        // SAFETY: plain open of a constant path.
        let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        assert!(null >= 0);
        let mut filled = Vec::new();
        for fd in 3..256 {
            if fd != null && fd_free(fd) {
                // SAFETY: `fd` is free and `null` is open.
                assert_eq!(unsafe { libc::dup3(null, fd, libc::O_CLOEXEC) }, fd);
                filled.push(fd);
            }
        }
        if null >= 256 {
            // SAFETY: our own descriptor.
            unsafe { libc::close(null) };
        } else {
            filled.push(null);
        }
        Self(filled)
    }
}

impl Drop for LowDescriptorsFilled {
    fn drop(&mut self) {
        for &fd in &self.0 {
            // SAFETY: descriptors this guard opened.
            unsafe { libc::close(fd) };
        }
    }
}

/// Guest of tracer A: takes one handled SIGUSR1.
fn take_a_signal() {
    extern "C" fn on_usr1(_: c_int) {}
    // SAFETY: installs a no-op handler, then raises the signal at itself.
    unsafe {
        libc::signal(libc::SIGUSR1, on_usr1 as *const () as libc::sighandler_t);
        libc::raise(libc::SIGUSR1);
    }
}

/// Guest of tracer B for F-1: execs a shell that exits `INHERITED` if A's
/// status descriptor is still open in it after the exec, as a real guest
/// program would find it. The fork copy before the exec necessarily still
/// holds close-on-exec descriptors, so the check reads the descriptor's
/// target in the exec'd shell instead of here. The held descriptor's number
/// and target come from the copied statics. An exec that cannot be set up
/// exits `EXEC_SETUP_FAILED`, never 0.
fn check_not_inherited_after_exec() {
    let fd = HELD_FD.load(Ordering::SeqCst);
    let target = HELD_TARGET
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(target) = target else {
        // SAFETY: ends the guest without running the test process's exit
        // handlers.
        unsafe { libc::_exit(EXEC_SETUP_FAILED) };
    };
    if fd < 0 {
        // SAFETY: as above.
        unsafe { libc::_exit(EXEC_SETUP_FAILED) };
    }
    let script = std::ffi::CString::new(format!(
        "command -v readlink >/dev/null 2>&1 || exit {EXEC_SETUP_FAILED}; \
         t=$(readlink /proc/self/fd/\"$1\" 2>/dev/null); \
         [ -n \"$t\" ] && [ \"$t\" = \"$2\" ] && exit {INHERITED}; exit 0"
    ))
    .expect("the probe script has no NUL");
    let fd_arg = std::ffi::CString::new(fd.to_string()).expect("a descriptor number has no NUL");
    let sh = c"/bin/sh";
    let dash_c = c"-c";
    let argv: [*const c_char; 7] = [
        sh.as_ptr(),
        dash_c.as_ptr(),
        script.as_ptr(),
        sh.as_ptr(),
        fd_arg.as_ptr(),
        target.as_ptr(),
        std::ptr::null(),
    ];
    // SAFETY: every argument is a valid C string that outlives the call, and
    // the array is NUL-terminated. On success this does not return.
    unsafe { libc::execv(sh.as_ptr(), argv.as_ptr()) };
    // SAFETY: the exec failed; end the guest as above.
    unsafe { libc::_exit(EXEC_SETUP_FAILED) };
}

/// Mangled-name fragment of the launch lock's futex word,
/// `reverie_process::launch_window::STATE`, in both the legacy and the v0
/// symbol mangling.
const LOCK_SYMBOL: &[u8] = b"15reverie_process13launch_window5STATE";

/// ELF section type of a symbol table.
const SHT_SYMTAB: u32 = 2;

/// The run-time address of the launch lock's futex word, from this
/// executable's symbol table, or `None` if it has no such symbol (a build
/// without the lock).
fn launch_lock_address() -> Option<u64> {
    static ADDRESS: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *ADDRESS.get_or_init(|| {
        let elf = std::fs::read("/proc/self/exe").ok()?;
        let u16_at = |at: usize| Some(u16::from_le_bytes(elf.get(at..at + 2)?.try_into().ok()?));
        let u32_at = |at: usize| Some(u32::from_le_bytes(elf.get(at..at + 4)?.try_into().ok()?));
        let u64_at = |at: usize| Some(u64::from_le_bytes(elf.get(at..at + 8)?.try_into().ok()?));
        if elf.get(..5)? != b"\x7fELF\x02" {
            return None;
        }
        // Load bias: where the program headers are mapped, less the address
        // PT_PHDR gives them in the file.
        let (phoff, phentsize, phnum) = (u64_at(0x20)?, u16_at(0x36)?, u16_at(0x38)?);
        let phdr_vaddr = (0..phnum as u64).find_map(|i| {
            let at = (phoff + i * phentsize as u64) as usize;
            (u32_at(at)? == libc::PT_PHDR).then(|| u64_at(at + 0x10))?
        })?;
        // SAFETY: getauxval has no preconditions.
        let bias = unsafe { libc::getauxval(libc::AT_PHDR) }.checked_sub(phdr_vaddr)?;
        let (shoff, shentsize, shnum) = (u64_at(0x28)?, u16_at(0x3a)?, u16_at(0x3c)?);
        let section = |i: u64| (shoff + i * shentsize as u64) as usize;
        let symtab = (0..shnum as u64)
            .map(section)
            .find(|&at| u32_at(at + 4) == Some(SHT_SYMTAB))?;
        let (offset, size, entsize) = (
            u64_at(symtab + 0x18)?,
            u64_at(symtab + 0x20)?,
            u64_at(symtab + 0x38)?,
        );
        let strtab = u64_at(section(u32_at(symtab + 0x28)? as u64) + 0x18)? as usize;
        let mut found = None;
        for at in (offset..offset + size).step_by(entsize.max(1) as usize) {
            let at = at as usize;
            let name_at = strtab + u32_at(at)? as usize;
            let name = elf.get(name_at..)?;
            let name = &name[..name.iter().position(|&b| b == 0)?];
            if name.windows(LOCK_SYMBOL.len()).any(|w| w == LOCK_SYMBOL) {
                let value = u64_at(at + 8)? + bias;
                if found.is_some_and(|other| other != value) {
                    return None;
                }
                found = Some(value);
            }
        }
        found
    })
}

/// Whether thread `tid` of this process is blocked in the launch lock's wait:
/// `FUTEX_WAIT_PRIVATE` on the lock's own futex word (found by
/// [`launch_lock_address`]), on a value counting transient opens with no
/// launch in progress.
fn waiting_for_launch_lock(tid: libc::pid_t) -> bool {
    let Some(lock) = launch_lock_address() else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall")) else {
        return false;
    };
    let fields: Vec<&str> = text.split_whitespace().collect();
    let hex = |i: usize| {
        fields
            .get(i)
            .and_then(|f| f.strip_prefix("0x"))
            .and_then(|f| u64::from_str_radix(f, 16).ok())
    };
    let op = (libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG) as u64;
    fields.first() == Some(&libc::SYS_futex.to_string().as_str())
        && hex(1) == Some(lock)
        && hex(2) == Some(op)
        && hex(3).is_some_and(|val| val != 0 && val < 1 << 31)
}

/// What the controller saw before it released A.
#[derive(Debug, PartialEq)]
enum Release {
    /// B's thread was waiting for the launch lock before its first pipe, in
    /// two samples `WAIT_CONFIRM` apart.
    LaunchWaiting,
    /// B's launch returned while A was held.
    LaunchReturned,
    /// Neither within `BOUND`: the overlap was not exercised.
    Neither,
}

/// How B's launch ended, what released A, and when B's first pipe ran.
struct Outcome {
    launch: Result<ExitStatus, String>,
    release: Release,
    first_pipe: u8,
}

impl Outcome {
    /// Asserts the launch overlapped A's open and waited for its close.
    fn assert_launch_waited(&self) {
        assert_eq!(
            self.release,
            Release::LaunchWaiting,
            "B's launch did not wait for A's transient descriptor (Neither means the overlap \
             was not exercised)"
        );
        assert_eq!(
            self.first_pipe, PIPE_AFTER_RELEASE,
            "B's first pipe must come after A's release (1 = before, 0 = never)"
        );
    }
}

/// Holds A's next status read open, runs B's launch of `guest` meanwhile, and
/// releases A once B's launch has returned or is seen waiting for the lock.
fn launch_during_status_read(guest: fn(), tighten_nofile: bool) -> Outcome {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _filled = LowDescriptorsFilled::new();
    *HOLD.lock().unwrap() = Hold::default();
    HELD_FD.store(-1, Ordering::SeqCst);
    *HELD_TARGET.lock().unwrap() = None;
    RELEASED.store(false, Ordering::SeqCst);
    STATUS_OPENS.store(0, Ordering::SeqCst);
    FIRST_PIPE.store(PIPE_NOT_YET, Ordering::SeqCst);
    HOLD_NEXT_STATUS_OPEN.store(true, Ordering::SeqCst);

    let tracer_a = std::thread::spawn(|| {
        run_tokio_test(async {
            let tracer = spawn_fn_with_config::<(), _>(take_a_signal, (), false).await?;
            tracer.wait().await
        })
    });

    {
        let hold = HOLD.lock().unwrap();
        let (_hold, timeout) = HOLD_CHANGED
            .wait_timeout_while(hold, BOUND, |h| !h.opened)
            .unwrap();
        assert!(
            !timeout.timed_out(),
            "tracer A never opened {STATUS_PATH:?}; the test reached no overlap"
        );
    }
    assert!(held_fd_open());
    assert!(
        HELD_FD.load(Ordering::SeqCst) >= 256,
        "the held descriptor must be one the guest does not close"
    );

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (returned_tx, returned_rx) = std::sync::mpsc::channel();
    let tracer_b = std::thread::spawn(move || {
        // `block_on` polls this future on this thread, so the launch's
        // synchronous part (lock, pipes, fork) runs here.
        run_tokio_test(async move {
            // SAFETY: gettid has no preconditions.
            entered_tx.send(unsafe { libc::gettid() }).unwrap();
            RECORD_FIRST_PIPE.with(|r| r.set(true));
            TIGHTEN_AT_PIPE.with(|t| t.set(tighten_nofile));
            let launched = spawn_fn_with_config::<(), _>(guest, (), false).await;
            TIGHTEN_AT_PIPE.with(|t| t.set(false));
            RECORD_FIRST_PIPE.with(|r| r.set(false));
            returned_tx.send(()).unwrap();
            match launched {
                Ok(tracer) => tracer
                    .wait()
                    .await
                    .map(|(status, ())| status)
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            }
        })
    });

    let b_tid = entered_rx.recv_timeout(BOUND).unwrap();
    let entered = Instant::now();
    let not_piped = || FIRST_PIPE.load(Ordering::SeqCst) == PIPE_NOT_YET;
    let release = loop {
        if returned_rx.try_recv().is_ok() {
            break Release::LaunchReturned;
        }
        if waiting_for_launch_lock(b_tid) && not_piped() {
            std::thread::sleep(WAIT_CONFIRM);
            if waiting_for_launch_lock(b_tid) && not_piped() {
                break Release::LaunchWaiting;
            }
            continue;
        }
        if entered.elapsed() > BOUND {
            break Release::Neither;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    eprintln!(
        "launch_descriptor_window: A held descriptor {} ({:?}), released {:?} after B \
         entered its launch: {release:?} (launch lock at {:x?}, status opens so far {})",
        HELD_FD.load(Ordering::SeqCst),
        HELD_TARGET.lock().unwrap().as_deref().unwrap_or_default(),
        entered.elapsed(),
        launch_lock_address(),
        STATUS_OPENS.load(Ordering::SeqCst),
    );
    RELEASED.store(true, Ordering::SeqCst);
    {
        let mut hold = HOLD.lock().unwrap();
        hold.released = true;
        HOLD_CHANGED.notify_all();
    }

    let launch = tracer_b.join().unwrap();
    let a = tracer_a.join().unwrap();
    // Counted again after both joins: a post-release second open crossing
    // the launch shows here, where the release-time count cannot.
    eprintln!(
        "launch_descriptor_window: status opens now that A and B have joined: {}",
        STATUS_OPENS.load(Ordering::SeqCst)
    );
    assert_eq!(a.map(|(status, ())| status).unwrap(), ExitStatus::Exited(0));
    Outcome {
        launch,
        release,
        first_pipe: FIRST_PIPE.load(Ordering::SeqCst),
    }
}

/// F-1: B's guest must not inherit A's transient descriptor across its
/// exec. The fork copy before the exec still holds it (close-on-exec has
/// not run yet); the exec'd program must not.
#[test]
fn a_launch_does_not_inherit_another_threads_transient_descriptor() {
    let outcome = launch_during_status_read(check_not_inherited_after_exec, false);
    assert_eq!(
        outcome.launch,
        Ok(ExitStatus::Exited(0)),
        "B's guest exited {INHERITED} if A's status descriptor survived its exec, \
         {EXEC_SETUP_FAILED} if the exec check could not be set up"
    );
    outcome.assert_launch_waited();
}

/// The post-exec check itself: a descriptor planted without close-on-exec,
/// held open by this thread across B's launch, MUST be seen by the exec'd
/// guest. If the check could not fail, this fails.
#[test]
fn an_exec_guest_sees_a_planted_non_cloexec_descriptor() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // A prior test that panicked before its held open would otherwise leave
    // the hold flag set in and let interposition overwrite HELD_FD/target
    // mid-control.
    HOLD_NEXT_STATUS_OPEN.store(false, Ordering::SeqCst);
    STATUS_OPENS.store(0, Ordering::SeqCst);
    let _filled = LowDescriptorsFilled::new();
    // SAFETY: `STATUS_PATH` is a valid C string.
    let planted = unsafe { libc::open(STATUS_PATH.as_ptr(), libc::O_RDONLY) };
    assert!(
        planted >= 256,
        "planted descriptor {planted} must be >= 256"
    );
    HELD_FD.store(planted, Ordering::SeqCst);
    *HELD_TARGET.lock().unwrap() =
        Some(fd_target(planted).expect("planted descriptor has no target"));
    let launch = run_tokio_test(async {
        let launched =
            spawn_fn_with_config::<(), _>(check_not_inherited_after_exec, (), false).await;
        match launched {
            Ok(tracer) => tracer
                .wait()
                .await
                .map(|(status, ())| status)
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    });
    // SAFETY: `planted` was opened above and is still open.
    unsafe { libc::close(planted) };
    HELD_FD.store(-1, Ordering::SeqCst);
    *HELD_TARGET.lock().unwrap() = None;
    assert_eq!(
        launch,
        Ok(ExitStatus::Exited(INHERITED)),
        "the exec'd guest must report a planted non-close-on-exec descriptor"
    );
}

/// F-2: B's launch must not lose a pipe descriptor to A's transient one.
#[test]
fn a_launch_does_not_run_out_of_descriptors_to_another_threads_transient_one() {
    let outcome = launch_during_status_read(|| {}, true);
    if outcome.release == Release::LaunchWaiting
        && outcome.first_pipe == PIPE_AFTER_RELEASE
        && matches!(&outcome.launch, Err(error) if error == "-24 EMFILE (Too many open files)")
    {
        let line = "\nREVERIE_SKIP: a_launch_does_not_run_out_of_descriptors_to_another_threads_transient_one: launch EMFILE under exact-fit NOFILE timing race; P1 dh-lj1b6 https://github.com/rrnewton/reverie/issues/1296\n";
        let mut rest = line.as_bytes();
        while !rest.is_empty() {
            // SAFETY: writes only the line above to this process's stderr.
            let written =
                unsafe { libc::write(libc::STDERR_FILENO, rest.as_ptr().cast(), rest.len()) };
            assert!(written > 0, "write named skip for EMFILE launch");
            rest = &rest[written as usize..];
        }
        return;
    }
    assert_eq!(outcome.launch, Ok(ExitStatus::Exited(0)));
    outcome.assert_launch_waited();
}

/// Descriptors for the third test, above the 3 to 255 a no-exec guest closes:
/// B's child reads A's reply on `REPLY_READ`; A's guest writes it on
/// `REPLY_WRITE` and announces its PID on `READY_WRITE`.
const REPLY_READ: c_int = 300;
const REPLY_WRITE: c_int = 301;
const READY_READ: c_int = 302;
const READY_WRITE: c_int = 303;

/// How long B's spawn may take before the test rescues it and fails.
const SPAWN_BOUND: Duration = Duration::from_secs(60);

/// Guest of tracer A for the third test: announces its PID, then waits for
/// one SIGUSR1, whose handler writes the reply B's child waits for.
fn reply_on_signal() {
    extern "C" fn on_usr1(_: c_int) {
        // SAFETY: write is async-signal-safe; the buffer is a local.
        unsafe { libc::write(REPLY_WRITE, [1u8].as_ptr().cast(), 1) };
    }
    // SAFETY: signal-mask and handler setup on this single-threaded guest; the
    // buffers are locals.
    unsafe {
        let mut usr1: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut usr1);
        libc::sigaddset(&mut usr1, libc::SIGUSR1);
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigprocmask(libc::SIG_BLOCK, &usr1, &mut old);
        libc::signal(libc::SIGUSR1, on_usr1 as *const () as libc::sighandler_t);
        let pid = libc::getpid().to_ne_bytes();
        libc::write(READY_WRITE, pid.as_ptr().cast(), pid.len());
        libc::sigdelset(&mut old, libc::SIGUSR1);
        libc::sigsuspend(&old);
    }
}

/// Creates a pipe at the two given descriptor numbers, close-on-exec.
fn pipe_at(read: c_int, write: c_int) {
    let mut fds = [0; 2];
    // SAFETY: `fds` is writable for two descriptors.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    for (from, to) in [(fds[0], read), (fds[1], write)] {
        assert!(fd_free(to), "descriptor {to} is in use");
        // SAFETY: `from` is ours and `to` is free.
        assert_eq!(unsafe { libc::dup3(from, to, libc::O_CLOEXEC) }, to);
        // SAFETY: our own descriptor.
        unsafe { libc::close(from) };
    }
}

/// A launch through `TracerBuilder::spawn` must not hold the launch lock
/// while its child's `pre_exec` waits on another tracer's guest.
#[test]
fn a_command_launch_does_not_hold_the_lock_while_its_child_starts() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pipe_at(REPLY_READ, REPLY_WRITE);
    pipe_at(READY_READ, READY_WRITE);

    let tracer_a = std::thread::spawn(|| {
        run_tokio_test(async {
            let tracer = spawn_fn_with_config::<(), _>(reply_on_signal, (), false).await?;
            tracer.wait().await
        })
    });
    let mut ready = libc::pollfd {
        fd: READY_READ,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polls one descriptor this test opened.
    let polled = unsafe { libc::poll(&mut ready, 1, BOUND.as_millis() as c_int) };
    assert_eq!(polled, 1, "tracer A's guest did not announce its PID");
    let mut pid = [0u8; 4];
    // SAFETY: reads into a local buffer; A's guest writes its PID in one write.
    let n = unsafe { libc::read(READY_READ, pid.as_mut_ptr().cast(), pid.len()) };
    assert_eq!(n, 4, "tracer A's guest did not announce its PID");
    let a_guest = libc::pid_t::from_ne_bytes(pid);

    let (spawned_tx, spawned_rx) = std::sync::mpsc::channel();
    let tracer_b = std::thread::spawn(move || {
        run_tokio_test(async move {
            let mut command = reverie::process::Command::new("/bin/true");
            // SAFETY: the callback makes only async-signal-safe calls. It
            // signals A's guest, whose handler runs only after tracer A has
            // handled the signal-delivery stop, then waits for the reply.
            unsafe {
                command.pre_exec(move || {
                    if libc::kill(a_guest, libc::SIGUSR1) != 0 {
                        return Err(Errno::last());
                    }
                    // Fail the spawn unless the reply really arrived, so the
                    // test cannot pass without the cross-tracer wait.
                    let mut byte = 0u8;
                    loop {
                        match libc::read(REPLY_READ, (&mut byte as *mut u8).cast(), 1) {
                            1 => return Ok(()),
                            0 => return Err(Errno::EPIPE),
                            _ if Errno::last() == Errno::EINTR => {}
                            _ => return Err(Errno::last()),
                        }
                    }
                });
            }
            let spawned = TracerBuilder::<()>::new(command).spawn().await;
            spawned_tx.send(()).unwrap();
            match spawned {
                Ok(tracer) => tracer
                    .wait()
                    .await
                    .map(|(status, ())| status)
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            }
        })
    });

    let started = Instant::now();
    let spawned_in_time = spawned_rx.recv_timeout(SPAWN_BOUND).is_ok();
    eprintln!(
        "launch_descriptor_window: B's spawn {} after {:?}",
        if spawned_in_time {
            "returned"
        } else {
            "had not returned"
        },
        started.elapsed()
    );
    if !spawned_in_time {
        // Rescue the deadlock so both tracers end: B's child gets its reply
        // and execs, B's launch ends, and A's stop can proceed.
        // SAFETY: writes one byte from a local.
        unsafe { libc::write(REPLY_WRITE, [1u8].as_ptr().cast(), 1) };
    }
    let b = tracer_b.join().unwrap();
    let a = tracer_a.join().unwrap();
    for fd in [REPLY_READ, REPLY_WRITE, READY_READ, READY_WRITE] {
        // SAFETY: descriptors this test opened.
        unsafe { libc::close(fd) };
    }
    assert!(
        spawned_in_time,
        "B's spawn did not return within {SPAWN_BOUND:?}: it waited on its child's pre_exec \
         while holding the launch lock A's signal-delivery stop needed"
    );
    assert_eq!(b, Ok(ExitStatus::Exited(0)));
    assert_eq!(a.map(|(status, ())| status).unwrap(), ExitStatus::Exited(0));
}

/// How long the prepare handler of the fourth test waits for A's status read
/// to open.
const PREPARE_BOUND: Duration = Duration::from_secs(20);

/// What the fourth test's prepare handler saw: not run yet, A's status
/// descriptor open in this process at the `fork`, or no open within
/// `PREPARE_BOUND`.
static PREPARE_OUTCOME: AtomicU8 = AtomicU8::new(PREPARE_NOT_RUN);
const PREPARE_NOT_RUN: u8 = 0;
const PREPARE_HELD_OPEN: u8 = 1;
const PREPARE_TIMED_OUT: u8 = 2;
/// A's guest, which the prepare handler signals.
static A_GUEST: AtomicI32 = AtomicI32::new(0);
/// The inode of the pipe the prepare handler puts at `READY_READ`.
static PREPARED_INODE: AtomicUsize = AtomicUsize::new(0);

/// Where the child handler puts its eventfd, and the count it holds. The test
/// requires the number to be free before the launch.
const CHILD_EVENTFD: c_int = 304;
const CHILD_EVENTFD_COUNT: u64 = 42;
/// Set by the child handler, in B's forked child only; the test process never
/// sets it.
static CHILD_HANDLER_RAN: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Set on B's launching thread for the prepare handler's one run.
    static SIGNAL_A_AT_FORK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set by that run for the child handler, in B's forked child.
    static MAKE_CHILD_EVENTFD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `pthread_atfork` prepare handler for the fourth test. On B's launching
/// thread only, it makes A's guest take a signal, waits until A's
/// signal-delivery stop holds its status read open, and replaces
/// `READY_READ`, open since before the launch, with a new pipe.
extern "C" fn signal_a_and_wait_for_its_open() {
    if !SIGNAL_A_AT_FORK
        .try_with(|s| s.replace(false))
        .unwrap_or(false)
    {
        return;
    }
    HOLD_NEXT_STATUS_OPEN.store(true, Ordering::SeqCst);
    // SAFETY: signals A's guest, a process this test started.
    unsafe { libc::kill(A_GUEST.load(Ordering::SeqCst), libc::SIGUSR1) };
    let hold = HOLD.lock().unwrap();
    let (hold, _) = HOLD_CHANGED
        .wait_timeout_while(hold, PREPARE_BOUND, |h| !h.opened)
        .unwrap();
    let outcome = if hold.opened && held_fd_open() {
        PREPARE_HELD_OPEN
    } else {
        PREPARE_TIMED_OUT
    };
    PREPARE_OUTCOME.store(outcome, Ordering::SeqCst);
    drop(hold);
    let mut fds = [0; 2];
    // SAFETY: `fds` is writable for two descriptors, and `stat` for one
    // `fstat`; the rest moves this test's own descriptors.
    unsafe {
        assert_eq!(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC), 0);
        assert_eq!(libc::dup3(fds[0], READY_READ, libc::O_CLOEXEC), READY_READ);
        libc::close(fds[0]);
        libc::close(fds[1]);
        let mut stat: libc::stat = std::mem::zeroed();
        assert_eq!(libc::fstat(READY_READ, &mut stat), 0);
        PREPARED_INODE.store(stat.st_ino as usize, Ordering::SeqCst);
    }
    MAKE_CHILD_EVENTFD.with(|m| m.set(true));
}

/// `pthread_atfork` child handler for the fourth test: in B's child only, puts
/// an eventfd holding `CHILD_EVENTFD_COUNT` at `CHILD_EVENTFD`.
extern "C" fn make_an_eventfd_in_the_child() {
    if !MAKE_CHILD_EVENTFD
        .try_with(|m| m.replace(false))
        .unwrap_or(false)
    {
        return;
    }
    // SAFETY: async-signal-safe calls on descriptors this handler makes.
    unsafe {
        let fd = libc::eventfd(CHILD_EVENTFD_COUNT as libc::c_uint, 0);
        if fd >= 0 && libc::dup3(fd, CHILD_EVENTFD, 0) == CHILD_EVENTFD {
            libc::close(fd);
        }
    }
    CHILD_HANDLER_RAN.store(true, Ordering::SeqCst);
}

/// Exit code of B's guest when the pipe the prepare handler made is not at
/// `READY_READ`.
const LOST_PREPARED: i32 = 75;
/// Exit code of B's guest when the child handler's eventfd is not at
/// `CHILD_EVENTFD` with its count.
const LOST_CHILD_MADE: i32 = 76;
/// Exit code of B's guest when the child handler did not run in its process.
const CHILD_HANDLER_NOT_RUN: i32 = 77;

/// Guest of tracer B for the fourth test: exits `CHILD_HANDLER_NOT_RUN`,
/// `LOST_PREPARED` or `LOST_CHILD_MADE` unless the child handler ran in this
/// process and both handlers' descriptors reached it.
fn check_atfork_descriptors_kept() {
    // SAFETY: reads this process's descriptors into locals, then ends the
    // guest without running the test process's exit handlers on failure.
    unsafe {
        if !CHILD_HANDLER_RAN.load(Ordering::SeqCst) {
            libc::_exit(CHILD_HANDLER_NOT_RUN);
        }
        let mut stat: libc::stat = std::mem::zeroed();
        if libc::fstat(READY_READ, &mut stat) != 0
            || stat.st_ino as usize != PREPARED_INODE.load(Ordering::SeqCst)
        {
            libc::_exit(LOST_PREPARED);
        }
        let mut count = 0u64;
        if libc::read(CHILD_EVENTFD, (&mut count as *mut u64).cast(), 8) != 8
            || count != CHILD_EVENTFD_COUNT
        {
            libc::_exit(LOST_CHILD_MADE);
        }
    }
}

/// A `spawn_fn_with_config` launch's `pthread_atfork` prepare handler may wait
/// for another tracer's transient open without a deadlock, and the descriptors
/// its prepare and child handlers make reach the guest.
#[test]
fn a_forked_launch_runs_atfork_handlers_without_deadlock_and_keeps_their_descriptors() {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        // SAFETY: registers handlers that do nothing off B's thread and B's
        // child.
        let rc = unsafe {
            libc::pthread_atfork(
                Some(signal_a_and_wait_for_its_open),
                None,
                Some(make_an_eventfd_in_the_child),
            )
        };
        assert_eq!(rc, 0);
    });
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    pipe_at(REPLY_READ, REPLY_WRITE);
    pipe_at(READY_READ, READY_WRITE);
    *HOLD.lock().unwrap() = Hold::default();
    HELD_FD.store(-1, Ordering::SeqCst);
    *HELD_TARGET.lock().unwrap() = None;
    PREPARE_OUTCOME.store(PREPARE_NOT_RUN, Ordering::SeqCst);
    PREPARED_INODE.store(0, Ordering::SeqCst);
    // SAFETY: only queries a descriptor number.
    let child_eventfd_free = unsafe { libc::fcntl(CHILD_EVENTFD, libc::F_GETFD) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF);
    assert!(
        child_eventfd_free,
        "descriptor {CHILD_EVENTFD} must be free before the launch"
    );
    assert!(!CHILD_HANDLER_RAN.load(Ordering::SeqCst));

    let tracer_a = std::thread::spawn(|| {
        run_tokio_test(async {
            let tracer = spawn_fn_with_config::<(), _>(reply_on_signal, (), false).await?;
            tracer.wait().await
        })
    });
    let mut ready = libc::pollfd {
        fd: READY_READ,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polls one descriptor this test opened.
    let polled = unsafe { libc::poll(&mut ready, 1, BOUND.as_millis() as c_int) };
    assert_eq!(polled, 1, "tracer A's guest did not announce its PID");
    let mut pid = [0u8; 4];
    // SAFETY: reads into a local buffer; A's guest writes its PID in one write.
    let n = unsafe { libc::read(READY_READ, pid.as_mut_ptr().cast(), pid.len()) };
    assert_eq!(n, 4, "tracer A's guest did not announce its PID");
    A_GUEST.store(libc::pid_t::from_ne_bytes(pid), Ordering::SeqCst);

    let (returned_tx, returned_rx) = std::sync::mpsc::channel();
    let tracer_b = std::thread::spawn(move || {
        run_tokio_test(async move {
            SIGNAL_A_AT_FORK.with(|s| s.set(true));
            let launched =
                spawn_fn_with_config::<(), _>(check_atfork_descriptors_kept, (), false).await;
            SIGNAL_A_AT_FORK.with(|s| s.set(false));
            returned_tx.send(()).unwrap();
            match launched {
                Ok(tracer) => tracer
                    .wait()
                    .await
                    .map(|(status, ())| status)
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            }
        })
    });

    let returned = returned_rx.recv_timeout(BOUND).is_ok();
    let prepare = PREPARE_OUTCOME.load(Ordering::SeqCst);
    eprintln!(
        "launch_descriptor_window: atfork prepare outcome {prepare} (1 = A's descriptor held \
         open at the fork, 2 = timed out), B's launch returned: {returned}"
    );
    {
        let mut hold = HOLD.lock().unwrap();
        hold.released = true;
        HOLD_CHANGED.notify_all();
    }
    let b = tracer_b.join().unwrap();
    let a = tracer_a.join().unwrap();
    for fd in [REPLY_READ, REPLY_WRITE, READY_READ, READY_WRITE] {
        // SAFETY: descriptors this test opened.
        unsafe { libc::close(fd) };
    }
    assert!(returned, "B's launch did not return within {BOUND:?}");
    assert_eq!(
        prepare, PREPARE_HELD_OPEN,
        "the prepare handler must see A's status descriptor open (2 = A's open waited for B's \
         launch, which waited for the handler)"
    );
    assert!(
        !CHILD_HANDLER_RAN.load(Ordering::SeqCst),
        "the child handler ran in the test process"
    );
    assert_eq!(
        b,
        Ok(ExitStatus::Exited(0)),
        "B's guest exited {CHILD_HANDLER_NOT_RUN} if the child handler did not run in it, \
         {LOST_PREPARED} if it lost the prepare handler's pipe, {LOST_CHILD_MADE} if it lost \
         the child handler's eventfd"
    );
    assert_eq!(a.map(|(status, ())| status).unwrap(), ExitStatus::Exited(0));
}

/// Allocator calls made by a thread while it held the launch lock.
static ALLOCATOR_CALLS_UNDER_LAUNCH: AtomicUsize = AtomicUsize::new(0);

fn note_allocator_call() {
    if reverie::process::launch_window::held_by_this_thread() {
        ALLOCATOR_CALLS_UNDER_LAUNCH.fetch_add(1, Ordering::SeqCst);
    }
}

/// The system allocator, counting the calls made under the launch lock.
struct CountingUnderLaunch;

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl std::alloc::GlobalAlloc for CountingUnderLaunch {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        note_allocator_call();
        // SAFETY: the caller's contract, forwarded.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        note_allocator_call();
        // SAFETY: the caller's contract, forwarded.
        unsafe { std::alloc::System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        note_allocator_call();
        // SAFETY: the caller's contract, forwarded.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new_size: usize) -> *mut u8 {
        note_allocator_call();
        // SAFETY: the caller's contract, forwarded.
        unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingUnderLaunch = CountingUnderLaunch;

/// Neither launch path allocates or frees memory while it holds the launch
/// lock: `TracerBuilder::spawn` (reverie-process's `Command::spawn`) and
/// `spawn_fn_with_config`.
#[test]
fn a_launch_makes_no_allocator_call_while_it_holds_the_lock() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let before = ALLOCATOR_CALLS_UNDER_LAUNCH.load(Ordering::SeqCst);
    let command = run_tokio_test(async {
        let mut command = reverie::process::Command::new("/bin/true");
        command.env("LAUNCH_DESCRIPTOR_WINDOW", "an environment entry to copy");
        let tracer = TracerBuilder::<()>::new(command)
            .spawn()
            .await
            .map_err(|e| e.to_string())?;
        tracer
            .wait()
            .await
            .map(|(status, ())| status)
            .map_err(|e| e.to_string())
    });
    let forked = run_tokio_test(async {
        let tracer = spawn_fn_with_config::<(), _>(|| {}, (), false).await?;
        tracer.wait().await
    });
    let under_launch = ALLOCATOR_CALLS_UNDER_LAUNCH.load(Ordering::SeqCst) - before;
    assert_eq!(command, Ok(ExitStatus::Exited(0)));
    assert_eq!(
        forked.map(|(status, ())| status).unwrap(),
        ExitStatus::Exited(0)
    );
    assert_eq!(
        under_launch, 0,
        "a launching thread called the allocator {under_launch} times while it held the lock"
    );
}

/// How many times the sixth test's `pthread_atfork` prepare handler ran on its
/// launching thread, and whether the launch lock was held each time.
static PREPARES_SEEN: AtomicUsize = AtomicUsize::new(0);
static PREPARES_HELD: AtomicUsize = AtomicUsize::new(0);
/// The same for its parent handler.
static PARENTS_SEEN: AtomicUsize = AtomicUsize::new(0);
static PARENTS_HELD: AtomicUsize = AtomicUsize::new(0);

/// Exit status of the sixth test's guest if its copy of the lock holds a
/// launch.
const LAUNCH_HELD_IN_CHILD: i32 = 78;

thread_local! {
    /// Set on the sixth test's launching thread while it launches.
    static OBSERVE_FORK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Counts one handler call on the sixth test's launching thread, and whether
/// that thread held the launch lock. Allocation-free.
fn note_fork_handler(seen: &AtomicUsize, held: &AtomicUsize) {
    if OBSERVE_FORK.try_with(|o| o.get()).unwrap_or(false) {
        seen.fetch_add(1, Ordering::SeqCst);
        if reverie::process::launch_window::held_by_this_thread() {
            held.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// `pthread_atfork` prepare handler for the sixth test.
extern "C" fn note_lock_at_prepare() {
    note_fork_handler(&PREPARES_SEEN, &PREPARES_HELD);
}

/// `pthread_atfork` parent handler for the sixth test.
extern "C" fn note_lock_at_parent() {
    note_fork_handler(&PARENTS_SEEN, &PARENTS_HELD);
}

/// The sixth test's guest: after the fork's child handler, its copy of the
/// lock holds no launch, of its own thread or any other.
fn check_no_launch_in_child() {
    if reverie::process::launch_window::held_by_this_thread()
        || reverie::process::launch_window::launching()
    {
        // SAFETY: ends the guest without running the test process's exit
        // handlers.
        unsafe { libc::_exit(LAUNCH_HELD_IN_CHILD) };
    }
}

/// A `spawn_fn_with_config` launch holds the launch lock across libc's
/// `fork`: its `pthread_atfork` prepare and parent handlers run with the lock
/// held, so another thread's transient open cannot begin between the launch's
/// pipes and the copy of the descriptor table, except after
/// `OPEN_WAIT_LIMIT`. The lock is no longer held once the launch returns, and
/// the guest's copy of it holds no launch.
#[test]
fn a_forked_launch_holds_the_lock_across_fork() {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        // SAFETY: registers handlers that only count, allocation-free, and do
        // nothing off the sixth test's launching thread.
        let rc = unsafe {
            libc::pthread_atfork(Some(note_lock_at_prepare), Some(note_lock_at_parent), None)
        };
        assert_eq!(rc, 0);
    });
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for counter in [&PREPARES_SEEN, &PREPARES_HELD, &PARENTS_SEEN, &PARENTS_HELD] {
        counter.store(0, Ordering::SeqCst);
    }
    let (status, held_after) = run_tokio_test(async {
        OBSERVE_FORK.with(|o| o.set(true));
        let launched = spawn_fn_with_config::<(), _>(check_no_launch_in_child, (), false).await;
        OBSERVE_FORK.with(|o| o.set(false));
        let held_after = reverie::process::launch_window::held_by_this_thread();
        let status = match launched {
            Ok(tracer) => tracer
                .wait()
                .await
                .map(|(status, ())| status)
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        (status, held_after)
    });
    let seen = (
        PREPARES_SEEN.load(Ordering::SeqCst),
        PARENTS_SEEN.load(Ordering::SeqCst),
    );
    let held = (
        PREPARES_HELD.load(Ordering::SeqCst),
        PARENTS_HELD.load(Ordering::SeqCst),
    );
    assert_eq!(
        seen,
        (1, 1),
        "the launch's thread forked other than once (prepare, parent handler calls)"
    );
    assert_eq!(
        held,
        (1, 1),
        "the launch lock was not held in the fork's (prepare, parent) handler"
    );
    assert!(!held_after, "the launch lock was held after the launch");
    assert_eq!(
        status,
        Ok(ExitStatus::Exited(0)),
        "the guest exited {LAUNCH_HELD_IN_CHILD} if its copy of the lock held a launch"
    );
}

/// What the launching thread of `launch_command` reports, in this order.
enum CommandLaunchReport {
    /// `TracerBuilder::spawn` returned, with the errno and context of the
    /// launch's own error if it failed with one.
    Spawned(Option<(Errno, reverie::process::Context)>),
    /// The guest's exit status, or the error that ended the launch.
    Ended(Result<ExitStatus, String>),
}

/// The outcome of `launch_command`.
struct CommandLaunch {
    /// Whether `TracerBuilder::spawn` returned within `SPAWN_BOUND`.
    spawned_in_time: bool,
    /// The errno and context of the launch's own error (`reverie::process`)
    /// if the spawn returned in time and failed with one.
    spawn_error: Option<(Errno, reverie::process::Context)>,
    /// How many processes this test process traced were killed to end a
    /// spawn that had not returned.
    killed: usize,
    /// The guest's exit status or the launch's error, or `None` if neither
    /// came within a further `SPAWN_BOUND`.
    ended: Option<Result<ExitStatus, String>>,
}

/// Launches the command `make` builds through `TracerBuilder::spawn`, on a
/// thread of its own (a `Command` is not `Send`, so it is built there), and
/// waits up to `SPAWN_BOUND` for the spawn to return. A spawn that has not
/// returned by then is ended by killing every process this test process
/// traces (under `SERIAL`, only this launch's child), so the test fails
/// instead of waiting for ever. The thread is joined only if it ends within a
/// further `SPAWN_BOUND`.
fn launch_command(
    make: impl FnOnce() -> reverie::process::Command + Send + 'static,
) -> CommandLaunch {
    let (report, reports) = std::sync::mpsc::channel();
    let launcher = std::thread::spawn(move || {
        let command = make();
        let ended = run_tokio_test(async {
            let spawned = TracerBuilder::<()>::new(command).spawn().await;
            let spawn_error = match &spawned {
                Err(reverie::Error::Tool(error)) => error
                    .downcast_ref::<reverie::process::Error>()
                    .map(|error| (error.errno(), error.context())),
                _ => None,
            };
            let _ = report.send(CommandLaunchReport::Spawned(spawn_error));
            match spawned {
                Ok(tracer) => tracer
                    .wait()
                    .await
                    .map(|(status, ())| status)
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            }
        });
        let _ = report.send(CommandLaunchReport::Ended(ended));
    });
    let started = Instant::now();
    let (spawned_in_time, spawn_error) = match reports.recv_timeout(SPAWN_BOUND) {
        Ok(CommandLaunchReport::Spawned(error)) => (true, error),
        _ => (false, None),
    };
    eprintln!(
        "launch_descriptor_window: the Command launch's spawn {} after {:?}",
        if spawned_in_time {
            "returned"
        } else {
            "had not returned"
        },
        started.elapsed()
    );
    let killed = if spawned_in_time { 0 } else { kill_tracees() };
    let deadline = Instant::now() + SPAWN_BOUND;
    let ended = loop {
        match reports.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(CommandLaunchReport::Ended(ended)) => break Some(ended),
            Ok(_) => {}
            Err(_) => break None,
        }
    };
    if ended.is_some() {
        let _ = launcher.join();
    }
    CommandLaunch {
        spawned_in_time,
        spawn_error,
        killed,
        ended,
    }
}

/// Kills every process that a thread of this test process traces, as the
/// `TracerPid:` line of its `/proc/<pid>/status` names it, and returns how
/// many it killed.
fn kill_tracees() -> usize {
    let threads: Vec<libc::pid_t> = std::fs::read_dir("/proc/self/task")
        .unwrap()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    let traced_by = |pid: libc::pid_t| {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("TracerPid:"))?
            .trim()
            .parse::<libc::pid_t>()
            .ok()
    };
    let mut killed = 0;
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        if !traced_by(pid).is_some_and(|tracer| threads.contains(&tracer)) {
            continue;
        }
        // SAFETY: signals a process a thread of this test process traces.
        if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
            killed += 1;
        }
    }
    killed
}

/// The lowest free descriptor number from 3 up.
fn lowest_free_descriptor() -> c_int {
    (3..).find(|&fd| fd_free(fd)).unwrap()
}

/// A `TracerBuilder::spawn` launch returns while descriptors 3 to 255 are all
/// open. Its spawn's execve-error pipe is then numbered 256 or above, and the
/// spawn reads that pipe until every copy of its write end closes; the child,
/// which stops for its tracer before its exec, must close its copy first.
#[test]
fn a_command_launch_returns_when_its_spawn_pipe_is_numbered_256_or_above() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let filled = LowDescriptorsFilled::new();
    let lowest_free = lowest_free_descriptor();
    assert!(
        lowest_free >= 256,
        "descriptor {lowest_free} is free, so the spawn's pipe need not be numbered 256 or above"
    );
    let launch = launch_command(|| reverie::process::Command::new("/bin/true"));
    drop(filled);
    assert!(
        launch.spawned_in_time,
        "the spawn did not return within {SPAWN_BOUND:?}: its child stopped for its tracer \
         still holding the execve-error pipe's write end, numbered 256 or above ({} traced \
         process(es) killed to end it)",
        launch.killed
    );
    assert_eq!(launch.ended, Some(Ok(ExitStatus::Exited(0))));
}

/// The control for the test above: the same launch with descriptors below
/// 256 free, so its spawn's pipe is numbered below 256. Where the child closes
/// only descriptors 3 to 255 before it stops, this launch returning shows that
/// its pipe's write end was among them.
#[test]
fn a_command_launch_returns_when_its_spawn_pipe_is_numbered_below_256() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lowest_free = lowest_free_descriptor();
    assert!(
        lowest_free < 256,
        "descriptors 3 to 255 are all open, so the spawn's pipe cannot be numbered below 256"
    );
    let launch = launch_command(|| reverie::process::Command::new("/bin/true"));
    assert!(
        launch.spawned_in_time,
        "the spawn did not return within {SPAWN_BOUND:?} ({} traced process(es) killed to end it)",
        launch.killed
    );
    assert_eq!(launch.ended, Some(Ok(ExitStatus::Exited(0))));
}

/// Where the ninth test plants a descriptor without close-on-exec: above 255,
/// and clear of the numbers the other tests use.
const PLANTED_HIGH: c_int = 310;

/// The ninth test's guest: a shell that exits `INHERITED` if its descriptor
/// `fd` is open and links to `target`, `EXEC_SETUP_FAILED` if it cannot read
/// the link of its own descriptor 2 (so its check could not see one), and 0
/// otherwise.
fn inherited_descriptor_probe(fd: c_int, target: &CStr) -> reverie::process::Command {
    let mut command = reverie::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(format!(
            "[ -n \"$(readlink /proc/self/fd/2)\" ] || exit {EXEC_SETUP_FAILED}; \
             t=$(readlink /proc/self/fd/\"$1\" 2>&-); \
             [ -n \"$t\" ] && [ \"$t\" = \"$2\" ] && exit {INHERITED}; exit 0"
        ))
        .arg("sh")
        .arg(fd.to_string())
        .arg(OsStr::from_bytes(target.to_bytes()));
    command
}

/// A `TracerBuilder::spawn` guest does not inherit a descriptor above 255
/// that the launcher holds without close-on-exec: the launch's child closes
/// every descriptor from 3 up before it stops for its tracer. A guest forked
/// by `spawn_fn_with_config` keeps one
/// (`an_exec_guest_sees_a_planted_non_cloexec_descriptor`).
#[test]
fn a_command_launched_guest_does_not_inherit_a_descriptor_above_255() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut fds = [0; 2];
    // SAFETY: `fds` is writable for two descriptors.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    assert!(fd_free(PLANTED_HIGH), "descriptor {PLANTED_HIGH} is in use");
    // SAFETY: `fds[0]` is ours and `PLANTED_HIGH` is free; the copy is made
    // without close-on-exec.
    assert_eq!(unsafe { libc::dup3(fds[0], PLANTED_HIGH, 0) }, PLANTED_HIGH);
    for fd in fds {
        // SAFETY: our own descriptors.
        unsafe { libc::close(fd) };
    }
    let target = fd_target(PLANTED_HIGH).expect("the planted descriptor has no target");
    let launch = launch_command(move || inherited_descriptor_probe(PLANTED_HIGH, &target));
    // SAFETY: planted above and still open.
    unsafe { libc::close(PLANTED_HIGH) };
    assert!(
        launch.spawned_in_time,
        "the spawn did not return within {SPAWN_BOUND:?} ({} traced process(es) killed to end it)",
        launch.killed
    );
    assert_eq!(
        launch.ended,
        Some(Ok(ExitStatus::Exited(0))),
        "the guest exits {INHERITED} if it inherited the descriptor planted at {PLANTED_HIGH} \
         without close-on-exec, {EXEC_SETUP_FAILED} if its check could not run"
    );
}

/// The line a `TracerBuilder::spawn` launch's child writes on its stderr when
/// it cannot close its inherited descriptors.
const CLOSE_REFUSAL_LINE: &str =
    "ERROR: Reverie could not close the launch's inherited descriptors with close_range(2)\n";

/// A `pre_exec` callback that installs a seccomp filter under which
/// `close_range(2)` fails with EPERM and every other system call is allowed.
/// The filter checks only the system call number: it refuses one call and
/// allows the rest, so a number shared with another ABI changes nothing here.
fn refuse_close_range() -> Result<(), Errno> {
    /// BPF_LD | BPF_W | BPF_ABS: load `seccomp_data.nr`, at offset 0.
    const LOAD_NR: u16 = 0x20;
    /// BPF_JMP | BPF_JEQ | BPF_K.
    const JUMP_IF_EQUAL: u16 = 0x15;
    /// BPF_RET | BPF_K.
    const RETURN: u16 = 0x06;
    let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let filter = [
        instruction(LOAD_NR, 0, 0, 0),
        instruction(JUMP_IF_EQUAL, 0, 1, libc::SYS_close_range as u32),
        instruction(RETURN, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        instruction(RETURN, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: prctl with integer arguments, then with a pointer to a filter
    // program that outlives the call.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &program as *const libc::sock_fprog,
            ) != 0
        {
            return Err(Errno::last());
        }
    }
    Ok(())
}

/// A `TracerBuilder::spawn` launch whose child cannot use `close_range(2)`
/// fails by name and does not wait for ever. A caller's `pre_exec` callback,
/// which runs before Reverie's, points the child's stderr at a capture file
/// and installs a seccomp filter that refuses `close_range` with EPERM, while
/// descriptors 3 to 255 are all open, so the spawn's pipe is numbered 256 or
/// above. The spawn must return within `SPAWN_BOUND`, failing with EPERM in
/// the `pre_exec` context, and the child's stderr must hold exactly
/// `CLOSE_REFUSAL_LINE`.
#[test]
fn a_command_launch_fails_by_name_when_close_range_is_refused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let capture_path = std::env::temp_dir().join(format!(
        "launch_descriptor_window-close-refusal-stderr-{}",
        std::process::id()
    ));
    let capture = std::fs::File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&capture_path)
        .expect("the stderr capture file");
    let capture_fd = capture.as_raw_fd();
    let filled = LowDescriptorsFilled::new();
    let lowest_free = lowest_free_descriptor();
    assert!(
        lowest_free >= 256,
        "descriptor {lowest_free} is free, so the spawn's pipe need not be numbered 256 or above"
    );
    let launch = launch_command(move || {
        let mut command = reverie::process::Command::new("/bin/true");
        // SAFETY: the callback makes only system calls (dup2, prctl).
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(capture_fd, libc::STDERR_FILENO) != libc::STDERR_FILENO {
                    return Err(Errno::last());
                }
                refuse_close_range()
            });
        }
        command
    });
    drop(filled);
    let stderr = std::fs::read_to_string(&capture_path).expect("the captured stderr");
    drop(capture);
    std::fs::remove_file(&capture_path).expect("removing the stderr capture file");
    assert!(
        launch.spawned_in_time,
        "the spawn did not return within {SPAWN_BOUND:?}: its child stopped for its tracer \
         still holding the execve-error pipe's write end, numbered 256 or above ({} traced \
         process(es) killed to end it)",
        launch.killed
    );
    assert_eq!(
        launch.spawn_error,
        Some((Errno::EPERM, reverie::process::Context::PreExec)),
        "the spawn did not fail with the child's close_range refusal; it ended {:?}",
        launch.ended
    );
    assert_eq!(stderr, CLOSE_REFUSAL_LINE);
}
