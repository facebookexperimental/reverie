/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Provides a more rustic interface to a minimal set of `perf` functionality.
//!
//! Explicitly missing (because they are unnecessary) perf features include:
//! * Arbitrary sample type flags (only TIME and grouped READ are supported)
//! * BPF
//! * Hardware breakpoints
//!
//! The arguments and behaviors in this module generally correspond exactly to
//! those of `perf_event_open(2)`. No attempts are made to paper over the
//! non-determinism/weirndess of `perf`. For example, counter increments are
//! dropped whenever an event fires on a running thread.
//! [`PerfCounter::DISABLE_SAMPLE_PERIOD`](crate::perf::PerfCounter::DISABLE_SAMPLE_PERIOD)
//! can be used to avoid this for sampling events.

use core::ptr::NonNull;
#[allow(unused_imports)] // only used if we have an error
use std::compile_error;
use std::sync::LazyLock;

use nix::sys::signal::Signal;
#[cfg(not(target_arch = "x86_64"))]
use nix::unistd::SysconfVar;
#[cfg(not(target_arch = "x86_64"))]
use nix::unistd::sysconf;
use perf_event_open_sys::bindings as perf;
use perf_event_open_sys::ioctls;
use tracing::error;
use tracing::warn;

use crate::Errno;
use crate::Tid;

// Not available in the libc crate
const F_SETOWN_EX: libc::c_int = 15;
const F_SETSIG: libc::c_int = 10;
const F_OWNER_TID: libc::c_int = 0;
#[repr(C)]
struct f_owner_ex {
    pub type_: libc::c_int,
    pub pid: libc::pid_t,
}

/// An incomplete enumeration of events perf can monitor
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Event {
    #[allow(dead_code)] // used in tests
    /// A perf-supported hardware event.
    Hardware(HardwareEvent),
    /// A perf-supported software event.
    Software(SoftwareEvent),
    /// A raw CPU event. The inner value will have a CPU-specific meaning.
    Raw(u64),
}

/// An incomplete enumeration of hardware events perf can monitor.
#[allow(dead_code)] // used in tests
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HardwareEvent {
    /// Count retired instructions. Can be affected by hardware interrupt counts.
    Instructions,
    /// Count retired branch instructions.
    BranchInstructions,
}

/// An incomplete enumeration of software events perf can monitor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SoftwareEvent {
    /// A placeholder event that counts nothing.
    Dummy,
}

/// A perf counter with a very limited range of configurability.
/// Construct via [`Builder`].
#[derive(Debug)]
pub struct PerfCounter {
    fd: libc::c_int,
    mmap: Option<NonNull<perf::perf_event_mmap_page>>,
    records: Option<SampleRecords>,
    raw_syscall: Option<unsafe fn(i64, [u64; 6]) -> i64>,
    /// Calls on this counter that change its programming, successful or not
    /// (see [`PerfCounter::programmings`]).
    programmings: std::sync::atomic::AtomicU64,
    /// Whether each sample record holds the sample's time (see
    /// [`Builder::sample_time`]).
    sample_time: bool,
    /// The time of the newest sample record taken, if any held one (see
    /// [`PerfCounter::last_sample_time`]).
    last_sample_time: Option<u64>,
    /// This event's ID when its read/sample format includes group values.
    grouped_read: Option<u64>,
}

/// One unscaled count and its kernel event identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupValue {
    /// The kernel event ID, independent of descriptor reuse.
    pub id: u64,
    /// The count reported by the kernel, without multiplexing correction.
    pub value: u64,
}

/// An exact `PERF_FORMAT_GROUP | ID | TOTAL_TIME_ENABLED | TOTAL_TIME_RUNNING`
/// read. No count is scaled; unavailable or multiplexed reads are errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRead {
    /// Nanoseconds this event was enabled.
    pub time_enabled: u64,
    /// Nanoseconds this event was running on the PMU.
    pub time_running: u64,
    /// Every member, identified by event ID rather than its array position.
    pub values: Vec<GroupValue>,
}

impl GroupRead {
    /// Select an exact event identity. A missing or repeated identity is an
    /// error, never an assumed position or a substitute counter.
    pub fn value(&self, id: u64) -> Result<u64, GroupReadError> {
        let mut values = self.values.iter().filter(|entry| entry.id == id);
        let value = values.next().ok_or(GroupReadError::MissingCounter(id))?;
        if values.next().is_some() {
            return Err(GroupReadError::DuplicateCounter(id));
        }
        Ok(value.value)
    }
}

/// One sample from a grouped sampling event, including its producer identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSample {
    /// ID of the sampling event, from `PERF_SAMPLE_IDENTIFIER`.
    pub event_id: u64,
    /// Sample production time on `CLOCK_MONOTONIC`, in nanoseconds.
    pub time: u64,
    /// The sampling period reported by the kernel for this sample.
    pub period: u64,
    /// Counts read while the kernel produces this sample.
    pub read: GroupRead,
    /// Absolute ring position of this record's header, before wrapping.
    pub ring_position: u64,
}

/// All samples consumed by one successful grouped-ring drain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSamples {
    /// Samples in ring order; none are collapsed into the newest sample.
    pub samples: Vec<GroupSample>,
    /// Time of the final sample in this drain, if one was present.
    pub newest_time: Option<u64>,
    /// Kernel producer position observed for this drain.
    pub head: u64,
    /// Consumer position before this drain.
    pub tail: u64,
}

/// A grouped count or sample cannot be used as exact counter evidence.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GroupReadError {
    /// This counter was not created with the grouped format.
    #[error("perf-group-not-configured")]
    NotConfigured,
    /// A sample ring has not been mapped.
    #[error("perf-group-no-sample-ring")]
    NoSampleRing,
    /// A kernel operation failed.
    #[error("perf-group-syscall: {0}")]
    Syscall(#[from] Errno),
    /// An empty read indicates unavailable counters, not a zero count.
    #[error("perf-group-counter-unavailable")]
    CounterUnavailable,
    /// Bytes do not match the requested perf ABI format.
    #[error("perf-group-malformed: {0}")]
    Malformed(&'static str),
    /// A requested counter was absent.
    #[error("perf-group-missing-counter: {0}")]
    MissingCounter(u64),
    /// Counter identities were not unique.
    #[error("perf-group-duplicate-counter: {0}")]
    DuplicateCounter(u64),
    /// The ring contains a sample from a different event.
    #[error("perf-group-wrong-sample-id: expected={expected} actual={actual}")]
    WrongSampleId {
        /// The ID of this sampling event.
        expected: u64,
        /// The sample's producer ID.
        actual: u64,
    },
    /// Some enabled time was not counted; scaling would lose exactness.
    #[error("perf-group-multiplexed: enabled={enabled} running={running}")]
    Multiplexed {
        /// Enabled nanoseconds from the kernel.
        enabled: u64,
        /// Running nanoseconds from the kernel.
        running: u64,
    },
    /// The producer has advanced beyond the mapped ring's capacity.
    #[error("perf-group-ring-overrun: available={available} capacity={capacity}")]
    RingOverrun {
        /// Unconsumed bytes according to head minus tail.
        available: u64,
        /// Mapped ring capacity in bytes.
        capacity: u64,
    },
    /// The kernel reported lost samples or records.
    #[error("perf-group-lost-records: {0}")]
    LostRecords(u64),
    /// Throttling prevents a complete sample history.
    #[error("perf-group-throttled: record_type={0}")]
    Throttled(u32),
    /// An unrequested record type cannot silently be discarded.
    #[error("perf-group-unsupported-record: {0}")]
    UnsupportedRecord(u32),
}

impl GroupReadError {
    fn errno(&self) -> Errno {
        match self {
            Self::Syscall(errno) => *errno,
            Self::NotConfigured => Errno::EOPNOTSUPP,
            _ => Errno::EIO,
        }
    }
}

/// A ring buffer mapping that receives the sample records of a counter.
#[derive(Debug)]
struct SampleRecords {
    page: NonNull<perf::perf_event_mmap_page>,
    len: usize,
}

impl Event {
    fn attr_type(self) -> u32 {
        match self {
            Event::Hardware(_) => perf::PERF_TYPE_HARDWARE,
            Event::Software(_) => perf::PERF_TYPE_SOFTWARE,
            Event::Raw(_) => perf::PERF_TYPE_RAW,
        }
    }

    fn attr_config(self) -> u64 {
        match self {
            Event::Raw(x) => x,
            Event::Hardware(HardwareEvent::Instructions) => perf::PERF_COUNT_HW_INSTRUCTIONS.into(),
            Event::Hardware(HardwareEvent::BranchInstructions) => {
                perf::PERF_COUNT_HW_BRANCH_INSTRUCTIONS.into()
            }
            Event::Software(SoftwareEvent::Dummy) => perf::PERF_COUNT_SW_DUMMY.into(),
        }
    }
}

/// Builder for a PerfCounter. Contains only the subset of the attributes that
/// this API allows manipulating set to non-defaults.
#[derive(Debug, Clone)]
pub struct Builder {
    pid: libc::pid_t,
    cpu: libc::c_int,
    evt: Event,
    sample_period: u64,
    precise_ip: u32,
    fast_reads: bool,
    enable_on_exec: bool,
    sample_time: bool,
    synchronous_sigtrap: Option<u64>,
    monotonic_clock: bool,
    sample_group_read: bool,
}

impl Builder {
    /// Initialize the builder. The initial configuration is for a software
    /// counting event that never increments.
    ///
    /// `pid` accepts a *TID* from `gettid(2)`. Passing `getpid(2)` will
    /// monitor the main thread of the calling thread group. Passing `0`
    /// monitors the calling thread. Passing `-1` monitors all threads on
    /// the specified CPU.
    ///
    /// `cpu` should almost always be `-1`, which tracks the specified `pid`
    /// across all CPUs. Non-negative integers track only the specified `pid`
    /// on that CPU.
    ///
    /// Passing `-1` for both `pid` and `cpu` will result in an error.
    pub fn new(pid: libc::pid_t, cpu: libc::c_int) -> Self {
        Self {
            pid,
            cpu,
            evt: Event::Software(SoftwareEvent::Dummy),
            sample_period: 0,
            precise_ip: 0,
            fast_reads: false,
            enable_on_exec: false,
            sample_time: false,
            synchronous_sigtrap: None,
            monotonic_clock: false,
            sample_group_read: false,
        }
    }

    /// Select the event to monitor.
    pub fn event(&mut self, evt: Event) -> &mut Self {
        self.evt = evt;
        self
    }

    /// Set the period for sample collection. Default is 0, which creates a
    /// counting event.
    ///
    /// Because this module always sets `wakeup_events` to 1, this also
    /// specifies after how many events an overflow notification should be
    /// raised. If a signal has been setup with
    /// `PerfCounter::set_signal_delivery`], this corresponds to one sent
    /// signal. Overflow notifications are sent whenever the counter reaches a
    /// multiple of `sample_period`.
    ///
    /// If you only want accurate counts, pass
    /// `DISABLE_SAMPLE_PERIOD`. Passing `0` will also work, but will create a
    /// _counting_ event that cannot become a _sampling event_ via the
    /// `PERF_EVENT_IOC_PERIOD` ioctl.
    pub fn sample_period(&mut self, period: u64) -> &mut Self {
        self.sample_period = period;
        self
    }

    /// Set `precise_ip` on the underlying perf attribute structure. Valid
    /// values are 0-3; the underlying field is 2 bits.
    ///
    /// Non-zero values will cause perf to attempt to lower the skid of *samples*
    /// (but not necessarily notifications), usually via hardware features like
    /// Intel PEBS.
    ///
    /// Use with caution: experiments have shown that counters with non-zero
    /// `precise_ip` can drop events under certain circumstances. See
    /// `experiments/test_consistency.c` for more information.
    pub fn precise_ip(&mut self, precise_ip: u32) -> &mut Self {
        self.precise_ip = precise_ip;
        self
    }

    /// Enable fast reads via shared memory with the kernel for the latest
    /// counter value.
    pub fn fast_reads(&mut self, enable: bool) -> &mut Self {
        self.fast_reads = enable;
        self
    }

    /// Start this disabled counter when its task first commits exec. The
    /// kernel clears the attribute at that transition; later execs keep the
    /// existing continuous count.
    #[doc(hidden)]
    pub fn enable_on_exec(&mut self) -> &mut Self {
        self.enable_on_exec = true;
        self
    }

    /// Write the time of each overflow, on `CLOCK_MONOTONIC`, into its
    /// sample record, and nothing else besides the header unless grouped
    /// sampling is selected (see
    /// [`PerfCounter::last_sample_time`]). The kernel reads the clock in its
    /// overflow handler, after the counter has stopped counting.
    #[doc(hidden)]
    pub fn sample_time(&mut self, enable: bool) -> &mut Self {
        self.sample_time = enable;
        self
    }

    /// Select `CLOCK_MONOTONIC` independently of sample fields. Group members
    /// must use the same clock domain as their leader. This changes no event
    /// count and does not request samples for a counting event.
    pub fn monotonic_clock(&mut self, enable: bool) -> &mut Self {
        self.monotonic_clock = enable;
        self
    }

    /// Record every sample's event ID, monotonic time, period and exact group
    /// read, including member IDs and enabled/running times. Also changes
    /// read(2) to the grouped format; use [`PerfCounter::read_group`] or
    /// [`PerfCounter::grouped_ctr_value`] for named validation failures.
    pub fn sample_group_read(&mut self) -> &mut Self {
        self.sample_group_read = true;
        self.sample_time = true;
        self
    }

    /// Deliver this task-attached sampling event's overflow as Linux
    /// `TRAP_PERF`, with `cookie` in `si_perf_data`. Linux removes the event
    /// at the task's next exec; the owner must then replace this sampling
    /// event, separately from any continuous counting event.
    ///
    /// This does not enable fd/fasync signal delivery. A blocked SIGTRAP can
    /// make Linux defer the notification, so an owner requiring synchronous
    /// delivery must independently enforce the task's unblocked signal mask.
    /// The cookie correlates notifications; it does not authenticate them
    /// against a guest that can forge siginfo.
    pub fn synchronous_sigtrap(&mut self, cookie: u64) -> &mut Self {
        self.synchronous_sigtrap = Some(cookie);
        self
    }

    /// Render the builder into a `PerfCounter`. Created counters begin in a
    /// disabled state. Additional initialization steps should be performed,
    /// followed by a call to [`PerfCounter::enable`].
    pub fn create(&self) -> Result<PerfCounter, Errno> {
        // SAFETY: no caller-provided gate exists; the ordinary libc path is used.
        unsafe { self.create_with_optional_raw_syscall(None, None) }
    }

    /// Open a member of `leader`'s existing group without modifying its
    /// programming, count or ownership. Only the leader is pinned. The caller
    /// must keep that leader alive for the intended group lifetime and select
    /// compatible task, CPU and clock-domain attributes.
    pub fn create_in_group(&self, leader: &PerfCounter) -> Result<PerfCounter, Errno> {
        // SAFETY: the ordinary libc path opens an owned member descriptor;
        // the borrow keeps the existing leader descriptor live during open.
        unsafe { self.create_with_optional_raw_syscall(None, Some(leader)) }
    }

    /// Create the same owned counter through a trusted Linux syscall gate.
    /// This does not accept or assume ownership of a caller descriptor.
    ///
    /// # Safety
    ///
    /// The gate must implement the native Linux syscall argument/result ABI
    /// for perf_event_open, mmap, ioctl, read, munmap and close. Successful
    /// mappings must have the requested size, alignment, permissions and live
    /// backing until this counter unmaps them. Returned descriptors must be
    /// valid and exclusively owned by this counter until it closes them.
    /// The gate and any state it uses must remain valid through all operations,
    /// failure cleanup and Drop; it must not independently invalidate or reuse
    /// the counter's descriptors/mappings. It must honor every unsafe calling
    /// precondition of its implementation on every such call. If used in a
    /// signal context it must also be async-signal-safe for that context.
    #[doc(hidden)]
    pub unsafe fn create_with_raw_syscall(
        &self,
        raw_syscall: unsafe fn(i64, [u64; 6]) -> i64,
    ) -> Result<PerfCounter, Errno> {
        // SAFETY: the public caller supplies the gate's lifetime/resource contract.
        unsafe { self.create_with_optional_raw_syscall(Some(raw_syscall), None) }
    }

    /// # Safety
    /// Some(gate) must satisfy create_with_raw_syscall's full lifetime contract.
    /// None selects only the native libc implementation.
    unsafe fn create_with_optional_raw_syscall(
        &self,
        raw_syscall: Option<unsafe fn(i64, [u64; 6]) -> i64>,
        leader: Option<&PerfCounter>,
    ) -> Result<PerfCounter, Errno> {
        if self.synchronous_sigtrap.is_some()
            && (self.pid < 0 || self.sample_period == 0 || self.enable_on_exec)
        {
            return Err(Errno::EINVAL);
        }
        if self.sample_group_read && (self.sample_period == 0 || self.fast_reads) {
            return Err(Errno::EINVAL);
        }
        let mut attr = perf::perf_event_attr::default();
        attr.size = core::mem::size_of_val(&attr) as u32;
        attr.type_ = self.evt.attr_type();
        attr.config = self.evt.attr_config();
        attr.__bindgen_anon_1.sample_period = self.sample_period;
        attr.set_disabled(1); // manual enable, or the initial command exec transition
        attr.set_enable_on_exec(u64::from(self.enable_on_exec));
        if let Some(cookie) = self.synchronous_sigtrap {
            attr.set_sigtrap(1);
            attr.set_remove_on_exec(1);
            attr.sig_data = cookie;
        }
        attr.set_exclude_kernel(1); // we only care about user code
        attr.set_exclude_guest(1);
        attr.set_exclude_hv(1); // unlikely this is supported, but it doesn't hurt
        // Linux permits pinned only on a group leader.
        attr.set_pinned(u64::from(leader.is_none()));
        attr.set_precise_ip(self.precise_ip.into());
        attr.__bindgen_anon_2.wakeup_events = 1; // generate a wakeup (overflow) after one sample event
        if self.sample_time {
            #[allow(
                clippy::unnecessary_cast,
                reason = "the generated constant is u32 on x86_64 and u64 on aarch64"
            )]
            {
                attr.sample_type = perf::PERF_SAMPLE_TIME as u64;
            }
        }
        if self.sample_group_read {
            #[allow(
                clippy::unnecessary_cast,
                reason = "generated constant widths differ between architectures"
            )]
            {
                attr.sample_type = (perf::PERF_SAMPLE_IDENTIFIER
                    | perf::PERF_SAMPLE_TIME
                    | perf::PERF_SAMPLE_PERIOD
                    | perf::PERF_SAMPLE_READ) as u64;
                attr.read_format = (perf::PERF_FORMAT_GROUP
                    | perf::PERF_FORMAT_ID
                    | perf::PERF_FORMAT_TOTAL_TIME_ENABLED
                    | perf::PERF_FORMAT_TOTAL_TIME_RUNNING)
                    as u64;
            }
        }
        if self.monotonic_clock || self.sample_time || self.sample_group_read {
            attr.set_use_clockid(1);
            attr.clockid = libc::CLOCK_MONOTONIC;
        }

        let pid = self.pid;
        let cpu = self.cpu;
        let group_fd = leader.map_or(-1, |leader| leader.fd);
        let flags = perf::PERF_FLAG_FD_CLOEXEC; // marginally more safe if we fork+exec

        let fd = if let Some(raw_syscall) = raw_syscall {
            Errno::from_ret(unsafe {
                raw_syscall(
                    libc::SYS_perf_event_open,
                    [
                        (&raw const attr) as u64,
                        pid as i64 as u64,
                        cpu as i64 as u64,
                        group_fd as i64 as u64,
                        flags.into(),
                        0,
                    ],
                ) as usize
            })?
        } else {
            Errno::result(unsafe {
                libc::syscall(libc::SYS_perf_event_open, &attr, pid, cpu, group_fd, flags)
            })? as usize
        };
        let fd = fd as libc::c_int;

        let mmap = if self.fast_reads {
            let res = if let Some(raw_syscall) = raw_syscall {
                Errno::from_ret(unsafe {
                    raw_syscall(
                        libc::SYS_mmap,
                        [
                            0,
                            get_mmap_size() as u64,
                            libc::PROT_READ as u64,
                            libc::MAP_SHARED as u64,
                            fd as u64,
                            0,
                        ],
                    ) as usize
                })
                .map(|address| address as *mut libc::c_void)
            } else {
                Errno::result(unsafe {
                    libc::mmap(
                        core::ptr::null_mut(),
                        get_mmap_size(),
                        libc::PROT_READ, // leaving PROT_WRITE unset lets us passively read
                        libc::MAP_SHARED,
                        fd,
                        0,
                    )
                })
            };
            match res {
                Ok(ptr) => match NonNull::new(ptr as *mut _) {
                    Some(ptr) => Some(ptr),
                    None => {
                        close_perf_fd(fd, raw_syscall);
                        return Err(Errno::ENOMEM);
                    }
                },
                Err(e) => {
                    close_perf_fd(fd, raw_syscall);
                    return Err(e);
                }
            }
        } else {
            None
        };

        let mut counter = PerfCounter {
            fd,
            mmap,
            records: None,
            raw_syscall,
            programmings: std::sync::atomic::AtomicU64::new(0),
            sample_time: self.sample_time || self.sample_group_read,
            last_sample_time: None,
            grouped_read: None,
        };
        if self.sample_group_read {
            counter.grouped_read = Some(counter.id()?);
        }
        Ok(counter)
    }
}

impl PerfCounter {
    /// Perf counters cannot be switched from sampling to non-sampling, so
    /// setting their period to this large value effectively disables overflows
    /// and sampling.
    pub const DISABLE_SAMPLE_PERIOD: u64 = 1 << 60;

    /// The number of calls on this counter so far that change its
    /// programming: [`PerfCounter::enable`], [`PerfCounter::disable`],
    /// [`PerfCounter::refresh`], [`PerfCounter::reset`],
    /// [`PerfCounter::set_period`] and [`PerfCounter::set_signal_delivery`],
    /// each counted before its syscall, whether or not it succeeds. Two equal
    /// counts show that no such call was made between them. The timer uses
    /// this to check that a stop that keeps a timer event leaves the event's
    /// programming as its request made it.
    #[doc(hidden)]
    pub fn programmings(&self) -> u64 {
        self.programmings.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn count_programming(&self) {
        self.programmings
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Call the `PERF_EVENT_IOC_ENABLE` ioctl. Enables increments of the
    /// counter and event generation.
    pub fn enable(&self) -> Result<(), Errno> {
        self.count_programming();
        if let Some(raw_syscall) = self.raw_syscall {
            Errno::from_ret(unsafe {
                raw_syscall(
                    libc::SYS_ioctl,
                    [self.fd as u64, perf::ENABLE as u64, 0, 0, 0, 0],
                ) as usize
            })
            .and(Ok(()))
        } else {
            Errno::result(unsafe { ioctls::ENABLE(self.fd, 0) }).and(Ok(()))
        }
    }

    /// Call the `PERF_EVENT_IOC_ENABLE` ioctl. Disables increments of the
    /// counter and event generation.
    pub fn disable(&self) -> Result<(), Errno> {
        self.count_programming();
        Errno::result(unsafe { ioctls::DISABLE(self.fd, 0) }).and(Ok(()))
    }

    /// Corresponds exactly to the `PERF_EVENT_IOC_REFRESH` ioctl.
    #[allow(dead_code)]
    pub fn refresh(&self, count: libc::c_int) -> Result<(), Errno> {
        self.count_programming();
        assert!(count != 0); // 0 is undefined behavior
        Errno::result(unsafe { ioctls::REFRESH(self.fd, 0) }).and(Ok(()))
    }

    /// Call the `PERF_EVENT_IOC_RESET` ioctl. Resets the counter value to 0,
    /// which results in delayed overflow events.
    pub fn reset(&self) -> Result<(), Errno> {
        self.count_programming();
        if let Some(raw_syscall) = self.raw_syscall {
            Errno::from_ret(unsafe {
                raw_syscall(
                    libc::SYS_ioctl,
                    [self.fd as u64, perf::RESET as u64, 0, 0, 0, 0],
                ) as usize
            })
            .and(Ok(()))
        } else {
            Errno::result(unsafe { ioctls::RESET(self.fd, 0) }).and(Ok(()))
        }
    }

    /// Call the `PERF_EVENT_IOC_PERIOD` ioctl. This causes the counter to
    /// behave as if `ticks` was the original argument to `sample_period` in
    /// the builder.
    pub fn set_period(&self, ticks: u64) -> Result<(), Errno> {
        self.count_programming();
        // The bindings are wrong for this ioctl. The method signature takes a
        // u64, but the actual ioctl expects a pointer to a u64. Thus, we use
        // the constant manually.

        // This ioctl shouldn't mutate it's argument per its API. But in case it
        // does, create a mutable copy to avoid Rust UB.
        let mut ticks = ticks;
        Errno::result(unsafe { libc::ioctl(self.fd, perf::PERIOD as _, &mut ticks as *mut u64) })
            .and(Ok(()))
    }

    /// Call the `PERF_EVENT_IOC_ID` ioctl. Returns a unique identifier for this
    /// perf counter.
    #[allow(dead_code)]
    pub fn id(&self) -> Result<u64, Errno> {
        let mut res = 0u64;
        Errno::result(unsafe { ioctls::ID(self.fd, &mut res as *mut u64) })?;
        Ok(res)
    }

    /// Sets up overflow events to deliver a `SIGPOLL`-style signal, with the
    /// signal number specified in `signal`, to the specified `thread`.
    ///
    /// There is no reason this couldn't be called at any point, but typial use
    /// cases will set up signal delivery once or not at all.
    pub fn set_signal_delivery(&self, thread: Tid, signal: Signal) -> Result<(), Errno> {
        self.count_programming();
        let owner = f_owner_ex {
            type_: F_OWNER_TID,
            pid: thread.as_raw(),
        };
        Errno::result(unsafe { libc::fcntl(self.fd, F_SETOWN_EX, &owner as *const _) })?;
        Errno::result(unsafe { libc::fcntl(self.fd, libc::F_SETFL, libc::O_ASYNC) })?;
        Errno::result(unsafe { libc::fcntl(self.fd, F_SETSIG, signal as i32) })?;
        Ok(())
    }

    #[cfg(any(test, feature = "perf-fixture"))]
    #[doc(hidden)]
    pub fn exec_test_fd(&self) -> libc::c_int {
        self.fd
    }

    #[cfg(any(test, feature = "perf-fixture"))]
    #[doc(hidden)]
    pub fn exec_test_signal_owner(&self) -> Result<Tid, Errno> {
        const F_GETOWN_EX: libc::c_int = 16;
        let mut owner = f_owner_ex { type_: -1, pid: -1 };
        Errno::result(unsafe { libc::fcntl(self.fd, F_GETOWN_EX, &mut owner as *mut _) })?;
        if owner.type_ != F_OWNER_TID {
            return Err(Errno::EINVAL);
        }
        Ok(Tid::from_raw(owner.pid))
    }

    /// Read the current value of the counter.
    pub fn ctr_value(&self) -> Result<u64, Errno> {
        if self.grouped_read.is_some() {
            return self.grouped_ctr_value().map_err(|error| error.errno());
        }
        let mut value = 0u64;
        let expected_bytes = std::mem::size_of_val(&value);
        loop {
            let res = if let Some(raw_syscall) = self.raw_syscall {
                match Errno::from_ret(unsafe {
                    raw_syscall(
                        libc::SYS_read,
                        [
                            self.fd as u64,
                            (&raw mut value) as u64,
                            expected_bytes as u64,
                            0,
                            0,
                            0,
                        ],
                    ) as usize
                }) {
                    Ok(value) => value as isize,
                    Err(Errno::EINTR) => continue,
                    Err(error) => return Err(error),
                }
            } else {
                unsafe { libc::read(self.fd, (&raw mut value).cast(), expected_bytes) }
            };
            if res == -1 {
                let errno = Errno::last();
                if errno != Errno::EINTR {
                    return Err(errno);
                }
            }
            if res == 0 {
                // EOF: this only occurs when attr.pinned = 1 and our event was descheduled.
                // This unrecoverably gives us innacurate counts.
                panic!("pinned perf event descheduled!")
            }
            if res == expected_bytes as isize {
                break;
            }
        }
        Ok(value)
    }

    /// Read all group members with a single kernel read(2), never a cached
    /// mmap page. The bounded format supports at most 256 group members.
    /// A short, unavailable, malformed or multiplexed read fails without
    /// scaling, retrying a partial payload or substituting another counter.
    pub fn read_group(&self) -> Result<GroupRead, GroupReadError> {
        let own_id = self.grouped_read.ok_or(GroupReadError::NotConfigured)?;
        let mut bytes = vec![0u8; GROUP_READ_HEADER_BYTES + MAX_GROUP_COUNTERS * 16];
        let length = loop {
            let result = if let Some(raw_syscall) = self.raw_syscall {
                // SAFETY: the creation gate contract covers read; the byte
                // buffer is live and writable for its stated length.
                Errno::from_ret(unsafe {
                    raw_syscall(
                        libc::SYS_read,
                        [
                            self.fd as u64,
                            bytes.as_mut_ptr() as u64,
                            bytes.len() as u64,
                            0,
                            0,
                            0,
                        ],
                    ) as usize
                })
            } else {
                // SAFETY: this counter owns fd and the buffer is writable.
                Errno::result(unsafe {
                    libc::read(self.fd, bytes.as_mut_ptr().cast(), bytes.len())
                })
                .map(|length| length as usize)
            };
            match result {
                Err(Errno::EINTR) => continue,
                other => break other?,
            }
        };
        if length == 0 {
            return Err(GroupReadError::CounterUnavailable);
        }
        let read = decode_group_read(
            bytes
                .get(..length)
                .ok_or(GroupReadError::Malformed("read exceeded supplied buffer"))?,
        )?;
        read.value(own_id)?;
        Ok(read)
    }

    /// Select this sampling event's exact ID from a checked kernel group
    /// read. Unlike [`PerfCounter::ctr_value`], preserves the named reason
    /// when exact group evidence is unavailable.
    pub fn grouped_ctr_value(&self) -> Result<u64, GroupReadError> {
        let own_id = self.grouped_read.ok_or(GroupReadError::NotConfigured)?;
        self.read_group()?.value(own_id)
    }

    #[doc(hidden)]
    pub fn ctr_value_paused_once(&self) -> Result<u64, Errno> {
        use std::ptr::addr_of;
        use std::ptr::addr_of_mut;
        use std::ptr::read_volatile;

        let mapping = self.mmap.ok_or(Errno::EOPNOTSUPP)?;
        let gate = self.raw_syscall.ok_or(Errno::EOPNOTSUPP)?;
        let page = mapping.as_ptr();
        let sequence = unsafe { read_once(addr_of_mut!((*page).lock)) };
        if sequence & 1 != 0 {
            return Err(Errno::EAGAIN);
        }
        smp_rmb();
        let (index, enabled, running) = unsafe {
            (
                read_volatile(addr_of!((*page).index)),
                read_volatile(addr_of!((*page).time_enabled)),
                read_volatile(addr_of!((*page).time_running)),
            )
        };
        if index != 0 {
            return Err(Errno::EBUSY);
        }
        if enabled != running {
            return Err(Errno::ENODEV);
        }
        let mut value = 0u64;
        let length = std::mem::size_of_val(&value);
        let result = Errno::from_ret(unsafe {
            gate(
                libc::SYS_read,
                [
                    self.fd as u64,
                    (&raw mut value) as u64,
                    length as u64,
                    0,
                    0,
                    0,
                ],
            ) as usize
        })?;
        smp_rmb();
        if sequence != unsafe { read_once(addr_of_mut!((*page).lock)) } {
            return Err(Errno::EAGAIN);
        }
        if result == 0 {
            return Err(Errno::ENODEV);
        }
        if result != length {
            return Err(Errno::EIO);
        }
        Ok(value)
    }

    /// Read a disabled, descheduled counter with unscaled scheduling evidence.
    /// The caller must own its target's actual stopped generation and have
    /// successfully disabled this counter. This returns data, not stop proof.
    /// Refuses a missing mmap, live hardware index, unstable metadata, or any
    /// enabled/running mismatch. No RDPMC on the observer's CPU is performed.
    pub fn observed_paused_sample(&self) -> Result<(u64, u64, u64), Errno> {
        use std::ptr::addr_of;
        use std::ptr::addr_of_mut;
        use std::ptr::read_volatile;
        let page = self.mmap.ok_or(Errno::EOPNOTSUPP)?.as_ptr();
        // A bounded read, not an unbounded seqlock retry under uncertain state.
        let seq = unsafe { read_once(addr_of_mut!((*page).lock)) };
        if seq & 1 != 0 {
            return Err(Errno::EAGAIN);
        }
        smp_rmb();
        let (index, enabled, running) = unsafe {
            (
                read_volatile(addr_of!((*page).index)),
                read_volatile(addr_of!((*page).time_enabled)),
                read_volatile(addr_of!((*page).time_running)),
            )
        };
        if index != 0 {
            return Err(Errno::EBUSY);
        }
        if enabled != running {
            return Err(Errno::ENODEV);
        }
        let value = self.ctr_value()?;
        smp_rmb();
        if seq != unsafe { read_once(addr_of_mut!((*page).lock)) } {
            return Err(Errno::EAGAIN);
        }
        Ok((value, enabled, running))
    }

    /// Perform a fast read, which doesn't involve a syscall in the fast path.
    /// This falls back to a slow syscall read where necessary, including if
    /// fast reads weren't enabled in the `Builder`.
    ///
    /// The counter's thread must be switched out, as it is once a ptrace
    /// request on its stop has returned. The page's `offset` holds the count
    /// only from the moment the counter is switched out; while it is switched
    /// in, `offset` lags by every event since it was switched in, and only a
    /// nonzero `index` says so. A kernel that does not grant user space the
    /// counter publishes `index` 0 live or not (arm64 without user access, x86
    /// with `rdpmc` disabled), and then the read cannot detect the lag and fall
    /// back. A ptrace stop alone is not enough: Linux wakes the tracer before
    /// the stopping thread schedules out.
    pub fn ctr_value_fast(&self) -> Result<u64, Errno> {
        match self.mmap {
            Some(ptr) => {
                // SAFETY: self.mmap is constructed as the correct page or not at all
                let res = unsafe { self.ctr_value_fast_loop(ptr) };
                // TODO: remove this assertion after we're confident in correctness
                debug_assert_eq!(res, self.ctr_value_fallback());
                res
            }
            None => self.ctr_value_fallback(),
        }
    }

    /// Whether [`PerfCounter::ctr_value_fast`] needs the counter's thread
    /// switched out: its page does not publish a live counter's index
    /// (`cap_user_rdpmc` clear), so a lagging `offset` cannot be detected.
    /// `false` without fast reads, which always use `read`.
    pub fn fast_read_needs_switch_out(&self) -> bool {
        self.mmap.is_some_and(|page| {
            // SAFETY: `self.mmap` is the counter's metadata page or absent;
            // the capabilities do not change while it is mapped.
            let caps = unsafe { (*page.as_ptr()).__bindgen_anon_1.capabilities };
            // `cap_user_rdpmc` is bit 2 (see `ctr_value_rdpmc_loop`).
            (caps >> 2) & 1 == 0
        })
    }

    #[cold]
    fn ctr_value_fallback(&self) -> Result<u64, Errno> {
        self.ctr_value()
    }

    /// Read the current counter value using the `rdpmc` instruction, with no
    /// syscall on the fast path even when the counter is *currently scheduled*
    /// on the PMU (`index != 0`).
    ///
    /// This is an **additive read primitive** intended for **in-guest,
    /// same-core** use: a guest thread reading its own performance counter from
    /// user space. It changes only *how a counter value is read* — it does not
    /// change how time or ordering is observed, and it does not alter the
    /// behavior of [`ctr_value`](Self::ctr_value) or
    /// [`ctr_value_fast`](Self::ctr_value_fast).
    ///
    /// # Correctness contract
    ///
    /// `rdpmc` reads the hardware PMC of *whatever core executes the
    /// instruction*. It is therefore only correct when the calling thread is
    /// the monitored thread running on the core the counter is scheduled on —
    /// i.e. the guest reading itself in-guest. A cross-core reader (such as the
    /// ptrace supervisor reading a stopped guest on another core) must NOT use
    /// this; that is exactly why [`ctr_value_fast`](Self::ctr_value_fast)
    /// deliberately falls back to the syscall read when `index != 0`.
    ///
    /// When the counter is not currently scheduled on the PMU (`index == 0`)
    /// there is no live hardware counter to read, so this returns the mmap
    /// `offset` via the seqlock read path with no syscall — the same value
    /// [`ctr_value_fast`](Self::ctr_value_fast) returns. `cap_user_rdpmc` does
    /// not matter in that case; it is only consulted when the counter is live.
    ///
    /// Falls back to the [`ctr_value`](Self::ctr_value) syscall read only when:
    /// * fast reads were not enabled on the [`Builder`] (no mmap page), or
    /// * the counter is live (`index != 0`) but the kernel/CPU does not permit
    ///   user-space `rdpmc` (`cap_user_rdpmc` clear).
    ///
    /// On a non-x86-64 target there is no portable `rdpmc`, so the
    /// [`ctr_value`](Self::ctr_value) syscall read is always used.
    // Additive in-guest read primitive; no in-tree caller yet (the in-guest
    // patching backend that will use it is still being built).
    #[allow(dead_code)]
    pub fn ctr_value_rdpmc(&self) -> Result<u64, Errno> {
        match self.mmap {
            Some(ptr) => {
                // SAFETY: self.mmap is constructed as the correct page or not at all
                unsafe { self.ctr_value_rdpmc_loop(ptr) }
            }
            None => self.ctr_value_fallback(),
        }
    }

    /// Safety: `ptr` must refer to the metadata page corresponding to self.fd.
    #[deny(unsafe_op_in_unsafe_fn)]
    #[inline(always)]
    unsafe fn ctr_value_fast_loop(
        &self,
        ptr: NonNull<perf::perf_event_mmap_page>,
    ) -> Result<u64, Errno> {
        // This implements synchronization with the kernel via a seqlock,
        // see https://www.kernel.org/doc/html/latest/locking/seqlock.html.
        // Also see experiments/perf_fast_reads.c for more details on fast reads.
        use std::ptr::addr_of_mut;
        let ptr = ptr.as_ptr();
        let mut seq;
        let mut running;
        let mut enabled;
        let mut count;
        loop {
            // Acquire a lease on the seqlock -- even values are outside of
            // writers' critical sections.
            loop {
                // SAFETY: ptr->lock is valid and aligned
                seq = unsafe { read_once(addr_of_mut!((*ptr).lock)) };
                if seq & 1 == 0 {
                    break;
                }
            }
            smp_rmb(); // force re-reads of other data
            let index;
            // SAFETY: these reads are synchronized by the correct reads of the
            // seqlock. We don't do anything with them until after the outer
            // loop finishing has guaranteed our read was serialized.
            unsafe {
                running = (*ptr).time_running;
                enabled = (*ptr).time_enabled;
                count = (*ptr).offset;
                index = (*ptr).index;
            }
            if index != 0 {
                // `index` being non-zero indicates we need to read from the
                // hardware counter and add it to our count. Instead, we
                // fallback to the slow path for a few reasons:
                // 1. This only works if we're on the same core, which is basically
                //    never true for our usecase.
                // 2. Reads of an active PMU are racy.
                // 3. The PMU should almost never be active, because we should
                //    generally only read from stopped processes.
                return self.ctr_value_fallback();
            }
            smp_rmb();
            // SAFETY: ptr->lock is valid and aligned
            if seq == unsafe { read_once(addr_of_mut!((*ptr).lock)) } {
                // if seq is unchanged, we didn't race with writer
                break;
            }
        }
        // This check must be outside the loop to ensure our reads were actually
        // serialized with any writes.
        if running != enabled {
            // Non-equal running/enabled time indicates the event was
            // descheduled at some point, meaning our counts are inaccurate.
            // This is not recoverable. The slow-read equivalent is getting EOF
            // when attr.pinned = 1.
            panic!("fast-read perf event was probably descheduled!")
        }
        Ok(count as u64)
    }

    /// Safety: `ptr` must refer to the metadata page corresponding to self.fd,
    /// and the calling thread must be the monitored thread running on the core
    /// the counter is scheduled on (see [`ctr_value_rdpmc`](Self::ctr_value_rdpmc)).
    #[cfg(target_arch = "x86_64")]
    #[allow(dead_code)]
    #[deny(unsafe_op_in_unsafe_fn)]
    #[inline(always)]
    unsafe fn ctr_value_rdpmc_loop(
        &self,
        ptr: NonNull<perf::perf_event_mmap_page>,
    ) -> Result<u64, Errno> {
        use std::ptr::addr_of_mut;
        let ptr = ptr.as_ptr();
        // `pmc_width` and the capability bits are fixed for the lifetime of the
        // mapping, so read them once outside the seqlock loop.
        // SAFETY: ptr is a valid, aligned perf metadata page.
        let width = unsafe { (*ptr).pmc_width } as u32;
        // SAFETY: reading the raw `capabilities` word of the capability union.
        let caps = unsafe { (*ptr).__bindgen_anon_1.capabilities };
        // `cap_user_rdpmc` is bit 2 of the capability bitfield (after `cap_bit0`
        // and `cap_bit0_is_deprecated`).
        let cap_user_rdpmc = (caps >> 2) & 1 == 1;

        let mut seq;
        let mut running;
        let mut enabled;
        let mut count: i64;
        // This mirrors the seqlock synchronization in `ctr_value_fast_loop`; see
        // https://www.kernel.org/doc/html/latest/locking/seqlock.html and the
        // rdpmc self-monitoring example in perf_event_open(2).
        loop {
            loop {
                // SAFETY: ptr->lock is valid and aligned
                seq = unsafe { read_once(addr_of_mut!((*ptr).lock)) };
                if seq & 1 == 0 {
                    break;
                }
            }
            smp_rmb();
            let index;
            // SAFETY: these reads are synchronized by the seqlock; nothing is
            // acted upon until the outer loop confirms serialization.
            unsafe {
                running = (*ptr).time_running;
                enabled = (*ptr).time_enabled;
                count = (*ptr).offset;
                index = (*ptr).index;
            }
            if index != 0 {
                if !cap_user_rdpmc {
                    // Counter is live but user-space rdpmc is disabled; the only
                    // correct read is the slow syscall path.
                    return self.ctr_value_fallback();
                }
                // `index != 0` means the counter is scheduled on this core's
                // PMU; read the raw hardware counter and add it to `offset`.
                // Sign-extend the rdpmc result from `pmc_width` bits to 64 bits
                // (arithmetic shifts on a signed value), exactly as the kernel's
                // rdpmc self-monitoring example in perf_event_open(2) does: the
                // hardware counter can wrap, and `offset` is chosen so that
                // `offset + sign_extend(rdpmc)` is the current count mod 2^width.
                // SAFETY: index-1 is the currently-scheduled PMC for this core,
                // and cap_user_rdpmc confirmed user-space rdpmc is permitted.
                let raw = unsafe { rdpmc(index - 1) };
                let pmc = ((raw << (64 - width)) as i64) >> (64 - width);
                count = count.wrapping_add(pmc);
            }
            smp_rmb();
            // SAFETY: ptr->lock is valid and aligned
            if seq == unsafe { read_once(addr_of_mut!((*ptr).lock)) } {
                // Unchanged seq => our reads were not torn by a writer.
                break;
            }
        }
        if running != enabled {
            // Non-equal running/enabled time means the event was descheduled at
            // some point, making counts inaccurate and unrecoverable. Same
            // condition the slow path detects as EOF when attr.pinned = 1.
            panic!("rdpmc perf event was probably descheduled!")
        }
        Ok(count as u64)
    }

    /// Non-x86-64 fallback: there is no portable `rdpmc`, so always use the
    /// syscall read.
    #[cfg(not(target_arch = "x86_64"))]
    #[allow(dead_code)]
    #[inline(always)]
    unsafe fn ctr_value_rdpmc_loop(
        &self,
        _ptr: NonNull<perf::perf_event_mmap_page>,
    ) -> Result<u64, Errno> {
        self.ctr_value_fallback()
    }

    /// Return the underlying perf fd.
    pub fn raw_fd(&self) -> libc::c_int {
        self.fd
    }

    /// Moves the perf descriptor to the lowest free number at or above
    /// `minimum`, close-on-exec, and closes its old number. The counter's
    /// mapping and programming belong to the open file, not to the number, so
    /// they are unchanged. Returns the new number. When no number at or above
    /// `minimum` can be had (`EINVAL` past `RLIMIT_NOFILE`, `EMFILE`), the
    /// counter keeps its old number and the error is returned. When closing
    /// the old number fails, the counter already uses the new one and that
    /// error is returned. Either way the old number may still be open (a
    /// seccomp filter can report success for a close it did not run), so a
    /// caller that must know asks.
    ///
    /// # Safety
    ///
    /// No borrow of the old number (such as one from an `InGuestRcbCounter`'s
    /// `boundary_fd`) may be live, and no other thread may use the counter.
    pub unsafe fn move_fd_at_least(&mut self, minimum: libc::c_int) -> Result<libc::c_int, Errno> {
        let moved = if let Some(raw_syscall) = self.raw_syscall {
            Errno::from_ret(unsafe {
                raw_syscall(
                    libc::SYS_fcntl,
                    [
                        self.fd as u64,
                        libc::F_DUPFD_CLOEXEC as u64,
                        minimum as u64,
                        0,
                        0,
                        0,
                    ],
                ) as usize
            })? as libc::c_int
        } else {
            Errno::result(unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, minimum) })?
        };
        let old = std::mem::replace(&mut self.fd, moved);
        try_close_perf_fd(old, self.raw_syscall)?;
        Ok(moved)
    }

    /// Consume terminal resources without allowing a release error to skip the
    /// other release or panic over the run's original failure. Each resource is
    /// taken before the syscall: Linux may have released an fd even when close
    /// reports an error, so neither this path nor Drop may retry its number.
    #[doc(hidden)]
    pub fn close_after_failure(
        mut self,
        mmap_phase: &'static str,
        fd_phase: &'static str,
    ) -> Vec<(&'static str, Errno)> {
        let mut errors = Vec::new();
        if let Some(records) = self.records.take()
            && let Err(error) = records.close()
        {
            errors.push((mmap_phase, error));
        }
        if let Some(ptr) = self.mmap.take() {
            let result = terminal_mmap_size()
                .and_then(|size| try_close_mmap(ptr.as_ptr(), size, self.raw_syscall));
            if let Err(error) = result {
                errors.push((mmap_phase, error));
            }
        }
        let fd = std::mem::replace(&mut self.fd, -1);
        if fd >= 0
            && let Err(error) = try_close_perf_fd(fd, self.raw_syscall)
        {
            errors.push((fd_phase, error));
        }
        errors
    }

    /// Map a ring buffer that receives a record of each overflow the kernel
    /// handles. The overflow handler writes the record before it queues the
    /// notification signal, so the record is evidence of that signal. An
    /// overflow whose interrupt is never handled has neither. The buffer holds
    /// one page of records; [`PerfCounter::take_sample_records`] must release
    /// them before it fills, or later records are lost.
    #[doc(hidden)]
    pub fn map_sample_records(&mut self) -> Result<(), Errno> {
        if self.raw_syscall.is_some() || self.records.is_some() {
            return Err(Errno::EOPNOTSUPP);
        }
        let len = 2 * get_mmap_size();
        // A writable mapping lets the reader advance `data_tail`. The kernel
        // then never overwrites a record that has not been taken.
        let ptr = Errno::result(unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.fd,
                0,
            )
        })?;
        let page = NonNull::new(ptr.cast()).ok_or(Errno::ENOMEM)?;
        self.records = Some(SampleRecords { page, len });
        Ok(())
    }

    /// Count the sample records written since the last call and release
    /// their space. Other record types, such as throttling and loss records,
    /// are not counted. Returns `None` if no records are mapped. Records the
    /// time of the newest sample taken, if the samples hold times (see
    /// [`PerfCounter::last_sample_time`]).
    #[doc(hidden)]
    pub fn take_sample_records(&mut self) -> Option<u64> {
        use core::ptr::addr_of;
        use core::ptr::addr_of_mut;
        use core::sync::atomic::Ordering;
        use core::sync::atomic::fence;

        assert!(
            self.grouped_read.is_none(),
            "grouped perf samples require take_group_sample_records"
        );
        let records = self.records.as_ref()?;
        let sample_time = self.sample_time;
        let page = records.page.as_ptr();
        let page_size = get_mmap_size() as u64;
        // SAFETY: `page` maps the metadata page followed by the data pages
        // for the lifetime of `records`. Only this method writes `data_tail`,
        // and `&mut self` excludes concurrent calls.
        let scan = unsafe {
            let head = core::ptr::read_volatile(addr_of!((*page).data_head));
            // Pairs with the kernel's barrier before it publishes `data_head`.
            fence(Ordering::Acquire);
            let tail = core::ptr::read_volatile(addr_of!((*page).data_tail));
            // Kernels before 4.1 leave these fields zero and place the data
            // immediately after the metadata page.
            let offset = match core::ptr::read_volatile(addr_of!((*page).data_offset)) {
                0 => page_size,
                offset => offset,
            };
            let size = match core::ptr::read_volatile(addr_of!((*page).data_size)) {
                0 => records.len as u64 - page_size,
                size => size,
            };
            let data = page.cast::<u8>().add(offset as usize);
            // Records are 8-byte aligned and the data size is a multiple of
            // the page size, so neither a header nor a time wraps.
            let scan = scan_sample_records(
                tail,
                head,
                |position| {
                    core::ptr::read_volatile(
                        data.add((position % size) as usize)
                            .cast::<perf::perf_event_header>(),
                    )
                },
                sample_time.then_some(|position: u64| {
                    core::ptr::read_volatile(data.add((position % size) as usize).cast::<u64>())
                }),
            );
            // The records must be read before their space is released.
            fence(Ordering::SeqCst);
            core::ptr::write_volatile(addr_of_mut!((*page).data_tail), head);
            scan
        };
        if scan.newest_time.is_some() {
            self.last_sample_time = scan.newest_time;
        }
        Some(scan.samples)
    }

    /// Drain every grouped sample, preserving its exact counts and producer
    /// ID. The bounded decoder handles records that wrap around the ring.
    /// On any malformed, lost, throttled or multiplexed evidence it returns
    /// a named error and does not release the unread ring interval.
    pub fn take_group_sample_records(&mut self) -> Result<GroupSamples, GroupReadError> {
        use core::ptr::addr_of;
        use core::ptr::addr_of_mut;
        use core::sync::atomic::Ordering;
        use core::sync::atomic::fence;

        let own_id = self.grouped_read.ok_or(GroupReadError::NotConfigured)?;
        let records = self.records.as_ref().ok_or(GroupReadError::NoSampleRing)?;
        let page = records.page.as_ptr();
        let page_size = get_mmap_size() as u64;
        // SAFETY: records owns this metadata/data mapping. &mut self excludes
        // another consumer; bounds below are checked before data is touched.
        let result = unsafe {
            let head = core::ptr::read_volatile(addr_of!((*page).data_head));
            fence(Ordering::Acquire);
            let tail = core::ptr::read_volatile(addr_of!((*page).data_tail));
            let offset = match core::ptr::read_volatile(addr_of!((*page).data_offset)) {
                0 => page_size,
                offset => offset,
            };
            let size = match core::ptr::read_volatile(addr_of!((*page).data_size)) {
                0 => records.len as u64 - page_size,
                size => size,
            };
            if offset < page_size
                || size == 0
                || offset
                    .checked_add(size)
                    .is_none_or(|end| end > records.len as u64)
            {
                return Err(GroupReadError::Malformed("ring bounds exceed mapping"));
            }
            let data = page.cast::<u8>().add(offset as usize);
            let bytes = copy_group_ring(tail, head, size, |index| {
                core::ptr::read_volatile(data.add(index))
            })?;
            let result = decode_group_samples(&bytes, tail, head, own_id)?;
            // Release only a completely validated interval, after all reads.
            fence(Ordering::SeqCst);
            core::ptr::write_volatile(addr_of_mut!((*page).data_tail), head);
            result
        };
        if result.newest_time.is_some() {
            self.last_sample_time = result.newest_time;
        }
        Ok(result)
    }

    /// Whether the counter writes the time of each overflow into its sample
    /// record (see [`Builder::sample_time`]).
    #[cfg(any(test, feature = "perf-fixture"))]
    #[doc(hidden)]
    pub fn records_sample_time(&self) -> bool {
        self.sample_time
    }

    /// The `CLOCK_MONOTONIC` time, in nanoseconds, of the newest sample that
    /// [`PerfCounter::take_sample_records`] or
    /// [`PerfCounter::take_group_sample_records`] has taken, or `None` if it has
    /// taken none with a time. Only a counter built with
    /// [`Builder::sample_time`] or [`Builder::sample_group_read`] records times. The time is that of the
    /// overflow interrupt, when the counter stopped counting, and not that of
    /// the overflow itself.
    #[doc(hidden)]
    pub fn last_sample_time(&self) -> Option<u64> {
        self.last_sample_time
    }

    /// Whether a sample record buffer is mapped, so that
    /// [`PerfCounter::take_sample_records`] reports the overflows the kernel
    /// handles.
    #[doc(hidden)]
    pub fn has_sample_records(&self) -> bool {
        self.records.is_some()
    }

    /// Remove the sample record mapping, leaving the counter without overflow
    /// evidence.
    #[cfg(any(test, feature = "perf-fixture"))]
    #[doc(hidden)]
    pub fn unmap_sample_records(&mut self) {
        self.records = None;
    }
}

const MAX_GROUP_COUNTERS: usize = 256;
const GROUP_READ_HEADER_BYTES: usize = 3 * core::mem::size_of::<u64>();

fn group_u64(bytes: &[u8], offset: usize) -> Result<u64, GroupReadError> {
    let end = offset
        .checked_add(8)
        .ok_or(GroupReadError::Malformed("field offset overflow"))?;
    let field = bytes
        .get(offset..end)
        .ok_or(GroupReadError::Malformed("truncated u64 field"))?;
    Ok(u64::from_ne_bytes(field.try_into().unwrap()))
}

fn decode_group_read(bytes: &[u8]) -> Result<GroupRead, GroupReadError> {
    let nr = group_u64(bytes, 0)?;
    if nr == 0 || nr > MAX_GROUP_COUNTERS as u64 {
        return Err(GroupReadError::Malformed("invalid group member count"));
    }
    let expected_bytes = GROUP_READ_HEADER_BYTES + nr as usize * 16;
    if bytes.len() != expected_bytes {
        return Err(GroupReadError::Malformed(
            "group read size disagrees with member count",
        ));
    }
    let time_enabled = group_u64(bytes, 8)?;
    let time_running = group_u64(bytes, 16)?;
    if time_enabled != time_running {
        return Err(GroupReadError::Multiplexed {
            enabled: time_enabled,
            running: time_running,
        });
    }
    let mut values: Vec<GroupValue> = Vec::with_capacity(nr as usize);
    for offset in (GROUP_READ_HEADER_BYTES..expected_bytes).step_by(16) {
        let value = group_u64(bytes, offset)?;
        let id = group_u64(bytes, offset + 8)?;
        if values.iter().any(|entry| entry.id == id) {
            return Err(GroupReadError::DuplicateCounter(id));
        }
        values.push(GroupValue { id, value });
    }
    Ok(GroupRead {
        time_enabled,
        time_running,
        values,
    })
}

/// Copy only an authenticated head/tail interval, using modulo addressing for
/// every byte so fields and entire records may wrap. The caller supplies the
/// already bounds-checked mapped data region.
fn copy_group_ring(
    tail: u64,
    head: u64,
    capacity: u64,
    mut read_byte: impl FnMut(usize) -> u8,
) -> Result<Vec<u8>, GroupReadError> {
    let available = head.wrapping_sub(tail);
    if capacity == 0 || available > capacity {
        return Err(GroupReadError::RingOverrun {
            available,
            capacity,
        });
    }
    let length =
        usize::try_from(available).map_err(|_| GroupReadError::Malformed("ring size overflow"))?;
    Ok((0..length)
        .map(|offset| read_byte((tail.wrapping_add(offset as u64) % capacity) as usize))
        .collect())
}

fn decode_group_samples(
    bytes: &[u8],
    tail: u64,
    head: u64,
    own_id: u64,
) -> Result<GroupSamples, GroupReadError> {
    if head.wrapping_sub(tail) != bytes.len() as u64 {
        return Err(GroupReadError::Malformed(
            "ring interval disagrees with copied bytes",
        ));
    }
    let mut position = 0usize;
    let mut samples = Vec::new();
    while position < bytes.len() {
        let header = bytes
            .get(position..position + 8)
            .ok_or(GroupReadError::Malformed("truncated record header"))?;
        let record_type = u32::from_ne_bytes(header[..4].try_into().unwrap());
        let size = usize::from(u16::from_ne_bytes(header[6..8].try_into().unwrap()));
        if size < 8 || size % 8 != 0 {
            return Err(GroupReadError::Malformed("invalid record size"));
        }
        let record = bytes
            .get(position..position + size)
            .ok_or(GroupReadError::Malformed("truncated record payload"))?;
        match record_type {
            perf::PERF_RECORD_SAMPLE => {
                // Selected ABI order: IDENTIFIER, TIME, PERIOD, READ. READ
                // starts with nr/enabled/running, then (value, ID) per member.
                let event_id = group_u64(record, 8)?;
                if event_id != own_id {
                    return Err(GroupReadError::WrongSampleId {
                        expected: own_id,
                        actual: event_id,
                    });
                }
                let time = group_u64(record, 16)?;
                let period = group_u64(record, 24)?;
                let read = decode_group_read(
                    record
                        .get(32..)
                        .ok_or(GroupReadError::Malformed("missing sample group read"))?,
                )?;
                read.value(own_id)?;
                samples.push(GroupSample {
                    event_id,
                    time,
                    period,
                    read,
                    ring_position: tail.wrapping_add(position as u64),
                });
            }
            perf::PERF_RECORD_LOST => {
                if size != 24 {
                    return Err(GroupReadError::Malformed("invalid lost-record payload"));
                }
                return Err(GroupReadError::LostRecords(group_u64(record, 16)?));
            }
            perf::PERF_RECORD_LOST_SAMPLES => {
                if size != 16 {
                    return Err(GroupReadError::Malformed("invalid lost-samples payload"));
                }
                return Err(GroupReadError::LostRecords(group_u64(record, 8)?));
            }
            perf::PERF_RECORD_THROTTLE | perf::PERF_RECORD_UNTHROTTLE => {
                return Err(GroupReadError::Throttled(record_type));
            }
            other => return Err(GroupReadError::UnsupportedRecord(other)),
        }
        position += size;
    }
    Ok(GroupSamples {
        newest_time: samples.last().map(|sample| sample.time),
        samples,
        head,
        tail,
    })
}

/// What [`scan_sample_records`] found.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct SampleScan {
    /// The `PERF_RECORD_SAMPLE` records.
    samples: u64,
    /// The time of the last sample record that holds one.
    newest_time: Option<u64>,
}

/// Count the `PERF_RECORD_SAMPLE` records from `tail` to `head` of a ring
/// buffer, where `read_header` reads the header of the record at a position.
#[cfg(all(test, target_arch = "x86_64"))]
fn count_sample_records(
    tail: u64,
    head: u64,
    read_header: impl FnMut(u64) -> perf::perf_event_header,
) -> u64 {
    scan_sample_records(tail, head, read_header, None::<fn(u64) -> u64>).samples
}

/// Count the `PERF_RECORD_SAMPLE` records from `tail` to `head` of a ring
/// buffer, where `read_header` reads the header of the record at a position.
/// If the samples hold times, `read_time` reads the `u64` at a position, and
/// the time of the last sample is returned too. A sample's time follows its
/// header when `PERF_SAMPLE_TIME` is the only sample type, as
/// [`Builder::sample_time`] sets.
fn scan_sample_records(
    tail: u64,
    head: u64,
    mut read_header: impl FnMut(u64) -> perf::perf_event_header,
    mut read_time: Option<impl FnMut(u64) -> u64>,
) -> SampleScan {
    let header_size = core::mem::size_of::<perf::perf_event_header>() as u64;
    let time_size = core::mem::size_of::<u64>() as u64;
    let mut position = tail;
    let mut samples = 0;
    let mut newest_time = None;
    while head.wrapping_sub(position) >= header_size {
        let header = read_header(position);
        let record_size = u64::from(header.size);
        if record_size < header_size || record_size > head.wrapping_sub(position) {
            error!(target: "reverie_ptrace::perf",
                ?header,
                position, head, "Malformed perf sample record; ignoring the rest"
            );
            break;
        }
        if header.type_ == perf::PERF_RECORD_SAMPLE {
            samples += 1;
            if let Some(read_time) = read_time.as_mut()
                && record_size >= header_size + time_size
            {
                newest_time = Some(read_time(position.wrapping_add(header_size)));
            }
        }
        position = position.wrapping_add(record_size);
    }
    SampleScan {
        samples,
        newest_time,
    }
}

/// Execute the `rdpmc` instruction to read hardware performance counter number
/// `counter`. Returns the raw counter value (the low `pmc_width` bits are
/// meaningful; higher bits are unspecified and must be masked by the caller).
///
/// SAFETY: the caller must ensure `counter` is the currently-scheduled PMC
/// index for the calling core (i.e. `index - 1` from the perf mmap page) and
/// that user-space `rdpmc` is permitted (`cap_user_rdpmc`). Executing `rdpmc`
/// without user-space access enabled raises `#GP`.
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
#[inline(always)]
unsafe fn rdpmc(counter: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: rdpmc reads the counter selected by ecx into edx:eax and touches
    // no memory or other registers.
    unsafe {
        core::arch::asm!(
            "rdpmc",
            in("ecx") counter,
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

fn close_perf_fd(fd: libc::c_int, raw_syscall: Option<unsafe fn(i64, [u64; 6]) -> i64>) {
    try_close_perf_fd(fd, raw_syscall).expect("Could not close perf fd");
}

fn try_close_perf_fd(
    fd: libc::c_int,
    raw_syscall: Option<unsafe fn(i64, [u64; 6]) -> i64>,
) -> Result<(), Errno> {
    if let Some(raw_syscall) = raw_syscall {
        Errno::from_ret(unsafe {
            raw_syscall(libc::SYS_close, [fd as u64, 0, 0, 0, 0, 0]) as usize
        })
        .map(|_| ())
    } else {
        Errno::result(unsafe { libc::close(fd) }).map(|_| ())
    }
}

fn close_mmap(
    ptr: *mut perf::perf_event_mmap_page,
    raw_syscall: Option<unsafe fn(i64, [u64; 6]) -> i64>,
) {
    try_close_mmap(ptr, get_mmap_size(), raw_syscall).expect("Could not munmap ring buffer");
}

fn try_close_mmap(
    ptr: *mut perf::perf_event_mmap_page,
    size: usize,
    raw_syscall: Option<unsafe fn(i64, [u64; 6]) -> i64>,
) -> Result<(), Errno> {
    if let Some(raw_syscall) = raw_syscall {
        Errno::from_ret(unsafe {
            raw_syscall(libc::SYS_munmap, [ptr as u64, size as u64, 0, 0, 0, 0]) as usize
        })
        .map(|_| ())
    } else {
        Errno::result(unsafe { libc::munmap(ptr as *mut _, size) }).map(|_| ())
    }
}

impl SampleRecords {
    /// Unmap the records without panicking. Linux may have removed the
    /// mapping even when munmap reports an error, so Drop does not retry it.
    fn close(self) -> Result<(), Errno> {
        let records = core::mem::ManuallyDrop::new(self);
        Errno::result(unsafe { libc::munmap(records.page.as_ptr().cast(), records.len) })
            .map(|_| ())
    }
}

impl Drop for SampleRecords {
    fn drop(&mut self) {
        Errno::result(unsafe { libc::munmap(self.page.as_ptr().cast(), self.len) })
            .expect("Could not munmap sample records");
    }
}

/// Whether descriptor number `fd` has stopped naming the perf event whose
/// `PERF_EVENT_IOC_ID` was `id`.
///
/// A descriptor number is not an identity: once a counter is closed, the
/// kernel hands the lowest free number to the next `open`, `pipe` or
/// `perf_event_open` of any thread in this process, and the parallel unit
/// tests in this binary open descriptors continuously. `F_GETFD` returning
/// `EBADF` therefore cannot be the closure proof. The event ID can: it comes
/// from a global counter and is never reused, and while the old descriptor is
/// open its number cannot be handed to anyone else. So the old event is gone
/// from `fd` exactly when `fd` is free, names a non-perf file, or names a perf
/// event with a different ID.
#[cfg(any(test, feature = "perf-fixture"))]
#[doc(hidden)]
pub fn fd_no_longer_names_event(fd: libc::c_int, id: u64) -> bool {
    match std::fs::read_link(format!("/proc/self/fd/{fd}")) {
        Err(error) => return error.raw_os_error() == Some(libc::ENOENT),
        Ok(target) if target.as_os_str() != "anon_inode:[perf_event]" => return true,
        Ok(_) => {}
    }
    let mut current = 0u64;
    // SAFETY: the pointer names a live, writable u64 for the ioctl's duration.
    if unsafe { ioctls::ID(fd, &mut current as *mut u64) } == 0 {
        return current != id;
    }
    // Closed or replaced by a non-perf file between the two probes.
    matches!(Errno::last(), Errno::EBADF | Errno::ENOTTY)
}

impl Drop for PerfCounter {
    fn drop(&mut self) {
        if let Some(ptr) = self.mmap.take() {
            close_mmap(ptr.as_ptr(), self.raw_syscall);
        }
        let fd = std::mem::replace(&mut self.fd, -1);
        if fd >= 0 {
            close_perf_fd(fd, self.raw_syscall);
        }
    }
}

// Safety:
// The mmap region is never written to through a shared reference. Multiple
// readers then race with the kernel as any single thread would. Though the
// reads are racy, that is the intended behavior of the perf api. Only
// the sample-drain methods, which require `&mut self`, write a mapping.
unsafe impl std::marker::Send for PerfCounter {}
unsafe impl std::marker::Sync for PerfCounter {}

/// The system page size. On x86-64 Linux it is the architectural 4 KiB and is
/// not asked of `sysconf`: in-guest backends create counters inside the guest,
/// where `sysconf` is a dynamic symbol the program or a preloaded library may
/// define (and allocate in).
#[cfg(target_arch = "x86_64")]
fn system_page_size() -> Result<usize, Errno> {
    Ok(4096)
}

#[cfg(not(target_arch = "x86_64"))]
fn system_page_size() -> Result<usize, Errno> {
    let size = sysconf(SysconfVar::PAGE_SIZE)
        .map_err(|error| Errno::new(error as i32))?
        .ok_or(Errno::EINVAL)?;
    usize::try_from(size).map_err(|_| Errno::EOVERFLOW)
}

fn get_mmap_size() -> usize {
    // Use a single page; we only want the perf metadata
    system_page_size().expect("failed to query the system page size")
}

// Terminal cleanup must also retain a page-size query failure instead of
// entering get_mmap_size's ordinary invariant panics before closing the fd.
fn terminal_mmap_size() -> Result<usize, Errno> {
    system_page_size()
}

/// Force a relaxed atomic load. Like Linux's READ_ONCE.
/// SAFETY: caller must ensure v points to valid data and is aligned
#[inline(always)]
#[deny(unsafe_op_in_unsafe_fn)]
unsafe fn read_once(v: *mut u32) -> u32 {
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering::Relaxed;
    // SAFETY: AtomicU32 is guaranteed to have the same in-memory representation
    // SAFETY: The UnsafeCell inside AtomicU32 allows aliasing with *mut
    // SAFETY: The reference doesn't escape this function, so any lifetime is ok
    let av: &AtomicU32 = unsafe { &*(v as *const AtomicU32) };
    av.load(Relaxed)
}

#[inline(always)]
fn smp_rmb() {
    use core::sync::atomic::Ordering::SeqCst;
    use core::sync::atomic::compiler_fence;
    compiler_fence(SeqCst);
}

fn handle_perf_pmu_error(errno: Errno) -> bool {
    match errno {
        Errno::ENOENT | Errno::EPERM | Errno::EACCES | Errno::ENOSYS => {
            warn!(target: "reverie_ptrace::perf",
                %errno,
                "PMU hardware-event capability probe failed; performance counters are unavailable"
            );
        }
        _ => {
            warn!(target: "reverie_ptrace::perf", "Perf feature check failed unexpectedly due to {errno}; assuming unsupported");
        }
    }

    false
}

// Test if we have PMU access by doing a check for a basic hardware event.
fn test_perf_pmu_support() -> bool {
    // Do a raw perf_event_open because our default configuration has flags that
    // might be the actual cause of the error, which we want to catch separately.
    let evt = Event::Hardware(HardwareEvent::Instructions);
    let mut attr = perf::perf_event_attr::default();
    attr.size = core::mem::size_of_val(&attr) as u32;
    attr.type_ = evt.attr_type();
    attr.config = evt.attr_config();
    attr.__bindgen_anon_1.sample_period = PerfCounter::DISABLE_SAMPLE_PERIOD;
    attr.set_exclude_kernel(1); // lowers permission requirements

    let pid: libc::pid_t = 0; // track this thread
    let cpu: libc::c_int = -1; // across any CPU
    let group_fd: libc::c_int = -1;
    let flags = perf::PERF_FLAG_FD_CLOEXEC;
    let res = {
        // The probe counter is a transient open, from here to its close. The
        // guard ends before anything is logged.
        let _open = crate::process::launch_window::TransientOpen::begin();
        let res = Errno::result(unsafe {
            libc::syscall(libc::SYS_perf_event_open, &attr, pid, cpu, group_fd, flags)
        });
        res.map(|fd| Errno::result(unsafe { libc::close(fd as libc::c_int) }))
    };
    match res {
        Ok(closed) => {
            closed.expect("perf feature check: close(fd) failed");
            true
        }
        Err(errno) => handle_perf_pmu_error(errno),
    }
}

static IS_PERF_SUPPORTED: LazyLock<bool> = LazyLock::new(test_perf_pmu_support);

/// Returns true if the current system configuration supports use of perf for
/// hardware events.
pub fn is_perf_supported() -> bool {
    *IS_PERF_SUPPORTED
}

/// Concisely return if `is_perf_supported` is `false`. Useful for guarding
/// tests.
#[macro_export]
macro_rules! ret_without_perf {
    () => {
        if !$crate::is_perf_supported() {
            return;
        }
    };
    (expr:expr) => {
        if !$crate::is_perf_supported() {
            return ($expr);
        }
    };
}

/// Perform exactly `count+1` conditional branch instructions. Useful for
/// testing timer-related code.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub fn do_branches(mut count: u64) {
    // Anything but assembly is unreliable between debug and release
    unsafe {
        // Loop until carry flag is set, indicating underflow
        core::arch::asm!(
            "2:",
            "sub {0}, 1",
            "jnz 2b",
            inout(reg) count,
        )
    }

    assert_eq!(count, 0);
}

/// Perform exactly `count+1` conditional branch instructions. Useful for
/// testing timer-related code.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub fn do_branches(mut count: u64) {
    unsafe {
        core::arch::asm!(
            "2:",
            "subs {0}, {0}, #0x1",
            "b.ne 2b",
            inout(reg) count,
        )
    }

    assert_eq!(count, 0);
}

#[cfg(test)]
mod support_test {
    use super::*;

    #[test]
    fn synchronous_sampling_attrs_are_explicit_and_cannot_change_a_counting_clock() {
        thread_local! {
            static ATTRS: std::cell::RefCell<Vec<perf::perf_event_attr>> = const {
                std::cell::RefCell::new(Vec::new())
            };
        }
        // Inspect the attributes actually passed to the creation gate, then
        // refuse without opening any descriptor. This tests construction;
        // a separate native ptrace probe establishes kernel support.
        unsafe fn inspect(number: i64, arguments: [u64; 6]) -> i64 {
            assert_eq!(number, libc::SYS_perf_event_open);
            // SAFETY: Builder holds this initialized attr for the call.
            let attr = unsafe { (arguments[0] as *const perf::perf_event_attr).read() };
            ATTRS.with(|attrs| attrs.borrow_mut().push(attr));
            -i64::from(libc::EOPNOTSUPP)
        }
        let mut ordinary = Builder::new(0, -1);
        ordinary.sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD);
        // SAFETY: inspect only reads this call's initialized attributes.
        assert_eq!(
            unsafe { ordinary.create_with_raw_syscall(inspect) }.unwrap_err(),
            Errno::EOPNOTSUPP
        );
        let mut synchronous = ordinary.clone();
        synchronous.synchronous_sigtrap(0x1122_3344_5566_7788);
        // SAFETY: same inspection gate, with no external effects.
        assert_eq!(
            unsafe { synchronous.create_with_raw_syscall(inspect) }.unwrap_err(),
            Errno::EOPNOTSUPP
        );
        ATTRS.with(|attrs| {
            let attrs = attrs.borrow();
            assert_eq!(attrs.len(), 2);
            assert_eq!(attrs[0].sigtrap(), 0);
            assert_eq!(attrs[0].remove_on_exec(), 0);
            assert_eq!(attrs[0].sig_data, 0);
            assert_eq!(attrs[1].sigtrap(), 1);
            assert_eq!(attrs[1].remove_on_exec(), 1);
            assert_eq!(attrs[1].sig_data, 0x1122_3344_5566_7788);
            assert_eq!(attrs[1].enable_on_exec(), 0);
        });
        for mut invalid in [Builder::new(-1, 0), Builder::new(0, -1)] {
            invalid.synchronous_sigtrap(1);
            // SAFETY: rejected before the raw gate: not task-attached or not
            // a sampling event, respectively.
            assert_eq!(
                unsafe { invalid.create_with_raw_syscall(inspect) }.unwrap_err(),
                Errno::EINVAL
            );
        }
        synchronous.enable_on_exec();
        // SAFETY: incompatible exec attributes are rejected before the gate.
        assert_eq!(
            unsafe { synchronous.create_with_raw_syscall(inspect) }.unwrap_err(),
            Errno::EINVAL
        );
        ATTRS.with(|attrs| assert_eq!(attrs.borrow().len(), 2));
    }

    /// The closure predicate used by the nonleader-exec counter handoff test
    /// must key on the event, not on the descriptor number. `dup2` replaces a
    /// number atomically, so this reproduces a parallel test reusing a closed
    /// counter's number without ever leaving it free for another thread.
    #[test]
    fn closed_counter_is_recognized_after_its_fd_number_is_reused() {
        ret_without_perf!();
        use std::os::fd::AsRawFd;
        let dummy = || {
            Builder::new(0, -1)
                .event(Event::Software(SoftwareEvent::Dummy))
                .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
                .create()
                .expect("open a software perf event")
        };
        let old = dummy();
        let old_id = old.id().unwrap();
        let fd = old.exec_test_fd();
        assert!(
            !fd_no_longer_names_event(fd, old_id),
            "an open counter was reported closed"
        );
        let other = dummy();
        let other_id = other.id().unwrap();
        assert_ne!(old_id, other_id);
        let devnull = std::fs::File::open("/dev/null").unwrap();
        for (replacement, what) in [
            (devnull.as_raw_fd(), "a non-perf file"),
            (other.exec_test_fd(), "another perf event"),
        ] {
            // Closes whatever `fd` named and reuses its number in one step.
            assert_eq!(unsafe { libc::dup2(replacement, fd) }, fd);
            assert_ne!(
                unsafe { libc::fcntl(fd, libc::F_GETFD) },
                -1,
                "the number is open again, so EBADF cannot prove closure"
            );
            assert!(
                fd_no_longer_names_event(fd, old_id),
                "old counter reported open after its number now names {what}"
            );
        }
        assert!(
            !fd_no_longer_names_event(fd, other_id),
            "a live duplicate of another counter was reported closed"
        );
        // `old` owns `fd` again only as a number; its event is already gone.
        drop(old);
        assert!(fd_no_longer_names_event(fd, old_id));
    }

    #[test]
    fn perf_event_open_errors_mean_pmu_is_unsupported() {
        for errno in [
            Errno::ENOENT,
            Errno::EPERM,
            Errno::EACCES,
            Errno::ENOSYS,
            Errno::EINVAL,
        ] {
            assert!(!handle_perf_pmu_error(errno));
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[path = "perf/tests.rs"]
mod paused_tests;

#[cfg(any(test, feature = "perf-fixture"))]
#[doc(hidden)]
pub mod terminal_close_tests {
    //! Test-support surface only: creates owned eventfd/mmap resources, never
    //! a caller-supplied descriptor or an admitted PMU/guest counter. Functions
    //! have no eager initialization and are inert unless explicitly called.
    #[cfg(test)]
    use std::cell::Cell;
    use std::cell::RefCell;
    #[cfg(test)]
    use std::os::fd::AsRawFd;
    use std::os::fd::FromRawFd;
    use std::os::fd::IntoRawFd;
    use std::os::fd::OwnedFd;

    use super::*;

    thread_local! {
        static RELEASES: RefCell<Vec<(i64, u64)>> = const { RefCell::new(Vec::new()) };
        #[cfg(test)]
        static REPLACEMENT_SOURCE: Cell<libc::c_int> = const { Cell::new(-1) };
        #[cfg(test)]
        static REPLACED: Cell<bool> = const { Cell::new(false) };
    }

    // Real kernel resources make leaks and descriptor reuse observable without
    // requiring PMU access. These resource tests do not qualify PMU behavior.
    #[doc(hidden)]
    /// Construct owned eventfd/mapping resources for teardown tests only.
    ///
    /// # Safety
    ///
    /// The supplied gate must only handle explicit operations on this fixture's
    /// owned descriptor/mapping and honor their Linux read/ioctl/munmap/close
    /// argument/result semantics. It must keep those resources valid until
    /// consumed by the corresponding release, release each at most once, and
    /// remain callable (including all gate state) through terminal cleanup or
    /// Drop. The caller must uphold the gate implementation's own preconditions
    /// on every call. This is test support, not a real PMU admission proof.
    pub unsafe fn counter(raw_syscall: unsafe fn(i64, [u64; 6]) -> i64) -> PerfCounter {
        let fd = Errno::result(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })
            .unwrap();
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mapping = Errno::result(unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                get_mmap_size(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        })
        .unwrap();
        PerfCounter {
            fd: fd.into_raw_fd(),
            mmap: Some(NonNull::new(mapping.cast()).unwrap()),
            records: None,
            raw_syscall: Some(raw_syscall),
            programmings: std::sync::atomic::AtomicU64::new(0),
            sample_time: false,
            last_sample_time: None,
            grouped_read: None,
        }
    }

    #[doc(hidden)]
    pub fn reset_releases() {
        RELEASES.with_borrow_mut(Vec::clear);
    }

    #[doc(hidden)]
    pub fn releases() -> Vec<(i64, u64)> {
        RELEASES.with_borrow(Clone::clone)
    }

    #[doc(hidden)]
    /// Release exactly one resource owned by this fixture.
    ///
    /// # Safety
    ///
    /// number must be SYS_munmap with arguments[0..2] naming a live mapping and
    /// its exact size, or SYS_close with arguments[0] naming a live owned FD.
    /// The caller must own and exclusively release that resource, never use it
    /// after this call, and not retry the release of the same resource.
    pub unsafe fn release(number: i64, arguments: [u64; 6]) -> i64 {
        RELEASES.with_borrow_mut(|calls| calls.push((number, arguments[0])));
        let result = match number {
            libc::SYS_munmap => unsafe {
                libc::munmap(arguments[0] as *mut _, arguments[1] as usize)
            },
            libc::SYS_close => unsafe { libc::close(arguments[0] as libc::c_int) },
            _ => panic!("unexpected non-release syscall {number}"),
        };
        assert_eq!(result, 0, "real resource release failed: {}", Errno::last());
        0
    }

    #[doc(hidden)]
    /// Release the owned resource, then inject an ambiguous teardown error.
    ///
    /// # Safety
    ///
    /// The caller must satisfy release's ownership, live-resource and exclusive
    /// access requirements. The resource is consumed despite the returned error;
    /// it must not be reused or released again by the caller.
    pub unsafe fn release_with_errors(number: i64, arguments: [u64; 6]) -> i64 {
        // Exercise the ambiguous case: the resource was released, but the
        // caller observes an error and must consume it without retrying.
        unsafe { release(number, arguments) };
        match number {
            libc::SYS_munmap => -(libc::EIO as i64),
            libc::SYS_close => -(libc::EINTR as i64),
            _ => unreachable!(),
        }
    }

    #[cfg(test)]
    unsafe fn release_with_fd_reuse(number: i64, arguments: [u64; 6]) -> i64 {
        if number != libc::SYS_close || REPLACED.replace(true) {
            return unsafe { release(number, arguments) };
        }
        RELEASES.with_borrow_mut(|calls| calls.push((number, arguments[0])));
        // dup3 releases the original owned fd and replaces it atomically. No
        // interval lets a parallel test acquire the numeric fd being reused.
        let fd = arguments[0] as libc::c_int;
        assert_eq!(
            unsafe { libc::dup3(REPLACEMENT_SOURCE.get(), fd, libc::O_CLOEXEC) },
            fd
        );
        -(libc::EINTR as i64)
    }

    #[test]
    fn terminal_close_retains_both_release_errors_once() {
        reset_releases();
        // SAFETY: this fixture gate consumes only its own owned resources;
        // its implementation/state remains valid through this test's drop.
        let counter = unsafe { counter(release_with_errors) };
        let expected = vec![
            (libc::SYS_munmap, counter.mmap.unwrap().as_ptr() as u64),
            (libc::SYS_close, counter.raw_fd() as u64),
        ];
        assert_eq!(
            counter.close_after_failure("mapping", "fd"),
            vec![("mapping", Errno::EIO), ("fd", Errno::EINTR)]
        );
        // The consuming method has returned and Drop has already run.
        assert_eq!(releases(), expected);
    }

    #[test]
    fn terminal_close_and_ordinary_drop_release_the_same_resources() {
        for terminal in [false, true] {
            reset_releases();
            // SAFETY: this fixture gate consumes only its own owned resources;
            // its implementation/state remains valid through this test's drop.
            let counter = unsafe { counter(release) };
            let expected = vec![
                (libc::SYS_munmap, counter.mmap.unwrap().as_ptr() as u64),
                (libc::SYS_close, counter.raw_fd() as u64),
            ];
            if terminal {
                assert!(counter.close_after_failure("mapping", "fd").is_empty());
            } else {
                drop(counter);
            }
            assert_eq!(releases(), expected);
        }
    }

    #[test]
    fn terminal_close_does_not_retry_a_reused_descriptor() {
        reset_releases();
        REPLACED.set(false);
        let source =
            Errno::result(unsafe { libc::eventfd(42, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })
                .unwrap();
        let source = unsafe { OwnedFd::from_raw_fd(source) };
        REPLACEMENT_SOURCE.set(source.as_raw_fd());
        // SAFETY: this fixture gate consumes only its own owned resources;
        // its implementation/state remains valid through this test's drop.
        let counter = unsafe { counter(release_with_fd_reuse) };
        let fd = counter.raw_fd();
        let expected = vec![
            (libc::SYS_munmap, counter.mmap.unwrap().as_ptr() as u64),
            (libc::SYS_close, fd as u64),
        ];
        let errors = counter.close_after_failure("mapping", "fd");
        // The replacement is now this fixture's resource, not the consumed
        // PerfCounter's. Take ownership only if it survived the counter's Drop.
        let replacement = if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
            Some(unsafe { OwnedFd::from_raw_fd(fd) })
        } else {
            None
        };
        assert_eq!(errors, vec![("fd", Errno::EINTR)]);
        assert_eq!(releases(), expected);
        let replacement = replacement.expect("Drop closed the reused descriptor");
        let mut value = 0_u64;
        assert_eq!(
            unsafe {
                libc::read(
                    replacement.as_raw_fd(),
                    (&raw mut value).cast(),
                    std::mem::size_of_val(&value),
                )
            },
            std::mem::size_of_val(&value) as isize
        );
        assert_eq!(value, 42, "the exact replacement eventfd must remain open");
    }
}

// Runs on every architecture, unlike `test` below.
#[cfg(test)]
mod ptrace_stop_test {
    use nix::sys::ptrace;
    use nix::sys::wait::WaitStatus;
    use nix::sys::wait::waitpid;
    use nix::unistd::ForkResult;
    use nix::unistd::fork;

    use super::*;

    /// Retired branches: the architected `BR_RETIRED` on aarch64, which
    /// lacks a generic mapping that works here (see `test`).
    #[cfg(target_arch = "aarch64")]
    const BRANCHES: Event = Event::Raw(0x21);
    #[cfg(not(target_arch = "aarch64"))]
    const BRANCHES: Event = Event::Hardware(HardwareEvent::BranchInstructions);

    /// Once a ptrace request on a stop has returned, the page gives what
    /// `read` gives, at every single step of a branching loop. Where the
    /// kernel publishes a live counter's index (x86 with `rdpmc` enabled) the
    /// page is never read while the counter is live, and this holds
    /// trivially.
    #[test]
    fn fast_read_after_a_ptrace_request_is_current() {
        ret_without_perf!();
        // SAFETY: the child only makes async-signal-safe calls and spins.
        let child = match unsafe { fork() }.expect("fork") {
            ForkResult::Child => {
                // Dies with this test's thread, even if an assertion fails.
                if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0
                    || ptrace::traceme().is_err()
                {
                    unsafe { libc::_exit(1) };
                }
                let _ = nix::sys::signal::raise(Signal::SIGSTOP);
                loop {
                    do_branches(1);
                }
            }
            ForkResult::Parent { child } => child,
        };
        assert!(matches!(waitpid(child, None), Ok(WaitStatus::Stopped(..))));
        let pc = Builder::new(child.as_raw(), -1)
            .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .event(BRANCHES)
            .fast_reads(true)
            .create()
            .expect("perf test operation should succeed");
        pc.reset().expect("perf test operation should succeed");
        pc.enable().expect("perf test operation should succeed");
        let mut lagged = 0;
        const STEPS: usize = 2000;
        for _ in 0..STEPS {
            ptrace::step(child, None).expect("single step");
            assert!(matches!(waitpid(child, None), Ok(WaitStatus::Stopped(..))));
            ptrace::getsiginfo(child).expect("the stop's siginfo");
            // The page itself, not `ctr_value_fast`, whose debug assertion
            // would end the test at the first lagging read.
            let page = pc.mmap.expect("fast reads map the page");
            // SAFETY: `page` is `pc`'s own metadata page.
            let fast = unsafe { pc.ctr_value_fast_loop(page) }.expect("fast read");
            let read = pc.ctr_value().expect("syscall read");
            lagged += usize::from(fast != read);
        }
        let _ = nix::sys::signal::kill(child, Signal::SIGKILL);
        let _ = waitpid(child, None);
        assert_eq!(
            lagged, 0,
            "{lagged} of {STEPS} fast reads lagged the syscall read"
        );
    }
}

// NOTE: aarch64 doesn't work with
// `Event::Hardware(HardwareEvent::BranchInstructions)`, so these tests are
// disabled for that architecture. Most likely, we need to use `Event::Raw`
// instead to enable these tests.
#[cfg(all(test, target_arch = "x86_64"))]
mod test {
    use nix::unistd::gettid;

    use super::*;

    #[test]
    fn test_do_branches() {
        do_branches(1000);
    }

    #[test]
    fn trace_self() {
        ret_without_perf!();
        let pc = Builder::new(gettid().as_raw(), -1)
            .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .event(Event::Hardware(HardwareEvent::BranchInstructions))
            .create()
            .expect("perf test operation should succeed");
        pc.reset().expect("perf test operation should succeed");
        pc.enable().expect("perf test operation should succeed");
        const ITERS: u64 = 10000;
        do_branches(ITERS);
        pc.disable().expect("perf test operation should succeed");
        let ctr = pc.ctr_value().expect("perf test operation should succeed");
        assert!(ctr >= ITERS);
        assert!(ctr <= ITERS + 100); // `.disable()` overhead
    }

    /// The in-guest `rdpmc` read must agree with the syscall read. Because the
    /// counter is live, we can't assert exact equality; instead we bracket the
    /// rdpmc read between two syscall reads on the same (monotonic) thread and
    /// require `before <= rdpmc <= after`.
    #[test]
    fn rdpmc_read_agrees_with_syscall_read() {
        ret_without_perf!();
        let pc = Builder::new(gettid().as_raw(), -1)
            .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .event(Event::Hardware(HardwareEvent::BranchInstructions))
            .fast_reads(true)
            .create()
            .expect("perf test operation should succeed");
        pc.reset().expect("perf test operation should succeed");
        pc.enable().expect("perf test operation should succeed");

        // Repeat so we exercise the live (`index != 0`) case, which requires the
        // counter to be scheduled on this core when we read it.
        for _ in 0..1000 {
            do_branches(1000);
            let before = pc.ctr_value().expect("syscall read");
            let via_rdpmc = pc.ctr_value_rdpmc().expect("rdpmc read");
            let after = pc.ctr_value().expect("syscall read");
            assert!(
                before <= via_rdpmc && via_rdpmc <= after,
                "rdpmc read {via_rdpmc} not in bracket [{before}, {after}]"
            );
        }
    }

    /// Microbenchmark: cost of a single counter read via `rdpmc` (in-guest,
    /// same-core, `index != 0` live case) versus the `read(2)` syscall fallback.
    ///
    /// Ignored by default because it prints timings rather than asserting on
    /// them (timing is host-dependent). Run with:
    ///   `cargo test -p reverie-ptrace --release perf::test::bench_rdpmc_vs_read \
    ///        -- --ignored --nocapture`
    ///
    /// The counter self-monitors this thread, so it stays scheduled on this
    /// core (`index != 0`) throughout — the exact case the ptrace fast path
    /// deliberately punts to the syscall. If rdpmc had silently fallen back to
    /// the syscall, the two timings would be equal; a large gap is itself proof
    /// the rdpmc path was taken.
    #[test]
    #[ignore]
    fn bench_rdpmc_vs_read() {
        use std::time::Instant;
        ret_without_perf!();
        const LOOP: usize = 100_000; // reads per timed sample
        const REPS: usize = 25; // independent timed samples
        const WARMUP: usize = 5;

        let pc = Builder::new(gettid().as_raw(), -1)
            .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
            .event(Event::Hardware(HardwareEvent::BranchInstructions))
            .fast_reads(true)
            .create()
            .expect("perf create");
        pc.reset().expect("perf reset");
        pc.enable().expect("perf enable");

        let time_loop = |read: &dyn Fn() -> u64| -> Vec<f64> {
            let mut samples = Vec::with_capacity(REPS);
            for rep in 0..(WARMUP + REPS) {
                let start = Instant::now();
                let mut acc = 0u64;
                for _ in 0..LOOP {
                    acc = acc.wrapping_add(std::hint::black_box(read()));
                }
                std::hint::black_box(acc);
                let ns_per_op = start.elapsed().as_nanos() as f64 / LOOP as f64;
                if rep >= WARMUP {
                    samples.push(ns_per_op);
                }
            }
            samples
        };

        let median = |mut v: Vec<f64>| -> f64 {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        };
        let min = |v: &[f64]| v.iter().cloned().fold(f64::INFINITY, f64::min);

        let rdpmc_s = time_loop(&|| pc.ctr_value_rdpmc().expect("rdpmc"));
        let read_s = time_loop(&|| pc.ctr_value().expect("read"));

        let rdpmc_med = median(rdpmc_s.clone());
        let read_med = median(read_s.clone());
        eprintln!("=== rdpmc vs read() microbenchmark ===");
        eprintln!("host: self-monitoring thread, BranchInstructions, fast_reads=true");
        eprintln!("loop size (reads/sample): {LOOP}");
        eprintln!("reps (timed samples): {REPS} (+{WARMUP} warmup, discarded)");
        eprintln!(
            "rdpmc  (index!=0 live): min={:.1} ns  median={:.1} ns",
            min(&rdpmc_s),
            rdpmc_med
        );
        eprintln!(
            "read() (syscall fallback): min={:.1} ns  median={:.1} ns",
            min(&read_s),
            read_med
        );
        eprintln!(
            "gap (median read / median rdpmc): {:.1}x",
            read_med / rdpmc_med
        );
    }

    #[test]
    fn trace_other_thread() {
        ret_without_perf!();
        use std::sync::mpsc::sync_channel;
        let (tx1, rx1) = sync_channel(0); // send TID
        let (tx2, rx2) = sync_channel(0); // start guest spinn

        const ITERS: u64 = 100000;

        let handle = std::thread::spawn(move || {
            tx1.send(gettid())
                .expect("perf test operation should succeed");
            rx2.recv().expect("perf test operation should succeed");
            do_branches(ITERS);
        });

        let pc = Builder::new(
            rx1.recv()
                .expect("perf test operation should succeed")
                .as_raw(),
            -1,
        )
        .sample_period(PerfCounter::DISABLE_SAMPLE_PERIOD)
        .event(Event::Hardware(HardwareEvent::BranchInstructions))
        .create()
        .expect("perf test operation should succeed");

        pc.enable().expect("perf test operation should succeed");
        tx2.send(()).expect("perf test operation should succeed"); // tell thread to start
        handle.join().expect("perf test operation should succeed");
        let ctr = pc.ctr_value().expect("perf test operation should succeed");
        assert!(ctr >= ITERS);
        assert!(ctr <= ITERS * 2, "{}", ctr); // overhead from channel operations
    }

    #[test]
    fn deliver_signal() {
        ret_without_perf!();
        use std::mem::MaybeUninit;
        use std::sync::mpsc::sync_channel;
        let (tx1, rx1) = sync_channel(0); // send TID
        let (tx2, rx2) = sync_channel(0); // start guest spinn

        // SIGSTKFLT defaults to TERM, so if any thread but the traced one
        // receives the signal, the test will fail due to process exit.
        const MARKER_SIGNAL: Signal = Signal::SIGSTKFLT;
        const SPIN_BRANCHES: u64 = 50000; // big enough to "absorb" noise from debug/release
        const SPINS_PER_EVENT: u64 = 10;
        const SAMPLE_PERIOD: u64 = SPINS_PER_EVENT * SPIN_BRANCHES + (SPINS_PER_EVENT / 4);

        fn signal_is_pending() -> bool {
            unsafe {
                let mut mask = MaybeUninit::<libc::sigset_t>::zeroed();
                libc::sigemptyset(mask.as_mut_ptr());
                libc::sigpending(mask.as_mut_ptr());
                libc::sigismember(mask.as_ptr(), MARKER_SIGNAL as _) == 1
            }
        }

        let handle = std::thread::spawn(move || {
            unsafe {
                let mut mask = MaybeUninit::<libc::sigset_t>::zeroed();
                libc::sigemptyset(mask.as_mut_ptr());
                libc::sigaddset(mask.as_mut_ptr(), MARKER_SIGNAL as _);
                libc::sigprocmask(libc::SIG_BLOCK, mask.as_ptr(), std::ptr::null_mut());
            }

            tx1.send(gettid())
                .expect("perf test operation should succeed");
            rx2.recv().expect("perf test operation should succeed");

            let mut count = 0;
            loop {
                count += 1;
                do_branches(SPIN_BRANCHES);
                if signal_is_pending() {
                    break;
                }
            }
            assert_eq!(count, SPINS_PER_EVENT);
        });

        let tid = rx1.recv().expect("perf test operation should succeed");
        let pc = Builder::new(tid.as_raw(), -1)
            .sample_period(SAMPLE_PERIOD)
            .event(Event::Hardware(HardwareEvent::BranchInstructions))
            .create()
            .expect("perf test operation should succeed");
        pc.set_signal_delivery(tid.into(), MARKER_SIGNAL)
            .expect("perf test operation should succeed");
        pc.enable().expect("perf test operation should succeed");

        tx2.send(()).expect("perf test operation should succeed"); // tell thread to start
        handle.join().expect("perf test operation should succeed"); // propagate panics
    }
}

#[cfg(test)]
mod grouped_read_tests {
    use super::*;

    fn words(values: &[u64]) -> Vec<u8> {
        values.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    fn record(kind: u32, payload: &[u8]) -> Vec<u8> {
        let mut result = kind.to_ne_bytes().to_vec();
        result.extend_from_slice(&0u16.to_ne_bytes());
        result.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_ne_bytes());
        result.extend_from_slice(payload);
        result
    }

    fn sample(time: u64, continuous: u64) -> Vec<u8> {
        // Producer=42, period=100, then nr/enabled/running and two ID/value
        // pairs. The leader is deliberately not the sampling event.
        record(
            perf::PERF_RECORD_SAMPLE,
            &words(&[42, time, 100, 2, 1000, 1000, continuous, 7, 100, 42]),
        )
    }

    #[test]
    fn grouped_format_attributes_are_explicit_and_only_members_are_unpinned() {
        thread_local! {
            static ATTRS: std::cell::RefCell<Vec<(perf::perf_event_attr, i64)>> = const {
                std::cell::RefCell::new(Vec::new())
            };
        }
        unsafe fn inspect(number: i64, arguments: [u64; 6]) -> i64 {
            assert_eq!(number, libc::SYS_perf_event_open);
            // SAFETY: Builder owns the initialized attr through this call.
            let attr = unsafe { (arguments[0] as *const perf::perf_event_attr).read() };
            ATTRS.with(|attrs| attrs.borrow_mut().push((attr, arguments[3] as i64)));
            -i64::from(libc::EOPNOTSUPP)
        }
        // An owned eventfd stands in only for the descriptor passed to the
        // inspection gate. The gate never opens a group; this is an ABI
        // construction control, not evidence that a PMU group works.
        let leader = PerfCounter {
            fd: Errno::result(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) }).unwrap(),
            mmap: None,
            records: None,
            raw_syscall: None,
            programmings: std::sync::atomic::AtomicU64::new(0),
            sample_time: false,
            last_sample_time: None,
            grouped_read: None,
        };
        let mut builder = Builder::new(0, -1);
        // SAFETY: the gate only inspects attributes and returns an error.
        assert_eq!(
            unsafe { builder.create_with_raw_syscall(inspect) }.unwrap_err(),
            Errno::EOPNOTSUPP
        );
        builder.monotonic_clock(true);
        // SAFETY: same non-creating inspection gate.
        assert_eq!(
            unsafe { builder.create_with_raw_syscall(inspect) }.unwrap_err(),
            Errno::EOPNOTSUPP
        );
        builder.sample_period(100).sample_group_read();
        // SAFETY: the gate reads attrs and refuses before using the descriptor.
        assert_eq!(
            unsafe { builder.create_with_optional_raw_syscall(Some(inspect), Some(&leader)) }
                .unwrap_err(),
            Errno::EOPNOTSUPP
        );
        ATTRS.with(|attrs| {
            let attrs = attrs.borrow();
            assert_eq!(attrs.len(), 3);
            assert_eq!(attrs[0].0.sample_type, 0);
            assert_eq!(attrs[0].0.read_format, 0);
            assert_eq!(attrs[0].0.use_clockid(), 0);
            assert_eq!(attrs[0].0.pinned(), 1);
            assert_eq!(attrs[0].1, -1);
            assert_eq!(attrs[1].0.sample_type, 0);
            assert_eq!(attrs[1].0.read_format, 0);
            assert_eq!(attrs[1].0.use_clockid(), 1);
            assert_eq!(attrs[1].0.clockid, libc::CLOCK_MONOTONIC);
            assert_eq!(attrs[1].0.pinned(), 1);
            assert_eq!(attrs[2].0.pinned(), 0);
            assert_eq!(attrs[2].1, i64::from(leader.fd));
            #[allow(
                clippy::unnecessary_cast,
                reason = "generated constant widths differ between architectures"
            )]
            {
                assert_eq!(
                    attrs[2].0.sample_type,
                    (perf::PERF_SAMPLE_IDENTIFIER
                        | perf::PERF_SAMPLE_TIME
                        | perf::PERF_SAMPLE_PERIOD
                        | perf::PERF_SAMPLE_READ) as u64
                );
                assert_eq!(
                    attrs[2].0.read_format,
                    (perf::PERF_FORMAT_GROUP
                        | perf::PERF_FORMAT_ID
                        | perf::PERF_FORMAT_TOTAL_TIME_ENABLED
                        | perf::PERF_FORMAT_TOTAL_TIME_RUNNING) as u64
                );
            }
        });
    }

    #[test]
    fn grouped_wrapped_records_preserve_every_sample_and_exact_identity() {
        let first = sample(101, 125);
        let bytes = [first.clone(), sample(202, 250)].concat();
        let tail = u64::MAX - 7;
        let head = tail.wrapping_add(bytes.len() as u64);
        let mut ring = [0u8; 256];
        for (offset, byte) in bytes.iter().enumerate() {
            ring[(tail.wrapping_add(offset as u64) % 256) as usize] = *byte;
        }
        let copied = copy_group_ring(tail, head, 256, |index| ring[index]).unwrap();
        assert_eq!(copied, bytes);
        let result = decode_group_samples(&copied, tail, head, 42).unwrap();
        assert_eq!(result.samples.len(), 2);
        assert_eq!(result.head, head);
        assert_eq!(result.tail, tail);
        assert_eq!(result.newest_time, Some(202));
        for (index, expected) in [(0, (101, 125)), (1, (202, 250))] {
            let sample = &result.samples[index];
            assert_eq!((sample.event_id, sample.period), (42, 100));
            assert_eq!(sample.time, expected.0);
            assert_eq!(sample.read.value(7).unwrap(), expected.1);
            assert_eq!(sample.read.value(42).unwrap(), 100);
            assert_eq!(
                (sample.read.time_enabled, sample.read.time_running),
                (1000, 1000)
            );
            assert_eq!(
                sample.ring_position,
                tail.wrapping_add((index * first.len()) as u64)
            );
        }
    }

    #[test]
    fn grouped_invalid_evidence_is_never_scaled_discarded_or_substituted() {
        assert_eq!(
            decode_group_read(&words(&[2, 9, 8, 5, 7, 10, 42])),
            Err(GroupReadError::Multiplexed {
                enabled: 9,
                running: 8
            })
        );
        assert_eq!(
            decode_group_read(&words(&[2, 9, 9, 5, 7, 10, 7])),
            Err(GroupReadError::DuplicateCounter(7))
        );
        let read = decode_group_read(&words(&[1, 9, 9, 5, 7])).unwrap();
        assert_eq!(read.value(42), Err(GroupReadError::MissingCounter(42)));
        assert!(matches!(
            decode_group_read(&words(&[3, 9, 9, 5, 7])),
            Err(GroupReadError::Malformed(_))
        ));
        assert!(matches!(
            decode_group_read(&words(&[u64::MAX, 9, 9])),
            Err(GroupReadError::Malformed(_))
        ));
        let parse = |bytes: &[u8]| decode_group_samples(bytes, 0, bytes.len() as u64, 42);
        assert_eq!(
            parse(&record(perf::PERF_RECORD_LOST, &words(&[42, 11]))),
            Err(GroupReadError::LostRecords(11))
        );
        assert_eq!(
            parse(&record(perf::PERF_RECORD_LOST_SAMPLES, &words(&[13]))),
            Err(GroupReadError::LostRecords(13))
        );
        assert_eq!(
            parse(&record(perf::PERF_RECORD_THROTTLE, &words(&[1, 42, 42]))),
            Err(GroupReadError::Throttled(perf::PERF_RECORD_THROTTLE))
        );
        let mut wrong_id = sample(1, 125);
        wrong_id[8..16].copy_from_slice(&99u64.to_ne_bytes());
        assert_eq!(
            parse(&wrong_id),
            Err(GroupReadError::WrongSampleId {
                expected: 42,
                actual: 99
            })
        );
        let mut duplicate = sample(1, 125);
        duplicate[80..88].copy_from_slice(&7u64.to_ne_bytes());
        assert_eq!(parse(&duplicate), Err(GroupReadError::DuplicateCounter(7)));
        let mut missing = sample(1, 125);
        missing[80..88].copy_from_slice(&99u64.to_ne_bytes());
        assert_eq!(parse(&missing), Err(GroupReadError::MissingCounter(42)));
        let complete = sample(1, 125);
        for length in [4, 7, 31, complete.len() - 1] {
            assert!(matches!(
                parse(&complete[..length]),
                Err(GroupReadError::Malformed(_))
            ));
        }
        assert_eq!(
            copy_group_ring(0, 257, 256, |_| panic!("must refuse before reading")),
            Err(GroupReadError::RingOverrun {
                available: 257,
                capacity: 256
            })
        );
    }

    #[test]
    #[should_panic(expected = "grouped perf samples require take_group_sample_records")]
    fn grouped_records_cannot_enter_the_time_only_scanner() {
        // No descriptor or mapping is needed to test selection of the wrong
        // decoder. This is not a substitute for the real group control.
        let mut counter = PerfCounter {
            fd: -1,
            mmap: None,
            records: None,
            raw_syscall: None,
            programmings: std::sync::atomic::AtomicU64::new(0),
            sample_time: true,
            last_sample_time: None,
            grouped_read: Some(42),
        };
        counter.take_sample_records();
    }

    #[test]
    fn real_group_samples_read_the_existing_continuous_leader() {
        // This is intentionally a real PMU control: unsupported hardware is
        // a failed control, never an uncounted successful skip.
        let event = Event::Hardware(HardwareEvent::BranchInstructions);
        let leader = Builder::new(0, -1)
            .event(event)
            .monotonic_clock(true)
            .create()
            .unwrap();
        let leader_id = leader.id().unwrap();
        let mut sampler = Builder::new(0, -1)
            .event(event)
            .sample_period(10_000)
            .sample_group_read()
            .create_in_group(&leader)
            .unwrap();
        let sampler_id = sampler.id().unwrap();
        sampler.map_sample_records().unwrap();
        leader.enable().unwrap();
        sampler.enable().unwrap();
        do_branches(50_000);
        sampler.disable().unwrap();
        let current = sampler.read_group().unwrap();
        let samples = sampler.take_group_sample_records().unwrap();
        assert!(
            !samples.samples.is_empty(),
            "real PMU produced no grouped sample"
        );
        let mut previous = 0;
        for sample in samples.samples {
            assert_eq!(sample.event_id, sampler_id);
            assert_eq!(sample.period, 10_000);
            assert_eq!(sample.read.values.len(), 2);
            let sampled = sample.read.value(leader_id).unwrap();
            assert!(sampled >= previous);
            assert!(sampled <= current.value(leader_id).unwrap());
            assert!(sample.read.value(sampler_id).unwrap() >= 10_000);
            previous = sampled;
        }
        let before_reset = leader.ctr_value().unwrap();
        sampler.reset().unwrap();
        assert_eq!(sampler.grouped_ctr_value().unwrap(), 0);
        assert_eq!(leader.id().unwrap(), leader_id);
        assert!(
            leader.ctr_value().unwrap() >= before_reset,
            "member reset reset the continuous leader"
        );
        leader.disable().unwrap();
    }
}

#[cfg(test)]
mod tracing_compatibility_tests {
    use std::sync::Arc;
    use std::sync::Mutex;

    use tracing_subscriber::layer::Context;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    use super::*;
    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<(String, String)>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Capture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            self.0.lock().unwrap().push((
                event.metadata().target().to_owned(),
                event.metadata().level().to_string(),
            ));
        }
    }
    fn captured(filter: &str) -> Vec<(String, String)> {
        let events = Arc::new(Mutex::new(Vec::new()));
        let _guard = tracing_subscriber::registry()
            .with(tracing_subscriber::EnvFilter::new(filter))
            .with(Capture(events.clone()))
            .set_default();
        let result = scan_sample_records(
            0,
            8,
            |_| perf::perf_event_header {
                type_: 0,
                misc: 0,
                size: 0,
            },
            None::<fn(u64) -> u64>,
        );
        assert_eq!(result.samples, 0);
        assert!(!handle_perf_pmu_error(Errno::EPERM));
        assert!(!handle_perf_pmu_error(Errno::EINVAL));
        events.lock().unwrap().clone()
    }
    #[test]
    fn moved_perf_events_preserve_old_target_and_filter() {
        assert_eq!(
            captured("off,reverie_ptrace::perf=trace"),
            vec![
                ("reverie_ptrace::perf".into(), "ERROR".into()),
                ("reverie_ptrace::perf".into(), "WARN".into()),
                ("reverie_ptrace::perf".into(), "WARN".into()),
            ]
        );
        assert!(captured("off,reverie::perf=trace").is_empty());
    }
}
