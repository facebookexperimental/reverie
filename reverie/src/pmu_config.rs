//! Shared PMU configuration mechanics. One process configuration and override.
use std::sync::Mutex;
use std::sync::OnceLock;

use thiserror::Error;

use crate::Errno;
use crate::perf::Event;
/// What a qualified RCB clock counts. This is the single arch-neutral
/// definition used by PMU configuration on every target; on x86_64 the
/// processor profile's internal metric is converted into it at the one
/// profile boundary below.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RcbMetric {
    /// Every retired conditional branch, user mode only, per thread.
    ConditionalBranchesRetiredUserV1,
}

impl RcbMetric {
    /// The stable identifier histories store.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ConditionalBranchesRetiredUserV1 => "rcb:cond-retired:user:v1",
        }
    }

    /// The metric a stored identifier names.
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "rcb:cond-retired:user:v1" => Some(Self::ConditionalBranchesRetiredUserV1),
            _ => None,
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl From<crate::pmu::RcbMetric> for RcbMetric {
    fn from(metric: crate::pmu::RcbMetric) -> Self {
        match metric {
            crate::pmu::RcbMetric::ConditionalBranchesRetiredUserV1 => {
                Self::ConditionalBranchesRetiredUserV1
            }
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
mod pmu_shim {
    use super::RcbMetric;
    pub struct PmuProfile;
    impl PmuProfile {
        pub fn for_family_model(_family_id: u8, _model_id: u8) -> Option<Self> {
            None
        }
        pub fn metric(&self) -> Option<RcbMetric> {
            None
        }
        pub fn raw_rcb_event(&self) -> u64 {
            0
        }
    }
    pub fn vendor_has_family(_vendor: &str, _family_id: u8) -> bool {
        false
    }
}
// Used by both the preserved validation diagnostic and its ptrace probe.
#[cfg(target_arch = "x86_64")]
fn pmu_vendor_has_family(vendor: &str, family_id: u8) -> bool {
    crate::pmu::vendor_has_family(vendor, family_id)
}
#[cfg(not(target_arch = "x86_64"))]
fn pmu_vendor_has_family(vendor: &str, family_id: u8) -> bool {
    pmu_shim::vendor_has_family(vendor, family_id)
}
#[cfg(target_arch = "x86_64")]
fn pmu_profile_for_family_model(family_id: u8, model_id: u8) -> Option<crate::pmu::PmuProfile> {
    crate::pmu::PmuProfile::for_family_model(family_id, model_id)
}
#[cfg(not(target_arch = "x86_64"))]
fn pmu_profile_for_family_model(family_id: u8, model_id: u8) -> Option<pmu_shim::PmuProfile> {
    pmu_shim::PmuProfile::for_family_model(family_id, model_id)
}
#[cfg(target_arch = "x86_64")]
fn pmu_profile_metric(profile: &crate::pmu::PmuProfile) -> Option<RcbMetric> {
    profile.metric().map(RcbMetric::from)
}
#[cfg(not(target_arch = "x86_64"))]
fn pmu_profile_metric(profile: &pmu_shim::PmuProfile) -> Option<RcbMetric> {
    profile.metric()
}

/// Architecture-level PMU qualification refusal, before any x86 profile-table
/// lookup. Only x86_64 has a qualified PMU profile source in this interim.
fn pmu_arch_refusal() -> Option<UnqualifiedReason> {
    if cfg!(target_arch = "x86_64") {
        None
    } else {
        Some(UnqualifiedReason::UnqualifiedArchitecture)
    }
}

#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub const RETIRED_LOCK_INSTRUCTIONS_EVENT: u64 = 0x510f25;
/// A performance-counter count that either was measured over a window in
/// which its counter ran throughout, or was not measured at all. Diagnostics
/// use this instead of an integer so an unscheduled window prints as
/// `unmeasured`, never as an invented count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasuredCount {
    /// The counter ran for the whole window and yielded this delta.
    Measured(i64),
    /// The counter did not run for the whole window; there is no count.
    Unmeasured,
}

impl core::fmt::Display for MeasuredCount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MeasuredCount::Measured(count) => write!(f, "{count}"),
            MeasuredCount::Unmeasured => write!(f, "unmeasured"),
        }
    }
}

impl From<Option<i64>> for MeasuredCount {
    fn from(count: Option<i64>) -> Self {
        match count {
            Some(count) => MeasuredCount::Measured(count),
            None => MeasuredCount::Unmeasured,
        }
    }
}

impl From<i64> for MeasuredCount {
    fn from(count: i64) -> Self {
        MeasuredCount::Measured(count)
    }
}

/// Why this host's performance counters failed validation. See
/// `reverie_ptrace::pmu_validation`.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum PmuValidationError {
    /// A counter could not be opened.
    #[error("Failed to create timer: {errno:?} - {msg}")]
    CouldNotCreateTimer {
        /// The `perf_event_open` error.
        errno: Errno,
        /// What to check.
        msg: &'static str,
    },

    /// A system call on a counter failed.
    #[error("Unexpected error while checking for pmu bugs: {errno:?} - {msg}")]
    UnexpectedTestingErrnoError {
        /// The system call's error.
        errno: Errno,
        /// Which call failed.
        msg: &'static str,
    },

    /// A counter read returned something unexpected.
    #[error("Unexpected error while checking for pmu bugs: {0}")]
    UnexpectedTestingError(String),

    /// A period change took effect only after the next rollover.
    #[error("The ioc-period bug was detected")]
    IocPeriodBugDetected,

    /// The CPU vendor is neither AMD nor Intel, so Reverie knows none of its
    /// counting bugs.
    #[cfg(target_arch = "x86_64")]
    #[error("Unknown CPU vendor {0:?}: Reverie has no performance-counter checks for it")]
    UnknownCpuVendor(String),

    /// No PMU configuration was set and Reverie has no performance-counter
    /// profile for this CPU, so it cannot choose a branch event.
    #[cfg(target_arch = "x86_64")]
    #[error(
        "Unsupported CPU family {family:#x}, model {model:#x}: Reverie has no \
        performance-counter profile for it"
    )]
    UnsupportedCpu {
        /// The CPUID family.
        family: u8,
        /// The CPUID model.
        model: u8,
    },

    #[cfg(target_arch = "x86_64")]
    /// CPUID did not report the vendor or features.
    #[error("Could not read cpu info")]
    CouldNotReadCpuInfo,

    /// The branch counter counted fewer branches than were executed.
    #[error(
        "Got {actual_events} branch events, expected at least {expected_min_events}. \
        The hardware performance counter seems to not be working. Check \
        that hardware performance counters are working by running \
        \n`perf stat -e r{config:x} true`\n\
        and checking that it reports a nonzero number of events. \
        If performance counters seem to be working with 'perf', file a \
        reverie issue, otherwise check your hardware/OS/VM configuration. Also \
        check that other software is not using performance counters on \
        this CPU."
    )]
    HardwareCountersNotWorking {
        /// Branches counted.
        actual_events: i64,
        /// Branches executed.
        expected_min_events: u64,
        /// The raw event.
        config: u64,
    },

    /// A second counter counted nothing.
    #[error("Your CPU only supports one performance counter in its current configuration")]
    OnlyOnePerformanceCounter,

    /// AMD Zen SpecLockMap is enabled, so locked instructions can be miscounted.
    #[cfg(target_arch = "x86_64")]
    #[error(
        "On AMD Zen CPUs, reverie timers will not work reliably unless you disable the \
        hardware SpecLockMap optimization (the check counted \
        {speclockmap_commits} SpecLockMap commits and {locked_instructions} \
        locked instructions). For \
        instructions on how to do this, see https://github.com/rr-debugger/rr/wiki/Zen"
    )]
    AmdSpecLockMapShouldBeDisabled {
        /// How many SpecLockMap commits the check counted.
        speclockmap_commits: i64,
        /// How many locked instructions the check counted, or
        /// [`MeasuredCount::Unmeasured`] when that counter did not run
        /// for the whole window in the attempt that counted the commits.
        locked_instructions: MeasuredCount,
    },

    /// The retired-lock pipeline counted nothing at all, so the check's
    /// zero commit count shows nothing. This happens when the
    /// retired-lock event (AMD PMCx025) counts nothing, as under a
    /// hypervisor that filters it.
    #[cfg(target_arch = "x86_64")]
    #[error(
        "The AMD Zen SpecLockMap check is inconclusive: it executed {executed} locked \
        instructions but the retired-lock counter (perf event r{RETIRED_LOCK_INSTRUCTIONS_EVENT:x}) \
        counted {counted}, so it cannot show that SpecLockMap is disabled. See \
        https://github.com/rr-debugger/rr/wiki/Zen"
    )]
    SpecLockMapCheckInconclusive {
        /// How many locked instructions the retired-lock counter counted.
        counted: i64,
        /// How many locked instructions the check executed.
        executed: usize,
    },

    /// A performance counter the SpecLockMap check depends on was not
    /// scheduled for the whole measurement window (its perf
    /// `time_running` never caught up with `time_enabled`, e.g. it was
    /// multiplexed out under load), in every bounded attempt. Its
    /// reading is not a measurement - in particular it is not a
    /// counted zero - so the check refuses as inconclusive rather
    /// than let a verdict consume it as a count.
    #[cfg(target_arch = "x86_64")]
    #[error(
        "The AMD Zen SpecLockMap check is inconclusive: the {counter} performance \
        counter was not scheduled for the whole measurement window in {attempts} \
        attempts (time_running < time_enabled), so its reading is unmeasured and \
        cannot decide. See https://github.com/rr-debugger/rr/wiki/Zen"
    )]
    SpecLockMapCounterUnmeasured {
        /// Which counter(s) never ran for a whole window.
        counter: String,
        /// How many bounded measurement attempts were made.
        attempts: usize,
    },

    /// The retired-branch counter counted more branches over a loop of
    /// locked instructions than over a branch-matched loop without
    /// them: locked instructions are inflating the branch count, which
    /// is the harm SpecLockMap does to branch counting whether or not
    /// its own commit counter moved.
    #[cfg(target_arch = "x86_64")]
    #[error(
        "The retired-branch counter counted {branches_with_locks} branches over a loop of \
        locked instructions against {branches} over the same loop without them: locked \
        instructions inflate the branch count on this host, as SpecLockMap does when it \
        is not disabled. See https://github.com/rr-debugger/rr/wiki/Zen"
    )]
    AmdSpecLockMapBranchOvercount {
        /// Branches counted over the branches-only loop.
        branches: i64,
        /// Branches counted over the branch-matched locked loop.
        branches_with_locks: i64,
    },

    /// The direct branch-counter test could not establish its own
    /// exactness: the branches-only loop did not read the identical
    /// count twice, read fewer branches than it executed, read beyond
    /// the fixed loop overhead the test accepts, or the locked loop
    /// read fewer branches than the branches-only loop.
    /// The counter's output shows nothing on this host, so the check
    /// refuses rather than pass.
    #[cfg(target_arch = "x86_64")]
    #[error(
        "The AMD Zen branch-counter check is inconclusive: a loop of exactly the same \
        conditional branches read {branches} then {branches_repeat}, and with a locked \
        instruction per iteration {branches_with_locks}; an exact counter must read the \
        identical count every time. See https://github.com/rr-debugger/rr/wiki/Zen"
    )]
    BranchCounterCheckInconclusive {
        /// Branches counted over the first branches-only loop, or
        /// unmeasured if that counter window did not run throughout.
        branches: MeasuredCount,
        /// Branches counted over the repeated branches-only loop, or
        /// unmeasured if that counter window did not run throughout.
        branches_repeat: MeasuredCount,
        /// Branches counted over the branch-matched locked loop, or
        /// unmeasured if that counter window did not run throughout.
        branches_with_locks: MeasuredCount,
    },

    #[cfg(target_arch = "x86_64")]
    /// An `IN_TXCP` counter under KVM counted too few branches.
    #[error("Intel Kvm-In-Txcp bug found")]
    IntelKvmInTxcpBugDetected,
}

/// We refuse to schedule a "perf timeout" for this or fewer RCBs, instead
/// choosing to directly single step. This is because I am somewhat paranoid
/// about perf event throttling, which isn't well-documented.
#[doc(hidden)]
pub const SINGLESTEP_TIMEOUT_RCBS: u64 = 5;

/// The largest default skid margin of any processor in the PMU table
/// (`crate::pmu::PmuProfile`, and at most 2,700 on aarch64): that of the AMD Zen
/// processors without a measured 1K entry. A unit test checks it against the
/// whole table.
pub const LARGEST_TABLE_SKID_MARGIN: u64 = 10_000;

/// The single, greppable marker emitted to stderr whenever this backend detects
/// the RCB fallback overshooting its target. Re-exported from the
/// backend-agnostic `reverie` crate so that this precise single-step guard and
/// hermit's detcore log-and-continue path emit the *same* token — one marker,
/// one source. See [`crate::SKID_OVERSHOOT_MARKER`] for the full contract and
/// the retry-harness safety property.
pub use crate::SKID_OVERSHOOT_MARKER;

/// Fault-injection knob: when set to a parseable `u64`, this env var overrides
/// the processor-detected skid margin for the whole process. Setting it to `0`
/// programs the precise timer's overflow interrupt *at* the target RCB instead
/// of `skid_margin` RCBs early, so any natural positive skid pushes the fallback
/// single-step past the target and deterministically triggers the
/// [`SKID_OVERSHOOT_MARKER`] path. This exists to exercise the skid overshoot +
/// retry harness on demand; it is not a tuning knob for normal runs. A value
/// that does not parse as `u64` is ignored (processor default retained).
pub const SKID_MARGIN_OVERRIDE_ENV: &str = "REVERIE_SKID_MARGIN_OVERRIDE";

/// The overflow interrupt latency, in nanoseconds, that the second stage of a
/// staged precise timer event leaves room for by default (see
/// [`PmuConfig::stages`]), on every architecture but aarch64. Measured on AMD
/// family 1Ah, the latency was 43 ns at the median and 185 ns at the 99th
/// percentile, and reached about 590 ns in a noisy hour
/// (<https://github.com/rrnewton/hermit/issues/3810>). The tail grows with
/// contention for the guest's core. For a loop retiring
/// about 2.9 RCBs per ns, the largest second-stage skid in 64 to 96
/// notifications was 134 RCBs (about 45 ns) unloaded, 823 (about 280 ns)
/// with the SMT sibling thrashing memory, and 1,631 (about 560 ns) with three
/// such tasks sharing the guest's CPU. In a full validation (Hermit
/// 856eaf1e, 2026-10-17) the same guest overran the 2,000-RCB margin three
/// times by 41 to 837 RCBs: notifications 0.7 to 0.95 µs late. 2,000 ns is
/// about twice that. Only a guest retiring more than 1 RCB per ns
/// (the skid margin over this budget) gets a margin above the skid margin.
#[cfg(not(target_arch = "aarch64"))]
pub const DEFAULT_SKID_LATENCY_BUDGET_NS: u64 = 2_000;

/// On aarch64, the overflow interrupt latency that the second stage of a
/// staged precise timer event leaves room for by default (see
/// [`PmuConfig::stages`]). Measured on Neoverse V2 only, on bare metal and in
/// a KVM guest that passes the core through, and untested on other cores such
/// as Cortex-A78: the timer's own notifications came at most 379 RCBs past
/// the overflow on a loop retiring about 2.1 RCBs per ns (about 180 ns; 358
/// events, idle and with every CPU busy), and an overflow armed on a ptraced
/// loop at about 3.3 RCBs per ns stopped at most 194 RCBs past it (about
/// 60 ns). 400 ns is about twice the longer of the two latencies. The x86
/// budget, sized for AMD's microsecond latency tail, put the second stage of
/// that loop 4,200 to 4,800 RCBs short of its target, every one stepped an
/// instruction at a time, as arm64 has no block step. The budget changes a
/// margin only where the rate times the budget exceeds the skid margin.
/// No latency budget covers a notification that comes microseconds late or
/// not at all, as a virtual PMU's sometimes does (seen 2,180 to 8,101 RCBs
/// past the target in an emulator under load); such an event is reported as
/// an overshoot.
#[cfg(target_arch = "aarch64")]
pub const DEFAULT_SKID_LATENCY_BUDGET_NS: u64 = 400;

/// When set to a parseable `u64`, this env var replaces
/// [`DEFAULT_SKID_LATENCY_BUDGET_NS`] for the whole process. `0` stages no
/// precise event, so that each is programmed at the skid margin. A value that
/// does not parse as `u64` is ignored (default retained).
pub const SKID_LATENCY_BUDGET_ENV: &str = "REVERIE_SKID_LATENCY_BUDGET_NS";

/// When set to `0`, this env var turns halved notification stages off for the
/// whole process (see [`PmuConfig::halves`]); `1` turns them on. Any other
/// value is ignored (default retained).
pub const HALVE_TIMER_STAGES_ENV: &str = "REVERIE_HALVE_TIMER_STAGES";

/// A precise event's notification is programmed halfway while it is due
/// more than its margin divided by this ahead (see [`PmuConfig::halves`]).
/// The last, whole programming's period is then at most half its margin, so
/// an overflow of it that the kernel absorbs notifies one period later, at
/// most the whole margin from the programming, still short of the target.
pub const HALVING_STOP_DIVISOR: u64 = 2;

/// Whether precise event notifications are halved by default (see
/// [`PmuConfig::halves`]): on aarch64 only. In an aarch64 KVM guest under
/// load, about one notification in four thousand was absorbed, and 11 runs
/// in 24 of a guest that blocks often overshot; halving cut that to 5 in 24
/// (a repeat gave 10 and 4) for 2% to 15% more wall time. On x86 bare metal no
/// notification was absorbed in 40,000 events, and the extra stops, whose
/// cost was within the noise of a loaded host, would buy nothing measured.
/// [`HALVE_TIMER_STAGES_ENV`] turns it on or off.
pub const HALVE_STAGES_BY_DEFAULT: bool = cfg!(target_arch = "aarch64");

/// Supervisor-only witness nonce. When the consuming harness (the hermit
/// *supervisor*) sets this env var, its exact value is stamped into every
/// [`SKID_OVERSHOOT_MARKER`] line as a ` witness=<value>` field. A downstream
/// retry gate uses it to distinguish a genuine supervisor-emitted overshoot from
/// guest-printed marker text: hermit strips this var from the guest environment,
/// so the guest can neither read nor forge the value. Unset or empty leaves the
/// marker in its plain (unauthenticated) shape.
pub const WITNESS_TOKEN_ENV: &str = "HERMIT_SKID_WITNESS_TOKEN";

/// The process's PMU state: its configuration, the margin
/// [`set_skid_margin_override`] recorded, and the clock key a qualified
/// history producer or consumer pinned.
static PMU_STATE: PmuState = PmuState::new();

/// The process's PMU configuration, which must already exist: every caller
/// runs after `reverie_ptrace::timer::TimerImpl::new` or `reverie_ptrace::validation` has built it through
/// [`try_get_pmu_config`], which refuses a CPU with no profile.
#[doc(hidden)]
pub fn get_pmu_config() -> &'static PmuConfig {
    try_get_pmu_config().expect("the PMU configuration is read only after it was built")
}

/// The process's PMU configuration, built on first use, or `None` when no
/// configuration was set and this CPU has no profile.
#[doc(hidden)]
pub fn try_get_pmu_config() -> Option<&'static PmuConfig> {
    PMU_STATE.get_or_install(PmuConfig::try_new)
}

/// The process's PMU state (see [`PmuState`]).
#[doc(hidden)]
pub fn pmu_state() -> &'static PmuState {
    &PMU_STATE
}

/// Processor-specific PMU event settings used by precise ptrace timers.
// TODO-HUMAN-REVIEW(PR-186): Review the programmatic PMU skid-margin override API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PmuConfig {
    rcb_event: u64,
    skid_margin: u64,
    skid_margin_override: Option<u64>,
    skid_latency_budget_ns: u64,
    halve_stages: bool,
    metric: Option<RcbMetric>,
}

impl PmuConfig {
    /// Attempts to configure the PMU without assuming that this CPU has a
    /// measured deterministic-timer profile.
    ///
    /// In-guest clocks can treat an unknown CPU as an unavailable optional
    /// capability. Precise ptrace timers retain [`Self::new`]'s fail-fast
    /// contract because they also require a measured skid margin.
    #[cfg(target_arch = "x86_64")]
    #[doc(hidden)]
    pub fn try_new() -> Option<Self> {
        Self::new().ok()
    }

    #[cfg(target_arch = "aarch64")]
    #[doc(hidden)]
    pub fn try_new() -> Option<Self> {
        Self::new().ok()
    }

    /// The PMU configuration for this CPU, with the environment's overrides and
    /// the margin [`set_skid_margin_override`] recorded.
    ///
    /// Refuses, rather than guessing an event, a CPU that is not in the
    /// profile table ([`PmuValidationError::UnsupportedCpu`]) or whose CPUID
    /// cannot be read ([`PmuValidationError::CouldNotReadCpuInfo`]).
    #[cfg(target_arch = "x86_64")]
    pub fn new() -> Result<Self, PmuValidationError> {
        let features = raw_cpuid::CpuId::new()
            .get_feature_info()
            .ok_or(PmuValidationError::CouldNotReadCpuInfo)?;
        Ok(
            Self::for_family_model(features.family_id(), features.model_id())?
                .with_env_overrides()
                .with_recorded_skid_margin(),
        )
    }

    /// The PMU configuration of an x86 CPU with this family and model, without
    /// any override, or [`PmuValidationError::UnsupportedCpu`] for one that is
    /// not in the profile table. It does not read this host's CPUID.
    #[cfg(target_arch = "x86_64")]
    pub fn for_family_model(family_id: u8, model_id: u8) -> Result<Self, PmuValidationError> {
        Self::try_from_family_model(family_id, model_id).ok_or(PmuValidationError::UnsupportedCpu {
            family: family_id,
            model: model_id,
        })
    }

    /// Creates / initializes the PMU config.
    #[cfg(target_arch = "aarch64")]
    pub fn new() -> Result<Self, PmuValidationError> {
        // Every Armv8 PMU implements the architectural BR_RETIRED event, and
        // Linux's generic branch event does not map to it on every PMU driver,
        // so the raw event is used.
        // References:
        //  - https://github.com/rr-debugger/rr/blob/master/src/PerfCounters.cc#L156
        const BR_RETIRED: u64 = 0x21;

        let midrs = host_midrs();
        let skid_margin = aarch64_skid_margin(&midrs);
        tracing::debug!("aarch64 skid margin {skid_margin} for CPU MIDRs {midrs:x?}");
        Ok(Self {
            rcb_event: BR_RETIRED,
            skid_margin,
            skid_margin_override: None,
            skid_latency_budget_ns: DEFAULT_SKID_LATENCY_BUDGET_NS,
            halve_stages: HALVE_STAGES_BY_DEFAULT,
            // What BR_RETIRED counts is not qualified for recorded histories.
            metric: None,
        }
        .with_env_overrides()
        .with_recorded_skid_margin())
    }

    /// [`Self::for_family_model`] for a model these tests know is in the table.
    #[cfg(all(any(test, feature = "perf-fixture"), target_arch = "x86_64"))]
    #[doc(hidden)]
    pub fn from_family_model(family_id: u8, model_id: u8) -> Self {
        Self::for_family_model(family_id, model_id).expect("a model in the profile table")
    }

    #[cfg(target_arch = "x86_64")]
    #[doc(hidden)]
    pub fn try_from_family_model(family_id: u8, model_id: u8) -> Option<Self> {
        pmu_profile_for_family_model(family_id, model_id).map(|profile| Self {
            rcb_event: profile.raw_rcb_event(),
            skid_margin: profile.default_skid_margin(),
            skid_margin_override: None,
            skid_latency_budget_ns: DEFAULT_SKID_LATENCY_BUDGET_NS,
            halve_stages: HALVE_STAGES_BY_DEFAULT,
            metric: profile.metric().map(RcbMetric::from),
        })
    }

    /// The key a pinned history clock compares: this configuration's event
    /// and what it counts.
    pub fn clock_key(&self) -> ClockKey {
        ClockKey {
            raw_event: self.rcb_event,
            metric: self.metric,
        }
    }

    /// Overrides the processor-specific skid margin while preserving the detected PMU event.
    pub fn with_skid_margin_override(mut self, skid_margin: u64) -> Self {
        self.skid_margin_override = Some(skid_margin);
        self
    }

    /// Whether an explicit skid-margin override owns notification placement.
    /// Transport policies must not hide this fault-injection setting with a
    /// more conservative margin.
    #[doc(hidden)]
    pub fn has_skid_margin_override(&self) -> bool {
        self.skid_margin_override.is_some()
    }

    /// Replaces the interrupt latency that staged precise events leave room
    /// for (see [`Self::stages`]). `0` stages no event.
    pub fn with_skid_latency_budget_ns(mut self, budget_ns: u64) -> Self {
        self.skid_latency_budget_ns = budget_ns;
        self
    }

    /// Turns halved notification stages on or off (see [`Self::halves`]).
    pub fn with_halved_stages(mut self, halve: bool) -> Self {
        self.halve_stages = halve;
        self
    }

    /// Applies the env overrides: [`SKID_MARGIN_OVERRIDE_ENV`],
    /// [`SKID_LATENCY_BUDGET_ENV`] and [`HALVE_TIMER_STAGES_ENV`].
    fn with_env_overrides(self) -> Self {
        self.with_skid_margin_env()
            .with_skid_latency_budget_env()
            .with_halved_stages_env()
    }

    /// Applies the [`HALVE_TIMER_STAGES_ENV`] override, if the env var is `0`
    /// or `1`.
    fn with_halved_stages_env(self) -> Self {
        match std::env::var(HALVE_TIMER_STAGES_ENV)
            .as_deref()
            .map(str::trim)
        {
            Ok("0") => self.with_halved_stages(false),
            Ok("1") => self.with_halved_stages(true),
            Ok(raw) => {
                eprintln!("[reverie-ptrace] ignoring {HALVE_TIMER_STAGES_ENV}={raw:?}: not 0 or 1");
                self
            }
            Err(_) => self,
        }
    }

    /// Applies the margin [`set_skid_margin_override`] recorded, if any. It is
    /// applied after [`Self::with_env_overrides`], so it wins over
    /// [`SKID_MARGIN_OVERRIDE_ENV`], as an explicit override built from
    /// [`Self::new`] always did.
    fn with_recorded_skid_margin(self) -> Self {
        PMU_STATE.with_recorded_margin(self)
    }

    /// Applies the [`SKID_LATENCY_BUDGET_ENV`] override, if the env var is
    /// present and parses as a `u64`, as [`Self::with_skid_margin_env`] does.
    fn with_skid_latency_budget_env(self) -> Self {
        match std::env::var(SKID_LATENCY_BUDGET_ENV) {
            Ok(raw) => match raw.trim().parse::<u64>() {
                Ok(v) => {
                    eprintln!(
                        "[reverie-ptrace] {}={} active: staged precise timer events leave \
                         room for {} ns of interrupt latency{}",
                        SKID_LATENCY_BUDGET_ENV,
                        raw,
                        v,
                        if v == 0 { " (staging off)" } else { "" }
                    );
                    self.with_skid_latency_budget_ns(v)
                }
                Err(_) => {
                    eprintln!(
                        "[reverie-ptrace] ignoring {}={:?}: not a u64; using {} ns",
                        SKID_LATENCY_BUDGET_ENV, raw, DEFAULT_SKID_LATENCY_BUDGET_NS
                    );
                    self
                }
            },
            Err(_) => self,
        }
    }

    /// Applies the [`SKID_MARGIN_OVERRIDE_ENV`] fault-injection override, if the
    /// env var is present and parses as a `u64`. A missing var leaves the
    /// processor default untouched; a present-but-unparseable value is ignored
    /// with a warning rather than aborting startup. When the override is applied
    /// it is announced loudly on stderr, because it deliberately degrades timer
    /// precision to force the overshoot path.
    fn with_skid_margin_env(self) -> Self {
        match std::env::var(SKID_MARGIN_OVERRIDE_ENV) {
            Ok(raw) => match raw.trim().parse::<u64>() {
                Ok(v) => {
                    eprintln!(
                        "[reverie-ptrace] {}={} active: skid margin forced to {} RCBs \
                         (fault injection; not for production runs)",
                        SKID_MARGIN_OVERRIDE_ENV, raw, v
                    );
                    self.with_skid_margin_override(v)
                }
                Err(_) => {
                    eprintln!(
                        "[reverie-ptrace] ignoring {}={:?}: not a u64; using processor default",
                        SKID_MARGIN_OVERRIDE_ENV, raw
                    );
                    self
                }
            },
            Err(_) => self,
        }
    }

    /// This is the experimentally determined maximum number of RCBs an overflow
    /// interrupt is delivered after the originating RCB.
    ///
    /// If this number is too small, timer event delivery can pass its target and
    /// will be reported at the observed counter. If this number is too big, we
    /// degrade performance from excessive single stepping.
    pub fn skid_margin(&self) -> u64 {
        self.skid_margin_override.unwrap_or(self.skid_margin)
    }

    /// The maximum single step count we expect can occur when a precise timer
    /// event is requested that leaves less than the minimum perf timeout
    /// remaining.
    pub fn max_single_step_count(&self) -> u64 {
        self.skid_margin().saturating_add(SINGLESTEP_TIMEOUT_RCBS)
    }

    /// How many RCBs short of a precise event's target a stop that nothing
    /// continues must come to keep the event: a stop without a Tool callback
    /// across which the event cannot be continued (an injected rt_sigreturn
    /// trap, or any such stop without overflow records) keeps the event
    /// only while the guest's clock is more than this short of the target,
    /// and cancels it otherwise.
    ///
    /// Short of the target by more than the processor's skid margin plus the
    /// single steps of an artificial notification
    /// ([`Self::max_single_step_count`]), a whole programming has not passed
    /// its period, and no notification can be pending, taken or lost. Closer,
    /// one of those holds as host interrupt timing decides. A halved
    /// programming (see [`Self::halves`]) can pass its period farther away,
    /// but its notification, pending, taken or lost, only programs the rest
    /// of the event, so the stop's outcome is the same either way. Using the largest
    /// margin of any processor in the PMU table,
    /// `LARGEST_TABLE_SKID_MARGIN`, instead of this processor's own gives a
    /// stop the same outcome on every supported processor, since each
    /// processor's own point lies at or after it. A skid margin override
    /// above the table's largest raises it, so that the point still comes
    /// before the period.
    pub fn keep_margin(&self) -> u64 {
        self.first_stage_margin()
            .saturating_add(SINGLESTEP_TIMEOUT_RCBS)
    }

    /// The interrupt latency, in nanoseconds, that the second stage of a
    /// staged precise event leaves room for (see [`Self::stages`]), or `0` if
    /// no event is staged.
    pub fn skid_latency_budget_ns(&self) -> u64 {
        self.skid_latency_budget_ns
    }

    /// How many RCBs short of its target the first stage of a staged precise
    /// event is programmed (see [`Self::stages`]): the base of
    /// [`Self::keep_margin`], so that the keep point still lies at or before
    /// the programming's period.
    pub fn first_stage_margin(&self) -> u64 {
        self.skid_margin().max(LARGEST_TABLE_SKID_MARGIN)
    }

    /// Whether a precise event requested `ticks` RCBs ahead is staged.
    ///
    /// The overflow interrupt arrives a short time after the overflow, and
    /// the guest retires branches at its own rate meanwhile, so the skid in
    /// RCBs is that rate times the interrupt latency. The skid margin is a
    /// count, which a guest retiring branches fast enough can overrun.
    /// A staged event is first programmed [`Self::first_stage_margin`] RCBs
    /// short of its target. At that notification's stop, the guest's branch
    /// rate since the programming sizes the margin of the second
    /// programming (see [`Self::second_stage_margin`]), whose notification
    /// is then delivered as an unstaged event's is: by single stepping to the
    /// target.
    ///
    /// Staging changes how far short of the target the last notification
    /// comes, and so how many single steps reach the target. It never
    /// changes the requested target or instruction offset, and an event
    /// whose last notification arrives short of its target is still
    /// delivered exactly there. The first stage's stop resumes the guest
    /// with no Tool callback, as a stop that reschedules a spurious wakeup
    /// does, and stops add no RCBs. The measured rate is a past average: it
    /// bounds neither a faster suffix nor the interrupt latency's tail, so
    /// a notification can still arrive at or past the target. Such a
    /// notification is late, because the counter cannot show how many
    /// instructions ran past the target branch, and it keeps the existing
    /// overshoot contract (see `TimerImpl::deliver` and
    /// `TimerImpl::attempt_single_step`): the overshoot is recorded and the
    /// event is delivered at the observed counter. A mismeasured rate changes
    /// the cost and how likely that is, not where an on-target event is
    /// delivered.
    ///
    /// An event is staged only if the first stage programs a notification,
    /// rather than sending an artificial signal, and if a second stage can
    /// come closer than the first: the first stage margin is larger than the
    /// skid margin, which is not overridden, and the latency budget is not
    /// zero.
    pub fn stages(&self, ticks: u64) -> bool {
        self.skid_latency_budget_ns != 0
            && self.skid_margin_override.is_none()
            && self.first_stage_margin() > self.skid_margin()
            && ticks > self.first_stage_margin() + SINGLESTEP_TIMEOUT_RCBS
    }

    /// Whether a precise event's notification, due `notification` RCBs from
    /// its programming and `margin` RCBs short of its target, is programmed
    /// halfway instead, at `notification / 2`. Its stop then programs the rest
    /// the same way, until the notification is due at most half its margin
    /// ahead ([`HALVING_STOP_DIVISOR`]).
    ///
    /// The kernel can absorb an overflow without notifying it. A sampling
    /// counter that passed its period while its thread was switched in, but
    /// whose overflow interrupt had not been handled when the thread was
    /// switched out, is reprogrammed at the next switch-in for the following
    /// period, and the overflow that period consumed raises no notification:
    /// arm64's `armpmu_start` and x86's `x86_pmu_start` both ignore what the
    /// period setter returns. The counter's next overflow comes one period
    /// later. A late interrupt widens the window, as in a virtual machine,
    /// where one PMU interrupt in a few thousand arrived a whole period late.
    /// With the period halved, one absorbed overflow still notifies at the
    /// whole distance, `margin` short of the target, instead of a period past
    /// it. The last programming is whole, and its period is at most half the
    /// margin, so one absorbed overflow of it notifies at most twice that
    /// period from the programming: at least half the margin short of the
    /// target, which leaves half the margin for the interrupt's skid. Each
    /// halving adds one notification stop; the delivery point is unchanged,
    /// as with staging (see [`Self::stages`]).
    ///
    /// No notification is halved under a skid margin override, as none is
    /// staged, nor one whose half an artificial notification would replace.
    pub fn halves(&self, notification: u64, margin: u64) -> bool {
        self.halve_stages
            && self.skid_margin_override.is_none()
            && notification / 2 > SINGLESTEP_TIMEOUT_RCBS
            && notification.saturating_mul(HALVING_STOP_DIVISOR) > margin.max(self.skid_margin())
    }

    /// The margin of the second stage of a staged precise event (see
    /// [`Self::stages`]), whose first stage's notification came `rcbs` RCBs
    /// and `elapsed_ns` nanoseconds after its programming: the RCBs retired
    /// in [`Self::skid_latency_budget_ns`] at that rate, but at least the
    /// skid margin and at most the first stage margin. Without an elapsed
    /// time, as when the notification's sample record is missing, it is the
    /// skid margin.
    ///
    /// The elapsed time runs from the programming, before the guest resumed,
    /// to the interrupt, so it can only overstate the time the guest ran,
    /// and the rate can only be understated, to the skid margin at least.
    pub fn second_stage_margin(&self, rcbs: u64, elapsed_ns: Option<u64>) -> u64 {
        let floor = self.skid_margin();
        let Some(elapsed_ns) = elapsed_ns.filter(|&elapsed_ns| elapsed_ns > 0) else {
            return floor;
        };
        let margin = (u128::from(rcbs) * u128::from(self.skid_latency_budget_ns))
            .div_ceil(u128::from(elapsed_ns));
        u64::try_from(margin)
            .unwrap_or(u64::MAX)
            .clamp(floor, self.first_stage_margin().max(floor))
    }

    /// Emits the single canonical [`SKID_OVERSHOOT_MARKER`] line to stderr.
    ///
    /// This is called at every site that detects the RCB-fallback preemption
    /// landing past its programmed target, so the overshoot signal has exactly
    /// one greppable shape regardless of which layer noticed it. It reports the
    /// counter value actually observed, the intended target, the skid margin in
    /// effect (the CPU-specific constant whose tuning determines how often this
    /// fires), and the resulting overshoot.
    pub fn emit_skid_overshoot_marker(&self, rcb_actual: u64, rcb_target: u64) {
        eprintln!(
            "{}",
            self.format_skid_overshoot_marker(rcb_actual, rcb_target)
        );
    }

    /// Single decision-and-record site for a skid overshoot: iff the interrupt
    /// was delivered *past* the programmed target (`rcb_actual > rcb_target`),
    /// emit the canonical [`SKID_OVERSHOOT_MARKER`] line **and** increment the
    /// process-global witness counter via [`crate::record_skid_overshoot`],
    /// then return `true`. A non-overshoot (`rcb_actual <= rcb_target`) records
    /// nothing and returns `false`.
    ///
    /// `TimerImpl::record_late_delivery`, the late-delivery guard of
    /// `TimerImpl::attempt_single_step`, is the sole runtime caller, so a
    /// unit test that drives real `(actual, target)` pairs through this
    /// method exercises exactly the behaviour the supervisor runs — a
    /// genuine overshoot causes exactly one witness record — without needing a
    /// live guest or PMU. The boolean return is what makes that behaviour
    /// (not merely the marker arithmetic) observable in a test.
    pub fn record_overshoot_if_past_target(&self, rcb_actual: u64, rcb_target: u64) -> bool {
        if rcb_actual > rcb_target {
            self.emit_skid_overshoot_marker(rcb_actual, rcb_target);
            // Structural, in-process signal (a guest cannot forge it) so an
            // in-process classifier can causally attribute a divergence to skid.
            crate::record_skid_overshoot();
            true
        } else {
            false
        }
    }

    /// Decision-and-record site for the notification of a precise event,
    /// before any step: iff the notification found the guest at or past the
    /// target branch, emit the canonical [`SKID_OVERSHOOT_MARKER`] line,
    /// increment the process-global witness counter, and return `true`. This
    /// holds for every instruction offset, 0 included. The counter counts
    /// only retired conditional branches, so the guest may have run any
    /// number of instructions past the target branch before the notification
    /// stopped it. Single steps only move forward, so neither the target's
    /// first instruction nor an offset counted from there can be reached:
    /// the event is delivered at the observed counter instead, as a late
    /// notification is. The instruction offset does not affect the decision.
    pub fn record_offset_notification_at_or_past_target(
        &self,
        rcb_actual: u64,
        rcb_target: u64,
        _instr_offset: u64,
    ) -> bool {
        if rcb_actual >= rcb_target {
            self.emit_skid_overshoot_marker(rcb_actual, rcb_target);
            crate::record_skid_overshoot();
            true
        } else {
            false
        }
    }

    /// Single decision-and-record site for a precise event that another
    /// Tool-observable stop overtook: iff the guest had already reached the
    /// event's delivery point, emit the canonical [`SKID_OVERSHOOT_MARKER`]
    /// line, increment the process-global witness counter, and return `true`.
    ///
    /// Unlike a late delivery, the event itself is lost here, so reaching the
    /// delivery point exactly already counts: the event was due before the
    /// stop. With an instruction offset the delivery point lies some
    /// instructions past the target branch, and the counter cannot show how
    /// many instructions the guest ran past that branch before the stop, so
    /// any stop at or past the target may have passed the delivery point and
    /// is recorded too (see [`target_reached`]). The runtime callers are
    /// reverie-ptrace's `TimerImpl::commit_missed`, for a stop that retires the
    /// event, and reverie-kvm's preemption timer, for an exit at which a precise
    /// request's target was reached: such an exit does not stop the guest at
    /// the delivery point, so even an exact arrival there is late.
    pub fn record_missed_if_target_reached(&self, rcb_actual: u64, rcb_target: u64) -> bool {
        let reached = target_reached(rcb_actual, rcb_target);
        if reached {
            self.emit_skid_overshoot_marker(rcb_actual, rcb_target);
            crate::record_skid_overshoot();
        }
        reached
    }

    /// Formats the canonical [`SKID_OVERSHOOT_MARKER`] line. Split out from
    /// [`Self::emit_skid_overshoot_marker`] so the exact shape is unit-testable
    /// without capturing process stderr.
    pub fn format_skid_overshoot_marker(&self, rcb_actual: u64, rcb_target: u64) -> String {
        let overshoot = rcb_actual.saturating_sub(rcb_target);
        let mut line = format!(
            "{} rcb_actual={} rcb_target={} skid_margin={} overshoot={}",
            SKID_OVERSHOOT_MARKER,
            rcb_actual,
            rcb_target,
            self.skid_margin(),
            overshoot,
        );
        // Supervisor-only witness nonce (see [`WITNESS_TOKEN_ENV`]): stamps the
        // marker so a downstream retry gate can authenticate it as genuinely
        // supervisor-emitted rather than guest-printed. Read from the env at emit
        // time; the emit path is rare, so the lookup cost is irrelevant.
        if let Ok(token) = std::env::var(WITNESS_TOKEN_ENV)
            && !token.is_empty()
        {
            line.push_str(" witness=");
            line.push_str(&token);
        }
        line
    }

    /// The event needed to configure the PMU and observe RCBs.
    pub fn rcb_event(&self) -> Event {
        Event::Raw(self.rcb_event)
    }

    /// Returns the raw perf event selector for retired conditional branches.
    pub fn raw_rcb_event(&self) -> u64 {
        self.rcb_event
    }
}

/// Installs the PMU configuration used by subsequently created ptrace timers.
///
/// Returns the supplied configuration if a timer has already initialized the process-wide
/// configuration. Callers should install overrides before spawning a `reverie_ptrace::Tracer`.
pub fn set_pmu_config(config: PmuConfig) -> Result<(), PmuConfig> {
    PMU_STATE.set(config)
}

/// Records `skid_margin` as the margin of the PMU configuration this process
/// builds on first use, without reading this host's CPUID: a tool can accept
/// a margin before it knows whether the host has a profile, and a host with
/// none is refused only when a timer needs one.
///
/// Returns `skid_margin` back, recording nothing, once a margin was recorded
/// or the configuration was built or set, because it would then be lost.
/// Record it before spawning a `reverie_ptrace::Tracer`.
pub fn set_skid_margin_override(skid_margin: u64) -> Result<(), u64> {
    PMU_STATE.set_skid_margin(skid_margin)
}

/// Whether this host's CPU has a PMU profile, the precondition for a ptrace
/// timer. It only reads CPUID and the profile table: it builds no
/// configuration, applies no override and writes nothing, so a tool can ask
/// before it starts and disable or refuse its timeslice rather than run
/// without the timer it asked for.
#[cfg(target_arch = "x86_64")]
pub fn host_pmu_profile() -> Result<(), PmuValidationError> {
    let features = raw_cpuid::CpuId::new()
        .get_feature_info()
        .ok_or(PmuValidationError::CouldNotReadCpuInfo)?;
    PmuConfig::for_family_model(features.family_id(), features.model_id()).map(drop)
}

/// The `MIDR_EL1` of every CPU Linux lists (`cpuN`), `None` for one whose
/// MIDR cannot be read: Linux removes an offline CPU's `regs/identification`
/// and shows an empty `midr_el1` for one that never came up. A CPU that comes
/// online later is not seen. A big.LITTLE host lists more than one part.
#[cfg(target_arch = "aarch64")]
fn host_midrs() -> Vec<Option<u64>> {
    let Ok(cpus) = std::fs::read_dir("/sys/devices/system/cpu") else {
        return Vec::new();
    };
    let is_cpu = |name: &str| {
        name.strip_prefix("cpu")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    cpus.filter_map(Result::ok)
        .filter(|cpu| cpu.file_name().to_str().is_some_and(is_cpu))
        .map(|cpu| {
            let path = cpu.path().join("regs/identification/midr_el1");
            parse_midr(&std::fs::read_to_string(path).ok()?)
        })
        .collect()
}

/// A `midr_el1` file's value, which Linux prints as `0x%016llx\n`
/// (`CPUREGS_ATTR_RO`, arch/arm64/kernel/cpuinfo.c). An empty file, for a CPU
/// that never came up, is `None`.
#[cfg(target_arch = "aarch64")]
fn parse_midr(text: &str) -> Option<u64> {
    u64::from_str_radix(text.trim().strip_prefix("0x")?, 16).ok()
}

/// The BR_RETIRED skid margin for a host whose CPUs have these `MIDR_EL1`
/// values: the largest of their margins, where a part without a measured
/// margin, or a MIDR that could not be read, counts as
/// [`AARCH64_UNKNOWN_SKID_MARGIN`], as does a host with no CPUs listed.
#[cfg(target_arch = "aarch64")]
fn aarch64_skid_margin(midrs: &[Option<u64>]) -> u64 {
    const ARM: u64 = 0x41;
    const NEOVERSE_V2: u64 = 0xd4f;
    let part_margin = |midr: Option<u64>| match midr.map(|m| ((m >> 24) & 0xff, (m >> 4) & 0xfff)) {
        Some((ARM, NEOVERSE_V2)) => NEOVERSE_V2_SKID_MARGIN,
        _ => AARCH64_UNKNOWN_SKID_MARGIN,
    };
    midrs
        .iter()
        .map(|&midr| part_margin(midr))
        .max()
        .unwrap_or(AARCH64_UNKNOWN_SKID_MARGIN)
}

// The skid margins below were measured by arming an overflow signal on a
// ptraced task and reading how far past the period it stopped, with periods of
// 1e4 to 1e6 branches.

/// Arm Neoverse V2: about twice the largest skid seen. On bare metal an
/// overflow armed on a ptraced loop stopped at most 194 branches past its
/// period (1,200 samples, idle and with every CPU busy), and the timer's own
/// events overshot by at most 245 with a margin of 1 (2,001 events over four
/// programs). In a KVM guest whose virtual PMU reports this core, the timer's
/// own events skidded by at most 379 (358 events, idle and loaded). Every
/// margin step costs single steps of about four instructions each, as arm64
/// has no block step.
#[cfg(target_arch = "aarch64")]
const NEOVERSE_V2_SKID_MARGIN: u64 = 750;

/// Any other core: more than twice the largest skid measured on any core,
/// Cortex-A78C's 1,301.
#[cfg(target_arch = "aarch64")]
const AARCH64_UNKNOWN_SKID_MARGIN: u64 = 2_700;

#[cfg(target_arch = "aarch64")]
const _: () = assert!(
    NEOVERSE_V2_SKID_MARGIN <= LARGEST_TABLE_SKID_MARGIN
        && AARCH64_UNKNOWN_SKID_MARGIN <= LARGEST_TABLE_SKID_MARGIN
);

/// Every aarch64 CPU gets a configuration ([`PmuConfig::new`]).
#[cfg(target_arch = "aarch64")]
pub fn host_pmu_profile() -> Result<(), PmuValidationError> {
    Ok(())
}

/// [`set_skid_margin_override`] against `slot`, with `config_built` saying
/// whether the configuration it would change exists already.
#[doc(hidden)]
pub fn record_skid_margin(
    slot: &OnceLock<u64>,
    config_built: bool,
    skid_margin: u64,
) -> Result<(), u64> {
    if config_built {
        return Err(skid_margin);
    }
    slot.set(skid_margin)
}

/// Whether a stop at `rcb_actual` may have reached the delivery point of a
/// precise event whose target branch is `rcb_target`. That holds at the
/// target itself with or without an instruction offset: with one, the stop
/// has run an unknown number of instructions past the target branch, each
/// of which may be one of the offset's, so fewer further branches than
/// offset instructions do not show that the delivery point is still ahead.
/// See [`PmuConfig::record_missed_if_target_reached`].
#[doc(hidden)]
pub fn target_reached(rcb_actual: u64, rcb_target: u64) -> bool {
    rcb_actual >= rcb_target
}

#[cfg(all(test, target_arch = "aarch64"))]
mod aarch64_tests {
    use super::*;

    const NEOVERSE_V2: Option<u64> = Some(0x410f_d4f0);
    // Cortex-A78C, which has no measured margin of its own.
    const CORTEX_A78C: Option<u64> = Some(0x410f_d4b2);

    #[test]
    fn neoverse_v2_takes_its_measured_margin() {
        assert_eq!(
            aarch64_skid_margin(&[NEOVERSE_V2; 4]),
            NEOVERSE_V2_SKID_MARGIN
        );
    }

    #[test]
    fn a_host_with_several_parts_takes_the_largest_margin() {
        assert_eq!(
            aarch64_skid_margin(&[NEOVERSE_V2, CORTEX_A78C, NEOVERSE_V2]),
            AARCH64_UNKNOWN_SKID_MARGIN
        );
    }

    #[test]
    fn an_unread_cpu_or_no_cpus_take_the_unknown_margin() {
        assert_eq!(
            aarch64_skid_margin(&[NEOVERSE_V2, None]),
            AARCH64_UNKNOWN_SKID_MARGIN
        );
        assert_eq!(aarch64_skid_margin(&[]), AARCH64_UNKNOWN_SKID_MARGIN);
    }

    #[test]
    fn a_midr_parses_as_linux_prints_it() {
        assert_eq!(parse_midr("0x00000000410fd4f0\n"), NEOVERSE_V2);
        assert_eq!(parse_midr(""), None);
        assert_eq!(parse_midr("410fd4f0\n"), None);
    }

    #[test]
    fn intel_and_amd_hosts_are_refused_as_unqualified_architecture() {
        for (vendor, family, model) in [("GenuineIntel", 0x06, 0x8F), ("AuthenticAMD", 0x1A, 0x11)]
        {
            assert_eq!(
                qualify_host(vendor, family, model),
                Err(UnqualifiedReason::UnqualifiedArchitecture),
                "{vendor} {family:#x} {model:#x}"
            );
        }
    }

    #[test]
    fn resolve_host_clock_is_refused_as_unqualified_architecture() {
        assert_eq!(
            resolve_host_clock(),
            Err(UnqualifiedReason::UnqualifiedArchitecture)
        );
    }

    #[test]
    fn the_second_stage_leaves_room_for_400_ns() {
        assert_eq!(DEFAULT_SKID_LATENCY_BUDGET_NS, 400);
        // Without any override, which would turn staging off, and with a
        // skid margin below the budget's margin for the measured loop.
        let config = PmuConfig {
            skid_margin: 750,
            skid_margin_override: None,
            skid_latency_budget_ns: DEFAULT_SKID_LATENCY_BUDGET_NS,
            ..PmuConfig::new().expect("every aarch64 CPU has a configuration")
        };
        assert!(config.stages(1_000_000));
        // 2.1 RCBs per ns, a measured spin loop: 840 RCBs, rounded up.
        assert_eq!(config.second_stage_margin(2_100_000, Some(1_000_000)), 840);
        assert_eq!(config.second_stage_margin(2_100_001, Some(1_000_000)), 841);
        // A slower loop takes the skid margin.
        assert_eq!(config.second_stage_margin(1_000_000, Some(1_000_000)), 750);
        // 50 RCBs per ns would need 20,000: no closer than the first stage.
        assert_eq!(
            config.second_stage_margin(50_000_000, Some(1_000_000)),
            config.first_stage_margin()
        );
    }
}

/// The key a pinned history clock compares: a configuration's raw event and
/// what it counts ([`PmuConfig::clock_key`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ClockKey {
    /// The raw perf event selector.
    pub raw_event: u64,
    /// What the event counts, if that is established.
    pub metric: Option<RcbMetric>,
}

/// A host whose PMU profile's metric is established, so that the RCB
/// coordinates it counts can be recorded and replayed as that metric.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QualifiedClock {
    /// What the host's event counts.
    pub metric: RcbMetric,
    /// The host's raw event selector.
    pub raw_event: u64,
    /// The CPUID vendor string.
    pub vendor: String,
    /// The CPUID family.
    pub family: u8,
    /// The CPUID model.
    pub model: u8,
}

impl QualifiedClock {
    /// The key a qualified history clock pins.
    pub fn key(&self) -> ClockKey {
        ClockKey {
            raw_event: self.raw_event,
            metric: Some(self.metric),
        }
    }
}

/// Why a host's RCB coordinates are not qualified as a known metric.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnqualifiedReason {
    /// CPUID could not be read.
    CpuInfoUnreadable,
    /// The vendor and family are not a pair the profile table describes.
    VendorFamilyNotInTable {
        /// The CPUID vendor string.
        vendor: String,
        /// The CPUID family.
        family: u8,
    },
    /// The model has no profile.
    ModelNotInTable {
        /// The CPUID family.
        family: u8,
        /// The CPUID model.
        model: u8,
    },
    /// The model's profile exists, but what its event counts is not established.
    MetricNotEstablished {
        /// The CPUID family.
        family: u8,
        /// The CPUID model.
        model: u8,
    },
    /// This architecture's branch event is not qualified.
    UnqualifiedArchitecture,
}

impl std::fmt::Display for UnqualifiedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CpuInfoUnreadable => write!(f, "cpuid-unreadable"),
            Self::VendorFamilyNotInTable { vendor, family } => {
                write!(f, "vendor-family-not-in-table:{vendor}:{family:#x}")
            }
            Self::ModelNotInTable { family, model } => {
                write!(f, "model-not-in-table:{family:#x}:{model:#x}")
            }
            Self::MetricNotEstablished { family, model } => {
                write!(f, "metric-not-established:{family:#x}:{model:#x}")
            }
            Self::UnqualifiedArchitecture => write!(f, "unqualified-architecture"),
        }
    }
}

/// Classifies a host from its CPUID vendor, family and model against the
/// profile table. Pure: it builds, installs and records nothing.
pub fn qualify_host(
    vendor: &str,
    family_id: u8,
    model_id: u8,
) -> Result<QualifiedClock, UnqualifiedReason> {
    if let Some(reason) = pmu_arch_refusal() {
        return Err(reason);
    }
    if !pmu_vendor_has_family(vendor, family_id) {
        return Err(UnqualifiedReason::VendorFamilyNotInTable {
            vendor: vendor.to_owned(),
            family: family_id,
        });
    }
    let profile = pmu_profile_for_family_model(family_id, model_id).ok_or(
        UnqualifiedReason::ModelNotInTable {
            family: family_id,
            model: model_id,
        },
    )?;
    let metric = pmu_profile_metric(&profile).ok_or(UnqualifiedReason::MetricNotEstablished {
        family: family_id,
        model: model_id,
    })?;
    Ok(QualifiedClock {
        metric,
        raw_event: profile.raw_rcb_event(),
        vendor: vendor.to_owned(),
        family: family_id,
        model: model_id,
    })
}

/// [`qualify_host`] for this host. It only reads CPUID: it builds, installs
/// and records no configuration, so it never prevents a later
/// [`set_skid_margin_override`].
#[cfg(target_arch = "x86_64")]
pub fn resolve_host_clock() -> Result<QualifiedClock, UnqualifiedReason> {
    let cpuid = raw_cpuid::CpuId::new();
    let vendor = cpuid
        .get_vendor_info()
        .ok_or(UnqualifiedReason::CpuInfoUnreadable)?;
    let features = cpuid
        .get_feature_info()
        .ok_or(UnqualifiedReason::CpuInfoUnreadable)?;
    qualify_host(vendor.as_str(), features.family_id(), features.model_id())
}

/// No aarch64 branch event is qualified for recorded histories.
#[cfg(target_arch = "aarch64")]
pub fn resolve_host_clock() -> Result<QualifiedClock, UnqualifiedReason> {
    Err(UnqualifiedReason::UnqualifiedArchitecture)
}

/// Why a qualified clock cannot be pinned, or a configuration installed, in a
/// [`PmuState`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PinRefusal {
    /// The installed configuration counts a different event or metric than
    /// the qualified host clock.
    InstalledDiffers {
        /// The installed configuration's key.
        installed: ClockKey,
        /// The qualified key.
        qualified: ClockKey,
    },
    /// Another key is already pinned.
    PinnedDiffers {
        /// The pinned key.
        pinned: ClockKey,
        /// The key asked for.
        qualified: ClockKey,
    },
}

impl std::fmt::Display for PinRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InstalledDiffers {
                installed,
                qualified,
            } => write!(
                f,
                "the installed PMU configuration ({installed:?}) is not the host's qualified clock ({qualified:?})"
            ),
            Self::PinnedDiffers { pinned, qualified } => write!(
                f,
                "the PMU clock is already pinned to {pinned:?}, not {qualified:?}"
            ),
        }
    }
}

/// A read-only qualification of a clock key against a [`PmuState`]. It
/// authorizes nothing until [`PmuState::commit_pin`] rechecks and pins it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinTicket {
    key: ClockKey,
}

impl PinTicket {
    /// The key this ticket would pin.
    pub fn key(&self) -> ClockKey {
        self.key
    }
}

/// The PMU configuration, recorded margin and pinned history clock of a
/// process, under one lock.
///
/// Every check-then-publish (installing the configuration lazily or
/// explicitly, recording a margin, pinning a clock key) holds `pinned`'s lock,
/// so they linearize: once a key is pinned no configuration with another key
/// is installed, and a key is pinned only if the installed configuration, if
/// any, has it. The installed configuration is published while the lock is
/// held and never changes, so reading it takes no lock. Building a
/// configuration and reading the recorded margin take no lock either, so a
/// constructor run in a forked child never waits for it.
pub struct PmuState {
    pinned: Mutex<Option<ClockKey>>,
    installed: OnceLock<PmuConfig>,
    margin: OnceLock<u64>,
}

impl PmuState {
    /// An empty state: no configuration, margin or pin.
    pub const fn new() -> Self {
        Self {
            pinned: Mutex::new(None),
            installed: OnceLock::new(),
            margin: OnceLock::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<ClockKey>> {
        // Nothing under the lock panics, so a poisoned lock still holds a
        // consistent key.
        self.pinned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The installed configuration, without taking the lock.
    pub fn installed(&self) -> Option<&PmuConfig> {
        self.installed.get()
    }

    /// The pinned clock key, if any.
    pub fn pinned(&self) -> Option<ClockKey> {
        *self.lock()
    }

    /// `config` with the recorded margin applied, as the last override, without
    /// taking the lock.
    pub fn with_recorded_margin(&self, config: PmuConfig) -> PmuConfig {
        match self.margin.get() {
            Some(&margin) => config.with_skid_margin_override(margin),
            None => config,
        }
    }

    /// The installed configuration, or `build`'s, installed now. `build` runs
    /// outside the lock. Under it, a configuration another thread installed
    /// first wins, one whose key differs from the pinned key is not installed
    /// (`None`), and the margin recorded by then is applied last, so a margin
    /// [`Self::set_skid_margin`] accepted while `build` ran is not lost.
    pub fn get_or_install(&self, build: impl FnOnce() -> Option<PmuConfig>) -> Option<&PmuConfig> {
        if let Some(config) = self.installed.get() {
            return Some(config);
        }
        let candidate = build();
        let pinned = self.lock();
        if let Some(config) = self.installed.get() {
            return Some(config);
        }
        let candidate = candidate?;
        if pinned.is_some_and(|key| key != candidate.clock_key()) {
            return None;
        }
        let candidate = self.with_recorded_margin(candidate);
        // Only this lock's holder installs, and nothing is installed yet.
        let installed = self.installed.set(candidate);
        debug_assert!(installed.is_ok());
        drop(pinned);
        self.installed.get()
    }

    /// Installs `config` as given, its own margin included. Returns it back if
    /// a configuration is installed already or its key is not the pinned key.
    pub fn set(&self, config: PmuConfig) -> Result<(), PmuConfig> {
        let pinned = self.lock();
        if self.installed.get().is_some() || pinned.is_some_and(|key| key != config.clock_key()) {
            return Err(config);
        }
        let result = self.installed.set(config);
        drop(pinned);
        result
    }

    /// Records `skid_margin` for the configuration this state installs
    /// lazily. Returns it back, recording nothing, once a configuration is
    /// installed or a margin was recorded, as [`set_skid_margin_override`]
    /// always did. A pinned key does not prevent it.
    pub fn set_skid_margin(&self, skid_margin: u64) -> Result<(), u64> {
        let _pinned = self.lock();
        record_skid_margin(&self.margin, self.installed.get().is_some(), skid_margin)
    }

    /// Checks, without changing anything, that `qualified` can be pinned: the
    /// installed configuration, if any, has its key, and no other key is
    /// pinned.
    pub fn qualify(&self, qualified: &QualifiedClock) -> Result<PinTicket, PinRefusal> {
        let pinned = self.lock();
        self.check(&pinned, qualified.key())
    }

    /// Pins `ticket`'s key after rechecking it under the lock. Pinning the
    /// same key again succeeds.
    pub fn commit_pin(&self, ticket: PinTicket) -> Result<(), PinRefusal> {
        let mut pinned = self.lock();
        self.check(&pinned, ticket.key)?;
        *pinned = Some(ticket.key);
        Ok(())
    }

    fn check(&self, pinned: &Option<ClockKey>, key: ClockKey) -> Result<PinTicket, PinRefusal> {
        if let Some(installed) = self.installed.get()
            && installed.clock_key() != key
        {
            return Err(PinRefusal::InstalledDiffers {
                installed: installed.clock_key(),
                qualified: key,
            });
        }
        if let Some(pinned) = *pinned
            && pinned != key
        {
            return Err(PinRefusal::PinnedDiffers {
                pinned,
                qualified: key,
            });
        }
        Ok(PinTicket { key })
    }
}

impl Default for PmuState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod clock_state_tests {
    use super::*;

    fn profile(family: u8, model: u8) -> PmuConfig {
        PmuConfig::try_from_family_model(family, model).expect("a model in the profile table")
    }

    #[test]
    fn profile_metric_conversion_preserves_stable_ids() {
        let source = crate::pmu::RcbMetric::ConditionalBranchesRetiredUserV1;
        let converted = RcbMetric::from(source);
        match source {
            crate::pmu::RcbMetric::ConditionalBranchesRetiredUserV1 => {
                assert_eq!(converted, RcbMetric::ConditionalBranchesRetiredUserV1);
            }
        }
        assert_eq!(converted.id(), source.id());
        assert_eq!(RcbMetric::from_id(source.id()), Some(converted));
        assert_eq!(RcbMetric::from_id("rcb:unknown:v0"), None);
    }

    fn amd() -> QualifiedClock {
        qualify_host("AuthenticAMD", 0x1A, 0x11).unwrap()
    }

    #[test]
    fn qualified_hosts_share_one_metric_across_raw_events() {
        let metric = RcbMetric::ConditionalBranchesRetiredUserV1;
        for (vendor, family, model, raw_event) in [
            ("GenuineIntel", 0x06, 0x8F, 0x5111c4),
            ("GenuineIntel", 0x06, 0x55, 0x5101c4),
            ("AuthenticAMD", 0x1A, 0x11, 0x5100d1),
            ("AuthenticAMD", 0x19, 0xA0, 0x5100d1),
        ] {
            let clock = qualify_host(vendor, family, model).unwrap();
            assert_eq!(clock.metric, metric, "{vendor} {family:#x} {model:#x}");
            assert_eq!(
                clock.raw_event, raw_event,
                "{vendor} {family:#x} {model:#x}"
            );
        }
        assert_eq!(metric.id(), "rcb:cond-retired:user:v1");
        assert_eq!(RcbMetric::from_id(metric.id()), Some(metric));
        assert_eq!(RcbMetric::from_id("rcb:cond-retired:user:v2"), None);
    }

    #[test]
    fn unqualified_hosts_are_named() {
        use UnqualifiedReason::*;
        for (vendor, family, model, reason) in [
            (
                "GenuineIntel",
                0x06,
                0x97,
                ModelNotInTable {
                    family: 0x06,
                    model: 0x97,
                },
            ),
            (
                "GenuineIntel",
                0x06,
                0x9A,
                ModelNotInTable {
                    family: 0x06,
                    model: 0x9A,
                },
            ),
            (
                "GenuineIntel",
                0x06,
                0xB7,
                ModelNotInTable {
                    family: 0x06,
                    model: 0xB7,
                },
            ),
            (
                "GenuineIntel",
                0x06,
                0xBA,
                ModelNotInTable {
                    family: 0x06,
                    model: 0xBA,
                },
            ),
            (
                "GenuineIntel",
                0x06,
                0xBF,
                ModelNotInTable {
                    family: 0x06,
                    model: 0xBF,
                },
            ),
            (
                "GenuineIntel",
                0x06,
                0x86,
                MetricNotEstablished {
                    family: 0x06,
                    model: 0x86,
                },
            ),
            (
                "GenuineIntel",
                0x06,
                0x01,
                ModelNotInTable {
                    family: 0x06,
                    model: 0x01,
                },
            ),
            (
                "AuthenticAMD",
                0x06,
                0x55,
                VendorFamilyNotInTable {
                    vendor: "AuthenticAMD".into(),
                    family: 0x06,
                },
            ),
            (
                "GenuineIntel",
                0x19,
                0x11,
                VendorFamilyNotInTable {
                    vendor: "GenuineIntel".into(),
                    family: 0x19,
                },
            ),
            (
                "HygonGenuine",
                0x18,
                0x00,
                VendorFamilyNotInTable {
                    vendor: "HygonGenuine".into(),
                    family: 0x18,
                },
            ),
        ] {
            assert_eq!(qualify_host(vendor, family, model), Err(reason));
        }
    }

    #[test]
    fn an_installed_profile_of_another_model_is_not_the_hosts_clock() {
        let state = PmuState::new();
        let spr = profile(0x06, 0x8F);
        assert_ne!(spr.clock_key(), amd().key());
        assert_eq!(state.set(spr.clone()), Ok(()));
        assert_eq!(
            state.qualify(&amd()),
            Err(PinRefusal::InstalledDiffers {
                installed: spr.clock_key(),
                qualified: amd().key(),
            })
        );
    }

    #[test]
    fn resolving_and_qualifying_install_nothing() {
        let before = PMU_STATE.installed().is_some();
        let _ = resolve_host_clock();
        assert_eq!(PMU_STATE.installed().is_some(), before);
        let state = PmuState::new();
        let ticket = state.qualify(&amd()).unwrap();
        assert!(state.installed().is_none());
        assert_eq!(state.pinned(), None);
        assert_eq!(state.set_skid_margin(500), Ok(()));
        assert_eq!(state.commit_pin(ticket), Ok(()));
        assert!(state.installed().is_none());
    }

    // S1: a configuration installed between qualification and commit wins,
    // and the commit is refused.
    #[test]
    fn a_profile_installed_after_qualification_refuses_the_commit() {
        let state = PmuState::new();
        let ticket = state.qualify(&amd()).unwrap();
        let other = profile(0x06, 0x55);
        assert_eq!(state.set(other.clone()), Ok(()));
        assert_eq!(
            state.commit_pin(ticket),
            Err(PinRefusal::InstalledDiffers {
                installed: other.clock_key(),
                qualified: amd().key(),
            })
        );
        assert_eq!(state.pinned(), None);
        assert_eq!(state.installed(), Some(&other));
    }

    // S2: once pinned, another key is not installed, explicitly or lazily.
    #[test]
    fn a_pin_refuses_another_key() {
        let state = PmuState::new();
        state.commit_pin(state.qualify(&amd()).unwrap()).unwrap();
        let other = profile(0x06, 0x55);
        assert_eq!(state.set(other.clone()), Err(other.clone()));
        assert_eq!(state.get_or_install(|| Some(other)), None);
        assert!(state.installed().is_none());
        assert_eq!(
            state.get_or_install(|| Some(profile(0x1A, 0x11))),
            Some(&profile(0x1A, 0x11))
        );
    }

    // S3: an installed configuration of another key cannot be qualified.
    #[test]
    fn an_already_installed_other_key_is_not_qualified() {
        let state = PmuState::new();
        state.set(profile(0x06, 0x55)).unwrap();
        assert!(matches!(
            state.qualify(&amd()),
            Err(PinRefusal::InstalledDiffers { .. })
        ));
    }

    // S4: a lazy install of another key after a pin installs nothing.
    #[test]
    fn a_lazy_install_of_another_key_after_a_pin_installs_nothing() {
        let state = PmuState::new();
        state.commit_pin(state.qualify(&amd()).unwrap()).unwrap();
        assert_eq!(state.get_or_install(|| Some(profile(0x06, 0x8F))), None);
        assert!(state.installed().is_none());
        assert_eq!(state.pinned(), Some(amd().key()));
    }

    // S5: the same key can be pinned and used again.
    #[test]
    fn the_same_key_is_pinned_and_used_repeatedly() {
        let state = PmuState::new();
        let ticket = state.qualify(&amd()).unwrap();
        assert_eq!(state.commit_pin(ticket), Ok(()));
        assert_eq!(state.commit_pin(ticket), Ok(()));
        let config = profile(0x1A, 0x11);
        assert_eq!(state.get_or_install(|| Some(config.clone())), Some(&config));
        assert_eq!(state.qualify(&amd()), Ok(ticket));
        assert_eq!(state.set(config.clone()), Err(config));
    }

    // S6: a pin does not stop the first margin override, which the lazy
    // install then applies.
    #[test]
    fn a_pin_leaves_the_margin_override_open() {
        let state = PmuState::new();
        state.commit_pin(state.qualify(&amd()).unwrap()).unwrap();
        assert_eq!(state.set_skid_margin(500), Ok(()));
        assert!(state.installed().is_none());
        let installed = state.get_or_install(|| Some(profile(0x1A, 0x11))).unwrap();
        assert_eq!(installed.skid_margin(), 500);
        assert_eq!(installed.clock_key(), amd().key());
    }

    // M1: a margin is recorded once, before installation; a second, equal or
    // not, is refused, as `set_skid_margin_override` always did.
    #[test]
    fn a_second_margin_is_refused_before_installation() {
        let state = PmuState::new();
        assert_eq!(state.set_skid_margin(500), Ok(()));
        assert_eq!(state.set_skid_margin(500), Err(500));
        assert_eq!(state.set_skid_margin(700), Err(700));
        let installed = state.get_or_install(|| Some(profile(0x1A, 0x11))).unwrap();
        assert_eq!(installed.skid_margin(), 500);
        assert_eq!(state.set_skid_margin(800), Err(800));
    }

    // M2: a margin accepted while a lazy candidate is being built is applied
    // when the candidate is installed.
    #[test]
    fn a_margin_accepted_during_a_lazy_build_is_installed() {
        let state = PmuState::new();
        let installed = state
            .get_or_install(|| {
                let candidate = state.with_recorded_margin(profile(0x1A, 0x11));
                assert_eq!(candidate.skid_margin(), 2_000);
                assert_eq!(state.set_skid_margin(500), Ok(()));
                Some(candidate)
            })
            .unwrap();
        assert_eq!(installed.skid_margin(), 500);
        assert_eq!(state.set_skid_margin(600), Err(600));
    }

    // An explicit configuration keeps its own margin.
    #[test]
    fn an_explicit_configuration_keeps_its_margin() {
        let state = PmuState::new();
        assert_eq!(state.set_skid_margin(500), Ok(()));
        state.set(profile(0x1A, 0x11)).unwrap();
        assert_eq!(state.installed().unwrap().skid_margin(), 2_000);
    }

    // Racing an explicit install of another key against a commit, from two
    // threads: whichever wins, no configuration of another key coexists with
    // the pin.
    #[test]
    fn a_racing_install_and_commit_never_leave_a_pin_with_another_key() {
        for _ in 0..200 {
            let state = std::sync::Arc::new(PmuState::new());
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let ticket = state.qualify(&amd()).unwrap();
            let setter = {
                let (state, barrier) = (state.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    state.set(profile(0x06, 0x55)).is_ok()
                })
            };
            barrier.wait();
            let committed = state.commit_pin(ticket).is_ok();
            let installed = setter.join().unwrap();
            assert!(
                committed != installed,
                "committed {committed}, installed {installed}"
            );
            if committed {
                assert!(state.installed().is_none());
                assert_eq!(state.pinned(), Some(amd().key()));
            } else {
                assert_eq!(
                    state.installed().map(PmuConfig::clock_key),
                    Some(profile(0x06, 0x55).clock_key())
                );
                assert_eq!(state.pinned(), None);
            }
        }
    }

    // F2 and F3: while another thread holds the process's PMU state lock, a
    // child of `fork` (which runs atfork handlers) and of a raw `clone`
    // without CLONE_VM (which runs none) still builds a configuration and
    // reads the recorded margin and installed configuration: none of them
    // takes the lock, so neither child can wait on one it inherited held.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn constructors_complete_in_a_child_forked_while_the_lock_is_held() {
        use std::sync::Arc;
        use std::sync::Barrier;
        use std::time::Duration;
        use std::time::Instant;

        let (held, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let holder = {
            let (held, release) = (held.clone(), release.clone());
            std::thread::spawn(move || {
                let _guard = PMU_STATE.lock();
                held.wait();
                release.wait();
            })
        };
        held.wait();
        let mut statuses = Vec::new();
        for raw_clone in [false, true] {
            // SAFETY: the child calls only the lock-free constructors and
            // reads, then `_exit`s.
            let pid = unsafe {
                if raw_clone {
                    libc::syscall(
                        libc::SYS_clone,
                        libc::SIGCHLD as libc::c_ulong,
                        0usize,
                        0usize,
                        0usize,
                        0usize,
                    ) as libc::pid_t
                } else {
                    libc::fork()
                }
            };
            assert!(pid >= 0, "{}", std::io::Error::last_os_error());
            if pid == 0 {
                let _ = PmuConfig::try_new();
                let _ = PMU_STATE.with_recorded_margin(profile(0x06, 0x55));
                let _ = PMU_STATE.installed();
                // SAFETY: ends the child without running the parent's exit path.
                unsafe { libc::_exit(0) };
            }
            let deadline = Instant::now() + Duration::from_secs(20);
            let status = loop {
                let mut status = 0;
                // SAFETY: waits only for the child created above.
                let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if waited == pid {
                    break Some(status);
                }
                if Instant::now() >= deadline {
                    // SAFETY: signals only the child created above, then reaps it.
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        libc::waitpid(pid, &mut status, 0);
                    }
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            statuses.push((raw_clone, status));
        }
        release.wait();
        holder.join().unwrap();
        for (raw_clone, status) in statuses {
            let status = status.unwrap_or_else(|| {
                panic!("the child (raw clone: {raw_clone}) did not finish in 20 s: it waited on the lock")
            });
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "raw clone {raw_clone}: status {status:#x}"
            );
        }
    }
}
