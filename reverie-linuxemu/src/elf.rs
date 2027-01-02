/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::borrow::Cow;
use std::ffi::CStr;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;

// The shared image plan checks every image now, so the header and segment
// constants below are left only where tests build images by hand.
#[cfg(test)]
use goblin::elf::Elf;
#[cfg(test)]
use goblin::elf::header::ELFCLASS64;
#[cfg(test)]
use goblin::elf::header::ELFDATA2LSB;
#[cfg(any(test, feature = "test-support"))]
use goblin::elf::header::EM_X86_64;
#[cfg(any(test, feature = "test-support"))]
use goblin::elf::header::ET_DYN;
#[cfg(test)]
use goblin::elf::header::ET_EXEC;
use goblin::elf::program_header::PF_R;
use goblin::elf::program_header::PF_W;
use goblin::elf::program_header::PF_X;
#[cfg(any(test, feature = "test-support"))]
use goblin::elf::program_header::PT_INTERP;
#[cfg(any(test, feature = "test-support"))]
use goblin::elf::program_header::PT_LOAD;
use reverie::ExitStatus;
use reverie::provider::Arena;
use reverie::provider::MappingRecords;
use reverie::provider::exec::BINPRM_BUF_SIZE;
use reverie::provider::exec::ExecImageError;
use reverie::provider::exec::ExecSpace;
use reverie::provider::exec::ImageKind;
use reverie::provider::exec::ExecLayout;
use reverie::provider::exec::ImagePlan;
use reverie::provider::exec::PlannedStack;
use reverie::provider::exec::MainPlacement;
use reverie::provider::exec::RelocatedImagePlan;
use reverie::provider::exec::ScriptFailure;
use reverie::provider::exec::ScriptLineError;
use reverie::provider::exec::StackInputs;
use reverie::provider::exec::checked_program_headers;
use reverie::provider::exec::finish_exec_layout;
use reverie::provider::exec::follow_script_lines;
use reverie::provider::exec::interpreted_pie_start;
use reverie::provider::exec::interpreter_arguments;
use reverie::provider::exec::plan_image;
use reverie::provider::exec::plan_initial_stack;
use reverie::provider::exec::plan_main_image;
use reverie::syscalls::Errno;

use crate::Error;
use crate::GuestMemory;
use crate::Result;
use crate::bootstrap::BOOT_RESERVED_END;
use crate::bootstrap::PROGRAM_HEADERS_ADDRESS;
#[cfg(test)]
use crate::bootstrap::VDSO_ADDRESS;
use crate::executor::host_mount;
use crate::memory::MMAP_BASE;
use crate::memory::MappingIdentity;
#[cfg(test)]
use crate::memory::RegionKind;
use crate::memory::USER_ADDRESS_END;
#[cfg(test)]
use crate::memory::USER_STACK_TOP;
use crate::memory::UserWindow;
use crate::signal::ProcessSignalState;
use crate::signal::SharedThreadSignalState;

// Both error types belong to other crates, so this can't be a `From` impl.
fn image_error(error: ExecImageError) -> Error {
    match error {
        ExecImageError::Parse(error) => Error::ElfParse(error),
        ExecImageError::Unsupported(message) => Error::UnsupportedElf(message),
        ExecImageError::StackTooSmall => Error::LongModeMemoryTooSmall,
    }
}

fn planned(image: &[u8], kind: ImageKind) -> Result<ImagePlan> {
    plan_image(image, kind).map_err(image_error)
}

#[path = "parent_death.rs"]
pub(crate) mod parent_death;

const PAGE_SIZE: u64 = 4096;
pub(crate) const TASK_COMM_LEN: usize = 16;
/// The stack limit a program starts with.
pub const STACK_LIMIT: u64 = 8 * 1024 * 1024;
/// How much of a growing stack is mapped below the program's arguments at the
/// start, as on Linux (`stack_expand`, fs/exec.c), and how much it grows at
/// once.
pub const STACK_STEP: u64 = 128 * 1024;

/// What the end of a memory's user addresses decides about the layout of the
/// programs in it.
#[derive(Clone, Copy, Debug)]
struct UserSpace {
    /// Linux's `mmap_base`. Mappings without an address go down from here.
    mmap_base: u64,
    /// How far down from the end of the user addresses the stack can ever
    /// reach.
    stack_room: u64,
}

impl UserSpace {
    fn ending_at(user_end: u64) -> Self {
        Self {
            mmap_base: MMAP_BASE - (USER_ADDRESS_END - user_end),
            stack_room: if user_end == USER_ADDRESS_END {
                // A machine's page tables hold one stack, mapped whole.
                STACK_LIMIT
            } else {
                // A host process maps what the guest asks for. gcc raises its
                // stack limit to this, and everything it starts keeps the
                // limit.
                64 * 1024 * 1024
            },
        }
    }

    /// How much of the stack the loader maps for a program whose arguments and
    /// environment take `used` bytes of it.
    fn stack_at_start(&self, used: u64) -> Result<u64> {
        if self.stack_room == STACK_LIMIT {
            return Ok(STACK_LIMIT);
        }
        // The rest comes as the program touches it (`ElfExecutor::grow_stack`).
        Ok((align_up(used, PAGE_SIZE)? + STACK_STEP).min(STACK_LIMIT))
    }
}

/// The PID-namespace init process seen by the deterministic container. The
/// ptrace backend runs the guest inside a real PID namespace whose `init` is
/// PID 1, so the conventional root guest (PID 3, see detcore `ROOT_DETPID`) has
/// `getppid() == 1`. KVM synthesizes the guest identity rather than using a real
/// namespace, so it must reproduce the same parent value for parity.
pub const CONTAINER_INIT_PID: i32 = 1;
/// The largest program-header table of a main image this loader runs: the
/// one boot page it copies the table to (`PROGRAM_HEADERS_ADDRESS`), 73
/// entries. That is a limit of this backend's own, not Linux's: Linux reads a
/// table of up to 64 KiB, and an interpreter's
/// table, which is not copied, is accepted up to that.
const MAX_PROGRAM_HEADERS_SIZE: usize = PAGE_SIZE as usize;
pub(crate) const MAX_INTERPRETER_BYTES: u64 = 16 * 1024 * 1024;
const MAIN_LOAD_BIAS: u64 = 2 * 1024 * 1024;
const _: () = assert!(BOOT_RESERVED_END <= MAIN_LOAD_BIAS);
/// The host kernel's own vDSO pages that Linux 7.x maps top-down below the
/// interpreter at exec ([vvar] 0x4000, [vvar_vclock] 0x2000, [vdso] 0x2000).
/// Hermit's ptrace backend maps its canonical vDSO elsewhere but leaves these
/// in place, as do the other backends that run on the host kernel, so they
/// occupy the address space. KVM reserves the same range, inaccessible, so its
/// mappings land at the same addresses.
pub(crate) const VDSO_GAP: u64 = 0x8000;
const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
/// The least program-break growth the layout leaves above a main image: 1 MiB
/// for a static program and 4 MiB for one with an interpreter, as before the
/// mmap window existed.
const STATIC_BRK_HEADROOM: u64 = 1024 * 1024;
/// Where Linux loads an interpreted PIE main image with address randomization
/// off (x86-64 ELF_ET_DYN_BASE), before rounding to the image's alignment.
#[cfg(test)]
const PIE_BASE: u64 = 0x5555_5555_4000;
const INTERPRETED_BRK_HEADROOM: u64 = 4 * 1024 * 1024;
const PROC_SUPER_MAGIC: libc::c_long = 0x9fa0;
const POLICY_OPEN_EINTR_ATTEMPTS: usize = 16;

/// Host behavior around Linux commit 43b450632676fb60e9faeddff285d9fac94a4f58,
/// which moved invalid O_CREAT|O_DIRECTORY admission ahead of path lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegularCreateDirectoryPolicy {
    EarlyEinval,
    LegacyLookup,
}

static REGULAR_CREATE_DIRECTORY_POLICY: OnceLock<
    std::result::Result<RegularCreateDirectoryPolicy, String>,
> = OnceLock::new();

fn raw_openat_with_bounded_eintr(
    path: &CStr,
    flags: libc::c_int,
) -> std::result::Result<RawFd, libc::c_int> {
    for _ in 0..POLICY_OPEN_EINTR_ATTEMPTS {
        // SAFETY: path is NUL-terminated and live for the call. A zero mode is
        // valid, and the verified existing path cannot be created by the probe.
        let result =
            unsafe { libc::syscall(libc::SYS_openat, libc::AT_FDCWD, path.as_ptr(), flags, 0) };
        if result >= 0 {
            return Ok(result as RawFd);
        }
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno != libc::EINTR {
            return Err(errno);
        }
    }
    Err(libc::EINTR)
}

fn probe_regular_create_directory_policy()
-> std::result::Result<RegularCreateDirectoryPolicy, String> {
    let path = c"/proc/self/status";
    let verification_fd = raw_openat_with_bounded_eintr(path, libc::O_PATH | libc::O_CLOEXEC)
        .map_err(|errno| format!("cannot verify /proc/self/status: errno {errno}"))?;
    // SAFETY: the raw open returned a new owned descriptor.
    let verification = unsafe { File::from_raw_fd(verification_fd) };
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: metadata is writable and verification remains live.
    if unsafe { libc::fstat(verification.as_raw_fd(), metadata.as_mut_ptr()) } != 0 {
        return Err(format!(
            "cannot stat /proc/self/status: errno {}",
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
        ));
    }
    // SAFETY: fstat initialized metadata on success.
    let metadata = unsafe { metadata.assume_init() };
    if metadata.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(format!(
            "/proc/self/status is not regular: mode {:#o}",
            metadata.st_mode
        ));
    }
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: filesystem is writable and verification remains live.
    if unsafe { libc::fstatfs(verification.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(format!(
            "cannot statfs /proc/self/status: errno {}",
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
        ));
    }
    // SAFETY: fstatfs initialized filesystem on success.
    let filesystem = unsafe { filesystem.assume_init() };
    if filesystem.f_type as libc::c_long != PROC_SUPER_MAGIC {
        return Err(format!(
            "/proc/self/status is not on procfs: f_type {:#x}",
            filesystem.f_type
        ));
    }
    drop(verification);

    let flags = libc::O_RDONLY | libc::O_CREAT | libc::O_DIRECTORY | libc::O_CLOEXEC;
    match raw_openat_with_bounded_eintr(path, flags) {
        Err(libc::EINVAL) => Ok(RegularCreateDirectoryPolicy::EarlyEinval),
        Err(libc::ENOTDIR) => Ok(RegularCreateDirectoryPolicy::LegacyLookup),
        Err(errno) => Err(format!(
            "unsupported O_CREAT|O_DIRECTORY result for /proc/self/status: errno {errno}"
        )),
        Ok(fd) => {
            // SAFETY: the policy probe unexpectedly returned a new descriptor;
            // close it before failing initialization.
            let close_result = unsafe { libc::close(fd) };
            Err(format!(
                "O_CREAT|O_DIRECTORY unexpectedly opened /proc/self/status (close={close_result})"
            ))
        }
    }
}

pub(crate) fn initialize_regular_create_directory_policy() -> Result<RegularCreateDirectoryPolicy> {
    match REGULAR_CREATE_DIRECTORY_POLICY.get_or_init(probe_regular_create_directory_policy) {
        Ok(policy) => Ok(*policy),
        Err(error) => Err(Error::HostIo(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("cannot establish O_CREAT|O_DIRECTORY host policy: {error}"),
        ))),
    }
}

#[cfg(test)]
const AT_EXECFN: u64 = 31;
#[cfg(test)]
const AT_NULL: u64 = 0;
#[cfg(test)]
const AT_PLATFORM: u64 = 15;

// AUTONOMOUS-BOT-IMPLEMENTED: Share deterministic file identities across fork.
// TODO-HUMAN-REVIEW(PR-136): Review linked and anonymous object identity lifetimes.
#[derive(Debug)]
pub struct GuestFileIdentity {
    pub inode: u64,
    /// Which timestamps `stat`, `fstat`, `newfstatat` and `statx` report for
    /// the object in a run that reports host metadata timestamps. Every alias
    /// shares this identity: a dup, a `/proc/self/fd` reopen, a fork and an
    /// exec. A received SCM_RIGHTS carrier is recognized from the carrier
    /// itself; see `crate::executor::received_carrier_timestamps`.
    pub timestamps: IdentityTimestamps,
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(https://github.com/rrnewton/reverie/issues/933):
// Review the fixed-timestamp classes of backend-made carriers.
/// The timestamps an object reports in a run that reports host metadata
/// timestamps. A run that does not report them does not use these classes:
/// a carrier then reports the kernel's timestamps, like every host object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityTimestamps {
    /// The times the kernel stored for the host object.
    Host,
    /// A synthetic `/proc` snapshot carrier, such as the one for
    /// `/proc/self/maps`. It reports timestamp 0, like every synthetic
    /// `/proc` file.
    ProcSnapshot,
}

/// What names a host object while it lives: its device and inode numbers.
pub(crate) type HostObject = (libc::dev_t, libc::ino_t);

// TODO-HUMAN-REVIEW(PR-136): Review the identity entry lifetime API.
/// The identities of the objects that the run's descriptors name.
///
/// A file with a name keeps its identity for the whole run, since a guest can
/// open it again. So there's an entry for each file the run ever had open. The
/// identity of anything else, such as a pipe, a socket or a deleted file, ends
/// with its last descriptor. Every call that makes or closes a descriptor
/// drops the ones that have ended, so they have a map of their own. In one map
/// with the files, each such call would take longer with every file the run
/// has opened.
#[derive(Debug, Default)]
pub struct ObjectIdentities {
    persistent: std::collections::BTreeMap<HostObject, std::sync::Arc<GuestFileIdentity>>,
    ephemeral: std::collections::BTreeMap<HostObject, std::sync::Weak<GuestFileIdentity>>,
    /// How many entries [`Self::drop_ended`] has looked at.
    #[cfg(test)]
    pub(crate) looked_at: usize,
}

impl ObjectIdentities {
    /// The identity of `object`, while it has one.
    pub(crate) fn get(&self, object: &HostObject) -> Option<std::sync::Arc<GuestFileIdentity>> {
        match self.persistent.get(object) {
            Some(identity) => Some(identity.clone()),
            None => self.ephemeral.get(object)?.upgrade(),
        }
    }

    /// Gives `object` an identity that stays when its last descriptor closes.
    pub(crate) fn insert_persistent(
        &mut self,
        object: HostObject,
        identity: std::sync::Arc<GuestFileIdentity>,
    ) {
        self.persistent.insert(object, identity);
    }

    /// Gives `object` an identity that ends with the last holder of it.
    pub(crate) fn insert_ephemeral(
        &mut self,
        object: HostObject,
        identity: std::sync::Weak<GuestFileIdentity>,
    ) {
        self.ephemeral.insert(object, identity);
    }

    /// Lets the identity of `object` end with the last holder of it.
    pub(crate) fn downgrade(&mut self, object: HostObject) {
        if let Some(identity) = self.persistent.remove(&object) {
            self.ephemeral
                .insert(object, std::sync::Arc::downgrade(&identity));
        }
    }

    /// Drops the identities that have ended. Only ephemeral ones can.
    pub(crate) fn drop_ended(&mut self) {
        #[cfg(test)]
        {
            self.looked_at += self.ephemeral.len();
        }
        self.ephemeral
            .retain(|_, identity| identity.strong_count() != 0);
    }

    /// How many persistent and how many ephemeral identities there are.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize) {
        (self.persistent.len(), self.ephemeral.len())
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.counts() == (0, 0)
    }
}

/// One end of a Unix socket pair the run made: its own identity, its
/// peer's, and its peer's host object. The host object still names the peer
/// once no guest holds it, when its identity has ended
/// (`crate::executor::DescriptionTransfer`).
#[derive(Debug)]
pub(crate) struct SocketPairEnd {
    pub(crate) own: std::sync::Weak<GuestFileIdentity>,
    pub(crate) peer: std::sync::Weak<GuestFileIdentity>,
    pub(crate) peer_object: HostObject,
}

// TODO-HUMAN-REVIEW(PR-136): Review the shared identity table API.
#[derive(Debug)]
pub struct GuestFileIdentityTable {
    pub next_inode: u64,
    /// The next open description identity (`OfdId`), never reused.
    pub next_ofd_id: u64,
    pub objects: ObjectIdentities,
    /// Read-time procfs descriptions sent with SCM_RIGHTS and not yet received,
    /// keyed by their pinned backing memfd.
    pub proc_transfers:
        std::collections::BTreeMap<(libc::dev_t, libc::ino_t), crate::executor::ProcTransfer>,
    /// Epolls that a receive can get: those sent with SCM_RIGHTS, and those
    /// received from outside the run (`crate::executor::EpollTransfer`).
    pub(crate) epoll_transfers: Vec<crate::executor::EpollTransfer>,
    /// Ordinary open descriptions that `SCM_RIGHTS` messages in the run
    /// carry (`crate::executor::DescriptionTransfer`).
    pub(crate) description_transfers: Vec<crate::executor::DescriptionTransfer>,
    /// The number of the next peek window to open
    /// (`crate::executor::PeekWindow`).
    pub(crate) next_peek_window: u64,
    /// The numbers of the peeks between their host receive and their lookup
    /// of what they got (`crate::executor::PeekWindow`).
    pub(crate) open_peek_windows: std::collections::BTreeSet<u64>,
    /// The holds of epolls whose last right a receive took while a peek
    /// window was open, each with the newest window open then: it goes once
    /// no window that old or older is open.
    pub(crate) peek_window_holds: Vec<(u64, crate::executor::EpollHold)>,
    /// The ends of the Unix socket pairs the run made, each by its host
    /// object (`crate::executor::sends_into_the_run`).
    pub(crate) socket_peers: std::collections::BTreeMap<HostObject, SocketPairEnd>,
    /// How many sends from each socket, by its host object, rely on its
    /// socket pair's route, between their check and their host send
    /// (`crate::executor::RouteReliance`).
    pub(crate) route_reliances: std::collections::BTreeMap<(libc::dev_t, libc::ino_t), usize>,
}

/// Process-tree-wide state whose lifetime follows a guest task rather than an
/// individual [`LoadedStaticElf`] snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskLifecycleState {
    pub generation: u64,
    pub process_generation: u64,
    pub tgid: i32,
    pub pgid: i32,
    pub sid: i32,
    /// Whether this process execed since its fork; a parent may
    /// regroup only a child that hasn't.
    pub execed: bool,
    pub robust_list_head: u64,
    pub dumpable: bool,
    /// This task's own permitted capability set (Linux: capabilities
    /// are per task, and `capset` changes only its caller). It is
    /// published from the task's actual credentials at every transition
    /// that changes them: at birth, the set the task was born with (its
    /// creator's, after a fork or thread clone; the full virtual-root
    /// set only for a run's first task, as `register` records until its
    /// executor publishes its loaded set), at `capset`, for the calling
    /// task only, and at exec, the set the exec computes. Another
    /// process's `pidfd_getfd` access check reads its target leader's:
    /// `PTRACE_MODE_ATTACH_REALCREDS` requires the target's permitted
    /// set to be a subset of the caller's, or the caller's effective
    /// `CAP_SYS_PTRACE` (security/commoncap.c v6.17:164-182).
    pub capability_permitted: u64,
    /// The same task's effective and inheritable sets, published with
    /// its permitted set at the same transitions: a foreign `capget`
    /// reads all three from this record, as Linux reads the target
    /// task's cred (kernel/capability.c v6.17:105-126).
    pub capability_effective: u64,
    pub capability_inheritable: u64,
    /// The bounding and ambient sets, published with the other three
    /// so `/proc/self/status` can show the leader's five rather than
    /// whichever thread opened the file. The two `prctl`s that change
    /// them publish too.
    pub capability_bounding: u64,
    pub capability_ambient: u64,
    /// This task's logical CPU time, in nanoseconds. Dispatch charges
    /// every served call here and to the run's clock together, so a
    /// guest's CPU clocks can't outrun its monotonic clock, and a sleep
    /// moves the clock without touching these.
    pub cpu_user_nanos: u64,
    pub cpu_system_nanos: u64,
    pub real_parent: Option<reverie::SignalTaskIdentity>,
    pub parent_death_signal: i32,
}

#[derive(Debug, Default)]
pub struct TaskLifecycleTable {
    next_generation: u64,
    tasks: std::collections::BTreeMap<i32, TaskLifecycleState>,
    signal_targets: std::collections::BTreeMap<
        i32,
        std::sync::Weak<std::sync::Mutex<crate::signal::ThreadSignalState>>,
    >,
    // A sibling or an open status description can outlive the task.
    // Neither keeps the task's registration nor gives a reused TID its mask.
    fs_targets: std::collections::BTreeMap<i32, (u64, std::sync::Weak<SharedFsContext>)>,
    process_exits: std::collections::BTreeMap<(i32, u64), ProcessExitState>,
    /// An exited process leader's (effective, permitted,
    /// inheritable) capability sets, kept by (tgid,
    /// process_generation) for a foreign `capget` of the unreaped
    /// zombie: Linux finds the zombie task's cred until the reap
    /// releases it (kernel/capability.c v6.17:105-126,
    /// kernel/exit.c v6.17:1264). The exited leader's executor is
    /// destroyed before its parent reaps it, so the sets live here,
    /// outside both the task record and the exit record. The family
    /// reap authority releases them (`release_zombie_capabilities`):
    /// a consuming wait, a nonwaitable/autoreaped or terminal-family
    /// exit, and read paths that find the exact generation already
    /// reaped; reuse of the numeric pid (`register`) also discards
    /// them. One entry per exited process.
    zombie_capabilities: std::collections::BTreeMap<(i32, u64), crate::credentials::CapabilitySets>,
    /// Exited threads' CPU totals by process, so a process total
    /// doesn't go backwards when a worker dies, and reaped children'
    /// totals by parent. A reap removes the child's entry as it moves.
    exited_cpu: std::collections::BTreeMap<(i32, u64), (u64, u64)>,
    /// The run's standalone timers and their one thread. Callers
    /// clone the Arc and let the lifecycle go before they lock it.
    pub(crate) timers: std::sync::Arc<crate::executor::process_signal_publication::TimerService>,
    children_cpu: std::collections::BTreeMap<(i32, u64), (u64, u64)>,
    pub(crate) parent_death: parent_death::ParentDeathState,
    /// Thread-group id of the root guest the table was created for.
    root_tgid: Option<i32>,
}

#[derive(Debug, Default)]
struct ProcessExitState {
    last_thread: Option<ExitStatus>,
    group: Option<ExitStatus>,
    failed: bool,
}

impl TaskLifecycleTable {
    pub fn with_root(tid: i32, tgid: i32, pgid: i32, dumpable: bool) -> Self {
        let mut table = Self {
            root_tgid: Some(tgid),
            ..Self::default()
        };
        table.register(tid, tgid, pgid, dumpable);
        table
    }

    /// True when the root guest is not PID 1, so the namespace init it is
    /// parented to (`getppid() == 1`) is synthesized rather than a guest task.
    pub(crate) fn synthesizes_namespace_init(&self) -> bool {
        self.root_tgid
            .is_some_and(|root| root != CONTAINER_INIT_PID)
    }

    pub(crate) fn register(&mut self, tid: i32, tgid: i32, pgid: i32, dumpable: bool) -> u64 {
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .expect("KVM task generation exhausted");
        let generation = self.next_generation;
        let process_generation = if tid == tgid {
            generation
        } else {
            self.tasks
                .values()
                .find(|task| task.tgid == tgid)
                .map_or(generation, |task| task.process_generation)
        };
        self.tasks.insert(
            tid,
            TaskLifecycleState {
                generation,
                process_generation,
                tgid,
                pgid,
                sid: self
                    .tasks
                    .values()
                    .find(|t| t.tgid == tgid)
                    .map_or(if pgid == tgid && tgid != 1 { 1 } else { pgid }, |t| t.sid),
                execed: false,
                robust_list_head: 0,
                dumpable,
                capability_permitted: crate::credentials::capability_mask(),
                capability_effective: crate::credentials::capability_mask(),
                capability_inheritable: 0,
                capability_bounding: crate::credentials::capability_mask(),
                capability_ambient: 0,
                cpu_user_nanos: 0,
                cpu_system_nanos: 0,
                real_parent: None,
                parent_death_signal: 0,
            },
        );
        // A reused numeric TID never inherits the old task's signal endpoint.
        self.signal_targets.remove(&tid);
        self.fs_targets.remove(&tid);
        // Nor its zombie readback: a new lifetime at this pid has its
        // own cred, and the released zombie's sets must not answer
        // for it (or after it) if the reap cleanup was never run.
        self.zombie_capabilities
            .retain(|(exited_tgid, _), _| *exited_tgid != tid);
        generation
    }

    pub(crate) fn register_with_signals(
        &mut self,
        tid: i32,
        tgid: i32,
        pgid: i32,
        dumpable: bool,
        signals: &SharedThreadSignalState,
    ) -> u64 {
        let generation = self.register(tid, tgid, pgid, dumpable);
        self.signal_targets.insert(tid, signals.downgrade());
        generation
    }

    pub(crate) fn register_child<S: reverie::provider::AddressSpaceOwner>(
        &mut self,
        state: &LoadedStaticElf<S>,
    ) -> u64 {
        let generation = self.register_with_signals(
            state.tid,
            state.pid,
            state.pgid,
            state.dumpable,
            &state.thread_signals,
        );
        if let Some(sid) = self.tasks.values().find(|t| t.tgid == state.ppid).map(|t| t.sid)
            && let Some(task) = self.tasks.get_mut(&state.tid)
        {
            task.sid = sid;
        }
        self.bind_fs_context(state.tid, generation, &state.fs_context);
        generation
    }

    pub(crate) fn ensure_registered_task<S: reverie::provider::AddressSpaceOwner>(
        &mut self,
        state: &LoadedStaticElf<S>,
    ) -> u64 {
        let generation = self.ensure_registered(state.tid, state.pid, state.pgid, state.dumpable);
        self.signal_targets
            .insert(state.tid, state.thread_signals.downgrade());
        self.bind_fs_context(state.tid, generation, &state.fs_context);
        generation
    }

    fn bind_fs_context(&mut self, tid: i32, generation: u64, fs: &FsContext) {
        self.fs_targets
            .insert(tid, (generation, Arc::downgrade(&fs.shared)));
    }

    /// Sample under the lifecycle lock so retirement cannot change which
    /// incarnation the handle names between validation and the atomic load.
    pub(crate) fn task_umask(&self, tid: i32) -> std::result::Result<u16, reverie::FactError> {
        use reverie::FactError;
        let task = self
            .tasks
            .get(&tid)
            .filter(|_| tid > 0)
            .ok_or(FactError::Errno(reverie::Errno::ESRCH))?;
        let context = self
            .fs_targets
            .get(&tid)
            .filter(|(generation, _)| *generation == task.generation)
            .and_then(|(_, weak)| weak.upgrade())
            .ok_or(FactError::NotProvided)?;
        Ok(context.umask() as u16)
    }

    /// The caller keeps the lifecycle lock through queue publication, so an
    /// accepted send belongs to this incarnation even if the numeric TID is
    /// reused immediately after the lock is released.
    pub(crate) fn signal_target(&self, tid: i32) -> Option<SharedThreadSignalState> {
        self.signal_targets
            .get(&tid)
            .and_then(SharedThreadSignalState::upgrade)
    }

    pub(crate) fn ensure_registered(
        &mut self,
        tid: i32,
        tgid: i32,
        pgid: i32,
        dumpable: bool,
    ) -> u64 {
        self.tasks
            .get(&tid)
            .map(|task| task.generation)
            .unwrap_or_else(|| self.register(tid, tgid, pgid, dumpable))
    }

    pub(crate) fn remove(&mut self, tid: i32, generation: u64) {
        if self
            .tasks
            .get(&tid)
            .is_some_and(|task| task.generation == generation)
        {
            self.tasks.remove(&tid);
            self.signal_targets.remove(&tid);
            self.fs_targets.remove(&tid);
        }
    }

    /// Commit a guest task's exit while retiring its exact identity. Host
    /// handle completion and failed child preparation do not select a status.
    pub(crate) fn exit(
        &mut self,
        tid: i32,
        generation: u64,
        status: ExitStatus,
        group: bool,
    ) -> (ExitStatus, bool) {
        let Some(task) = self.tasks.get(&tid).copied() else {
            return (status, false);
        };
        if task.generation != generation {
            return (status, false);
        }
        if tid == task.tgid {
            self.zombie_capabilities.insert(
                (task.tgid, task.process_generation),
                crate::credentials::CapabilitySets {
                    effective: task.capability_effective,
                    permitted: task.capability_permitted,
                    inheritable: task.capability_inheritable,
                    bounding: task.capability_bounding,
                    ambient: task.capability_ambient,
                },
            );
        }
        {
            let total = self
                .exited_cpu
                .entry((task.tgid, task.process_generation))
                .or_default();
            total.0 = total.0.saturating_add(task.cpu_user_nanos);
            total.1 = total.1.saturating_add(task.cpu_system_nanos);
        }
        let exit = self
            .process_exits
            .entry((task.tgid, task.process_generation))
            .or_default();
        let group_started = group && exit.group.is_none();
        if group_started {
            exit.group = Some(status);
        }
        exit.last_thread = Some(status);
        let status = exit.group.unwrap_or(status);
        self.remove(tid, generation);
        (status, group_started)
    }

    /// A still-live waiter may observe a peer's committed group exit before
    /// the backend cancellation flag is published. Never grant that control to
    /// a dead/reused task or a process whose cleanup has already failed.
    pub(crate) fn live_task_group_exit_status(
        &self,
        identity: reverie::SignalTaskIdentity,
    ) -> Option<ExitStatus> {
        let task = self.tasks.get(&identity.tid.as_raw())?;
        if task.generation != identity.task_generation
            || task.tgid != identity.process.tgid.as_raw()
            || task.process_generation != identity.process.generation
        {
            return None;
        }
        let exit = self
            .process_exits
            .get(&(task.tgid, task.process_generation))?;
        if exit.failed { None } else { exit.group }
    }

    pub(crate) fn process_exit_status(
        &self,
        tgid: i32,
        process_generation: u64,
    ) -> Option<ExitStatus> {
        if self
            .tasks
            .values()
            .any(|task| task.tgid == tgid && task.process_generation == process_generation)
        {
            return None;
        }
        let exit = self.process_exits.get(&(tgid, process_generation))?;
        if exit.failed {
            None
        } else {
            exit.group.or(exit.last_thread)
        }
    }

    pub(crate) fn forget_process_exit(&mut self, tgid: i32, process_generation: u64) {
        if !self
            .tasks
            .values()
            .any(|task| task.tgid == tgid && task.process_generation == process_generation)
        {
            self.process_exits.remove(&(tgid, process_generation));
        }
    }

    /// Release an exited leader's retained capability sets once
    /// the family reap authority has reaped its exact generation
    /// (a consuming wait, an autoreap, or a terminal-family reap):
    /// after it, a foreign `capget` of the target finds no cred,
    /// so it answers `ESRCH` as for a gone task.
    pub(crate) fn release_zombie_capabilities(&mut self, tgid: i32, process_generation: u64) {
        self.zombie_capabilities.remove(&(tgid, process_generation));
    }

    /// Charge one served call to a task. A task the table doesn't
    /// know charges nothing, since no process total could carry it.
    pub(crate) fn charge_cpu(&mut self, tid: i32, user: u64, system: u64) {
        if let Some(task) = self.tasks.get_mut(&tid) {
            task.cpu_user_nanos = task.cpu_user_nanos.saturating_add(user);
            task.cpu_system_nanos = task.cpu_system_nanos.saturating_add(system);
        }
    }

    /// A thread's CPU total, its process's and its reaped children's,
    /// each (user, system) in nanoseconds. The process carries its
    /// exited threads too, and children arrive only at a reap.
    pub(crate) fn cpu_totals(&self, tid: i32) -> ((u64, u64), (u64, u64), (u64, u64)) {
        let Some(task) = self.tasks.get(&tid) else {
            return ((0, 0), (0, 0), (0, 0));
        };
        let key = (task.tgid, task.process_generation);
        let mut process = self.exited_cpu.get(&key).copied().unwrap_or_default();
        for other in self
            .tasks
            .values()
            .filter(|t| (t.tgid, t.process_generation) == key)
        {
            process.0 = process.0.saturating_add(other.cpu_user_nanos);
            process.1 = process.1.saturating_add(other.cpu_system_nanos);
        }
        (
            (task.cpu_user_nanos, task.cpu_system_nanos),
            process,
            self.children_cpu.get(&key).copied().unwrap_or_default(),
        )
    }

    /// Moves a reaped child's total into its parent, exactly once.
    pub(crate) fn reap_cpu_for(&mut self, tid: i32, child: (i32, u64)) {
        if let Some(task) = self.tasks.get(&tid).copied() {
            self.reap_cpu((task.tgid, task.process_generation), child);
        }
    }

    /// What one exited process reports to a wait: its own total plus
    /// what it had already collected from its children, since Linux
    /// counts a grandchild in the shell's children time.
    pub(crate) fn exited_total(&self, child: (i32, u64)) -> (u64, u64) {
        let own = self.exited_cpu.get(&child).copied().unwrap_or_default();
        let collected = self.children_cpu.get(&child).copied().unwrap_or_default();
        (
            own.0.saturating_add(collected.0),
            own.1.saturating_add(collected.1),
        )
    }

    pub(crate) fn reap_cpu(&mut self, parent: (i32, u64), child: (i32, u64)) {
        // Both entries move exactly once, so neither outlives the reap.
        let own = self.exited_cpu.remove(&child);
        let collected = self.children_cpu.remove(&child).unwrap_or_default();
        if let Some(total) = own {
            let children = self.children_cpu.entry(parent).or_default();
            children.0 = children
                .0
                .saturating_add(total.0)
                .saturating_add(collected.0);
            children.1 = children
                .1
                .saturating_add(total.1)
                .saturating_add(collected.1);
        }
    }

    /// How many threads the run has, for sysinfo, which counts
    /// threads despite the field's name.
    pub(crate) fn process_count(&self) -> usize {
        self.tasks.len()
    }

    /// An exited process leader's retained (effective, permitted,
    /// inheritable) capability sets, for an access check or readback
    /// that must run while the process is a zombie. `None` when no
    /// zombie record exists for the exact process identity.
    pub(crate) fn zombie_capabilities(
        &self,
        tgid: i32,
        process_generation: u64,
    ) -> Option<(u64, u64, u64)> {
        self.zombie_capabilities
            .get(&(tgid, process_generation))
            .map(|s| (s.effective, s.permitted, s.inheritable))
    }

    /// The latest retained zombie entry for numeric `pid`, with its
    /// exact process generation, so a numeric-pid reader (`capget`)
    /// can ask the generation-bound family authority whether that
    /// exact generation has already been reaped.
    pub(crate) fn zombie_capabilities_entry(&self, pid: i32) -> Option<(u64, (u64, u64, u64))> {
        self.zombie_capabilities
            .iter()
            .rev()
            .find_map(|((tgid, generation), s)| {
                (*tgid == pid).then_some((*generation, (s.effective, s.permitted, s.inheritable)))
            })
    }

    pub(crate) fn fail(&mut self, tid: i32, generation: u64) -> bool {
        let Some(task) = self.tasks.get(&tid).copied() else {
            return false;
        };
        if task.generation != generation {
            return false;
        }
        self.process_exits
            .entry((task.tgid, task.process_generation))
            .or_default()
            .failed = true;
        self.remove(tid, generation);
        true
    }

    pub(crate) fn reset_after_exec(
        &mut self,
        tid: i32,
        tgid: i32,
        pgid: i32,
        capabilities: &crate::credentials::CapabilitySets,
    ) -> u64 {
        if let Some(task) = self.tasks.get_mut(&tid) {
            self.process_exits
                .remove(&(task.tgid, task.process_generation));
            task.tgid = tgid;
            // The table's pgid wins: a parent may have moved this
            // child between the exec's entry sync and here.
            let _ = pgid;
            task.robust_list_head = 0;
            task.execed = true;
            task.dumpable = true;
            // The exec's computed permitted set, published with the
            // transition: an access check after the exec reads the new
            // image's credentials, never the old one's.
            task.capability_permitted = capabilities.permitted;
            task.capability_effective = capabilities.effective;
            task.capability_inheritable = capabilities.inheritable;
            task.capability_bounding = capabilities.bounding;
            task.capability_ambient = capabilities.ambient;
            task.generation
        } else {
            let generation = self.register(tid, tgid, pgid, true);
            self.set_all_capabilities(tid, *capabilities);
            generation
        }
    }

    pub(crate) fn reset_after_exec_with_signals(
        &mut self,
        tid: i32,
        tgid: i32,
        pgid: i32,
        capabilities: &crate::credentials::CapabilitySets,
        signals: &SharedThreadSignalState,
    ) -> u64 {
        let generation = self.reset_after_exec(tid, tgid, pgid, capabilities);
        self.signal_targets.insert(tid, signals.downgrade());
        generation
    }

    pub(crate) fn set_robust_list(&mut self, tid: i32, head: u64) -> bool {
        let Some(task) = self.tasks.get_mut(&tid) else {
            return false;
        };
        task.robust_list_head = head;
        true
    }

    pub fn get(&self, tid: i32) -> Option<TaskLifecycleState> {
        self.tasks.get(&tid).copied()
    }
    pub(crate) fn has_process(&self, tgid: i32, generation: u64) -> bool {
        self.tasks
            .values()
            .any(|t| t.tgid == tgid && t.process_generation == generation)
    }

    /// The (effective, permitted, inheritable) sets a foreign
    /// `capget(pid)` reads from this table alone: the live task's
    /// published sets, or an exited process leader's retained
    /// zombie sets. Callers with a family registry additionally
    /// ask that generation-bound reap authority whether a zombie
    /// entry has already been released. A live task always wins,
    /// so a reused pid never reads its predecessor's cred.
    pub(crate) fn capabilities_for(&self, pid: i32) -> Option<(u64, u64, u64)> {
        if let Some(task) = self.tasks.get(&pid) {
            return Some((
                task.capability_effective,
                task.capability_permitted,
                task.capability_inheritable,
            ));
        }
        self.zombie_capabilities_entry(pid).map(|(_, sets)| sets)
    }

    /// Exact live task identities in one process lifetime, in stable TID order.
    pub(crate) fn signal_process_tasks(
        &self,
        process: reverie::SignalProcessId,
    ) -> Vec<reverie::SignalTaskIdentity> {
        self.tasks
            .iter()
            .filter_map(|(&tid, task)| {
                (task.tgid == process.tgid.as_raw()
                    && task.process_generation == process.generation)
                    .then_some(reverie::SignalTaskIdentity {
                        process,
                        tid: reverie::Pid::from_raw(tid),
                        task_generation: task.generation,
                    })
            })
            .collect()
    }

    pub(crate) fn contains_process(&self, tgid: i32, generation: u64) -> bool {
        self.tasks
            .values()
            .any(|task| task.tgid == tgid && task.process_generation == generation)
    }

    /// The generation of the live process whose thread group id is `tgid`,
    /// which a live task of it carries, its leader's or, once the leader has
    /// exited, a remaining member's.
    pub(crate) fn live_process_generation(&self, tgid: i32) -> Option<u64> {
        self.tasks
            .values()
            .find(|task| task.tgid == tgid)
            .map(|task| task.process_generation)
    }

    /// Whether `process` has committed its exit: its thread group's exit
    /// (the first `exit` with `group`), or the exit of its last task. From
    /// then on none of its tasks returns to user mode, whatever their host
    /// threads have yet to notice.
    pub(crate) fn process_exit_committed(&self, process: reverie::SignalProcessId) -> bool {
        let (tgid, generation) = (process.tgid.as_raw(), process.generation);
        !self.contains_process(tgid, generation)
            || self
                .process_exits
                .get(&(tgid, generation))
                .is_some_and(|exit| exit.group.is_some())
    }

    pub(crate) fn has_live_sibling(&self, tid: i32, tgid: i32) -> bool {
        self.tasks
            .iter()
            .any(|(&candidate, task)| candidate != tid && task.tgid == tgid)
    }

    /// Returns `(tgid, pgid)` for each live virtual process exactly once,
    /// including a thread group whose leader exited while a member remains.
    pub(crate) fn processes(&self) -> impl Iterator<Item = (i32, i32)> {
        let mut processes = std::collections::BTreeMap::new();
        for task in self.tasks.values() {
            if let Some(previous) = processes.insert(task.tgid, task.pgid) {
                debug_assert_eq!(previous, task.pgid, "one process has inconsistent PGIDs");
            }
        }
        processes.into_iter()
    }

    /// Linux's `setpgid` checks, where parentage already lives.
    /// The caller moves itself or a child that hasn't execed;
    /// anything else is ESRCH, an execed child EACCES. A session
    /// leader can't move, a child in another session gives EPERM,
    /// and a target group other than the moved process itself has
    /// to exist in the same session.
    #[cfg(test)]
    pub(crate) fn set_task_pgid(&mut self, tid: i32, pgid: i32) {
        if let Some(task) = self.tasks.get_mut(&tid) {
            task.pgid = pgid;
        }
    }

    pub(crate) fn session_of(&self, pid: i32) -> Option<(i32, i32)> {
        self.tasks.get(&pid).or_else(|| self.tasks.values().find(|t| t.tgid == pid)).map(|t| (t.pgid, t.sid))
    }
    /// False where a group with the caller's name still exists,
    /// even if the caller moved elsewhere and left a child behind
    /// in the old group. Linux gives EPERM there rather than
    /// merging two groups by name.
    pub(crate) fn make_session(&mut self, tgid: i32) -> bool {
        if self.tasks.values().any(|t| t.pgid == tgid) {
            return false;
        }
        for task in self.tasks.values_mut().filter(|t| t.tgid == tgid) {
            task.pgid = tgid;
            task.sid = tgid;
        }
        true
    }
    pub(crate) fn set_pgid(&mut self, caller: i32, tgid: i32, pgid: i32) -> std::result::Result<(), i32> {
        let Some(target) = self.tasks.values().find(|t| t.tgid == tgid).copied() else {
            return Err(libc::ESRCH);
        };
        let Some(own) = self.tasks.values().find(|t| t.tgid == caller).copied() else {
            return Err(libc::ESRCH);
        };
        if tgid != caller {
            let child = target
                .real_parent
                .is_some_and(|parent| parent.process.tgid.as_raw() == caller);
            if !child {
                return Err(libc::ESRCH);
            }
            if target.execed {
                return Err(libc::EACCES);
            }
            if target.sid != own.sid {
                return Err(libc::EPERM);
            }
        }
        if target.sid == tgid {
            return Err(libc::EPERM);
        }
        if pgid != tgid
            && !self
                .tasks
                .values()
                .any(|t| t.pgid == pgid && t.sid == target.sid)
        {
            return Err(libc::EPERM);
        }
        for task in self.tasks.values_mut().filter(|task| task.tgid == tgid) {
            task.pgid = pgid;
        }
        Ok(())
    }

    pub(crate) fn set_dumpable(&mut self, tgid: i32, dumpable: bool) -> bool {
        let mut found = false;
        for task in self.tasks.values_mut().filter(|task| task.tgid == tgid) {
            task.dumpable = dumpable;
            found = true;
        }
        found
    }

    /// Publish task `tid`'s own capability sets, as its birth or its
    /// `capset` set them, for another process's access checks and
    /// foreign `capget`s. Capabilities are per task in Linux: no
    /// other task of the thread group changes, its leader's record
    /// least of all.
    #[cfg(test)]
    pub(crate) fn set_capabilities(
        &mut self,
        tid: i32,
        effective: u64,
        permitted: u64,
        inheritable: u64,
    ) {
        if let Some(task) = self.tasks.get_mut(&tid) {
            task.capability_effective = effective;
            task.capability_permitted = permitted;
            task.capability_inheritable = inheritable;
        }
    }

    /// Publishes all five sets, which is what every real transition
    /// knows. The three-set form above stays for tests that only move
    /// what `capget` reads.
    pub(crate) fn set_all_capabilities(
        &mut self,
        tid: i32,
        sets: crate::credentials::CapabilitySets,
    ) {
        if let Some(task) = self.tasks.get_mut(&tid) {
            task.capability_effective = sets.effective;
            task.capability_permitted = sets.permitted;
            task.capability_inheritable = sets.inheritable;
            task.capability_bounding = sets.bounding;
            task.capability_ambient = sets.ambient;
        }
    }

    /// A process leader's five sets for `/proc/self/status`: the live
    /// leader's, or its retained zombie sets once it has exited and a
    /// sibling still runs.
    pub(crate) fn leader_capabilities(
        &self,
        pid: i32,
    ) -> Option<crate::credentials::CapabilitySets> {
        if let Some(task) = self.tasks.get(&pid) {
            return Some(crate::credentials::CapabilitySets {
                effective: task.capability_effective,
                permitted: task.capability_permitted,
                inheritable: task.capability_inheritable,
                bounding: task.capability_bounding,
                ambient: task.capability_ambient,
            });
        }
        self.zombie_capabilities
            .iter()
            .rev()
            .find_map(|((tgid, _), sets)| (*tgid == pid).then_some(*sets))
    }
}

/// Retired descriptions belong to one executor. A scope declared before its
/// file-table/transaction guards keeps closes outside both guards, including
/// ordinary early returns. The queue mutex is never held during destruction.
#[derive(Clone, Default)]
pub struct FileRetirement(Arc<std::sync::Mutex<FileRetirementState>>);

#[cfg(any(test, feature = "test-support"))]
type RetirementProbe = Arc<dyn Fn(&[i32]) + Send + Sync>;

#[derive(Default)]
struct FileRetirementState {
    scopes: usize,
    files: Vec<RetiredFile>,
    #[cfg(any(test, feature = "test-support"))]
    probe: Option<RetirementProbe>,
    #[cfg(any(test, feature = "test-support"))]
    clones_before_failure: Option<usize>,
}

enum RetiredFile {
    Owned(File),
    Shared(Arc<File>),
}

impl std::fmt::Debug for FileRetirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileRetirement").finish_non_exhaustive()
    }
}

pub(crate) struct FileRetirementScope(FileRetirement);

pub(crate) struct StagedFile {
    file: Option<File>,
    retirement: FileRetirement,
}

impl FileRetirement {
    pub(crate) fn hold(&self) -> FileRetirementScope {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).scopes += 1;
        FileRetirementScope(self.clone())
    }

    pub(crate) fn retire(&self, files: impl IntoIterator<Item = File>) {
        self.retire_inner(files.into_iter().map(RetiredFile::Owned));
    }

    pub(crate) fn retire_shared(&self, files: impl IntoIterator<Item = Arc<File>>) {
        self.retire_inner(files.into_iter().map(RetiredFile::Shared));
    }

    fn retire_inner(&self, files: impl IntoIterator<Item = RetiredFile>) {
        let retired = {
            let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
            state.files.extend(files);
            if state.scopes == 0 {
                std::mem::take(&mut state.files)
            } else {
                Vec::new()
            }
        };
        self.destroy(retired);
    }

    /// The caller has released both executor guards and is about to enter an
    /// operation that may block. Do not retain stale descriptions across it.
    pub(crate) fn drain_unlocked(&self) {
        let retired = {
            let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut state.files)
        };
        self.destroy(retired);
    }

    fn destroy(&self, files: Vec<RetiredFile>) {
        if files.is_empty() {
            return;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            let probe = self
                .0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .probe
                .clone();
            if let Some(probe) = probe {
                let descriptors: Vec<_> = files
                    .iter()
                    .map(|file| match file {
                        RetiredFile::Owned(file) => file.as_raw_fd(),
                        RetiredFile::Shared(file) => file.as_raw_fd(),
                    })
                    .collect();
                // The actual owners remain alive until the probe permits this
                // destructor to continue; no queue or executor guard is held.
                probe(&descriptors);
            }
        }
        for file in files {
            match file {
                RetiredFile::Owned(file) => drop(file),
                RetiredFile::Shared(file) => drop(file),
            }
        }
    }

    pub(crate) fn stage(&self, file: File) -> StagedFile {
        StagedFile {
            file: Some(file),
            retirement: self.clone(),
        }
    }

    pub(crate) fn stage_clone(&self, file: &File) -> std::io::Result<StagedFile> {
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(remaining) = state.clones_before_failure.as_mut() {
                if *remaining == 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EMFILE));
                }
                *remaining -= 1;
            }
        }
        file.try_clone().map(|file| self.stage(file))
    }

    #[cfg(test)]
    pub(crate) fn set_probe(&self, probe: Option<RetirementProbe>) {
        let retired = {
            let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut state.probe, probe)
        };
        drop(retired);
    }

    #[cfg(test)]
    pub(crate) fn fail_clone_after(&self, successful: Option<usize>) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clones_before_failure = successful;
    }
}

impl Drop for FileRetirementScope {
    fn drop(&mut self) {
        let retired = {
            let mut state = self.0.0.lock().unwrap_or_else(|p| p.into_inner());
            state.scopes -= 1;
            if state.scopes == 0 {
                std::mem::take(&mut state.files)
            } else {
                Vec::new()
            }
        };
        self.0.destroy(retired);
    }
}

impl StagedFile {
    pub(crate) fn as_file(&self) -> &File {
        self.file
            .as_ref()
            .expect("staged descriptor was already transferred")
    }

    pub(crate) fn into_file(mut self) -> File {
        self.file
            .take()
            .expect("staged descriptor was already transferred")
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        self.retirement.retire(self.file.take());
    }
}

/// A run-scoped identity for one open file description, never reused:
/// an identity that survives being written down, and one a reused
/// allocation can't imitate.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OfdId(pub u64);

/// A descriptor number in the guest's table.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct GuestFd(pub libc::c_int);
/// A descriptor number in this host process. Only a table lookup
/// turns a [`GuestFd`] into one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HostFd(pub(crate) std::os::fd::RawFd);
impl HostFd {
    pub fn raw(self) -> std::os::fd::RawFd {
        self.0
    }
}

/// What every alias of one open shares, as Linux's `struct file` does.
/// It holds no host descriptor, so naming a description never keeps the
/// file open: each slot and each private copy keeps its own clone, and a
/// reader waiting for end of file isn't deferred by an observer.
///
/// The probes live here because each fact is a property Linux fixes when
/// the description is opened: the access mode and `O_PATH` (`F_GETFL`),
/// the file type (`fstat`), and whether it can be read at all
/// (`FMODE_CAN_READ`). Each is recorded only from a successful probe; a
/// failing probe is repeated, so its error is reported as before.
#[derive(Debug)]
pub struct OpenDescription {
    pub id: OfdId,
    access: std::sync::OnceLock<libc::c_int>,
    file_type: std::sync::OnceLock<libc::mode_t>,
    read_capable: std::sync::OnceLock<()>,
}

impl OpenDescription {
    pub(crate) fn new(id: OfdId) -> Self {
        Self {
            id,
            access: Default::default(),
            file_type: Default::default(),
            read_capable: Default::default(),
        }
    }
}

/// A guest descriptor entry: its identity in the file table, replaced by
/// every insertion (`LoadedStaticElf::insert_file`), over the open
/// description its slot names. Dup splits the entry and shares the
/// description, which is the whole distinction.
#[derive(Debug)]
pub struct FdEntry {
    pub description: std::sync::Arc<OpenDescription>,
}

#[cfg(test)]
impl Default for FdEntry {
    /// A description no run minted, for tests that probe an entry alone.
    fn default() -> Self {
        Self {
            description: std::sync::Arc::new(OpenDescription::new(OfdId(0))),
        }
    }
}

impl FdEntry {
    pub(crate) fn sharing(description: std::sync::Arc<OpenDescription>) -> Self {
        Self { description }
    }

    /// The access mode and `O_PATH` bits of `F_GETFL` (`probe`) for this
    /// entry's description.
    pub(crate) fn access(
        &self,
        probe: impl FnOnce() -> std::result::Result<libc::c_int, i64>,
    ) -> std::result::Result<libc::c_int, i64> {
        if let Some(access) = self.description.access.get() {
            return Ok(*access);
        }
        let access = probe()? & (libc::O_ACCMODE | libc::O_PATH);
        Ok(*self.description.access.get_or_init(|| access))
    }

    /// The file type bits (`S_IFMT`) of `fstat` (`probe`) for this
    /// entry's description.
    pub(crate) fn file_type(
        &self,
        probe: impl FnOnce() -> std::result::Result<libc::mode_t, i64>,
    ) -> std::result::Result<libc::mode_t, i64> {
        if let Some(file_type) = self.description.file_type.get() {
            return Ok(*file_type);
        }
        let file_type = probe()? & libc::S_IFMT;
        Ok(*self.description.file_type.get_or_init(|| file_type))
    }

    /// Runs the read-capability `probe` unless it has already succeeded
    /// for this description.
    pub(crate) fn read_capable(
        &self,
        probe: impl FnOnce() -> std::result::Result<(), i64>,
    ) -> std::result::Result<(), i64> {
        if self.description.read_capable.get().is_some() {
            return Ok(());
        }
        probe()?;
        self.description.read_capable.get_or_init(|| ());
        Ok(())
    }
}

/// A host directory on a read-only file system that the Tool reserves for
/// its own use, as the executor recorded it when it was reserved: its
/// absolute path ([`Self::path`]), filesystem type, device and inode.
///
/// The executor hides it from the guest: every guest path call that reaches
/// it fails with `ENOENT`, as for a name that does not exist, except for an
/// `O_DIRECTORY` open or a `newfstatat` of exactly [`Self::path`] while that
/// path still names this directory. The reservation's contract, including
/// the routes it does not cover, is written once, in the documentation of
/// `reverie_kvm::KvmBackend::reserve_tool_directory`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolDirectory {
    path: PathBuf,
    device: libc::dev_t,
    inode: libc::ino_t,
    filesystem: libc::c_long,
}

impl ToolDirectory {
    /// Record the directory at the absolute host path `path`. Fails with
    /// `EINVAL` for a relative path or a procfs directory (the executor
    /// refuses procfs whatever names it), with an `InvalidInput` error for a
    /// directory whose file system is not itself read-only, and as the
    /// lookup or the host's answer about the directory's mount fails
    /// otherwise (`ENOTDIR` for what is no directory). The file system is
    /// read-only where the superblock of the directory's mount is
    /// (`SB_RDONLY`, which also makes the super options of the mount's line
    /// in `mountinfo` begin with `ro`).
    /// `fstatvfs`'s `ST_RDONLY` does not tell: it is also set for a
    /// read-only mount of a writable file system, such as a read-only bind,
    /// through whose other mounts names can still be created. On a local
    /// file system whose superblock is its only writer, such as a fresh
    /// read-only tmpfs, nothing can then be created in the directory by any
    /// route, another mount of the same file system included. Where
    /// something else writes behind a read-only superblock, names can still
    /// appear, and this check does not detect it: a writable NFS, CIFS or 9p
    /// mount of the same export, a FUSE daemon, a lower layer of an overlayfs
    /// changed elsewhere, or a loop image whose backing file is writable.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if !path.is_absolute() {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: stat is writable and file is live.
        if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fstat initialized stat on success.
        let stat = unsafe { stat.assume_init() };
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: filesystem is writable and file is live.
        if unsafe { libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fstatfs initialized filesystem on success.
        let filesystem = unsafe { filesystem.assume_init() }.f_type as libc::c_long;
        if filesystem == PROC_SUPER_MAGIC {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        if !file_system_is_read_only(&file)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{}: a Tool-reserved directory must be on a read-only file system, \
                     not only on a read-only mount",
                    path.display()
                ),
            ));
        }
        Ok(Self {
            path: path.to_owned(),
            device: stat.st_dev,
            inode: stat.st_ino,
            filesystem,
        })
    }

    /// The absolute path the Tool's calls name it by.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether a guest call naming `path` (as the guest spelled it) names
    /// the directory by its exact path.
    pub(crate) fn is_spelled(&self, path: &[u8]) -> bool {
        self.path.as_os_str().as_bytes() == path
    }

    /// Whether an open object of file system type `filesystem` (its
    /// `fstatfs` `f_type`) and identity `(device, inode)` is the directory.
    pub(crate) fn is(
        &self,
        filesystem: libc::c_long,
        device: libc::dev_t,
        inode: libc::ino_t,
    ) -> bool {
        filesystem == self.filesystem && device == self.device && inode == self.inode
    }

    /// Whether objects of file system type `filesystem` may be the directory,
    /// so that only those need their identity read.
    pub(crate) fn may_be_on(&self, filesystem: libc::c_long) -> bool {
        filesystem == self.filesystem
    }
}

/// Whether the file system `file` is open on is itself read-only: the
/// read-only flag of its mount's superblock (`SB_RDONLY`), which
/// `statmount(2)` reports and from which Linux writes the `ro` that begins
/// the super options of the mount's line in `mountinfo`
/// ([`host_mount::superblock`]). Fails where the kernel reports no mount ID
/// or the mount is in no namespace this thread sees.
fn file_system_is_read_only(file: &std::fs::File) -> std::io::Result<bool> {
    match host_mount::superblock(file.as_raw_fd())? {
        Some(superblock) => Ok(superblock.read_only),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the directory's mount is in no mount namespace this process sees",
        )),
    }
}

/// A task's address-space allocation state (gVisor: mm::MemoryManager
/// bookkeeping half; the physical arena stays in reverie-kvm-core).
#[derive(Clone, Copy, Debug)]
pub struct MemoryManager {
    /// Initial program break set at load time (`align_up(main_end)`); the base
    /// of the brk-managed heap. The live heap spans `[heap_base, program_break)`.
    pub heap_base: u64,
    /// The lowest break brk accepts: Linux's `mm->end_data`, its minimum
    /// under CONFIG_COMPAT_BRK without brk randomization.
    pub min_break: u64,
    pub brk_limit: u64,
}

/// The part of Linux's fs_struct that follows CLONE_FS. A status reader
/// can retain the context without holding a task or one of its descriptors.
#[derive(Debug)]
pub(crate) struct SharedFsContext {
    umask: AtomicU32,
}

impl SharedFsContext {
    fn new(mask: libc::mode_t) -> Self {
        Self {
            umask: AtomicU32::new(mask & 0o777),
        }
    }

    pub(crate) fn umask(&self) -> libc::mode_t {
        self.umask.load(Ordering::SeqCst)
    }
}

/// A task's filesystem context. The cwd path and handle are still per task.
#[derive(Debug)]
pub struct FsContext {
    pub cwd: PathBuf,
    pub cwd_fd: std::fs::File,
    shared: Arc<SharedFsContext>,
}

impl FsContext {
    /// Start a new filesystem context with the launcher's creation mask.
    pub fn new(cwd: PathBuf, cwd_fd: File, umask: libc::mode_t) -> Self {
        Self {
            cwd,
            cwd_fd,
            shared: Arc::new(SharedFsContext::new(umask)),
        }
    }

    /// The current file creation mask of this task's sharing group.
    pub fn umask(&self) -> libc::mode_t {
        self.shared.umask()
    }

    pub(crate) fn shared(&self) -> Arc<SharedFsContext> {
        Arc::clone(&self.shared)
    }

    pub(crate) fn exchange_umask(&self, mask: libc::mode_t) -> libc::mode_t {
        // Linux umask(2) exchanges the permission bits in one operation.
        self.shared.umask.swap(mask & 0o777, Ordering::SeqCst)
    }

    fn for_clone(&self, cwd_fd: File, flags: u64) -> Self {
        // As in Linux copy_fs, sharing memory alone (vfork) takes a copy.
        let shared = if flags & libc::CLONE_FS as u64 != 0 {
            self.shared()
        } else {
            Arc::new(SharedFsContext::new(self.umask()))
        };
        Self {
            cwd: self.cwd.clone(),
            cwd_fd,
            shared,
        }
    }
}

/// A task's credentials (Linux: the capability half of `struct cred`).
/// Per-task values; fork and clone copy them, and exec recomputes the
/// capability sets from them, as the flat fields did. The dumpable flag
/// is part of this group in Linux but stays flat on `LoadedStaticElf`
/// for now (see the TODO there).
// TODO-HUMAN-REVIEW(PR-181): Review virtual capability lifecycle state.
#[derive(Clone, Copy, Debug)]
pub struct Credentials {
    pub keep_capabilities: bool,
    pub capability_effective: u64,
    pub capability_permitted: u64,
    pub capability_inheritable: u64,
    pub capability_bounding: u64,
    pub capability_ambient: u64,
    /// Whether the guest's effective and real uids are root in its user
    /// namespace. They are its launcher's, since LinuxEmu changes no uid, and
    /// decide the capability change at each exec.
    pub credential_root: crate::credentials::RootIds,
}

impl Credentials {
    /// This task's five capability sets.
    pub(crate) fn capability_sets(&self) -> crate::credentials::CapabilitySets {
        crate::credentials::CapabilitySets {
            effective: self.capability_effective,
            permitted: self.capability_permitted,
            inheritable: self.capability_inheritable,
            bounding: self.capability_bounding,
            ambient: self.capability_ambient,
        }
    }
}

/// The system a run's guests are told they run on: the six `uname(2)`
/// fields, fixed for the run and kept by its forks, clones and execs.
///
/// The executor never asks the host, so no host value can reach a guest,
/// including through a copy that faults partway and leaves its prefix in
/// guest memory or in a shared file. A caller that wants its own machine
/// described sets one before the run. The default release is 6.0.0, the
/// canonical vDSO note's, so the two release strings a guest can read
/// agree; this emulator's tests may hold it to newer behaviour in places,
/// but a reference isn't a claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemIdentity {
    /// Sysname, nodename, release, version, machine and domainname, each
    /// NUL-terminated in its 65-byte kernel field.
    fields: [[u8; 65]; 6],
}

/// A `uname` field that doesn't fit the kernel's structure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidSystemIdentity {
    field: &'static str,
}

impl std::fmt::Display for InvalidSystemIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "system identity {} is longer than 64 bytes or contains a NUL",
            self.field
        )
    }
}

impl std::error::Error for InvalidSystemIdentity {}

impl SystemIdentity {
    /// An identity from its six fields in kernel order. Each field is at
    /// most 64 bytes with no NUL, so a stored value always fits the
    /// 65-byte field Linux copies out; anything else is refused by name
    /// rather than truncated silently.
    pub fn new(
        sysname: &[u8],
        nodename: &[u8],
        release: &[u8],
        version: &[u8],
        machine: &[u8],
        domainname: &[u8],
    ) -> std::result::Result<Self, InvalidSystemIdentity> {
        let mut fields = [[0; 65]; 6];
        for (stored, (name, value)) in fields.iter_mut().zip([
            ("sysname", sysname),
            ("nodename", nodename),
            ("release", release),
            ("version", version),
            ("machine", machine),
            ("domainname", domainname),
        ]) {
            if value.len() > 64 || value.contains(&0) {
                return Err(InvalidSystemIdentity { field: name });
            }
            stored[..value.len()].copy_from_slice(value);
        }
        Ok(Self { fields })
    }

    /// The 390 bytes `uname` copies to the guest.
    pub(crate) fn utsname(&self) -> [u8; 65 * 6] {
        let mut bytes = [0; 65 * 6];
        for (index, field) in self.fields.iter().enumerate() {
            bytes[index * 65..(index + 1) * 65].copy_from_slice(field);
        }
        bytes
    }
}

impl Default for SystemIdentity {
    fn default() -> Self {
        Self::new(
            b"Linux",
            b"localhost",
            b"6.0.0",
            b"#1 SMP",
            b"x86_64",
            b"(none)",
        )
        .expect("the default identity fits")
    }
}

/// One open descriptor in a task's snapshot. Records join it one
/// map per diff; a closed descriptor has no slot, so it can hold
/// no fact.
#[derive(Clone, Debug)]
pub(crate) struct SnapshotSlot {
    pub(crate) entry: std::sync::Arc<FdEntry>,
    pub(crate) carrier: crate::executor::Carrier,
    pub proc_inode: Option<u64>,
    pub native_poll: Option<std::sync::Arc<crate::executor::NativePollBinding>>,
    pub guest_pidfd: Option<std::sync::Weak<crate::executor::GuestPidfd>>,
    pub pipe_owner: Option<std::sync::Arc<crate::executor::pipe_owner::PipeOwner>>,
    pub host_pty: Option<std::sync::Arc<crate::r#unsafe::HostPty>>,
    pub fdinfo: Option<std::sync::Arc<crate::executor::FdinfoDescription>>,
    pub object_inode: Option<std::sync::Arc<GuestFileIdentity>>,
    pub synthetic_nofollow: bool,
    pub cloexec: bool,
}

/// A setter met a closed descriptor. Callers end the call with
/// EBADF rather than dropping the fact.
#[derive(Debug)]
#[must_use]
pub(crate) struct ClosedDescriptor;

#[derive(Debug)]
pub struct LoadedStaticElf<S: reverie::provider::AddressSpaceOwner = GuestMemory> {
    pub entry_point: u64,
    pub stack_pointer: u64,
    /// Whether the main image asks for an executable stack: its last
    /// `PT_GNU_STACK` program header has `PF_X` (`load_elf_binary` in Linux's
    /// `fs/binfmt_elf.c`), so Linux maps the stack executable
    /// (`setup_arg_pages` in `fs/exec.c`). The stack window is mapped the same
    /// either way.
    pub stack_executable: bool,
    /// The user addresses of the stack, as far as it is mapped.
    pub stack_window: std::ops::Range<u64>,
    /// Address-space allocation state (R1 MemoryManager group).
    pub mm: MemoryManager,
    pub executable_path: PathBuf,
    pub executable_file: Option<std::sync::Arc<std::fs::File>>,
    /// The image this process was loaded from, which an exec of its
    /// `/proc/self/exe` loads again. Its buffer is allocated fallibly, as
    /// large as the file it came from (`copy_image`).
    pub executable_image: std::sync::Arc<Vec<u8>>,
    pub argv0: Vec<u8>,
    /// The cwd and creation mask survive exec. CLONE_FS shares the mask.
    pub fs_context: FsContext,
    /// Whether another task's retirement of a shared entry may still replace
    /// this task's copy of it ([`crate::executor::PrivateCopyGate`]).
    /// Declared before `stdin` and `files`, so dropping the state closes it
    /// before any copy is closed.
    pub private_copy_gate: crate::executor::PrivateCopyGate,
    pub stdin: Option<std::fs::File>,
    /// Identity of the inherited stdin slot, distinct from its inode/OFD.
    /// Loader setup precedes table publication; fork and exec retain this
    /// identity, while closing or replacing the slot creates a new identity.
    pub stdin_entry_id: std::sync::Arc<()>,
    pub auxv: Vec<(libc::c_ulong, libc::c_ulong)>,
    pub fs_base: u64,
    pub gs_base: u64,
    pub pid: i32,
    /// Process incarnation for the bounded pipe-owner configuration domain.
    /// Threads and exec retain it; a forked process receives a fresh token.
    pub(crate) pipe_owner_process: std::sync::Arc<()>,
    /// Virtual process-group identity, inherited across `fork`.
    pub pgid: i32,
    // TODO-HUMAN-REVIEW(PR-132): Review single-vCPU thread identity transitions.
    pub tid: i32,
    /// The value this process reports from `getppid(2)`.
    ///
    /// This is a *guest-visible* identity, not the traced-tree parent: the root
    /// guest synthesizes a container-init parent (see `root_parent_pid`) so that
    /// `getppid()` matches the ptrace backend's PID namespace, even though the
    /// root guest has no traced parent. Use [`Self::is_traced_tree_root`] to
    /// answer the traced-tree question.
    pub ppid: i32,
    /// Guest-visible parent after the fork-time parent exited, or zero.
    ///
    /// Linux reparents an orphan to its namespace reaper, so `getppid(2)` and
    /// procfs change while the traced-tree parent (`Guest::ppid`) keeps its
    /// fork-time value, as under the ptrace backend. The run-scoped process
    /// family ledger stores the reaper here in the same critical section that
    /// transfers wait ownership. Threads share one cell, fork starts a fresh
    /// zero cell, and `execve` keeps the process's cell.
    pub orphan_reaper_pid: std::sync::Arc<AtomicI32>,
    /// True iff this process is the root of the *traced* process tree, i.e. it
    /// was installed by the backend rather than created by a guest `fork`/`clone`.
    ///
    /// Kept separate from [`Self::ppid`] because the two answer different
    /// questions and disagree for any root guest whose synthetic `getppid()` is
    /// non-zero. Reverie's `Guest::ppid` contract is "None if this is the root of
    /// the traced process tree", and `Guest::is_root_process` is derived from it,
    /// so conflating the two makes the root guest invisible to the tool.
    pub is_traced_tree_root: bool,
    /// Per-task ELF64 Linux personality. It starts as the launcher's plus
    /// ADDR_NO_RANDOMIZE, and only UNAME26 can change within that base.
    /// Fork and clone copy it by value; ordinary
    /// supported exec preserves the calling task's value.
    pub(crate) linux_personality: u32,
    /// Task IDs each new task spends (`reverie::task_ids`): Linux's 1 unless
    /// the caller asks for another numbering (Hermit asks for its ptrace
    /// reference's). Shared by the whole run: forks and exec keep it.
    pub ids_per_task: i32,
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(https://github.com/rrnewton/reverie/issues/924):
    // Review host metadata timestamps for Tool runs.
    /// Whether a Tool rewrites every timestamp that `stat`, `fstat`,
    /// `newfstatat` and `statx` return, so that the carriers the backend makes
    /// for its own data are classified and keep fixed timestamps (see
    /// [`IdentityTimestamps`]). False by default. Real host files and
    /// descriptors report the kernel's timestamps either way, and captured
    /// output and synthetic `/proc` files keep fixed timestamps either way.
    /// Set through
    /// `reverie_kvm::KvmBackend::set_host_metadata_timestamps`; fork, clone and
    /// exec carry it unchanged.
    pub host_metadata_timestamps: bool,
    /// The directory on a read-only file system the Tool reserves for its
    /// own use, which the executor hides from the guest's path calls but for
    /// the exact spelling of its path ([`ToolDirectory`]). `None` by default.
    /// Set through
    /// `reverie_kvm::KvmBackend::reserve_tool_directory`; fork, clone and
    /// exec carry it unchanged.
    pub tool_directory: Option<ToolDirectory>,
    /// The run's optional-extension composition ([`crate::extension`]),
    /// installed on the loaded state before a backend runs it. Empty
    /// by default, and always empty under Hermit, so the seams are
    /// no-ops there. Fork, thread clone, and exec carry the same
    /// table; there is no backend-side extension setter.
    pub(crate) extension_table: std::sync::Arc<crate::extension::ExtensionTable>,
    /// This task's extension slots, one per registered extension, in
    /// registration order. Created by the table's factories at load,
    /// derived by `on_clone` for a child task, and dropped and
    /// recreated by a successful exec. Crate-private so a slot is
    /// reachable only through the extension facade, never by
    /// indexing another task's state.
    pub(crate) extensions: Box<[Option<Box<dyn crate::extension::ExtensionState>>]>,
    /// Linux task name (`comm`), including the terminating NUL byte.
    ///
    /// This is per-thread state: fork and clone inherit the caller's value,
    /// later changes affect only the calling thread, and exec initializes it
    /// from the replacement image name.
    pub thread_name: [u8; TASK_COMM_LEN],
    /// The thread-group leader's name, exposed by process-level procfs files.
    /// Threads share this value while process children receive an independent
    /// copy initialized from the calling thread's name.
    pub thread_group_leader_name: std::sync::Arc<std::sync::Mutex<[u8; TASK_COMM_LEN]>>,
    /// Process-address-space policy controlled by `PR_SET_THP_DISABLE`.
    /// Threads share this flag; fork takes an independent copy and exec keeps
    /// the existing value.
    pub thp_disabled: std::sync::Arc<AtomicU8>,
    /// Bit 0 of Linux's `mm->context.pkey_allocation_map` on a CPU without
    /// protection keys, which this vCPU is: the first `pkey_alloc` that passes
    /// its argument checks takes key 0 and cannot give it back, so every later
    /// one in this address space finds every key taken (`pkey_alloc` in
    /// `executor/pkeys.rs`). Threads and a vfork child share it, fork takes
    /// an independent copy, and exec starts a new address space without it.
    pub pkey_zero_claimed: std::sync::Arc<AtomicBool>,
    /// Capability credentials (R1 Credentials group).
    pub credentials: Credentials,
    /// A standalone run's logical clock, in nanoseconds since its
    /// own epoch. Every process shares it, because time isn't per
    /// process. It advances on calls served and by sleeps, never from
    /// the host, and it under-reports a compute-bound guest: KVM gives
    /// LinuxEmu no instruction count, so a long stretch without an
    /// exit charges nothing until the next one.
    pub logical_clock: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// This process's mapped-bytes peak. Threads share it, a fork
    /// child starts from its own usage rather than inheriting its
    /// parent's old peak, and exec keeps it, as Linux keeps
    /// `ru_maxrss` across an exec.
    pub peak_rss: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// This process's resource limits. Threads share them, a fork
    /// takes a copy and exec keeps them, as Linux keeps `rlim` on the
    /// thread group. The core reads them from inside descriptor
    /// allocation and core dumps, so they can't live in an extension.
    pub resource_limits: std::sync::Arc<std::sync::Mutex<crate::credentials::ResourceLimits>>,
    /// This run's recorded refusals ([`crate::extension::RefusalLog`]).
    /// Every process shares it, as the logical clock is shared.
    pub refusal_log: std::sync::Arc<crate::extension::RefusalLog>,
    // TODO-HUMAN-REVIEW(PR-235): Review virtual dumpability lifecycle semantics.
    // TODO(R1): join Credentials when the signal freeze lifts; frozen readers: executor/sys_signal.rs:3190,3260.
    pub dumpable: bool,
    /// Dispositions and process-pending signals shared by a thread group.
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(PR-235): Review process-local virtual signalfd state.
    pub process_signals: std::sync::Arc<std::sync::Mutex<ProcessSignalState>>,
    // Serializes pending-state changes with their signalfd readiness update.
    // Threads share this guard; fork creates a new one and exec preserves it.
    // Ordinary partial order: file table, transaction, lifecycle, process, thread.
    // The inactive publisher takes the run failure guard after lifecycle and
    // before process signals, and retains it through readiness I/O. Initial
    // registry/image lookups release their guards before the file table; image
    // validation and child lookup briefly reacquire them below transaction and
    // lifecycle respectively, releasing them before failure/process acquisition.
    pub signal_transaction: std::sync::Arc<std::sync::Mutex<()>>,
    /// Mask, alternate stack, and pending signals private to this thread.
    pub thread_signals: SharedThreadSignalState,
    /// First observation-bookkeeping refusal for this executor lifetime.
    /// This is separate from guest pending state and from raw syscall results.
    pub signal_dequeue_failure: Option<reverie::syscalls::Errno>,
    // One process-tree-wide membership table distinguishes a live task with no
    // robust-list registration from an unknown/dead tid. Entries are created
    // with each executor, reset across exec, and removed when that executor is
    // destroyed.
    pub task_lifecycle: std::sync::Arc<std::sync::Mutex<TaskLifecycleTable>>,
    /// Weak map observers, shared by the run and separate from lifecycle.
    pub(crate) address_spaces: std::sync::Arc<std::sync::Mutex<crate::executor::AddressSpaces<S>>>,
    /// This task's private copies of its descriptor table's entries, looked
    /// up through `private_copy_gate`'s ledger ([`crate::executor::PrivateFiles`]).
    pub files: crate::executor::PrivateFiles,
    pub file_retirement: FileRetirement,
    /// The pidfd records this task holds that no descriptor table holds yet:
    /// one its current call opened, until the call has published it, and a
    /// new task's, until its table holds them.
    pub(crate) pidfd_holds: Vec<std::sync::Arc<crate::executor::GuestPidfd>>,
    /// This task's descriptor slots, each with its entry identity and
    /// the records that moved into it. Insertion creates a new entry;
    /// snapshots and fork copies retain it.
    pub(crate) slots: std::collections::BTreeMap<i32, SnapshotSlot>,
    pub(crate) epoll_domain: std::sync::Arc<std::sync::Mutex<crate::executor::EpollDomain>>,
    pub(crate) poll_table_id: std::sync::Arc<crate::executor::NativePollTable>,
    /// The epoll entries this task's current call retired, each as a hold
    /// on its epoll (`NativePollBinding::retire`), released when the call
    /// ends, after its publication has left any copy of them that another
    /// thread's call reached to that call (`CopyLedger::retire_copy`).
    pub(crate) retired_epolls: Vec<crate::executor::EpollHold>,
    // AUTONOMOUS-BOT-IMPLEMENTED: Model guest close-on-exec state independently.
    // TODO-HUMAN-REVIEW(#86): Review descriptor and signal inheritance across exec.
    pub closed_standard_fds: std::collections::BTreeSet<i32>,
    pub children: crate::executor::ChildWaitContext,
    /// Exact generation and consumer receipt for the already committed reap.
    /// The checked syscall boundary acknowledges it after copyout, including
    /// EFAULT; acknowledgement never selects or removes another child.
    pub consumed_child_wait: Option<crate::executor::ChildWaitReceipt>,
    // AUTONOMOUS-BOT-IMPLEMENTED: Track memfd-backed synthetic /proc descriptors.
    // TODO-HUMAN-REVIEW(reverie-kvm): Review synthetic /proc determinism.
    //
    /// Host-kernel ordering for O_CREAT|O_DIRECTORY on an existing regular
    /// procfs entry, established before this image can execute.
    pub regular_create_directory_policy: RegularCreateDirectoryPolicy,
    /// The host's facts that decide the flags of the guest's mappings
    /// (`reverie::MappingFact::vm_flags`), captured once per run as the
    /// executor makes the run's first task, before the guest's first
    /// instruction (`ElfExecutor::with_output`); none until then. Forks,
    /// clones and execs keep them, so that a run reads the host once.
    pub(crate) host_vm_facts: crate::executor::vm_flags::HostVmFacts,
    /// The system `uname` describes to this run's guests, set once as the
    /// executor makes the run's first task and kept by forks, clones and
    /// execs (`SystemIdentity`).
    pub system_identity: SystemIdentity,
    // AUTONOMOUS-BOT-IMPLEMENTED: Preserve deterministic file-object identity.
    // TODO-HUMAN-REVIEW(PR-136): Review descriptor identity and fork inheritance.
    // Every live descriptor strongly holds its identity; the process-shared
    // registry contains only weak references keyed by unexposed host identity.
    pub file_identity_table: std::sync::Arc<std::sync::Mutex<GuestFileIdentityTable>>,
    /// Why the signal syscall just executed was refused with ENOSYS, if it
    /// was. Set by the signal-sending path and taken by the executor at the
    /// same syscall boundary, which turns it into the typed refusal
    /// `UnsupportedOperation::Signal`. Never carried across fork or exec.
    pub(crate) signal_refusal: Option<&'static str>,
    /// The wait just executed skipped, in a standalone run. Taken at
    /// the same boundary as `signal_refusal`, as `Waiting`.
    pub(crate) wait_refusal: Option<&'static str>,
    /// Why the call just executed was refused with ENOSYS for a pidfd for a
    /// guest process (`crate::executor::GuestPidfd`), if it was. Taken at
    /// the same syscall boundary as `signal_refusal`, as the typed refusal
    /// `UnsupportedOperation::Pidfd`. Never carried across fork or exec.
    pub(crate) pidfd_refusal: Option<&'static str>,
    /// Why the access check just executed was refused with ENOSYS because the
    /// host could not check with the guest's capability sets
    /// (`crate::credentials::CapabilityPlan`), if it was. Taken at
    /// the same syscall boundary as `signal_refusal`, as the typed refusal
    /// `UnsupportedOperation::CapabilitySets`. Never carried across fork or exec.
    pub(crate) capability_refusal: Option<&'static str>,
    /// Whether the open just executed refused a terminal that could become
    /// controlling (`terminal_open_refusal`). Taken at the same syscall
    /// boundary as `signal_refusal`. Never carried across fork or exec.
    pub(crate) terminal_refusal: bool,
    /// What the core dispatch's default arm found for the call just
    /// executed, if the call reached it: nobody answered the number,
    /// or its extension handler refused it
    /// (`crate::extension::SyscallFallback`). Taken at the same
    /// syscall boundary as `signal_refusal`, where the refusal chain
    /// reads it, and cleared before every checked call. Never
    /// carried across fork or exec.
    pub(crate) syscall_fallback: Option<crate::extension::SyscallFallback>,
    /// The descriptor this task's current `pidfd_getfd` captured, waiting
    /// for the dispatch to install it under the caller's table lock at
    /// the same syscall boundary (`CapturedGetfdInstall`). Never carried
    /// across fork or exec: fork and exec start with none, and the
    /// dispatch always takes it in the call that captured it.
    /// The socket a waiting receive started on, held across its
    /// unlocked wait as Linux holds the file.
    pub(crate) waiting_receive_socket: Option<std::fs::File>,
    pub(crate) captured_getfd_install: Option<crate::executor::CapturedGetfdInstall>,
    /// A terminal failure a syscall handler couldn't answer as an errno.
    pub(crate) pending_terminal_error: Option<crate::Error>,
}

impl<S: reverie::provider::AddressSpaceOwner> LoadedStaticElf<S> {
    // R2 compatibility accessors: the single read path for descriptor facts
    // while entry consolidation proceeds. Frozen consumers (signal, proc)
    // may keep field access; migrated callers use these so the storage can
    // change underneath without touching them again. guest_file reaches the
    // copy through the ledger exactly as PrivateFiles::get does today.
    pub(crate) fn guest_file(&self, fd: i32) -> Option<&std::fs::File> {
        self.files.get(&fd)
    }

    #[allow(dead_code)]
    pub(crate) fn fd_entry(&self, fd: i32) -> Option<&std::sync::Arc<FdEntry>> {
        self.entry(fd)
    }

    #[allow(dead_code)]
    pub(crate) fn is_cloexec(&self, fd: i32) -> bool {
        self.cloexec(fd)
    }

    #[allow(dead_code)]
    pub(crate) fn is_stdout_alias(&self, fd: i32) -> bool {
        self.slot(fd).is_some_and(|s| {
            s.carrier == crate::executor::Carrier::Output(crate::executor::OutputAlias::Stdout)
        })
    }

    #[allow(dead_code)]
    pub(crate) fn is_stderr_alias(&self, fd: i32) -> bool {
        self.slot(fd).is_some_and(|s| {
            s.carrier == crate::executor::Carrier::Output(crate::executor::OutputAlias::Stderr)
        })
    }

    /// Who this guest is, and root where a tool hosts the run. Every
    /// place a guest can read an ID comes through here or the table
    /// itself, so the answers can't drift apart.
    pub(crate) fn identity_ids(&self) -> (u32, u32) {
        self.extension_table
            .identity()
            .map_or((0, 0), |i| (i.uid(), i.gid()))
    }

    /// The value reported by `getppid(2)` and procfs for this process.
    pub(crate) fn guest_parent_pid(&self) -> i32 {
        match self.orphan_reaper_pid.load(Ordering::SeqCst) {
            0 => self.ppid,
            reaper => reaper,
        }
    }

    pub(crate) fn slot(&self, fd: i32) -> Option<&SnapshotSlot> {
        self.slots.get(&fd)
    }
    pub fn entry(&self, fd: i32) -> Option<&std::sync::Arc<FdEntry>> {
        self.slots.get(&fd).map(|s| &s.entry)
    }
    /// The entries by descriptor, for fork facts and comparisons.
    pub fn entries(&self) -> std::collections::BTreeMap<i32, std::sync::Arc<FdEntry>> {
        self.slots
            .iter()
            .map(|(&fd, s)| (fd, s.entry.clone()))
            .collect()
    }
    pub(crate) fn carriers(&self) -> std::collections::BTreeMap<i32, crate::executor::Carrier> {
        self.slots
            .iter()
            .filter(|(_, s)| s.carrier != crate::executor::Carrier::Host)
            .map(|(&fd, s)| (fd, s.carrier))
            .collect()
    }
    /// Guest-facing callers answer EBADF on refusal.
    pub(crate) fn set_carrier(
        &mut self,
        fd: i32,
        carrier: crate::executor::Carrier,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.carrier = carrier)
            .ok_or(ClosedDescriptor)
    }
    pub fn proc_files(&self) -> std::collections::BTreeMap<i32, u64> {
        self.slots
            .iter()
            .filter_map(|(&fd, s)| s.proc_inode.map(|i| (fd, i)))
            .collect()
    }
    pub fn proc_inode(&self, fd: i32) -> Option<u64> {
        self.slot(fd).and_then(|s| s.proc_inode)
    }
    pub(crate) fn set_proc_inode(
        &mut self,
        fd: i32,
        inode: Option<u64>,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.proc_inode = inode)
            .ok_or(ClosedDescriptor)
    }
    pub(crate) fn native_poll_fds(
        &self,
    ) -> std::collections::BTreeMap<i32, std::sync::Arc<crate::executor::NativePollBinding>> {
        self.slots
            .iter()
            .filter_map(|(&fd, s)| s.native_poll.clone().map(|b| (fd, b)))
            .collect()
    }
    pub(crate) fn native_poll(
        &self,
        fd: i32,
    ) -> Option<std::sync::Arc<crate::executor::NativePollBinding>> {
        self.slot(fd).and_then(|s| s.native_poll.clone())
    }
    pub(crate) fn set_native_poll(
        &mut self,
        fd: i32,
        b: Option<std::sync::Arc<crate::executor::NativePollBinding>>,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.native_poll = b)
            .ok_or(ClosedDescriptor)
    }
    pub(crate) fn guest_pidfds(
        &self,
    ) -> std::collections::BTreeMap<i32, std::sync::Weak<crate::executor::GuestPidfd>> {
        self.slots
            .iter()
            .filter_map(|(&fd, s)| s.guest_pidfd.clone().map(|p| (fd, p)))
            .collect()
    }
    pub(crate) fn guest_pidfd(
        &self,
        fd: i32,
    ) -> Option<std::sync::Weak<crate::executor::GuestPidfd>> {
        self.slot(fd).and_then(|s| s.guest_pidfd.clone())
    }
    pub(crate) fn set_guest_pidfd(
        &mut self,
        fd: i32,
        p: Option<std::sync::Weak<crate::executor::GuestPidfd>>,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.guest_pidfd = p)
            .ok_or(ClosedDescriptor)
    }
    pub(crate) fn pipe_owners(
        &self,
    ) -> std::collections::BTreeMap<i32, std::sync::Arc<crate::executor::pipe_owner::PipeOwner>>
    {
        self.slots
            .iter()
            .filter_map(|(&fd, s)| s.pipe_owner.clone().map(|o| (fd, o)))
            .collect()
    }
    pub(crate) fn pipe_owner(
        &self,
        fd: i32,
    ) -> Option<std::sync::Arc<crate::executor::pipe_owner::PipeOwner>> {
        self.slot(fd).and_then(|s| s.pipe_owner.clone())
    }
    pub(crate) fn set_pipe_owner(
        &mut self,
        fd: i32,
        o: Option<std::sync::Arc<crate::executor::pipe_owner::PipeOwner>>,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.pipe_owner = o)
            .ok_or(ClosedDescriptor)
    }
    pub(crate) fn host_ptys(
        &self,
    ) -> std::collections::BTreeMap<i32, std::sync::Arc<crate::r#unsafe::HostPty>> {
        self.slots
            .iter()
            .filter_map(|(&fd, s)| s.host_pty.clone().map(|p| (fd, p)))
            .collect()
    }
    pub(crate) fn host_pty(&self, fd: i32) -> Option<std::sync::Arc<crate::r#unsafe::HostPty>> {
        self.slot(fd).and_then(|s| s.host_pty.clone())
    }
    pub(crate) fn set_host_pty(
        &mut self,
        fd: i32,
        p: Option<std::sync::Arc<crate::r#unsafe::HostPty>>,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.host_pty = p)
            .ok_or(ClosedDescriptor)
    }
    pub fn fdinfo_files(
        &self,
    ) -> std::collections::BTreeMap<i32, std::sync::Arc<crate::executor::FdinfoDescription>> {
        self.slots
            .iter()
            .filter_map(|(&fd, s)| s.fdinfo.clone().map(|d| (fd, d)))
            .collect()
    }
    pub fn fdinfo(&self, fd: i32) -> Option<std::sync::Arc<crate::executor::FdinfoDescription>> {
        self.slot(fd).and_then(|s| s.fdinfo.clone())
    }
    pub(crate) fn set_fdinfo(
        &mut self,
        fd: i32,
        d: Option<std::sync::Arc<crate::executor::FdinfoDescription>>,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.fdinfo = d)
            .ok_or(ClosedDescriptor)
    }
    pub fn fd_object_inodes(
        &self,
    ) -> std::collections::BTreeMap<i32, std::sync::Arc<GuestFileIdentity>> {
        self.slots
            .iter()
            .filter_map(|(&fd, s)| s.object_inode.clone().map(|i| (fd, i)))
            .collect()
    }
    pub fn object_inode(&self, fd: i32) -> Option<std::sync::Arc<GuestFileIdentity>> {
        self.slot(fd).and_then(|s| s.object_inode.clone())
    }
    pub(crate) fn set_object_inode(
        &mut self,
        fd: i32,
        i: Option<std::sync::Arc<GuestFileIdentity>>,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.object_inode = i)
            .ok_or(ClosedDescriptor)
    }
    pub fn synthetic_proc_nofollow_fds(&self) -> std::collections::BTreeSet<i32> {
        self.slots
            .iter()
            .filter(|(_, s)| s.synthetic_nofollow)
            .map(|(&fd, _)| fd)
            .collect()
    }
    pub fn synthetic_nofollow(&self, fd: i32) -> bool {
        self.slot(fd).is_some_and(|s| s.synthetic_nofollow)
    }
    pub(crate) fn set_synthetic_nofollow(
        &mut self,
        fd: i32,
        v: bool,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.synthetic_nofollow = v)
            .ok_or(ClosedDescriptor)
    }
    pub fn cloexec_fds(&self) -> std::collections::BTreeSet<i32> {
        self.slots
            .iter()
            .filter(|(_, s)| s.cloexec)
            .map(|(&fd, _)| fd)
            .collect()
    }
    pub fn cloexec(&self, fd: i32) -> bool {
        self.slot(fd).is_some_and(|s| s.cloexec)
    }
    pub(crate) fn set_cloexec(
        &mut self,
        fd: i32,
        v: bool,
    ) -> std::result::Result<(), ClosedDescriptor> {
        self.slots
            .get_mut(&fd)
            .map(|s| s.cloexec = v)
            .ok_or(ClosedDescriptor)
    }
    pub fn set_entry(&mut self, fd: i32, entry: std::sync::Arc<FdEntry>) {
        if let Some(s) = self.slots.get_mut(&fd) {
            s.entry = entry;
        } else {
            self.slots.insert(
                fd,
                SnapshotSlot {
                    entry,
                    carrier: Default::default(),
                    proc_inode: None,
                    native_poll: None,
                    guest_pidfd: None,
                    pipe_owner: None,
                    host_pty: None,
                    fdinfo: None,
                    object_inode: None,
                    synthetic_nofollow: false,
                    cloexec: false,
                },
            );
        }
    }

    pub(crate) fn mint_description(&self) -> std::sync::Arc<OpenDescription> {
        let mut table = self
            .file_identity_table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = OfdId(table.next_ofd_id);
        table.next_ofd_id = table
            .next_ofd_id
            .checked_add(1)
            .expect("a run can't open 2^64 descriptions");
        std::sync::Arc::new(OpenDescription::new(id))
    }

    /// The description an open descriptor names, making its entry if a
    /// test fixture inserted the file directly. Production insertion
    /// always made one, and storing it here means later aliases share
    /// it rather than minting per dup on the routes dispatch
    /// publishes (dup, dup2/dup3, fcntl). A table's slot always
    /// carries its entry, so a foreign capture reads that instead.
    pub(crate) fn entry_description(&mut self, fd: i32) -> std::sync::Arc<OpenDescription> {
        if let Some(entry) = self.entry(fd) {
            return entry.description.clone();
        }
        let description = self.mint_description();
        self.set_entry(
            fd,
            std::sync::Arc::new(FdEntry::sharing(description.clone())),
        );
        if (0..=2).contains(&fd)
            && !self.files.contains_key(&fd)
            && !self.closed_standard_fds.contains(&fd)
            && (fd != 0 || self.stdin.is_some())
        {
            self.set_carrier(
                fd,
                if fd == 0 {
                    crate::executor::Carrier::StandardInput
                } else if fd == 1 {
                    crate::executor::Carrier::Output(crate::executor::OutputAlias::Stdout)
                } else {
                    crate::executor::Carrier::Output(crate::executor::OutputAlias::Stderr)
                },
            )
            .expect("a lazy standard carrier is set on its new slot");
        }
        description
    }

    /// Entries for the standard descriptors this task still has, made
    /// once when its executor is built. A closed or replaced one gets
    /// none, and an entry already there (a fork's, an exec survivor's)
    /// keeps its description.
    pub(crate) fn ensure_standard_entries(&mut self) {
        for fd in 0..=2 {
            let open = !self.closed_standard_fds.contains(&fd)
                && !self.files.contains_key(&fd)
                && (fd != libc::STDIN_FILENO || self.stdin.is_some());
            if open && !self.slots.contains_key(&fd) {
                let description = self.mint_description();
                self.set_entry(fd, std::sync::Arc::new(FdEntry::sharing(description)));
                self.set_carrier(
                    fd,
                    if fd == 0 {
                        crate::executor::Carrier::StandardInput
                    } else if fd == 1 {
                        crate::executor::Carrier::Output(crate::executor::OutputAlias::Stdout)
                    } else {
                        crate::executor::Carrier::Output(crate::executor::OutputAlias::Stderr)
                    },
                )
                .expect("a standard carrier is set on its new slot");
            }
        }
    }

    /// Return replaced descriptions, including inherited stdin at fd 0, so
    /// callers retire them after both the authoritative file-table and
    /// signal-transaction guards are released.
    pub fn insert_file(&mut self, fd: i32, file: std::fs::File) -> Vec<std::fs::File> {
        self.retire_native_poll(fd);
        let mut retired: Vec<_> = self.files.insert(fd, file).into_iter().collect();
        if fd == libc::STDIN_FILENO {
            retired.extend(self.take_stdin());
        }
        let description = self.mint_description();
        self.slots.remove(&fd);
        self.set_entry(fd, std::sync::Arc::new(FdEntry::sharing(description)));
        retired
    }

    /// This task's copy of standard input, for a guest operation: `None`
    /// when there is none, or when another task's retirement of it replaced
    /// it since this task's last install (the guest's descriptor 0 is then
    /// closed). A copy returned stays this task's original until the call
    /// ends, as for [`crate::executor::PrivateFiles::get`].
    pub(crate) fn stdin_copy(&self) -> Option<&std::fs::File> {
        self.stdin
            .as_ref()
            .filter(|file| self.private_copy_gate.reach(file.as_raw_fd()))
    }

    /// [`Self::stdin_copy`], mutably.
    pub(crate) fn stdin_copy_mut(&mut self) -> Option<&mut std::fs::File> {
        let reached = self
            .stdin
            .as_ref()
            .is_some_and(|file| self.private_copy_gate.reach(file.as_raw_fd()));
        if reached { self.stdin.as_mut() } else { None }
    }

    pub(crate) fn take_stdin(&mut self) -> Option<std::fs::File> {
        let stdin = self.stdin.take();
        if stdin.is_some() {
            self.stdin_entry_id = std::sync::Arc::new(());
        }
        stdin
    }

    /// Retires `fd`'s native poll binding under the epoll domain lock, and
    /// drops the binding once that leaf lock is released. An epoll entry's
    /// ownership goes to `retired_epolls`, for the call's end to release:
    /// the epoll's end ends its pidfd registrations, which closes host
    /// descriptors (`EpollIdentity`).
    fn retire_native_poll(&mut self, fd: i32) {
        let (_binding, retired) = {
            let domain = self.epoll_domain.clone();
            let _proof = domain.lock().expect("KVM epoll provenance lock poisoned");
            let binding = self.slots.get_mut(&fd).and_then(|s| s.native_poll.take());
            let retired = binding.as_ref().and_then(|binding| binding.retire());
            (binding, retired)
        };
        self.retired_epolls.extend(retired);
    }

    pub(crate) fn remove_file(&mut self, fd: i32) -> Option<std::fs::File> {
        self.retire_native_poll(fd);
        let file = self.files.remove(&fd);
        self.slots.remove(&fd);
        file
    }

    #[cfg(test)]
    pub(crate) fn try_clone_for_fork(&self, child_pid: i32) -> Result<Self> {
        let _retirement = self.file_retirement.hold();
        let transaction = self.signal_transaction.clone();
        let _transaction = transaction.lock().unwrap_or_else(|p| p.into_inner());
        self.try_clone_for_fork_locked(
            child_pid,
            crate::executor::ForkDescriptors::of_state(self)?,
            crate::extension::ExtensionClone::process_fork(0),
        )
    }

    /// A new task's state: this one's, with the descriptors `descriptors`.
    pub(crate) fn try_clone_for_fork_locked(
        &self,
        child_pid: i32,
        descriptors: crate::executor::ForkDescriptors,
        extension_clone: crate::extension::ExtensionClone,
    ) -> Result<Self> {
        // TODO-HUMAN-REVIEW(PR-136): Review shared file identity inheritance across fork.
        let crate::executor::ForkDescriptors {
            files,
            stdin,
            stdin_entry_id,
            fd_entry_ids: entries,
            carriers,
            epoll_domain,
            poll_table_id,
            native_poll_fds,
            pipe_owners,
            host_ptys,
            guest_pidfds,
            cloexec_fds,
            closed_standard_fds,
            proc_files,
            synthetic_proc_nofollow_fds,
            fdinfo_files,
            fd_object_inodes,
        } = descriptors;
        let cwd_fd = self.file_retirement.stage_clone(&self.fs_context.cwd_fd)?;
        let private_copy_gate = crate::executor::PrivateCopyGate::default();
        // The new task holds its pidfds' records until its table does.
        let pidfd_names: std::collections::BTreeMap<_, _> = guest_pidfds
            .iter()
            .map(|(&fd, pidfd)| (fd, std::sync::Arc::downgrade(pidfd)))
            .collect();
        let process_signals = self
            .process_signals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .for_fork();
        Ok(Self {
            entry_point: self.entry_point,
            stack_pointer: self.stack_pointer,
            stack_executable: self.stack_executable,
            stack_window: self.stack_window.clone(),
            mm: self.mm,
            executable_path: self.executable_path.clone(),
            executable_file: self.executable_file.clone(),
            executable_image: self.executable_image.clone(),
            argv0: self.argv0.clone(),
            fs_context: self
                .fs_context
                .for_clone(cwd_fd.into_file(), extension_clone.flags()),
            files: private_copy_gate.bind(
                files
                    .into_iter()
                    .map(|(fd, file)| (fd, file.into_file()))
                    .collect(),
            ),
            private_copy_gate,
            stdin: stdin.map(StagedFile::into_file),
            stdin_entry_id,
            auxv: self.auxv.clone(),
            fs_base: self.fs_base,
            gs_base: self.gs_base,
            pid: child_pid,
            pipe_owner_process: std::sync::Arc::new(()),
            pgid: self.pgid,
            tid: child_pid,
            ppid: self.pid,
            orphan_reaper_pid: std::sync::Arc::new(AtomicI32::new(0)),
            // A guest-created child always has a traced parent: this process.
            is_traced_tree_root: false,
            linux_personality: self.linux_personality,
            ids_per_task: self.ids_per_task,
            host_metadata_timestamps: self.host_metadata_timestamps,
            tool_directory: self.tool_directory.clone(),
            extension_table: self.extension_table.clone(),
            extensions: self.clone_extension_slots(extension_clone),
            thread_name: self.thread_name,
            thread_group_leader_name: std::sync::Arc::new(std::sync::Mutex::new(self.thread_name)),
            thp_disabled: std::sync::Arc::new(AtomicU8::new(
                self.thp_disabled.load(Ordering::SeqCst),
            )),
            pkey_zero_claimed: std::sync::Arc::new(AtomicBool::new(
                self.pkey_zero_claimed.load(Ordering::SeqCst),
            )),
            credentials: self.credentials,
            refusal_log: self.refusal_log.clone(),
            logical_clock: self.logical_clock.clone(),
            peak_rss: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            resource_limits: std::sync::Arc::new(std::sync::Mutex::new(
                *self
                    .resource_limits
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()),
            )),
            dumpable: self.dumpable,
            process_signals: std::sync::Arc::new(std::sync::Mutex::new(process_signals)),
            signal_transaction: Default::default(),
            thread_signals: self.thread_signals.for_fork(),
            signal_dequeue_failure: None,
            task_lifecycle: self.task_lifecycle.clone(),
            address_spaces: self.address_spaces.clone(),
            file_retirement: FileRetirement::default(),
            signal_refusal: None,
            wait_refusal: None,
            pidfd_refusal: None,
            terminal_refusal: false,
            capability_refusal: None,
            syscall_fallback: None,
            waiting_receive_socket: None,
            captured_getfd_install: None,
            pending_terminal_error: None,
            pidfd_holds: guest_pidfds.into_values().collect(),
            slots: entries
                .into_iter()
                .map(|(fd, entry)| {
                    (
                        fd,
                        SnapshotSlot {
                            entry,
                            carrier: carriers.get(&fd).copied().unwrap_or_default(),
                            proc_inode: proc_files.get(&fd).copied(),
                            native_poll: native_poll_fds.get(&fd).cloned(),
                            guest_pidfd: pidfd_names.get(&fd).cloned(),
                            pipe_owner: pipe_owners.get(&fd).cloned(),
                            host_pty: host_ptys.get(&fd).cloned(),
                            fdinfo: fdinfo_files.get(&fd).cloned(),
                            object_inode: fd_object_inodes.get(&fd).cloned(),
                            synthetic_nofollow: synthetic_proc_nofollow_fds.contains(&fd),
                            cloexec: cloexec_fds.contains(&fd),
                        },
                    )
                })
                .collect(),
            epoll_domain,
            poll_table_id,
            retired_epolls: Vec::new(),
            closed_standard_fds,
            children: crate::executor::ChildWaitContext::default(),
            consumed_child_wait: None,
            regular_create_directory_policy: self.regular_create_directory_policy,
            host_vm_facts: self.host_vm_facts,
            system_identity: self.system_identity.clone(),
            file_identity_table: self.file_identity_table.clone(),
        })
    }

    // TODO-HUMAN-REVIEW(PR-136): Review live identity filtering across exec.
    #[cfg(test)]
    pub(crate) fn inherit_process_state(&mut self, previous: Self) {
        let _retirement = previous.file_retirement.hold();
        let transaction = previous.signal_transaction.clone();
        let _transaction = transaction.lock().unwrap_or_else(|p| p.into_inner());
        let retired = self.inherit_process_state_locked(previous);
        drop(_transaction);
        self.file_retirement.retire(retired);
    }

    pub(crate) fn inherit_process_state_locked(&mut self, previous: Self) -> Vec<std::fs::File> {
        // Linux reads comm when a /proc/<pid>/stat or status descriptor is read,
        // so one opened before exec renders the new image's name. Siblings are
        // already torn down; only such descriptors still share this cell.
        let thread_group_leader_name = previous.thread_group_leader_name.clone();
        *thread_group_leader_name
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = *self
            .thread_group_leader_name
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.thread_group_leader_name = thread_group_leader_name;
        let thp_disabled =
            std::sync::Arc::new(AtomicU8::new(previous.thp_disabled.load(Ordering::SeqCst)));
        let regular_create_directory_policy = previous.regular_create_directory_policy;
        let host_vm_facts = previous.host_vm_facts;
        let system_identity = previous.system_identity.clone();
        let native_poll_fds = previous.native_poll_fds();
        let cloexec_fds = previous.cloexec_fds();
        // The close-on-exec bindings drop once the epoll domain lock, a leaf,
        // is released, and their epoll entries join the call's retired ones,
        // which its end releases (`retired_epolls`): an epoll's end ends its
        // pidfd registrations (`EpollIdentity`).
        let mut retired_bindings = Vec::new();
        let mut retired_epolls = previous.retired_epolls;
        {
            let _proof = previous
                .epoll_domain
                .lock()
                .expect("KVM epoll provenance lock poisoned");
            for (fd, binding) in native_poll_fds {
                if cloexec_fds.contains(&fd) {
                    retired_epolls.extend(binding.retire());
                    retired_bindings.push(binding);
                }
            }
        }
        drop(retired_bindings);
        self.retired_epolls.extend(retired_epolls);
        let mut retired = Vec::new();
        previous
            .file_retirement
            .retire_shared(previous.executable_file);
        let mut stdin = previous.stdin;
        let mut stdin_entry_id = previous.stdin_entry_id;
        let files: std::collections::BTreeMap<_, _> = previous
            .files
            .into_map()
            .into_iter()
            .filter_map(|(fd, file)| {
                if cloexec_fds.contains(&fd) {
                    retired.push(file);
                    None
                } else {
                    Some((fd, file))
                }
            })
            .collect();
        let slots = previous
            .slots
            .into_iter()
            .filter(|(fd, _)| {
                files.contains_key(fd)
                    || ((0..=2).contains(fd)
                        && !cloexec_fds.contains(fd)
                        && !previous.closed_standard_fds.contains(fd))
            })
            .collect();
        let task_lifecycle = previous.task_lifecycle.clone();
        let address_spaces = previous.address_spaces.clone();
        let file_identity_table = previous.file_identity_table.clone();
        {
            let mut table = file_identity_table
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            table.objects.drop_ended();
        }
        let mut closed_standard_fds = previous.closed_standard_fds;
        if cloexec_fds.contains(&libc::STDIN_FILENO) {
            retired.extend(stdin.take());
            stdin_entry_id = std::sync::Arc::new(());
            closed_standard_fds.insert(libc::STDIN_FILENO);
        }
        for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            if cloexec_fds.contains(&fd) {
                closed_standard_fds.insert(fd);
            }
        }

        // Linux's capability change at this exec, from the caller's sets.
        let capabilities = crate::credentials::CapabilitySets {
            effective: previous.credentials.capability_effective,
            permitted: previous.credentials.capability_permitted,
            inheritable: previous.credentials.capability_inheritable,
            bounding: previous.credentials.capability_bounding,
            ambient: previous.credentials.capability_ambient,
        }
        .after_exec(previous.credentials.credential_root);

        // All fallible executable preparation and sibling teardown happen
        // before this transition. Serialize the pending-state snapshot and
        // endpoint replacement with senders: an accepted event cannot land in
        // the old queue after we have copied it. No file operation or callback
        // occurs while these locks are held.
        let (process_signals, thread_signals) = {
            let mut lifecycle = task_lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut process_signals = previous
                .process_signals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .after_exec();
            let thread_signals = previous.thread_signals.after_exec();
            process_signals
                .signalfd_masks
                .retain(|fd, _| files.contains_key(fd));
            process_signals
                .signalfd_carriers
                .retain(|fd, _| files.contains_key(fd));
            lifecycle.reset_parent_death_after_exec(
                previous.tid,
                capabilities.permitted & !previous.credentials.capability_permitted != 0,
            );
            let generation = lifecycle.reset_after_exec_with_signals(
                previous.tid,
                previous.pid,
                previous.pgid,
                &capabilities,
                &thread_signals,
            );
            // The surviving context moves below. The fresh image's
            // launch context is never the executing thread's context.
            lifecycle.bind_fs_context(previous.tid, generation, &previous.fs_context);
            (process_signals, thread_signals)
        };

        self.fs_context.cwd = previous.fs_context.cwd;
        retired.push(std::mem::replace(
            &mut self.fs_context.cwd_fd,
            previous.fs_context.cwd_fd,
        ));
        retired.extend(std::mem::replace(&mut self.stdin, stdin));
        self.stdin_entry_id = stdin_entry_id;
        self.pid = previous.pid;
        self.pgid = previous.pgid;
        self.tid = previous.tid;
        self.ppid = previous.ppid;
        self.orphan_reaper_pid = previous.orphan_reaper_pid;
        // `execve` replaces the image, never the position in the process tree.
        self.is_traced_tree_root = previous.is_traced_tree_root;
        self.signal_dequeue_failure = previous.signal_dequeue_failure;
        self.fs_context.shared = previous.fs_context.shared;
        self.linux_personality = previous.linux_personality;
        self.ids_per_task = previous.ids_per_task;
        self.host_metadata_timestamps = previous.host_metadata_timestamps;
        self.tool_directory = previous.tool_directory;
        // The composition survives exec; its per-task slots do not.
        // The previous slots drop with `previous` at the end of this
        // commit, and the new image starts from the factories. A
        // failed exec never reaches this replacement, so its slots
        // are the identical objects.
        self.extension_table = previous.extension_table.clone();
        self.extensions = self.extension_table.new_slots();
        // `thread_name` intentionally remains the replacement image's name.
        self.thp_disabled = thp_disabled;
        self.credentials.keep_capabilities = false;
        self.credentials.capability_effective = capabilities.effective;
        self.credentials.capability_permitted = capabilities.permitted;
        self.credentials.capability_inheritable = capabilities.inheritable;
        self.credentials.capability_bounding = capabilities.bounding;
        self.credentials.capability_ambient = capabilities.ambient;
        self.credentials.credential_root = previous.credentials.credential_root;
        self.logical_clock = previous.logical_clock;
        self.peak_rss = previous.peak_rss;
        // The run's log, not the image's. A shell that execs make
        // must land make's refusals where the runner reads them, or
        // an empty refusal file proves nothing.
        self.refusal_log = previous.refusal_log;
        self.resource_limits = previous.resource_limits;
        self.dumpable = true;
        self.process_signals = std::sync::Arc::new(std::sync::Mutex::new(process_signals));
        self.signal_transaction = previous.signal_transaction;
        self.thread_signals = thread_signals;
        self.task_lifecycle = task_lifecycle;
        self.address_spaces = address_spaces;
        retired.extend(self.files.replace_map(files).into_values());
        self.file_retirement = previous.file_retirement;
        self.pipe_owner_process = previous.pipe_owner_process;
        self.slots = slots;
        self.epoll_domain = previous.epoll_domain;
        self.poll_table_id = previous.poll_table_id;
        for s in self.slots.values_mut() {
            s.cloexec = false;
        }
        self.closed_standard_fds = closed_standard_fds;
        self.children = previous.children;
        self.regular_create_directory_policy = regular_create_directory_policy;
        self.host_vm_facts = host_vm_facts;
        self.system_identity = system_identity;
        self.file_identity_table = file_identity_table;
        // The caller releases both descriptor and transaction guards before close.
        retired
    }
}

// TODO-HUMAN-REVIEW(PR-92): Review script loading and executable resolution.
/// Loads `image` as exec'd by the filename `argv[0]`; see
/// [`load_static_elf_with_execfn`].
pub fn load_static_elf<S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>>(
    memory: &mut S,
    image: &[u8],
    argv: &[&str],
    envp: &[&str],
    cwd: &Path,
) -> Result<LoadedStaticElf<S>> {
    load_static_elf_with_execfn(memory, image, None, argv, envp, cwd)
}

/// Loads `image` as `execve(execfn, argv, envp)` would. `execfn` is the
/// filename given to execve, byte for byte, which Linux copies to the top of
/// the new stack and names in `AT_EXECFN`; `None` means `argv[0]`. A `#!`
/// script keeps it: for a script Linux still records the script's filename
/// there, not the interpreter's. Given explicitly, it is also the script's
/// own argument after the interpreter (bprm->interp), whatever `argv[0]` is.
pub fn load_static_elf_with_execfn<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    image: &[u8],
    execfn: Option<&[u8]>,
    argv: &[&str],
    envp: &[&str],
    cwd: &Path,
) -> Result<LoadedStaticElf<S>> {
    load_image_of(
        memory,
        image,
        None,
        InterpreterSource::HostPath,
        execfn,
        argv,
        envp,
        CwdSource::HostPath(cwd),
        std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
    )
}

/// The program interpreter an exec resolved for its new image (`PT_INTERP`),
/// read through the caller's own view of the filesystem before the image is
/// loaded: `path` as the image names it, its `image`, and the `file` the
/// image was read from, which the interpreter's mappings map.
pub struct ExecInterpreter {
    path: String,
    image: Vec<u8>,
    file: Arc<File>,
}

impl ExecInterpreter {
    pub(crate) fn new(path: String, image: Vec<u8>, file: Arc<File>) -> Self {
        Self { path, image, file }
    }

    #[cfg(test)]
    pub(crate) fn file(&self) -> &Arc<File> {
        &self.file
    }

    pub(crate) fn into_file(self) -> Arc<File> {
        self.file
    }
}

/// Where [`load_executable`] takes a `PT_INTERP` interpreter from.
#[derive(Clone, Copy)]
enum InterpreterSource<'a> {
    /// Read the interpreter by its path. Only for an initial image, which
    /// the user names, never for an image a guest execs.
    HostPath,
    /// The interpreter the exec already resolved, or none: a loader never
    /// opens an interpreter path itself here.
    Resolved(Option<&'a ExecInterpreter>),
}

/// Where [`load_executable`] takes the loaded image's working directory from.
#[derive(Clone, Copy)]
enum CwdSource<'a> {
    /// Open this directory by its path. Only for an initial image, whose
    /// directory the caller names.
    HostPath(&'a Path),
    /// The execing task's: the loader duplicates its working-directory
    /// handle and opens no path. Its recorded path can be stale (Linux holds
    /// a working directory by reference, not by name), so a renamed or
    /// removed directory does not fail the load.
    Task(&'a FsContext),
}

impl CwdSource<'_> {
    /// The working directory's recorded path.
    fn path(&self) -> &Path {
        match self {
            Self::HostPath(path) => path,
            Self::Task(fs_context) => &fs_context.cwd,
        }
    }
}

/// The `PT_INTERP` path `image` names, checked as [`load_executable`] checks
/// it (the ELF header and program headers first, then the path), or `None`
/// for an image with no interpreter.
pub(crate) fn exec_interpreter_path(image: &[u8]) -> Result<Option<String>> {
    planned(image, ImageKind::Main)?
        .interpreter_path(image)
        .map_err(image_error)
}

/// Everything planning checked and chose, which installation only
/// writes: the layout and arena, the stack bytes with their 16 random
/// bytes, the opened files and the image copy. It names no memory, so
/// an exec action can carry it to whichever backend commits it.
pub struct ExecPlan {
    elf: ImagePlan,
    layout: ExecLayout,
    arena: ArenaPlan,
    pie_window: Option<PieWindow>,
    linux: Option<LinuxLayout>,
    boot: BootMap,
    headers: std::ops::Range<usize>,
    program_headers_address: u64,
    entry_point: u64,
    min_break: u64,
    stack: PlannedStack,
    stack_room: u64,
    stack_mapped: u64,
    user_end: u64,
    memory_end: u64,
    stack_top: u64,
    image: std::sync::Arc<Vec<u8>>,
    interpreter_image: Option<Vec<u8>>,
    image_identity: Option<MappingIdentity>,
    interpreter_identity: Option<MappingIdentity>,
    executable_file: Option<Arc<File>>,
    cwd_path: PathBuf,
    cwd_fd: File,
    executable_path: PathBuf,
    thread_name: [u8; TASK_COMM_LEN],
    argv0: Vec<u8>,
    launcher: crate::credentials::LauncherCredentials,
    capabilities: crate::credentials::CapabilitySets,
    regular_create_directory_policy: RegularCreateDirectoryPolicy,
    table: std::sync::Arc<crate::extension::ExtensionTable>,
}

impl ExecPlan {
    /// The stack bytes installation will write, random bytes included.
    pub fn stack_bytes(&self) -> &[u8] {
        self.stack.bytes()
    }
    pub fn stack_pointer(&self) -> u64 {
        self.stack.pointer()
    }
    pub fn stack_room(&self) -> u64 {
        self.stack_room
    }
    pub fn stack_mapped(&self) -> u64 {
        self.stack_mapped
    }
}

/// Check an exec image's whole plan without writing guest memory.
///
/// This runs the loader's own planning path and stops before
/// `begin_image`. Installation has refusals of its own in its
/// writes, so a generated-image test keeps the two in agreement.
/// The clone is another handle to the same space, not a second arena,
/// and planning writes nothing through it. It also skips the load
/// wrapper on purpose: that wrapper clears user access on error,
/// which would itself change the memory a refused exec must leave
/// alone.
#[allow(clippy::too_many_arguments)]
pub fn plan_static_elf_image_of<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &S,
    image: &[u8],
    executable_file: Option<Arc<File>>,
    interpreter: Option<&ExecInterpreter>,
    execfn: Option<&[u8]>,
    argv: &[&str],
    envp: &[&str],
    fs_context: &FsContext,
    table: std::sync::Arc<crate::extension::ExtensionTable>,
) -> Result<ExecPlan> {
    let mut memory = memory.clone();
    let script_name = execfn.map(|name| String::from_utf8_lossy(name).into_owned());
    plan_executable(
        &mut memory,
        image,
        execfn,
        script_name.as_deref(),
        argv,
        envp,
        CwdSource::Task(fs_context),
        executable_file,
        InterpreterSource::Resolved(interpreter),
        table,
    )
}

/// [`load_static_elf_with_execfn`] for `image` read from `executable_file`,
/// the file an `execve` opened: its segments are mappings of that file, as
/// the process's memory map lists them (`executor::mapping_list`). Its
/// `PT_INTERP` interpreter is `interpreter`, which the exec resolved and
/// read before this load; this load opens no interpreter path itself, and an
/// image with a `PT_INTERP` but no `interpreter` is refused. `None` for
/// `executable_file` loads an image that is no file's. `fs_context` is the
/// execing task's: the loader takes a duplicate of its working-directory
/// handle and never reopens the directory by its recorded path.
#[allow(clippy::too_many_arguments)]
pub fn load_static_elf_image_of<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    image: &[u8],
    executable_file: Option<Arc<File>>,
    interpreter: Option<&ExecInterpreter>,
    execfn: Option<&[u8]>,
    argv: &[&str],
    envp: &[&str],
    fs_context: &FsContext,
    table: std::sync::Arc<crate::extension::ExtensionTable>,
) -> Result<LoadedStaticElf<S>> {
    let loaded = load_image_of(
        memory,
        image,
        executable_file.clone(),
        InterpreterSource::Resolved(interpreter),
        execfn,
        argv,
        envp,
        CwdSource::Task(fs_context),
        table.clone(),
    )?;
    // After a successful load, so a malformed image keeps ENOEXEC
    // first and exec preparation can preserve the typed refusal.
    if let Some(identity) = table.identity()
        && let Some(refusal) =
            crate::credentials::check_executable_credentials(executable_file.as_deref(), identity)?
    {
        return Err(Error::GuestCallRefused(refusal));
    }
    Ok(loaded)
}

#[allow(clippy::too_many_arguments)]
fn load_image_of<S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>>(
    memory: &mut S,
    image: &[u8],
    executable_file: Option<Arc<File>>,
    interpreter_source: InterpreterSource<'_>,
    execfn: Option<&[u8]>,
    argv: &[&str],
    envp: &[&str],
    cwd: CwdSource<'_>,
    table: std::sync::Arc<crate::extension::ExtensionTable>,
) -> Result<LoadedStaticElf<S>> {
    initialize_regular_create_directory_policy()?;
    // Fix the host core_pattern before the first image runs (`core_dump`).
    crate::core_dump::host_core_pattern();
    // TODO-HUMAN-REVIEW(PR-132): Review ELF user-map construction.
    let owner = memory.clone();
    let owner_view = owner.view();
    let _transaction = reverie::provider::Mappings::begin_edit(&owner_view);
    let script_name = execfn.map(|execfn| String::from_utf8_lossy(execfn).into_owned());
    let result = load_executable(
        memory,
        image,
        execfn,
        script_name.as_deref(),
        argv,
        envp,
        cwd,
        executable_file,
        interpreter_source,
        table,
        true,
    )
    .map(|loaded| loaded.expect("installation returns state"));
    if result.is_err() {
        memory.view().clear_access();
    }
    result
}

/// Loads the image read from `file` as exec'd by the filename `argv[0]`; see
/// [`load_static_elf_file_with_execfn`].
pub fn load_static_elf_file<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    file: File,
    argv: &[&str],
    envp: &[&str],
    cwd: &Path,
) -> Result<LoadedStaticElf<S>> {
    load_static_elf_file_with_execfn(memory, file, None, argv, envp, cwd)
}

/// Loads the image read from `file`, keeping `file` as the process's
/// executable, as `execve(execfn, argv, envp)` would. The retained file is
/// what an exec or a following stat of `/proc/self/exe` reaches. For a
/// `#!` script, each interpreter is read from a file of its own, and the
/// final interpreter's file is retained instead. `execfn` is as
/// [`load_static_elf_with_execfn`] takes it: the filename Linux names in
/// `AT_EXECFN` and copies to the top of the new stack, and a script's own
/// argument after its interpreter; `None` means `argv[0]` and, for a script,
/// the path of `file`. The new task is named as [`initial_thread_name`]
/// names it, by `execfn` as given, not by the path `file` resolves to; with
/// no `execfn`, the path of `file` is the filename it is named by, as a
/// native exec of that file under any `argv[0]` names it.
pub fn load_static_elf_file_with_execfn<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    file: File,
    execfn: Option<&[u8]>,
    argv: &[&str],
    envp: &[&str],
    cwd: &Path,
) -> Result<LoadedStaticElf<S>> {
    load_static_elf_file_composed(
        memory,
        file,
        execfn,
        argv,
        envp,
        cwd,
        std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
    )
}

/// Loads an open file under `table`, which is how a standalone run gets
/// its identity into the stack before that stack exists. There's no
/// version taking bytes, because a standalone run always has an open
/// file and later checks need one.
pub fn load_static_elf_file_composed<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    file: File,
    execfn: Option<&[u8]>,
    argv: &[&str],
    envp: &[&str],
    cwd: &Path,
    table: std::sync::Arc<crate::extension::ExtensionTable>,
) -> Result<LoadedStaticElf<S>> {
    initialize_regular_create_directory_policy()?;
    // Fix the host core_pattern before the first image runs (`core_dump`).
    crate::core_dump::host_core_pattern();
    let image = read_file_image(&file)?;
    // With no filename given, the file's own path is the one it was exec'd
    // by; `argv[0]` may be anything (`exec -a`).
    let invoked_path = match execfn {
        Some(_) => None,
        None => Some(std::fs::read_link(format!(
            "/proc/self/fd/{}",
            file.as_raw_fd()
        ))?),
    };
    let owner = memory.clone();
    let owner_view = owner.view();
    let _transaction = reverie::provider::Mappings::begin_edit(&owner_view);
    let script_name = execfn.map(|execfn| String::from_utf8_lossy(execfn).into_owned());
    let result = load_executable(
        memory,
        &image,
        execfn,
        script_name.as_deref(),
        argv,
        envp,
        CwdSource::HostPath(cwd),
        Some(Arc::new(file)),
        InterpreterSource::HostPath,
        table,
        true,
    )
    .map(|loaded| loaded.expect("installation returns state"));
    let mut loaded = match result {
        Ok(loaded) => {
            // Once the image has loaded, so a malformed one still gives
            // its own error. The retained file is a script's final
            // interpreter, whose bits are the ones Linux reads.
            if let Some(identity) = loaded.extension_table.identity()
                && let Some(refusal) = crate::credentials::check_executable_credentials(
                    loaded.executable_file.as_deref(),
                    identity,
                )
                .inspect_err(|_| memory.view().clear_access())?
            {
                memory.view().clear_access();
                return Err(Error::GuestCallRefused(refusal));
            }
            loaded
        }
        Err(error) => {
            memory.view().clear_access();
            return Err(error);
        }
    };
    if let Some(invoked_path) = invoked_path {
        let thread_name = initial_thread_name(&invoked_path);
        loaded.thread_name = thread_name;
        *loaded
            .thread_group_leader_name
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = thread_name;
    }
    Ok(loaded)
}

/// A load's resolved paths: everything the filesystem had to answer before
/// installation could start.
struct ResolvedLoad {
    cwd_fd: File,
    executable_path: PathBuf,
    thread_name: [u8; TASK_COMM_LEN],
}

/// Resolves the working directory, the executable's path and the task's
/// name. A task's directory is duplicated by handle, never reopened by its
/// recorded path, and an exec names its image by the file it opened rather
/// than by a host search for argv[0].
fn resolve_load(
    cwd: CwdSource<'_>,
    executable_file: Option<&Arc<File>>,
    argv0: &str,
    envp: &[&str],
    execfn: &[u8],
) -> Result<ResolvedLoad> {
    let cwd_fd = match cwd {
        CwdSource::HostPath(path) => OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(path)?,
        CwdSource::Task(fs_context) => fs_context.cwd_fd.try_clone()?,
    };
    let executable_path = if let Some(file) = executable_file {
        std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?
    } else if let CwdSource::HostPath(path) = cwd {
        resolve_executable_path(argv0, envp, path).unwrap_or_else(|_| PathBuf::from(argv0))
    } else {
        PathBuf::from(argv0)
    };
    // Named by the filename the image was exec'd by, as given: a `#!`
    // script's, not its interpreter's, and a symlink's, not its target's.
    Ok(ResolvedLoad {
        cwd_fd,
        executable_path,
        thread_name: initial_thread_name(Path::new(std::ffi::OsStr::from_bytes(execfn))),
    })
}

// Construction is serialized with allocation but does not promise byte
// rollback. Initial-install errors release tentative ownership. Exec invokes
// this only after its existing fatal point of no return.
pub(crate) use reverie::provider::BootMap;
pub(crate) fn begin_image(
    memory: &impl reverie::provider::Arena<Error: crate::RunMemoryError>,
    boot: &BootMap,
) -> Result<()> {
    // The new image is a new address space. A vfork child that shares its
    // parent's stack-window record
    // (`GuestMemory::snapshot_sharing_address_space`) takes one of its own
    // first, so clearing the old image here, which counts a change, leaves
    // the parent's list, as Linux leaves the parent's mappings when the
    // child execs.
    memory.detach_stack_window_watch();
    memory.clear_access();
    // The new image's layout replaces the old one whole: its identity end and
    // windows may differ (a larger image raises the identity end).
    memory.clear_layout();
    let end = memory.backing_end().min(boot.reserved_end);
    if end > memory.backing_base() {
        memory
            .reserve_backing(
                memory.backing_base(),
                end - memory.backing_base(),
                reverie::provider::Reserved::Bootstrap,
            )
            .map_err(Into::into)?;
    }
    for (start, end) in boot.scratch {
        let start = start.max(memory.backing_base());
        let end = end.min(memory.backing_end());
        if start < end {
            memory
                .reserve_backing(start, end - start, reverie::provider::Reserved::ToolScratch)
                .map_err(Into::into)?;
        }
    }
    Ok(())
}

fn read_file_image(file: &File) -> std::io::Result<Vec<u8>> {
    let mut image = Vec::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = match file.read_at(&mut buffer, image.len() as u64) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count == 0 {
            break;
        }
        image.extend_from_slice(&buffer[..count]);
    }
    Ok(image)
}

// TODO-HUMAN-REVIEW(PR-92): Review recursive script interpreter loading.
/// `script_name` is the name of the file `image` came from, as the kernel
/// passes it to a `#!` interpreter (bprm->interp): the exec filename, then
/// each interpreter's name as its script's `#!` line gives it. `None` keeps
/// the older rule: the retained file's path, else `argv[0]` resolved.
#[allow(clippy::too_many_arguments)]
fn load_executable<S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>>(
    memory: &mut S,
    image: &[u8],
    execfn: Option<&[u8]>,
    script_name: Option<&str>,
    argv: &[&str],
    envp: &[&str],
    cwd: CwdSource<'_>,
    executable_file: Option<Arc<File>>,
    interpreter_source: InterpreterSource<'_>,
    table: std::sync::Arc<crate::extension::ExtensionTable>,
    _install: bool,
) -> Result<Option<LoadedStaticElf<S>>> {
    // A vfork child takes its own stack-window record before anything
    // can fail, as the loader always did: a refused load then leaves
    // the parent's record alone, whatever planning decides.
    memory.view().detach_stack_window_watch();
    let plan = plan_executable(
        memory,
        image,
        execfn,
        script_name,
        argv,
        envp,
        cwd,
        executable_file,
        interpreter_source,
        table,
    )?;
    Ok(Some(install_exec_plan(memory, plan)?))
}

#[allow(clippy::too_many_arguments)]
fn plan_executable<S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>>(
    memory: &mut S,
    image: &[u8],
    execfn: Option<&[u8]>,
    script_name: Option<&str>,
    argv: &[&str],
    envp: &[&str],
    cwd: CwdSource<'_>,
    mut executable_file: Option<Arc<File>>,
    interpreter_source: InterpreterSource<'_>,
    table: std::sync::Arc<crate::extension::ExtensionTable>,
) -> Result<ExecPlan> {
    // A vfork child that shares its parent's stack-window record
    // (`GuestMemory::snapshot_sharing_address_space`) takes one of its own
    // before anything can fail. Planning refuses an image before the loader
    // writes a byte, and both callers clear user access when it does, which
    // counts a change in whatever record is installed. Detaching here, rather
    // than in `begin_image` after planning, is what keeps a refused exec out
    // of the parent's list, as Linux leaves the parent's mappings alone when
    // its child's exec fails.
    let argv0 = *argv
        .first()
        .ok_or_else(|| Error::UnsupportedElf("argv must contain at least argv[0]".to_string()))?;
    let execfn = execfn.unwrap_or(argv0.as_bytes());
    let mut script_name = script_name.map(str::to_owned);
    let mut script_interpreter = None;
    let mut argv: Vec<String> = argv.iter().map(|entry| (*entry).to_owned()).collect();
    let read_head = |image: &Cow<'_, [u8]>, head: &mut [u8; BINPRM_BUF_SIZE]| {
        let length = image.len().min(head.len());
        head[..length].copy_from_slice(&image[..length]);
        Ok(length)
    };
    let image = follow_script_lines(Cow::Borrowed(image), read_head, |line| {
        // An exec resolves every `#!` level itself, in the guest's view,
        // before it loads (`resolve_exec_shebang`); a script reaching an
        // exec load would have its interpreter opened by path here.
        if matches!(interpreter_source, InterpreterSource::Resolved(_)) {
            return Err(Error::UnsupportedElf(
                "an exec load was handed a #! script".to_string(),
            ));
        }
        // The loader passes both on as `&str`.
        let utf8 = |bytes: Vec<u8>| {
            String::from_utf8(bytes)
                .map_err(|_| Error::UnsupportedElf("script shebang is not UTF-8".to_string()))
        };
        let interpreter = utf8(line.interpreter)?;
        let optional_argument = line.argument.map(utf8).transpose()?;
        let name = match (script_name.replace(interpreter.clone()), &executable_file) {
            (Some(name), _) => name,
            (None, Some(file)) => {
                let path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
                path.to_string_lossy().into_owned()
            }
            (None, None) => {
                let path = resolve_executable_path(&argv[0], envp, cwd.path())?;
                path.to_string_lossy().into_owned()
            }
        };
        // From the working directory, as any path: only a shell reads PATH.
        // This is the program that runs, so it may be as large as any.
        let (image, file) = read_interpreter(&cwd.path().join(&interpreter), None)?;
        // A run started from bytes still has no file of its own.
        executable_file = executable_file.take().map(|_| file.clone());
        script_interpreter = Some(file);
        // Linux passes both names as they were given: a shell goes by the name
        // it is run as.
        let bytes = (argv.len().max(1) + 2) * size_of::<String>();
        argv = interpreter_arguments(
            std::mem::take(&mut argv),
            interpreter,
            optional_argument,
            name,
        )
        .map_err(|_| Error::HostAllocation {
            what: "the arguments of a script's interpreter",
            bytes,
        })?;
        Ok(Cow::Owned(image))
    })
    .map_err(|failure| match failure {
        ScriptFailure::Rule(Errno::ELOOP) => {
            Error::UnsupportedElf("script interpreter recursion limit exceeded".to_string())
        }
        ScriptFailure::Rule(_) => Error::UnsupportedElf(ScriptLineError.to_string()),
        ScriptFailure::Backend(error) => error,
    })?;
    let image = image.as_ref();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let argv = argv.as_slice();
    // What loads is the last interpreter, and argv[0] names it.
    let argv0 = argv[0];

    let elf = planned(image, ImageKind::Main)?;

    for entry in argv
        .iter()
        .chain(envp.iter())
        .map(|entry| entry.as_bytes())
        .chain([execfn])
    {
        if entry.contains(&0) {
            return Err(Error::UnsupportedElf(
                "an execfn/argv/envp entry contains an embedded NUL byte".to_string(),
            ));
        }
    }

    let (interpreter_image, interpreter_file): (Option<Vec<u8>>, Option<Arc<File>>) = match (
        elf.interpreter_path(image).map_err(image_error)?,
        interpreter_source,
    ) {
        (None, InterpreterSource::HostPath | InterpreterSource::Resolved(None)) => (None, None),
        (None, InterpreterSource::Resolved(Some(_))) => {
            return Err(Error::UnsupportedElf(
                "an interpreter was resolved for an image with no PT_INTERP".to_string(),
            ));
        }
        (Some(path), InterpreterSource::HostPath) => {
            let limit = Some(MAX_INTERPRETER_BYTES);
            let (image, file) = read_interpreter(&cwd.path().join(path), limit)?;
            (Some(image), Some(file))
        }
        (Some(path), InterpreterSource::Resolved(Some(resolved))) if resolved.path == path => {
            (Some(resolved.image.clone()), Some(resolved.file.clone()))
        }
        (Some(path), InterpreterSource::Resolved(_)) => {
            return Err(Error::UnsupportedElf(format!(
                "the interpreter {path:?} was not resolved for this exec"
            )));
        }
    };
    let image_identity = executable_file.as_ref().and_then(|file| {
        crate::executor::mapping_list::MappedObject::file(file, &segment_shapes(&elf))
    });
    let interpreter = interpreter_image
        .as_deref()
        .map(|interpreter_image| -> Result<_> {
            let interpreter = planned(interpreter_image, ImageKind::Interpreter)?;
            if !interpreter.is_position_independent() {
                return Err(Error::UnsupportedElf(
                    "program interpreter must be ET_DYN".to_string(),
                ));
            }
            let (first, end) = interpreter.load_span().map_err(image_error)?;
            Ok((interpreter, first, end - first))
        })
        .transpose()?;
    let interpreter_identity = interpreter_file
        .as_ref()
        .zip(interpreter.as_ref())
        .and_then(|(file, (interpreter, _, _))| {
            crate::executor::mapping_list::MappedObject::file(file, &segment_shapes(interpreter))
        });
    let brk_headroom = if interpreter.is_some() {
        INTERPRETED_BRK_HEADROOM
    } else {
        STATIC_BRK_HEADROOM
    };
    let interpreter_span = interpreter.as_ref().map(|(_, _, span)| *span);

    // An interpreted PIE main image loads where Linux loads it (ELF_ET_DYN_BASE
    // rounded to its alignment) in its own window carved out of identity
    // memory, with its program break; identity memory then holds no image, so
    // the layout is chosen before the image loads. A non-PIE image, an
    // ET_DYN image without an interpreter (a static PIE, which Linux places
    // through mmap instead; not modelled), or a PIE in memory too small for its
    // window loads in identity memory (an ET_DYN at MAIN_LOAD_BIAS), and the
    // layout follows it. Every choice here is arithmetic on the memory's size
    // and the checked images: no window is set and no byte is written until
    // the whole layout is known.
    let view = memory.view();
    let boot = view.boot_map();
    let memory_end = view.backing_end();
    let memory_size = memory_end - view.backing_base();
    // Linux's layout below the end of this space's user addresses.
    let user_end = view.user_address_end();
    let stack_top = user_end - PAGE_SIZE;
    let user_space = UserSpace::ending_at(user_end);
    let mut pie_window = None;
    let mut linux = None;
    let mut arena = ArenaPlan::default();
    let mut pie_start = 0;
    if elf.is_position_independent()
        && interpreter.is_some()
        && let Some(planned) = plan_arena(
            memory_end,
            memory_size,
            boot.reserved_end,
            0,
            interpreter_span,
            user_space,
        )?
    {
        let (first, end) = elf.load_span().map_err(image_error)?;
        pie_start = interpreted_pie_start(&elf).map_err(image_error)?;
        let layout = planned.layout.expect("a planned window has its layout");
        if let Some((window, user_window)) = plan_pie_window(
            memory_size,
            &layout,
            pie_start,
            end - first,
            brk_headroom,
            user_space.mmap_base,
        )? {
            arena = planned.arena;
            arena.windows.push(user_window);
            arena.identity_end = Some(window.physical_start);
            linux = Some(LinuxLayout {
                identity_end: window.physical_start,
                ..layout
            });
            pie_window = Some(window);
        }
        // Without its window the first try is thrown away whole, its identity
        // end included, and the layout below starts from the image's real end
        // with the full break headroom. An error from the first try has
        // already returned above; only a window that doesn't fit falls back.
    }
    let placement = match &pie_window {
        Some(window) => MainPlacement::PieWindow {
            start: pie_start,
            window: window.user_start..window.user_end(),
        },
        None => MainPlacement::Identity {
            bias: if elf.is_position_independent() {
                MAIN_LOAD_BIAS
            } else {
                0
            },
        },
    };
    let main = plan_main_image(image, &elf, placement, boot.reserved_end).map_err(image_error)?;
    let main_end = main.relocated().image_end();
    if linux.is_none()
        && let Some(planned) = plan_arena(
            memory_end,
            memory_size,
            main_end,
            brk_headroom,
            interpreter_span,
            user_space,
        )?
    {
        linux = planned.layout;
        arena = planned.arena;
    }
    let stack_start = memory_end
        .checked_sub(user_space.stack_room)
        .ok_or(Error::LongModeMemoryTooSmall)?;
    let space = match &linux {
        Some(layout) => ExecSpace::Window {
            mmap: layout.mmap_user_end - (layout.mmap_end - layout.mmap_start)
                ..layout.mmap_user_end,
            identity_end: layout.identity_end,
        },
        // A static program in memory too small for a window keeps the old
        // layout: mappings grow up from the image's end plus its headroom,
        // below the stack, and the break's limit is where they start.
        None => ExecSpace::Identity {
            mmap: align_up(
                main_end.checked_add(STATIC_BRK_HEADROOM).ok_or_else(|| {
                    Error::UnsupportedElf("program break headroom overflow".to_string())
                })?,
                PAGE_SIZE,
            )?..stack_start,
        },
    };
    let stack_addresses = user_end - STACK_LIMIT..stack_top;
    let layout = finish_exec_layout(
        main,
        interpreter
            .as_ref()
            .map(|(elf, _, _)| (interpreter_image.as_deref().unwrap_or_default(), elf)),
        space,
        stack_addresses,
        boot.reserved_end,
    )
    .map_err(image_error)?;
    // The arena's own limit, still before any write: its window can bias an
    // interpreter down only to the physical memory it holds, whatever the
    // user addresses allowed.
    if let (Some((_, first, span)), Some(linux)) = (&interpreter, &linux)
        && *first > linux.mmap_end - span
    {
        return Err(Error::UnsupportedElf(
            "interpreter segments lie above the mmap window".to_string(),
        ));
    }
    let entry_point = layout.entry();
    let min_break = layout.main().end_data();
    let program_headers_address = layout
        .main()
        .program_headers()
        .unwrap_or(PROGRAM_HEADERS_ADDRESS);
    let headers =
        checked_program_headers(image, &elf, MAX_PROGRAM_HEADERS_SIZE).map_err(image_error)?;
    // The host facts stay with the caller: its random draw, and the check
    // that the canonical AT_MINSIGSTKSZ bounds this host too.
    let random = host_random_bytes::<16>()?;
    reverie::check_host_minsigstksz(unsafe { libc::getauxval(reverie::AT_MINSIGSTKSZ) })
        .map_err(Error::UnsupportedHost)?;
    // The table's identity, copied out as plain IDs. None means a tool
    // hosts the run, which keeps root's entries; it never licenses an
    // invented identity for a standalone guest.
    let identity = table
        .identity()
        .map(|id| reverie::provider::exec::ExecIdentity {
            user: id.uid(),
            group: id.gid(),
            supplementary: id.groups().to_vec(),
        });
    let stack = plan_initial_stack(
        &elf,
        &layout,
        &StackInputs {
            execfn,
            argv,
            envp,
            random,
            identity: identity.as_ref(),
            program_headers: program_headers_address,
            vdso: Some(reverie::vdso::CANONICAL_VDSO_ADDRESS),
        },
    )
    .map_err(image_error)?;
    // Resolution comes after the script chain and the whole plan, so the
    // final interpreter's file is the one named and image refusals keep
    // their order. Its handles live in one value, which is what closes them
    // on any later refusal.
    let program_file = script_interpreter.as_ref().or(executable_file.as_ref());
    let resolved = resolve_load(cwd, program_file, argv0, envp, execfn)?;
    let (cwd_fd, executable_path, thread_name) = (
        resolved.cwd_fd,
        resolved.executable_path,
        resolved.thread_name,
    );

    let argv0 = argv0.as_bytes().to_vec();
    let stack_mapped = user_space.stack_at_start(user_end - stack.pointer())?;

    // The guest starts with what a child of this process has after exec. An
    // in-guest exec replaces these with its caller's, put through the same
    // rule, in `inherit_process_state_locked`.
    let launcher = crate::credentials::LauncherCredentials::get()?;
    if launcher.personality & crate::credentials::UNIMPLEMENTED_LAUNCHER_PERSONALITY != 0 {
        return Err(Error::UnsupportedElf(format!(
            "launcher personality {:#x} has bits LinuxEmu does not implement",
            launcher.personality
        )));
    }
    let capabilities = launcher.guest_capabilities();

    // Last, once every check of the image has passed: a host that cannot
    // allocate the copy refuses only an image Linux would load.
    let executable_image = copy_image(image)?;
    let regular_create_directory_policy = initialize_regular_create_directory_policy()?;
    Ok(ExecPlan {
        elf,
        layout,
        arena,
        pie_window,
        linux,
        boot,
        headers,
        program_headers_address,
        entry_point,
        min_break,
        stack,
        stack_room: user_space.stack_room,
        stack_mapped,
        user_end,
        memory_end,
        stack_top,
        image: executable_image,
        interpreter_image,
        image_identity,
        interpreter_identity,
        executable_file,
        cwd_path: cwd.path().to_owned(),
        cwd_fd,
        executable_path,
        thread_name,
        argv0,
        launcher,
        capabilities,
        regular_create_directory_policy,
        table,
    })
}

/// Installs a checked plan under the layout guard, clearing user
/// access where installation fails, as the ordinary load does. The
/// guard stays outside `install_exec_plan`, whose other caller
/// already holds it.
pub fn install_checked_exec_plan<
    S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>,
>(
    memory: &mut S,
    plan: ExecPlan,
) -> Result<LoadedStaticElf<S>> {
    let owner = memory.clone();
    let owner_view = owner.view();
    let _transaction = reverie::provider::Mappings::begin_edit(&owner_view);
    let result = install_exec_plan(memory, plan);
    if result.is_err() {
        memory.view().clear_access();
    }
    result
}

/// Installs a plan exactly as planning checked it. The caller owns the
/// point of no return: a failure here is the backend's, never a guest
/// answer, since every guest-visible refusal happened in planning.
pub fn install_exec_plan<S: reverie::provider::AddressSpaceOwner<Error: crate::RunMemoryError>>(
    memory: &mut S,
    plan: ExecPlan,
) -> Result<LoadedStaticElf<S>> {
    let ExecPlan {
        elf,
        layout,
        arena,
        pie_window,
        linux,
        boot,
        headers,
        program_headers_address,
        entry_point,
        min_break,
        stack,
        stack_room,
        stack_mapped,
        user_end,
        memory_end,
        stack_top,
        image: executable_image,
        interpreter_image,
        image_identity,
        interpreter_identity,
        executable_file,
        cwd_path,
        cwd_fd,
        executable_path,
        thread_name,
        argv0,
        launcher,
        capabilities,
        regular_create_directory_policy,
        table,
    } = plan;
    let image = &executable_image;
    let view = memory.view();
    memory.view().detach_stack_window_watch();
    // Installation doesn't choose anything. The plan holds user addresses,
    // and each window translates its own range to the physical memory below
    // it; identity addresses are already physical.
    begin_image(&view, &boot)?;
    install_arena(&view, &arena)?;
    match &pie_window {
        Some(window) => install_segments(
            &view,
            image,
            layout.main().relocated(),
            &|user| user - window.user_start + window.physical_start,
            image_identity.as_ref(),
        )?,
        None => install_segments(
            &view,
            image,
            layout.main().relocated(),
            &|user| user,
            image_identity.as_ref(),
        )?,
    }
    if linux.is_some() {
        let mmap_window = arena.windows[0];
        if let Some(interpreter) = layout.interpreter() {
            install_segments(
                &view,
                interpreter_image.as_deref().unwrap_or_default(),
                interpreter,
                &|user| mmap_window.physical(user),
                interpreter_identity.as_ref(),
            )?;
        }
        if let Some(gap) = layout.reserved_gap() {
            reserve_vdso_gap(&view, mmap_window.physical(gap.end))?;
        }
    }

    view.reserve_backing(
        PROGRAM_HEADERS_ADDRESS,
        PAGE_SIZE,
        reverie::provider::Reserved::ProgramHeaders,
    )
    .map_err(Into::into)?;
    // Only a program whose segments don't hold its headers finds them here.
    if program_headers_address == PROGRAM_HEADERS_ADDRESS {
        view.write_storage(PROGRAM_HEADERS_ADDRESS, &image[headers])
            .map_err(Into::into)?;
        view.map_identity(PROGRAM_HEADERS_ADDRESS, PAGE_SIZE, true)
            .map_err(Into::into)?;
    }
    view.reserve_backing(
        memory_end - stack_mapped,
        stack_mapped,
        reverie::provider::Reserved::Stack,
    )
    .map_err(Into::into)?;
    let stack_window = view.map_stack_window(stack_room).map_err(Into::into)?;
    // The plan's stack and the arena's window are computed in two places, so
    // the installer is where they're tied together. A bottom a page too low
    // would otherwise pass the fit check and fail after the old image is gone.
    assert_eq!(
        stack_window.get() + (stack_room - STACK_LIMIT),
        layout.stack().start
    );
    write_user_stack(&view, stack.pointer(), stack.bytes())?;
    let (stack_pointer, auxv) = (stack.pointer(), stack.auxv().to_vec());
    let stack_executable = elf.stack_executable();
    // The stack's mapping as Linux's setup_arg_pages makes it: read-write,
    // and executable for a PT_GNU_STACK with PF_X.
    let stack_prot =
        libc::PROT_READ | libc::PROT_WRITE | if stack_executable { libc::PROT_EXEC } else { 0 };
    view.protect_storage(
        view.backing_end() - stack_mapped,
        stack_mapped,
        stack_prot as u8,
    )
    .map_err(Into::into)?;
    // The window as this image starts with it: from here on, every change to
    // it is counted (`GuestMemory::user_stack_window_pages`).
    reverie::provider::Arena::watch_stack_window(&view);
    let program_break = layout.main().start_brk();
    // The cursors speak user addresses, as the layout does; a memory that
    // stores another kind translates them itself.
    let (mmap_next, mmap_limit) = (layout.mmap().start, layout.mmap().end);
    let brk_limit = layout.brk_limit();

    view.install_cursors(reverie::provider::Cursors {
        program_break: reverie::provider::UserAddress::new(program_break),
        mmap_base: reverie::provider::UserAddress::new(mmap_next),
        mmap_next: reverie::provider::UserAddress::new(mmap_next),
        mmap_limit: reverie::provider::UserAddress::new(mmap_limit),
    });
    let private_copy_gate = crate::executor::PrivateCopyGate::default();
    // Before the guest has a descriptor, whatever it opens later.
    crate::executor::mapping_list::comparison_probe();
    Ok(LoadedStaticElf {
        entry_point,
        stack_pointer,
        stack_executable,
        stack_window: user_end - stack_mapped..stack_top,
        mm: MemoryManager {
            heap_base: program_break,
            min_break,
            brk_limit,
        },
        executable_path,
        executable_file,
        executable_image,
        argv0,
        fs_context: FsContext::new(cwd_path, cwd_fd, launcher.umask),
        files: private_copy_gate.bind(std::collections::BTreeMap::new()),
        private_copy_gate,
        stdin: None,
        stdin_entry_id: std::sync::Arc::new(()),
        auxv,
        fs_base: 0,
        gs_base: 0,
        pid: 1,
        pipe_owner_process: std::sync::Arc::new(()),
        pgid: 1,
        tid: 1,
        ppid: 0,
        orphan_reaper_pid: std::sync::Arc::new(AtomicI32::new(0)),
        // The backend-installed image is the root of the traced process tree.
        // `KvmBackend::set_root_pid` may later renumber `pid`/`tid`/`ppid`; it
        // must not change this.
        is_traced_tree_root: true,
        linux_personality: crate::credentials::guest_personality(launcher.personality),
        ids_per_task: reverie::task_ids::LINUX_IDS_PER_TASK,
        host_metadata_timestamps: false,
        tool_directory: None,
        extensions: table.new_slots(),
        extension_table: table.clone(),
        thread_name,
        thread_group_leader_name: std::sync::Arc::new(std::sync::Mutex::new(thread_name)),
        thp_disabled: std::sync::Arc::new(AtomicU8::new(0)),
        pkey_zero_claimed: std::sync::Arc::new(AtomicBool::new(false)),
        credentials: Credentials {
            keep_capabilities: false,
            capability_effective: capabilities.effective,
            capability_permitted: capabilities.permitted,
            capability_inheritable: capabilities.inheritable,
            capability_bounding: capabilities.bounding,
            capability_ambient: capabilities.ambient,
            credential_root: launcher.root,
        },
        refusal_log: std::sync::Arc::default(),
        logical_clock: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        peak_rss: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        resource_limits: std::sync::Arc::new(std::sync::Mutex::new(
            crate::credentials::ResourceLimits::from_launcher(table.identity().is_some())
                .with_stack_room(stack_room),
        )),
        dumpable: true,
        // The signals the launcher ignored stay ignored, as across exec.
        process_signals: std::sync::Arc::new(std::sync::Mutex::new(
            ProcessSignalState::inheriting(launcher.ignored_signals),
        )),
        signal_transaction: Default::default(),
        thread_signals: SharedThreadSignalState::default(),
        signal_dequeue_failure: None,
        task_lifecycle: std::sync::Arc::new(std::sync::Mutex::new(TaskLifecycleTable::with_root(
            1, 1, 1, true,
        ))),
        address_spaces: std::sync::Arc::default(),
        file_retirement: FileRetirement::default(),
        signal_refusal: None,
        wait_refusal: None,
        pidfd_refusal: None,
        terminal_refusal: false,
        capability_refusal: None,
        syscall_fallback: None,
        waiting_receive_socket: None,
        captured_getfd_install: None,
        pending_terminal_error: None,
        pidfd_holds: Vec::new(),
        slots: std::collections::BTreeMap::new(),
        epoll_domain: Default::default(),
        poll_table_id: Default::default(),
        retired_epolls: Vec::new(),
        closed_standard_fds: std::collections::BTreeSet::new(),
        children: crate::executor::ChildWaitContext::default(),
        consumed_child_wait: None,
        regular_create_directory_policy,
        host_vm_facts: crate::executor::vm_flags::HostVmFacts::UNCAPTURED,
        system_identity: SystemIdentity::default(),
        file_identity_table: std::sync::Arc::new(std::sync::Mutex::new(GuestFileIdentityTable {
            next_inode: 0x2100_0000,
            next_ofd_id: 1,
            objects: ObjectIdentities::default(),
            proc_transfers: std::collections::BTreeMap::new(),
            epoll_transfers: Vec::new(),
            description_transfers: Vec::new(),
            next_peek_window: 0,
            open_peek_windows: std::collections::BTreeSet::new(),
            peek_window_holds: Vec::new(),
            socket_peers: std::collections::BTreeMap::new(),
            route_reliances: std::collections::BTreeMap::new(),
        })),
    })
}

/// The name (`comm`) Linux gives a task that execs the filename `execfn`,
/// the one it names in `AT_EXECFN` (bprm->filename): its bytes after the
/// last `/`, cut to `TASK_COMM_LEN - 1` = 15 bytes and NUL-padded. Linux
/// 6.17 `begin_new_exec` (fs/exec.c:1246) calls
/// `__set_task_comm(me, kbasename(bprm->filename), true)`, and
/// `__set_task_comm` (fs/exec.c:1083) copies at most 15 bytes. For a `#!`
/// script bprm->filename stays the script's, and a symlink is not resolved,
/// so the name is the script's or the link's, never the interpreter's or
/// the target's.
///
/// One form is not this rule: `execveat(fd, "", AT_EMPTY_PATH)` (glibc's
/// `fexecve`) names the task after the opened file's dentry
/// (bprm->comm_from_dentry, fs/exec.c:1242), not after its `/dev/fd/N`
/// filename. The executor refuses that form (`execveat` with a dirfd or
/// flags), so no image is named by it here.
pub fn initial_thread_name(execfn: &Path) -> [u8; TASK_COMM_LEN] {
    let filename = execfn.as_os_str().as_bytes();
    let basename = filename
        .rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or(filename);
    let mut name = [0; TASK_COMM_LEN];
    let length = basename.len().min(TASK_COMM_LEN - 1);
    name[..length].copy_from_slice(&basename[..length]);
    name
}

// TODO-HUMAN-REVIEW(PR-92): Review PATH and cwd executable resolution.
pub(crate) fn resolve_executable_path(argv0: &str, envp: &[&str], cwd: &Path) -> Result<PathBuf> {
    let path = Path::new(argv0);
    if path.is_absolute() || path.components().count() > 1 {
        let candidate = if path.is_absolute() {
            path.to_owned()
        } else {
            cwd.join(path)
        };
        return candidate.canonicalize().map_err(|error| {
            Error::UnsupportedElf(format!("cannot resolve executable {candidate:?}: {error}"))
        });
    }

    let search_path = envp
        .iter()
        .find_map(|entry| entry.strip_prefix("PATH="))
        .unwrap_or("/usr/local/bin:/usr/bin:/bin");
    for directory in std::env::split_paths(search_path) {
        let directory = if directory.is_absolute() {
            directory
        } else {
            cwd.join(directory)
        };
        let candidate = directory.join(path);
        if candidate.is_file() {
            return candidate.canonicalize().map_err(|error| {
                Error::UnsupportedElf(format!("cannot resolve executable {candidate:?}: {error}"))
            });
        }
    }
    Err(Error::UnsupportedElf(format!(
        "cannot resolve executable {argv0:?} in PATH"
    )))
}

/// A copy of `image` for the loaded process to keep ([`LoadedStaticElf`]'s
/// `executable_image`). An image is as large as the file it came from, so the
/// buffer is allocated fallibly: a host that cannot allocate it reports the
/// host error (`OutOfMemory`, naming the request), which an exec refuses as
/// this backend's own, rather than aborting the process.
fn copy_image(image: &[u8]) -> Result<std::sync::Arc<Vec<u8>>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(image.len())
        .map_err(|_| Error::HostAllocation {
            what: "a copy of the new image",
            bytes: image.len(),
        })?;
    copy.extend_from_slice(image);
    Ok(std::sync::Arc::new(copy))
}

/// The loader's error for an open or stat of the program interpreter at
/// `path` that failed with `error`. Linux opens the interpreter inside the
/// kernel, with no descriptor of the process's, so a descriptor, memory or
/// file-table entry this process could not get (EMFILE, ENOMEM, ENFILE) is
/// this backend's own: the host error itself, which an exec refuses by name.
/// Any other failure stays the image's (ENOEXEC), as before.
fn interpreter_open_error(
    path: impl std::fmt::Debug,
    action: &str,
    error: std::io::Error,
) -> Error {
    if reverie_kvm_core::host_limits::HostResourceExhaustion::of(&error).is_some() {
        Error::HostIo(error)
    } else {
        Error::UnsupportedElf(format!("cannot {action} interpreter {path:?}: {error}"))
    }
}

#[cfg(test)]
fn read_interpreter_image(path: &str) -> Result<Vec<u8>> {
    read_interpreter(Path::new(path), Some(MAX_INTERPRETER_BYTES)).map(|(image, _)| image)
}

/// Opens the host's file at `path` for reading where Linux would exec it, and
/// refuses it with EACCES otherwise. The check comes before the open, which
/// for a FIFO would wait for a writer.
fn open_program(path: &Path) -> std::io::Result<File> {
    let found = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)?;
    crate::executor::check_executable_regular_file(&found)
        .map_err(|errno| std::io::Error::from_raw_os_error(-errno as i32))?;
    File::open(format!("/proc/self/fd/{}", found.as_raw_fd()))
}

/// The image of the interpreter at `path`, a program's or a script's, and the
/// file it was read from, which the interpreter's mappings map. An image of
/// more than `limit` bytes is refused, as `read_opened_exec_file` refuses it
/// for a guest's exec.
fn read_interpreter(path: &Path, limit: Option<u64>) -> Result<(Vec<u8>, Arc<File>)> {
    let limit = limit.unwrap_or(u64::MAX);
    let check = |length: u64| {
        if length > limit {
            return Err(Error::UnsupportedElf(format!(
                "interpreter {path:?} exceeds {limit} bytes",
            )));
        }
        Ok(())
    };
    let file = open_program(path).map_err(|error| interpreter_open_error(path, "open", error))?;
    let metadata = file
        .metadata()
        .map_err(|error| interpreter_open_error(path, "stat", error))?;
    check(metadata.len())?;

    // A buffer this process cannot allocate is the host running out of
    // memory, not a defect of the image: report it as the host error it is.
    let length = metadata.len() as usize;
    let mut image = Vec::new();
    image
        .try_reserve_exact(length)
        .map_err(|_| Error::HostAllocation {
            what: "the program interpreter's image",
            bytes: length,
        })?;
    (&file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut image)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::OutOfMemory {
                Error::HostAllocation {
                    what: "the program interpreter's image, which grew while it was read",
                    bytes: length,
                }
            } else {
                Error::UnsupportedElf(format!("cannot read interpreter {path:?}: {error}"))
            }
        })?;
    check(image.len() as u64)?;
    Ok((image, Arc::new(file)))
}

/// Installs a checked plan, translating each user address to the physical
/// memory that backs it. Nothing here chooses an address or checks an image.
///
/// `identity` names the file the image was read from, which Linux's mappings
/// of the segments map (`elf_map` in `fs/binfmt_elf.c`), for the list of
/// mappings (`mapping_list`): each segment's file pages are declared with the
/// segment's protection, and the anonymous pages past its file contents as
/// `vm_brk_flags` maps them, read-write and executable for an executable
/// segment.
pub(crate) fn install_segments(
    memory: &impl reverie::provider::Arena<Error: crate::RunMemoryError>,
    image: &[u8],
    placed: &RelocatedImagePlan,
    translate: &dyn Fn(u64) -> u64,
    identity: Option<&MappingIdentity>,
) -> Result<()> {
    for segment in placed.segments() {
        let header = segment.header();
        let segment_start = translate(segment.start());
        let segment_end = translate(segment.end());
        let contents = &image[segment.file_range()];
        let reserved_start = segment_start & !(PAGE_SIZE - 1);
        let reserved_end = align_up(segment_end, PAGE_SIZE)?;
        memory
            .reserve_backing(
                reserved_start,
                reserved_end - reserved_start,
                reverie::provider::Reserved::Image,
            )
            .map_err(Into::into)?;
        memory
            .write_storage(segment_start, contents)
            .map_err(Into::into)?;
        let zero_start = segment_start + header.p_filesz;
        memory
            .zero_storage(zero_start, segment.zero_len())
            .map_err(Into::into)?;
        let mapped_start = segment_start & !(PAGE_SIZE - 1);
        let mapped_end = align_up(segment_end, PAGE_SIZE)?;
        let file_end = align_up(zero_start, PAGE_SIZE)?;
        if header.p_filesz != 0 {
            memory
                .map_storage(
                    mapped_start,
                    file_end - mapped_start,
                    reverie::provider::Permissions {
                        readable: true,
                        writable: header.p_flags & PF_W != 0,
                    },
                )
                .map_err(Into::into)?;
            // The file-backed pages map the image file from the segment's
            // page-aligned offset, as Linux maps them.
            memory.record_storage_file(
                mapped_start,
                file_end - mapped_start,
                Some(header.p_offset & !(PAGE_SIZE - 1)),
            );
            memory.describe_storage(
                mapped_start,
                file_end - mapped_start,
                Some(segment_prot(header.p_flags)),
                // A writable segment is a private writable mapping, charged
                // (`VM_ACCOUNT`).
                if header.p_flags & PF_W != 0 {
                    crate::executor::FLAG_ACCOUNT
                } else {
                    0
                },
                identity.cloned(),
            );
        }
        if header.p_memsz > header.p_filesz {
            let anonymous_start = if header.p_filesz == 0 {
                mapped_start
            } else {
                file_end
            };
            memory
                .map_storage(
                    anonymous_start,
                    mapped_end - anonymous_start,
                    reverie::provider::Permissions {
                        readable: true,
                        writable: true,
                    },
                )
                .map_err(Into::into)?;
            let exec = if header.p_flags & PF_X != 0 {
                libc::PROT_EXEC
            } else {
                0
            };
            memory.describe_storage(
                anonymous_start,
                mapped_end - anonymous_start,
                Some((libc::PROT_READ | libc::PROT_WRITE | exec) as u8),
                // `vm_brk_flags` charges what it maps (`VM_ACCOUNT`).
                crate::executor::FLAG_ACCOUNT,
                None,
            );
        }
    }
    Ok(())
}

/// The shapes Linux maps `elf`'s file-backed `PT_LOAD` segments with, which
/// decide their flags: each private, with its segment's protection, from its
/// page-aligned file offset (`elf_map` in `fs/binfmt_elf.c`).
fn segment_shapes(elf: &ImagePlan) -> Vec<crate::executor::mapping_list::MapShape> {
    elf.loads()
        .filter(|header| header.p_filesz != 0)
        .map(|header| crate::executor::mapping_list::MapShape {
            prot: segment_prot(header.p_flags),
            shared: false,
            offset: header.p_offset & !(PAGE_SIZE - 1),
        })
        .collect()
}

/// The protection Linux maps a segment with flags `p_flags` with
/// (`make_prot` in `fs/binfmt_elf.c`).
fn segment_prot(p_flags: u32) -> u8 {
    let mut prot = 0;
    if p_flags & PF_R != 0 {
        prot |= libc::PROT_READ;
    }
    if p_flags & PF_W != 0 {
        prot |= libc::PROT_WRITE;
    }
    if p_flags & PF_X != 0 {
        prot |= libc::PROT_EXEC;
    }
    prot as u8
}

#[cfg(test)]
thread_local! {
    /// The most recent host draw on this thread, so a test can compare the
    /// bytes placed on the guest stack against the actual host draw.
    static LAST_HOST_RANDOM: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// `N` bytes from the host's getrandom(2), the source Linux's
/// get_random_bytes draws on.
fn host_random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    let mut filled = 0;
    while filled < N {
        // SAFETY: the pointer and length name the unfilled tail of `bytes`.
        let result = unsafe { libc::getrandom(bytes[filled..].as_mut_ptr().cast(), N - filled, 0) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::HostIo(error));
        }
        filled += result as usize;
    }
    #[cfg(test)]
    LAST_HOST_RANDOM.with(|last| *last.borrow_mut() = bytes.to_vec());
    Ok(bytes)
}

/// Writes `bytes` at user address `address` in the stack window.
fn write_user_stack(
    memory: &impl reverie::provider::Mappings,
    address: u64,
    bytes: &[u8],
) -> Result<()> {
    memory
        .write_backed(reverie::provider::UserAddress::new(address), bytes)
        .then_some(())
        .ok_or(Error::LongModeMemoryTooSmall)
}

fn align_up(value: u64, alignment: u64) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or_else(|| Error::UnsupportedElf("address alignment overflow".to_string()))
}

/// The physical layout of a loaded guest (see the K2 design note).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxLayout {
    /// The end of the identity user addresses (boot area, a non-PIE image, the
    /// program break).
    pub(crate) identity_end: u64,
    /// The physical start of the mmap window: `identity_end`, or the PIE
    /// window's end when there is one.
    pub(crate) mmap_start: u64,
    /// The physical end of the mmap window.
    pub(crate) mmap_end: u64,
    /// The window's user end: `MMAP_BASE`, unless memory is too tight for that
    /// (see `establish_linux_layout`).
    pub(crate) mmap_user_end: u64,
}

/// Places the mmap window between the identity addresses and the stack window
/// and ends the identity user addresses at its start. The window's user end is
/// `MMAP_BASE`, or lower by as much as the memory's user addresses end lower,
/// and its physical end agrees with `MMAP_BASE` modulo a large page, so
/// alignment decisions are the same in both and the window maps with large
/// pages. The window takes a quarter of guest memory, or more if it must
/// hold an interpreter of `interpreter_span` bytes and the vDSO gap; less when
/// the main image and `brk_headroom` of program-break growth above it need
/// more. The identity addresses keep the rest, so MAP_FIXED and the program
/// break reach as much memory as the window leaves.
///
/// When memory is too tight for a window ending at the highest such physical
/// address, the window ends at the stack window's start instead, with its user
/// end moved down below `MMAP_BASE` (by less than a large page) to keep the
/// agreement. When even that cannot hold the interpreter and the vDSO gap, a
/// static program (no `interpreter_span`) keeps the identity layout memory had
/// before the mmap window (`None`); a dynamic one is refused.
pub fn establish_linux_layout(
    memory: &impl reverie::provider::Arena<Error: crate::RunMemoryError>,
    main_end: u64,
    brk_headroom: u64,
    interpreter_span: Option<u64>,
) -> Result<Option<LinuxLayout>> {
    let Some(plan) = plan_arena(
        memory.backing_end(),
        memory.backing_end() - memory.backing_base(),
        main_end,
        brk_headroom,
        interpreter_span,
        UserSpace::ending_at(memory.user_address_end()),
    )?
    else {
        return Ok(None);
    };
    install_arena(memory, &plan.arena)?;
    Ok(plan.layout)
}

/// How KVM's arena backs an exec's user addresses: its windows and the end
/// of its identity addresses. Nothing here has touched a memory yet.
#[derive(Clone, Debug, Default)]
struct ArenaPlan {
    windows: Vec<UserWindow>,
    identity_end: Option<u64>,
}

/// A planned mmap window, with the layout facts its installer and the
/// loader read from it.
#[derive(Debug)]
struct PlannedLinuxLayout {
    layout: Option<LinuxLayout>,
    arena: ArenaPlan,
}

/// [`establish_linux_layout`]'s arithmetic, taking the memory's end and its
/// real size and never a memory, so the compiler keeps it pure. `space` is
/// what the memory's placement gives its guest.
fn plan_arena(
    memory_end: u64,
    memory_size: u64,
    main_end: u64,
    brk_headroom: u64,
    interpreter_span: Option<u64>,
    space: UserSpace,
) -> Result<Option<PlannedLinuxLayout>> {
    let mmap_base = space.mmap_base;
    let stack_start = memory_end
        .checked_sub(space.stack_room)
        .ok_or(Error::LongModeMemoryTooSmall)?;
    let heap_end = align_up(
        main_end
            .checked_add(brk_headroom)
            .ok_or_else(|| Error::UnsupportedElf("program break headroom overflow".to_string()))?,
        PAGE_SIZE,
    )?;
    let needed = interpreter_span
        .unwrap_or(0)
        .checked_add(VDSO_GAP + PAGE_SIZE)
        .ok_or_else(|| Error::UnsupportedElf("interpreter span overflow".to_string()))?;
    // The page tables keep the first large page (the boot area) identity mapped.
    let floor = heap_end.max(LARGE_PAGE_SIZE);
    let fits = |end: u64| floor.checked_add(needed).is_some_and(|need| need <= end);
    let candidate = stack_start / LARGE_PAGE_SIZE * LARGE_PAGE_SIZE + mmap_base % LARGE_PAGE_SIZE;
    let preferred = if candidate <= stack_start {
        Some(candidate)
    } else {
        candidate.checked_sub(LARGE_PAGE_SIZE)
    };
    let mmap_end = match preferred {
        Some(end) if fits(end) => end,
        _ if fits(stack_start) => stack_start,
        _ if interpreter_span.is_none() && heap_end < stack_start => return Ok(None),
        _ => return Err(Error::LongModeMemoryTooSmall),
    };
    let mmap_user_end = mmap_base - (mmap_base - mmap_end) % LARGE_PAGE_SIZE;
    let window = (memory_size / 4).max(needed);
    let identity_end =
        (mmap_end.saturating_sub(window) / LARGE_PAGE_SIZE * LARGE_PAGE_SIZE).max(floor);
    Ok(Some(PlannedLinuxLayout {
        layout: Some(LinuxLayout {
            identity_end,
            mmap_start: identity_end,
            mmap_end,
            mmap_user_end,
        }),
        arena: ArenaPlan {
            windows: vec![UserWindow {
                physical_start: identity_end,
                physical_end: mmap_end,
                user_start: mmap_user_end - (mmap_end - identity_end),
                user_end: mmap_user_end,
            }],
            identity_end: Some(identity_end),
        },
    }))
}

/// Sets a planned arena's windows and identity end. Installing doesn't
/// choose anything; a window the memory can't hold is still its refusal.
fn install_arena(
    memory: &impl reverie::provider::Arena<Error: crate::RunMemoryError>,
    plan: &ArenaPlan,
) -> Result<()> {
    for window in &plan.windows {
        memory
            .establish_window(
                window.physical_start,
                window.physical_end,
                reverie::provider::UserAddress::new(window.user_start),
                reverie::provider::UserAddress::new(window.user_end),
            )
            .map_err(Into::into)?;
    }
    if let Some(end) = plan.identity_end {
        memory.set_identity_end(end);
    }
    Ok(())
}

/// A PIE main image's window: physical memory just below the mmap window,
/// mapped at `user_start` (the large page holding the image's start), holding
/// the image and its program break.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PieWindow {
    pub(crate) physical_start: u64,
    pub(crate) physical_end: u64,
    pub(crate) user_start: u64,
}

impl PieWindow {
    pub(crate) fn user_end(&self) -> u64 {
        self.user_start + (self.physical_end - self.physical_start)
    }
}

/// Carves the PIE window for an image of `span` bytes starting at user
/// `image_start` out of the top of the identity memory `layout` left below
/// the mmap window, and ends the identity addresses at its start. The window
/// starts at the large page holding `image_start` and holds the image and
/// room for the program break: a quarter of guest memory, or as little as
/// `brk_headroom` when memory is tight. Both ends are large-page aligned, so
/// the window maps with large pages. `None` when even that does not fit above
/// the first large page, or below `mmap_base`; the image then loads in
/// identity memory, as before the window existed.
fn plan_pie_window(
    memory_size: u64,
    layout: &LinuxLayout,
    image_start: u64,
    span: u64,
    brk_headroom: u64,
    mmap_base: u64,
) -> Result<Option<(PieWindow, UserWindow)>> {
    let user_start = image_start & !(LARGE_PAGE_SIZE - 1);
    let image = (image_start - user_start)
        .checked_add(span)
        .ok_or_else(|| Error::UnsupportedElf("PIE span overflow".to_string()))?;
    let size = |headroom: u64| {
        image
            .checked_add(headroom)
            .ok_or_else(|| Error::UnsupportedElf("PIE span overflow".to_string()))
            .and_then(|size| align_up(size, LARGE_PAGE_SIZE))
    };
    let end = layout.mmap_start / LARGE_PAGE_SIZE * LARGE_PAGE_SIZE;
    let preferred = size((memory_size / 4).max(brk_headroom))?;
    let least = size(brk_headroom)?;
    let start = end.saturating_sub(preferred).max(LARGE_PAGE_SIZE);
    if end < start
        || end - start < least
        || user_start
            .checked_add(end - start)
            .is_none_or(|end| end > mmap_base)
    {
        return Ok(None);
    }
    Ok(Some((
        PieWindow {
            physical_start: start,
            physical_end: end,
            user_start,
        },
        UserWindow {
            physical_start: start,
            physical_end: end,
            user_start,
            user_end: user_start + (end - start),
        },
    )))
}

/// Reserves the host vDSO pages' range ([`VDSO_GAP`]) just below physical
/// `below`, inaccessible, so mappings are placed around it as on the host.
pub(crate) fn reserve_vdso_gap(
    memory: &impl reverie::provider::Arena<Error: crate::RunMemoryError>,
    below: u64,
) -> Result<()> {
    let start = below
        .checked_sub(VDSO_GAP)
        .ok_or(Error::LongModeMemoryTooSmall)?;
    memory
        .reserve_backing(start, VDSO_GAP, reverie::provider::Reserved::Gap)
        .map_err(Into::into)?;
    memory
        .map_storage(
            start,
            VDSO_GAP,
            reverie::provider::Permissions {
                readable: false,
                writable: false,
            },
        )
        .map_err(Into::into)?;
    // Not the guest's mapping: the list of mappings leaves it out.
    memory.record_storage_file(start, VDSO_GAP, None);
    memory.describe_storage(
        start,
        VDSO_GAP,
        None,
        0,
        Some(crate::executor::mapping_list::MappedObject::hidden()),
    );
    Ok(())
}

/// A minimal static ELF image whose one load segment holds `code`, for tests.
#[cfg(any(test, feature = "test-support"))]
pub fn minimal_test_elf(code: &[u8]) -> Vec<u8> {
    const LOAD_ADDRESS: u64 = 0x20_0000;
    const CODE_OFFSET: usize = 0x1000;
    let mut image = vec![0; CODE_OFFSET + code.len()];
    let put_u16 = |image: &mut [u8], offset: usize, value: u16| {
        image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put_u32 = |image: &mut [u8], offset: usize, value: u32| {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put_u64 = |image: &mut [u8], offset: usize, value: u64| {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    };

    image[..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    put_u16(&mut image, 16, 2);
    put_u16(&mut image, 18, 62);
    put_u32(&mut image, 20, 1);
    put_u64(&mut image, 24, LOAD_ADDRESS);
    put_u64(&mut image, 32, 64);
    put_u16(&mut image, 52, 64);
    put_u16(&mut image, 54, 56);
    put_u16(&mut image, 56, 1);
    put_u32(&mut image, 64, 1);
    put_u32(&mut image, 68, 5);
    put_u64(&mut image, 72, CODE_OFFSET as u64);
    put_u64(&mut image, 80, LOAD_ADDRESS);
    put_u64(&mut image, 88, LOAD_ADDRESS);
    put_u64(&mut image, 96, code.len() as u64);
    put_u64(&mut image, 104, 0x2000);
    put_u64(&mut image, 112, 0x1000);
    image[CODE_OFFSET..].copy_from_slice(code);
    image
}

/// [`minimal_test_elf`] padded to `length` bytes past its only segment with
/// valid ELF metadata as large as the file allows: a section-header table of
/// 64-byte entries filling the first half of the file from offset 0x2000, its
/// size counted in the first entry's `sh_size` (extended numbering: `e_shnum`
/// is 0), and, filling the second half, the section-name string table that its
/// second entry names, holding one one-byte string in every two bytes. Linux
/// reads no section header and no string table, so the image loads exactly as
/// [`minimal_test_elf`] does; a parser that reads them allocates in
/// proportion to `length` (a full goblin parse indexes about `length / 2`
/// strings, at 24 bytes each). For tests.
#[cfg(any(test, feature = "test-support"))]
pub fn minimal_test_elf_with_vast_metadata(code: &[u8], length: usize) -> Vec<u8> {
    const TABLE: usize = 0x2000;
    let mut image = minimal_test_elf(code);
    let half = (length / 2) & !0xfff;
    assert!(image.len() <= TABLE && half >= TABLE + 2 * 64);
    image.resize(length, 0);
    let count = ((half - TABLE) / 64) as u64;
    image[40..48].copy_from_slice(&(TABLE as u64).to_le_bytes());
    image[58..60].copy_from_slice(&64_u16.to_le_bytes());
    image[60..62].copy_from_slice(&0_u16.to_le_bytes());
    image[62..64].copy_from_slice(&1_u16.to_le_bytes());
    image[TABLE + 32..TABLE + 40].copy_from_slice(&count.to_le_bytes());
    let strtab = TABLE + 64;
    image[strtab + 4..strtab + 8].copy_from_slice(&3_u32.to_le_bytes());
    image[strtab + 24..strtab + 32].copy_from_slice(&(half as u64).to_le_bytes());
    image[strtab + 32..strtab + 40].copy_from_slice(&((length - half) as u64).to_le_bytes());
    for byte in image[half..].iter_mut().step_by(2) {
        *byte = b'a';
    }
    image
}

/// A minimal program interpreter: an `ET_DYN` image of `program_headers`
/// program headers, one PT_LOAD of the whole file at address 0 and PT_NULL
/// entries after it, whose entry point holds `code` just past the table.
/// `code` must be position-independent. For tests.
#[cfg(any(test, feature = "test-support"))]
pub fn minimal_test_interpreter(code: &[u8], program_headers: u16) -> Vec<u8> {
    let table_end = 64 + usize::from(program_headers) * 56;
    let code_offset = table_end.next_multiple_of(PAGE_SIZE as usize);
    let mut image = vec![0; code_offset + code.len()];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (offset, value) in [(16, ET_DYN), (18, EM_X86_64), (52, 64), (54, 56)] {
        image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    image[56..58].copy_from_slice(&program_headers.to_le_bytes());
    image[20..24].copy_from_slice(&1_u32.to_le_bytes());
    image[24..32].copy_from_slice(&(code_offset as u64).to_le_bytes());
    image[32..40].copy_from_slice(&64_u64.to_le_bytes());
    let length = image.len() as u64;
    image[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
    image[68..72].copy_from_slice(&5_u32.to_le_bytes());
    for (offset, value) in [(96, length), (104, length), (112, PAGE_SIZE)] {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    image[code_offset..].copy_from_slice(code);
    image
}

/// [`minimal_test_elf`] with a second program header, a PT_INTERP whose
/// contents are `interpreter` (a path and its NUL, as Linux reads them),
/// placed at the end of the image. For tests.
#[cfg(any(test, feature = "test-support"))]
pub fn minimal_test_elf_with_interpreter(code: &[u8], interpreter: &[u8]) -> Vec<u8> {
    let mut image = minimal_test_elf(code);
    let offset = image.len().next_multiple_of(8);
    image.resize(offset, 0);
    image.extend_from_slice(interpreter);
    image[56..58].copy_from_slice(&2_u16.to_le_bytes());
    image[120..124].copy_from_slice(&PT_INTERP.to_le_bytes());
    image[124..128].copy_from_slice(&4_u32.to_le_bytes());
    image[128..136].copy_from_slice(&(offset as u64).to_le_bytes());
    image[152..160].copy_from_slice(&(interpreter.len() as u64).to_le_bytes());
    image[160..168].copy_from_slice(&(interpreter.len() as u64).to_le_bytes());
    image[168..176].copy_from_slice(&1_u64.to_le_bytes());
    image
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_or_expired_context_cannot_answer_for_a_live_task() {
        let mut tasks = TaskLifecycleTable::with_root(1, 1, 1, true);
        let generation = tasks.get(1).unwrap().generation;
        let context = Arc::new(SharedFsContext::new(0o042));
        let weak = Arc::downgrade(&context);
        let unknown = Err(reverie::FactError::NotProvided);
        assert_eq!(tasks.task_umask(1), unknown);
        tasks.fs_targets.insert(1, (generation + 1, weak.clone()));
        assert_eq!(tasks.task_umask(1), unknown);
        tasks.fs_targets.insert(1, (generation, weak));
        assert_eq!(tasks.task_umask(1), Ok(0o042));
        drop(context);
        assert_eq!(tasks.task_umask(1), unknown);
    }

    /// A child's CPU total moves into its parent at the reap and
    /// nowhere else: not at the exit, and not again at a second reap.
    #[test]
    fn a_reaped_childs_cpu_time_moves_exactly_once() {
        let mut table = TaskLifecycleTable::with_root(2, 2, 2, true);
        let child = table.register(7, 7, 2, true);
        let worker = table.register(8, 7, 2, true);
        table.charge_cpu(2, 1_000_000, 2_000_000);
        table.charge_cpu(7, 3_000_000, 4_000_000);
        table.charge_cpu(8, 5_000_000, 6_000_000);
        // The process total carries both threads, and doesn't go
        // backwards when the worker dies.
        assert_eq!(table.cpu_totals(7).1, (8_000_000, 10_000_000));
        table.exit(8, worker, ExitStatus::Exited(0), false);
        assert_eq!(table.cpu_totals(7).1, (8_000_000, 10_000_000));
        table.exit(7, child, ExitStatus::Exited(0), false);
        assert_eq!(table.cpu_totals(2).2, (0, 0), "an exit isn't a reap");
        table.reap_cpu_for(2, (7, child));
        assert_eq!(table.cpu_totals(2).2, (8_000_000, 10_000_000));
        table.reap_cpu_for(2, (7, child));
        assert_eq!(
            table.cpu_totals(2).2,
            (8_000_000, 10_000_000),
            "a second reap moves nothing"
        );
        assert_eq!(
            table.cpu_totals(2).1,
            (1_000_000, 2_000_000),
            "the parent keeps its own"
        );
    }

    /// Three generations, as a build has them: the shell never ran the
    /// compiler, and Linux still counts the compiler in its children.
    #[test]
    fn a_grandchilds_cpu_time_reaches_the_shell() {
        let mut table = TaskLifecycleTable::with_root(2, 2, 2, true);
        let make = table.register(7, 7, 2, true);
        let cc = table.register(9, 9, 2, true);
        table.charge_cpu(7, 10_000_000, 0);
        table.charge_cpu(9, 300_000_000, 20_000_000);
        table.exit(9, cc, ExitStatus::Exited(0), false);
        assert_eq!(
            table.exited_total((9, cc)),
            (300_000_000, 20_000_000),
            "what a wait reports"
        );
        table.reap_cpu_for(7, (9, cc));
        assert_eq!(table.cpu_totals(7).2, (300_000_000, 20_000_000));
        table.exit(7, make, ExitStatus::Exited(0), false);
        assert_eq!(table.exited_total((7, make)), (310_000_000, 20_000_000));
        table.reap_cpu_for(2, (7, make));
        assert_eq!(
            table.cpu_totals(2).2,
            (310_000_000, 20_000_000),
            "cc survives make"
        );
        assert!(
            !table.children_cpu.contains_key(&(7, make)),
            "nothing outlives the reap"
        );
        assert!(table.exited_cpu.is_empty());
    }

    const TEST_MEMORY_SIZE: usize = 16 * 1024 * 1024;
    const TEST_LOAD_ADDRESS: u64 = 0x20_0000;
    const TEST_CODE_OFFSET: usize = 0x1000;

    fn test_static_elf(code: &[u8]) -> Vec<u8> {
        let mut image = vec![0; TEST_CODE_OFFSET + code.len()];

        image[..4].copy_from_slice(b"\x7fELF");
        image[4] = ELFCLASS64;
        image[5] = ELFDATA2LSB;
        image[6] = 1;
        image[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        image[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        image[20..24].copy_from_slice(&1_u32.to_le_bytes());
        image[24..32].copy_from_slice(&TEST_LOAD_ADDRESS.to_le_bytes());
        image[32..40].copy_from_slice(&64_u64.to_le_bytes());
        image[52..54].copy_from_slice(&64_u16.to_le_bytes());
        image[54..56].copy_from_slice(&56_u16.to_le_bytes());
        image[56..58].copy_from_slice(&1_u16.to_le_bytes());

        image[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
        image[68..72].copy_from_slice(&(PF_X | 4).to_le_bytes());
        image[72..80].copy_from_slice(&(TEST_CODE_OFFSET as u64).to_le_bytes());
        image[80..88].copy_from_slice(&TEST_LOAD_ADDRESS.to_le_bytes());
        image[88..96].copy_from_slice(&TEST_LOAD_ADDRESS.to_le_bytes());
        image[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
        image[104..112].copy_from_slice(&0x2000_u64.to_le_bytes());
        image[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());
        image[TEST_CODE_OFFSET..].copy_from_slice(code);
        image
    }

    fn clock_tick_entries(auxv: &[(libc::c_ulong, libc::c_ulong)]) -> Vec<(u64, u64)> {
        auxv.iter()
            // Keep the test oracle independent of the production constants: a
            // regression in either the Linux tag or USER_HZ value must fail.
            .filter(|(key, _)| *key == 17)
            .map(|&(key, value)| (key, value))
            .collect()
    }

    fn generated_random(state: &mut u64, below: u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state % below
    }

    /// An ELF with random loads around the interesting addresses.
    fn generated_image(r: &mut u64, end: u64, interpreter: bool, pie: bool) -> Vec<u8> {
        let loads = 1 + generated_random(r, 4) as usize;
        let count = loads + usize::from(interpreter) + usize::from(generated_random(r, 3) == 0);
        let mut image = vec![0_u8; 0x6000];
        image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        image[16..18].copy_from_slice(&(if pie { ET_DYN } else { ET_EXEC }).to_le_bytes());
        image[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        image[32..40].copy_from_slice(&64_u64.to_le_bytes());
        image[54..56].copy_from_slice(&56_u16.to_le_bytes());
        image[56..58].copy_from_slice(&(count as u16).to_le_bytes());
        image[0x800..0x80a].copy_from_slice(b"/x5/interp");
        let boot = BOOT_RESERVED_END;
        let bases: &[u64] = if pie {
            &[0, 0x1000, 0x20_0000, 0x7000, boot]
        } else {
            &[boot, 0x20_0000, 0x40_0000, boot - 0x1000, 0x1000, 0x80_0000]
        };
        let mut at = bases[generated_random(r, bases.len() as u64) as usize];
        let mut entry = 0;
        for index in 0..count {
            let h = 64 + index * 56;
            let mut put = |o: usize, v: &[u8]| image[h + o..h + o + v.len()].copy_from_slice(v);
            if interpreter && index == 0 {
                put(0, &PT_INTERP.to_le_bytes());
                for (o, v) in [(8, 0x800_u64), (32, 11), (40, 11)] {
                    put(o, &v.to_le_bytes());
                }
                continue;
            }
            if index >= loads + usize::from(interpreter) {
                put(0, &0x6474_e551_u32.to_le_bytes());
                put(4, &(6 + generated_random(r, 2) as u32).to_le_bytes());
                continue;
            }
            let low = if generated_random(r, 2) == 0 {
                0
            } else {
                generated_random(r, 4096)
            };
            let vaddr = at + low;
            let offset = 0x1000 * (1 + generated_random(r, 3)) + low;
            let filesz = [0, 1, 0x10, 0x1000, 0x1800][generated_random(r, 5) as usize];
            let extra = match generated_random(r, 8) {
                0 => generated_random(r, end),
                1 => generated_random(r, 64) * 0x1000,
                2 => end.saturating_sub(STACK_LIMIT + vaddr + generated_random(r, 0x50_0000)),
                _ => generated_random(r, 0x3000),
            };
            let memsz = filesz + extra;
            put(0, &PT_LOAD.to_le_bytes());
            let flags = [5_u32, 6, 7, 4][generated_random(r, 4) as usize];
            put(4, &flags.to_le_bytes());
            for (o, v) in [
                (8, offset),
                (16, vaddr),
                (24, vaddr),
                (32, filesz),
                (40, memsz),
                (48, 0x1000),
            ] {
                put(o, &v.to_le_bytes());
            }
            if flags & 1 != 0 && filesz != 0 && entry == 0 {
                entry = vaddr;
            }
            at = vaddr + memsz;
            if generated_random(r, 3) != 0 {
                at = (at + 0xfff) & !0xfff;
            }
            at += [0, 0, 0x1000, 0x10_0000, 0x40_0000][generated_random(r, 5) as usize];
            at &= if generated_random(r, 2) == 0 {
                !0xfff
            } else {
                !0
            };
        }
        if entry == 0 {
            entry = at;
        }
        image[24..32].copy_from_slice(&entry.to_le_bytes());
        image
    }

    #[test]
    fn a_plan_accepts_what_installation_accepts() {
        let mut first = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let fs = load_static_elf(
            &mut first,
            &test_static_elf(&[0x90, 0xc3]),
            &["old"],
            &[],
            &cwd,
        )
        .unwrap()
        .fs_context;
        let file = Arc::new(File::open("/proc/self/exe").unwrap());
        let counts = std::sync::Mutex::new(std::collections::BTreeMap::<String, u64>::new());
        let long = "a".repeat(120_000);
        {
            for seed in 1..=8_u64 {
                let (counts, fs, file, long) = (&counts, &fs, &file, &long);
                {
                    let mut r = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    for _ in 0..250 {
                        let size = ((10 + generated_random(&mut r, 40)) << 20)
                            + 0x1000 * generated_random(&mut r, 3) * generated_random(&mut r, 500);
                        let interpreter = generated_random(&mut r, 2) == 0;
                        let pie = generated_random(&mut r, 2) == 0;
                        let image = generated_image(&mut r, size, interpreter, pie);
                        let dynamic = generated_random(&mut r, 8) != 0;
                        let resolved = interpreter.then(|| {
                            let image = generated_image(&mut r, size, false, dynamic);
                            ExecInterpreter::new("/x5/interp".to_owned(), image, file.clone())
                        });
                        let text = [0, 1, 20, 69, 70, 80][generated_random(&mut r, 6) as usize];
                        let argv: Vec<&str> = std::iter::once("plan")
                            .chain((0..text).map(|_| long.as_str()))
                            .collect();
                        let memory = GuestMemory::new(0, size as usize).unwrap();
                        let plan = plan_static_elf_image_of(
                            &memory,
                            &image,
                            Some(file.clone()),
                            resolved.as_ref(),
                            Some(b"plan"),
                            &argv,
                            &["A=b"],
                            fs,
                            std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
                        );
                        let mut target = GuestMemory::new(0, size as usize).unwrap();
                        let load = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            load_static_elf_image_of(
                                &mut target,
                                &image,
                                Some(file.clone()),
                                resolved.as_ref(),
                                Some(b"plan"),
                                &argv,
                                &["A=b"],
                                fs,
                                std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
                            )
                            .map(|_| ())
                        }));
                        let plan = plan.map(|_| ()).map_err(|e| e.to_string());
                        let load = match load {
                            Ok(load) => load.map_err(|e| e.to_string()),
                            Err(_) => Err("PANIC".to_owned()),
                        };
                        let kind = format!("interp={interpreter} pie={pie}");
                        let text = match (&plan, &load) {
                            (Ok(()), Ok(())) => format!("both load, {kind}"),
                            (Err(a), Err(b)) if a == b => {
                                let a: String = a.chars().filter(|c| !c.is_ascii_digit()).collect();
                                format!("both refuse: {}", &a[..a.len().min(90)])
                            }
                            _ => {
                                let heads: Vec<String> = image
                                    [64..64 + 56 * usize::from(image[56])]
                                    .chunks(56)
                                    .map(|h| {
                                        let w = |o: usize| {
                                            u64::from_le_bytes(h[o..o + 8].try_into().unwrap())
                                        };
                                        format!(
                                            "t{:x} v{:x} f{:x} m{:x}",
                                            w(0),
                                            w(16),
                                            w(32),
                                            w(40)
                                        )
                                    })
                                    .collect();
                                eprintln!(
                                    "PLAN DIFF size={size:#x} {kind} plan={plan:?} load={load:?} {heads:?}"
                                );
                                format!("DIFFER plan={plan:?} load={load:?}")
                            }
                        };
                        *counts.lock().unwrap().entry(text).or_default() += 1;
                    }
                }
            }
        }
        let counts = counts.into_inner().unwrap();
        eprintln!("PLAN COUNTS {counts:#?}");
        assert!(counts.keys().all(|text| !text.starts_with("DIFFER")));
        assert!(
            counts.keys().any(|text| text.starts_with("both load")),
            "every generated image was refused, so the test compared nothing"
        );
    }


    #[test]
    fn a_failed_plan_install_clears_user_access() {
        use reverie::provider::AddressSpaceOwner as _;
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf(
            &mut memory,
            &test_static_elf(&[0x90, 0xc3]),
            &["old"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let plan = plan_static_elf_image_of(
            &memory,
            &test_static_elf(&[0xcc]),
            None,
            None,
            Some(b"new"),
            &["new"],
            &[],
            &loaded.fs_context,
            std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
        )
        .unwrap();
        // A memory too small for the checked layout makes installation
        // fail after planning, which no guest refusal can do.
        let mut small = GuestMemory::new(0, 12 << 20).unwrap();
        assert!(install_checked_exec_plan(&mut small, plan).is_err());
        assert!(
            !reverie::provider::Mappings::is_mapped(
                &small.view(),
                reverie::provider::UserAddress::new(TEST_LOAD_ADDRESS),
                PAGE_SIZE,
            ),
            "the mapped segment is gone"
        );
    }
    /// Installation writes the plan it was given, byte for byte: the
    /// stack in memory equals the planned stack, whose 16 random bytes
    /// planning drew once. A fresh load draws its own, so equality here
    /// can't come from replanning.
    #[test]
    fn an_installed_plan_keeps_its_stack_and_random_bytes() {
        use reverie_kvm_core::memory::Placement;

        let end = Placement::LOWEST_HOST_END;
        let placement = Placement::host(end).unwrap();
        let mut memory = GuestMemory::placed(0, 256 << 20, placement).unwrap();
        let loaded = load_static_elf(
            &mut memory,
            &test_static_elf(&[0x90, 0xc3]),
            &["old"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let plan = plan_static_elf_image_of(
            &memory,
            &test_static_elf(&[0xcc]),
            None,
            None,
            Some(b"new"),
            &["new", "arg"],
            &["A=b"],
            &loaded.fs_context,
            std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
        )
        .unwrap();
        let (pointer, bytes, room, mapped) = (
            plan.stack_pointer(),
            plan.stack_bytes().to_vec(),
            plan.stack_room(),
            plan.stack_mapped(),
        );
        let installed = install_exec_plan(&mut memory, plan).unwrap();
        assert_eq!(installed.stack_pointer, pointer);
        assert_eq!(room, 64 * 1024 * 1024, "host room, not a machine stack");
        assert!(mapped < STACK_LIMIT, "only the starting step is mapped");
        assert_eq!(installed.stack_window, end - mapped..end - PAGE_SIZE);
        let mut written = vec![0_u8; bytes.len()];
        use reverie::provider::AddressSpaceOwner as _;
        use reverie::provider::GuestMemoryAccess as _;
        memory.view().read_exact(pointer, &mut written).unwrap();
        assert_eq!(written, bytes);
    }

    #[test]
    fn planning_a_refused_exec_changes_no_guest_memory() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf(
            &mut memory,
            &test_static_elf(&[0x90, 0xc3]),
            &["old"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let snapshot = |memory: &GuestMemory| {
            let mut bytes = vec![0_u8; 0x2000];
            memory.read_raw(TEST_LOAD_ADDRESS, &mut bytes).unwrap();
            bytes
        };
        let before = snapshot(&memory);
        let cursors = memory.allocation_cursors();
        let mut bad = test_static_elf(&[0x90]);
        bad[24..32].copy_from_slice(&0_u64.to_le_bytes());
        assert!(
            plan_static_elf_image_of(
                &memory,
                &bad,
                None,
                None,
                Some(b"bad"),
                &["bad"],
                &[],
                &loaded.fs_context,
                std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
            )
            .is_err()
        );
        assert_eq!(snapshot(&memory), before);
        assert_eq!(memory.allocation_cursors(), cursors);
        // A good plan writes nothing either.
        plan_static_elf_image_of(
            &memory,
            &test_static_elf(&[0xcc]),
            None,
            None,
            Some(b"new"),
            &["new"],
            &[],
            &loaded.fs_context,
            std::sync::Arc::new(crate::extension::ExtensionTable::empty()),
        )
        .unwrap();
        assert_eq!(snapshot(&memory), before);
    }

    #[test]
    fn loader_reserves_identity_image_and_preserves_overlapping_load_pages() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let mut image = test_static_elf(&[0x90, 0xc3]);
        // A second admitted PT_LOAD covers the same two pages and overwrites
        // them in the same order. Ownership must count physical pages once.
        let header = image[64..120].to_vec();
        image[120..176].copy_from_slice(&header);
        image[56..58].copy_from_slice(&2_u16.to_le_bytes());
        image[68..72].copy_from_slice(&7_u32.to_le_bytes());
        image[124..128].copy_from_slice(&5_u32.to_le_bytes());
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["identity", "argument"],
            &["A=B"],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        assert_eq!(loaded.entry_point, TEST_LOAD_ADDRESS);
        assert_eq!(
            memory.allocation_cursors().unwrap().program_break,
            TEST_LOAD_ADDRESS + 0x2000
        );
        assert_eq!(loaded.stack_pointer & 15, 0);
        assert_eq!(
            memory.reservation_kind(TEST_LOAD_ADDRESS),
            Some(RegionKind::Elf)
        );
        assert_eq!(
            memory.reservation_kind(TEST_LOAD_ADDRESS + PAGE_SIZE),
            Some(RegionKind::Elf)
        );
        assert_eq!(
            memory.reservation_kind(PROGRAM_HEADERS_ADDRESS),
            Some(RegionKind::ProgramHeaders)
        );
        assert_eq!(
            memory.reservation_kind(memory.guest_end() - PAGE_SIZE),
            Some(RegionKind::Stack)
        );
        assert_eq!(memory.reservation_kind(0), Some(RegionKind::Bootstrap));
        assert_eq!(
            memory.reservation_kind(crate::bootstrap::TOOL_STACK_TOP - PAGE_SIZE),
            Some(RegionKind::ToolScratch)
        );
        assert_eq!(
            memory.reserved_pages() as u64,
            BOOT_RESERVED_END / PAGE_SIZE + 2 + STACK_LIMIT / PAGE_SIZE + VDSO_GAP / PAGE_SIZE
        );
        assert_eq!(
            memory.allocation_cursors().unwrap().mmap_next,
            memory.allocation_cursors().unwrap().mmap_base,
            "a fresh image's next mapping is its first"
        );
        let mut code = [0; 2];
        memory.read_raw(TEST_LOAD_ADDRESS, &mut code).unwrap();
        assert_eq!(code, [0x90, 0xc3]);
        let mut argc = [0; 8];
        let stack = memory.user_range_to_guest(loaded.stack_pointer, 8).unwrap();
        memory.read_raw(stack, &mut argc).unwrap();
        assert_eq!(u64::from_le_bytes(argc), 2);
        memory.enable_user_access();
        // Later overlapping headers replace policy; they do not union it.
        assert_eq!(
            memory
                .user()
                .user_writable_prefix(TEST_LOAD_ADDRESS, 2)
                .unwrap(),
            0
        );
        assert_eq!(
            memory
                .user()
                .user_accessible_prefix(TEST_LOAD_ADDRESS, 2)
                .unwrap(),
            2
        );
        assert!(memory.user().read(BOOT_RESERVED_END, &mut [0]).is_err());
        assert!(
            memory
                .user()
                .read(PROGRAM_HEADERS_ADDRESS, &mut [0])
                .is_ok()
        );
    }

    /// `AT_PHDR` names a program's headers in its own image, if a segment holds
    /// them. Only for a program without such a segment, the loader puts a copy
    /// into the page kept for that.
    #[test]
    fn the_headers_page_is_for_a_program_whose_segments_leave_them_out() {
        for held in [false, true] {
            let mut image = test_static_elf(&[0x90, 0xc3]);
            if held {
                // The segment starts where the file does.
                image[72..80].copy_from_slice(&0_u64.to_le_bytes());
                let length = image.len() as u64;
                image[96..104].copy_from_slice(&length.to_le_bytes());
            }
            let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
            let cwd = std::env::current_dir().unwrap();
            let loaded = load_static_elf(&mut memory, &image, &["guest"], &[], &cwd).unwrap();
            memory.enable_user_access();
            let (_, address) = loaded.auxv.iter().find(|(key, _)| *key == 3).unwrap();
            let own = TEST_LOAD_ADDRESS + 64;
            let expected = if held { own } else { PROGRAM_HEADERS_ADDRESS };
            assert_eq!(*address, expected);
            let mut headers = [0; 56];
            memory.user().read(*address, &mut headers).unwrap();
            assert_eq!(headers, image[64..120]);

            let mut page = [0xff; PAGE_SIZE as usize];
            memory.read_raw(PROGRAM_HEADERS_ADDRESS, &mut page).unwrap();
            assert_eq!(page == [0; PAGE_SIZE as usize], held);
            let reached = memory.user().read(PROGRAM_HEADERS_ADDRESS, &mut [0]);
            assert_eq!(reached.is_err(), held);
        }
    }

    #[test]
    fn failed_initial_image_releases_reservations_without_claiming_byte_rollback() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let mut image = test_static_elf(&[0x90, 0xc3]);
        image[24..32].copy_from_slice(&(TEST_LOAD_ADDRESS + 0x4000).to_le_bytes());
        assert!(
            load_static_elf(
                &mut memory,
                &image,
                &["bad-entry"],
                &[],
                &std::env::current_dir().unwrap()
            )
            .is_err()
        );
        assert_eq!(memory.reserved_pages(), 0);
        assert_eq!(memory.allocation_cursors(), None);
        // The shared image plan refuses the entry point before the loader
        // writes a byte, where the old interleaved checks had already
        // installed this segment by the time they reached it.
        let mut bytes = [0; 2];
        memory.read_raw(TEST_LOAD_ADDRESS, &mut bytes).unwrap();
        assert_eq!(bytes, [0, 0]);
        // A program-header table past the one page this loader copies it to
        // is refused in the same plan, so it leaves nothing either. Later
        // failures still claim no byte rollback, which is why an exec keeps
        // validating in a second arena.
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        assert!(
            load_static_elf(
                &mut memory,
                &program_header_table_test_elf(74, 56),
                &["wide-table"],
                &[],
                &std::env::current_dir().unwrap()
            )
            .is_err()
        );
        assert_eq!(memory.reserved_pages(), 0);
        assert_eq!(memory.allocation_cursors(), None);
        let mut bytes = [0; 1];
        memory.read_raw(TEST_LOAD_ADDRESS, &mut bytes).unwrap();
        assert_eq!(bytes, [0]);
    }

    /// A composed load puts the table's identity in the stack and
    /// keeps the table itself, slots included.
    #[test]
    fn a_composed_load_carries_its_identity_into_the_stack() {
        let dir = std::env::temp_dir().join(format!("linuxemu-identity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("prog");
        std::fs::write(&path, test_static_elf(&[0x0f, 0x0b])).unwrap();
        let mut builder = crate::extension::ExtensionTableBuilder::standalone(
            crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111, 2222]),
        );
        builder.register_extension("test", || {
            #[derive(Debug)]
            struct S;
            impl crate::extension::ExtensionState for S {
                fn on_clone(
                    &self,
                    _: crate::extension::ExtensionClone,
                ) -> Box<dyn crate::extension::ExtensionState> {
                    Box::new(S)
                }
                fn as_any(&self) -> &dyn std::any::Any {
                    self
                }
                fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
                    self
                }
            }
            Box::new(S)
        });
        let table = std::sync::Arc::new(builder.build());
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_file_composed(
            &mut memory,
            File::open(&path).unwrap(),
            None,
            &["prog"],
            &[],
            &dir,
            table.clone(),
        )
        .unwrap();
        let value = |key| loaded.auxv.iter().find(|(k, _)| *k == key).unwrap().1;
        assert_eq!(
            [value(11), value(12), value(13), value(14)],
            [4321, 4321, 8765, 8765]
        );
        assert!(std::sync::Arc::ptr_eq(&loaded.extension_table, &table));
        assert_eq!(loaded.extensions.len(), 1, "the loader makes slots");
        assert!(loaded.extensions[0].is_some());
    }

    #[test]
    fn auxiliary_vector_reports_linux_clock_tick_rate_once() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();

        assert_eq!(clock_tick_entries(&loaded.auxv), vec![(17, 100)]);
    }

    #[test]
    fn auxiliary_vector_reload_preserves_linux_clock_tick_rate() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let first_image = test_static_elf(&[0x90, 0x0f, 0x0b]);
        let second_image = test_static_elf(&[0x90, 0x90, 0x0f, 0x0b]);
        let cwd = std::env::current_dir().unwrap();

        let first = load_static_elf(&mut memory, &first_image, &["first"], &[], &cwd).unwrap();
        let second = load_static_elf(&mut memory, &second_image, &["second"], &[], &cwd).unwrap();

        assert_ne!(first.entry_point, 0);
        assert_ne!(second.entry_point, 0);
        let first_execfn = first
            .auxv
            .iter()
            .find(|(key, _)| *key == AT_EXECFN)
            .map(|(_, value)| *value);
        let second_execfn = second
            .auxv
            .iter()
            .find(|(key, _)| *key == AT_EXECFN)
            .map(|(_, value)| *value);
        assert_ne!(first_execfn, second_execfn);
        assert_eq!(clock_tick_entries(&first.auxv), vec![(17, 100)]);
        assert_eq!(clock_tick_entries(&second.auxv), vec![(17, 100)]);
    }

    /// The keys and order of the vector Linux 7.1 gives a process on this
    /// repository's x86_64 hosts (`LD_SHOW_AUXV=1 /bin/true`), and the
    /// canonical CPU and kernel values in place of the host's.
    #[test]
    fn auxiliary_vector_has_linuxs_entries_in_linuxs_order() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let table = std::sync::Arc::new(
            crate::extension::ExtensionTableBuilder::standalone(
                crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]),
            )
            .build(),
        );
        let loaded = load_image_of(
            &mut memory,
            &test_static_elf(&[0x0f, 0x0b]),
            None,
            InterpreterSource::Resolved(None),
            None,
            &["/prog"],
            &[],
            CwdSource::HostPath(&std::env::current_dir().unwrap()),
            table,
        )
        .unwrap();
        let auxv = loaded.auxv;
        let keys: Vec<u64> = auxv.iter().map(|(key, _)| *key).collect();
        assert_eq!(
            keys,
            [
                33, 51, 16, 6, 17, 3, 4, 5, 7, 8, 9, 11, 12, 13, 14, 23, 25, 26, 31, 15, 27, 28
            ]
        );
        let value = |key| auxv.iter().find(|(k, _)| *k == key).unwrap().1;
        assert_eq!(value(33), VDSO_ADDRESS);
        assert_eq!(value(16), 0x078b_fbfd);
        assert_eq!(value(26), 0);
        assert_eq!(value(51), 16384);
        assert_eq!(value(27), 28);
        assert_eq!(value(28), 32);
        assert_eq!(value(8), 0);
        assert_ne!(value(15), 0);
        // The four ID entries are the table's, twice each, because a
        // standalone guest has one user ID and one group ID. AT_SECURE
        // stays 0, since the programs that would set it are refused.
        assert_eq!(
            [value(11), value(12), value(13), value(14)],
            [4321, 4321, 8765, 8765]
        );
        assert_eq!(value(23), 0);
        // Without an identity the guest is root, as under a tool.
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let hosted = load_static_elf(
            &mut memory,
            &test_static_elf(&[0x0f, 0x0b]),
            &["/prog"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        for key in [11, 12, 13, 14] {
            let entry = hosted.auxv.iter().find(|(k, _)| *k == key).unwrap();
            assert_eq!(entry.1, 0, "auxv entry {key}");
        }
    }

    /// A loaded image starts with what a child of this process has after exec:
    /// its capability sets put through Linux's exec rule, its root ids and its
    /// umask.
    #[test]
    fn loaded_image_starts_with_the_launcher_s_credentials() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["/prog"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let launcher = crate::credentials::LauncherCredentials::get().unwrap();
        let expected = launcher.guest_capabilities();
        assert_eq!(
            [
                loaded.credentials.capability_effective,
                loaded.credentials.capability_permitted,
                loaded.credentials.capability_inheritable,
                loaded.credentials.capability_bounding,
                loaded.credentials.capability_ambient,
            ],
            [
                expected.effective,
                expected.permitted,
                expected.inheritable,
                expected.bounding,
                expected.ambient,
            ]
        );
        assert_eq!(loaded.credentials.credential_root, launcher.root);
        assert_eq!(loaded.fs_context.umask(), launcher.umask);
        assert_eq!(
            loaded.linux_personality,
            crate::credentials::guest_personality(launcher.personality)
        );
    }

    /// The initial stack follows Linux's exec layout at Linux's addresses, so
    /// the pointers a guest sees match a traced guest's: an 8-byte NULL below
    /// TASK_SIZE, the exec filename, the envp strings and the argv strings
    /// (ascending argv, envp, execfn), then, below argv[0] rounded down to 16
    /// bytes, the platform string, the AT_RANDOM bytes, and the 16-byte-aligned
    /// argc, argv, envp and auxv words.
    #[test]
    fn initial_stack_follows_linux_exec_layout() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["/prog", "a"],
            &["X=1", "Y=22"],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let execfn = USER_STACK_TOP - 8 - 6;
        let env_y = execfn - 5;
        let env_x = env_y - 4;
        let arg1 = env_x - 2;
        let arg0 = arg1 - 6;
        let platform = (arg0 & !0xf) - 7;
        let random = platform - 16;
        let auxv = |key: libc::c_ulong| {
            loaded
                .auxv
                .iter()
                .find(|(entry, _)| *entry == key)
                .unwrap()
                .1
        };
        assert_eq!(auxv(libc::AT_EXECFN), execfn);
        assert_eq!(auxv(AT_PLATFORM), platform);
        assert_eq!(auxv(libc::AT_RANDOM), random);
        let read = |address: u64, length: usize| {
            let mut bytes = vec![0; length];
            let physical = memory.user_range_to_guest(address, length as u64).unwrap();
            memory.read_raw(physical, &mut bytes).unwrap();
            bytes
        };
        assert_eq!(read(USER_STACK_TOP - 8, 8), [0; 8]);
        assert_eq!(
            read(arg0, (USER_STACK_TOP - 8 - arg0) as usize),
            b"/prog\0a\0X=1\0Y=22\0/prog\0"
        );
        assert_eq!(read(platform, 7), b"x86_64\0");

        // AT_RANDOM holds exactly the 16 bytes of this load's host draw.
        let first_draw = LAST_HOST_RANDOM.with(|last| last.borrow().clone());
        assert_eq!(first_draw.len(), 16);
        assert_eq!(read(random, 16), first_draw);

        // AT_RANDOM holds 16 bytes from the host's getrandom, as Linux's
        // get_random_bytes fills it, so a second load draws other bytes.
        let mut second_memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let second = load_static_elf(
            &mut second_memory,
            &image,
            &["/prog", "a"],
            &["X=1", "Y=22"],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let second_random = second
            .auxv
            .iter()
            .find(|(entry, _)| *entry == libc::AT_RANDOM)
            .unwrap()
            .1;
        assert_eq!(second_random, random);
        let mut second_bytes = [0; 16];
        let physical = second_memory.user_range_to_guest(random, 16).unwrap();
        second_memory.read_raw(physical, &mut second_bytes).unwrap();
        // The second stack holds exactly the second host draw, which differs
        // from the first.
        let second_draw = LAST_HOST_RANDOM.with(|last| last.borrow().clone());
        assert_eq!(second_bytes.as_slice(), second_draw.as_slice());
        assert_ne!(read(random, 16), second_bytes);

        let words = 1 + 3 + 3 + 2 * loaded.auxv.len() as u64 + 2;
        assert_eq!(loaded.stack_pointer, (random - words * 8) & !0xf);
        let stack: Vec<u64> = read(loaded.stack_pointer, words as usize * 8)
            .chunks(8)
            .map(|word| u64::from_le_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(stack[..7], [2, arg0, arg1, 0, env_x, env_y, 0]);
        // The auxv pairs as the guest reads them, then AT_NULL.
        let pairs: Vec<(u64, u64)> = stack[7..]
            .chunks(2)
            .map(|pair| (pair[0], pair[1]))
            .collect();
        let (last, entries) = pairs.split_last().unwrap();
        assert_eq!(*last, (AT_NULL, 0));
        assert_eq!(entries, loaded.auxv.as_slice());
    }

    /// AT_EXECFN names the filename execve was given, which Linux copies to
    /// the top of the stack above the envp and argv strings. For a `#!`
    /// script that filename is the script's even though argv[0] is now the
    /// interpreter's, both when a launcher rewrote argv itself and when this
    /// loader resolves the script. Naming the interpreter instead shortens the
    /// strings and moves every stack address the guest logs.
    #[test]
    fn initial_stack_names_the_execve_filename_not_argv0() {
        use std::os::unix::fs::PermissionsExt;

        let read_c_string = |memory: &GuestMemory, address: u64| {
            let mut bytes = Vec::new();
            loop {
                let mut byte = [0];
                let physical = memory
                    .user_range_to_guest(address + bytes.len() as u64, 1)
                    .unwrap();
                memory.read_raw(physical, &mut byte).unwrap();
                if byte[0] == 0 {
                    return String::from_utf8(bytes).unwrap();
                }
                bytes.push(byte[0]);
            }
        };
        let execfn_of = |loaded: &LoadedStaticElf| {
            loaded
                .auxv
                .iter()
                .find(|(entry, _)| *entry == libc::AT_EXECFN)
                .unwrap()
                .1
        };

        // A launcher that already rewrote a script's argv to its interpreter.
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_with_execfn(
            &mut memory,
            &test_static_elf(&[0x0f, 0x0b]),
            Some(b"/s/run.sh"),
            &["/bin/i", "/s/run.sh"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let execfn = USER_STACK_TOP - 8 - 10;
        assert_eq!(execfn_of(&loaded), execfn);
        assert_eq!(read_c_string(&memory, execfn), "/s/run.sh");
        let words = 1 + 3 + 1 + 2 * loaded.auxv.len() as u64 + 2;
        let argv0 = execfn - 10 - 7;
        let random = ((argv0 & !0xf) - 7) - 16;
        assert_eq!(loaded.stack_pointer, (random - words * 8) & !0xf);

        // A script this loader resolves itself keeps the script's filename.
        let dir = std::env::temp_dir().join(format!("reverie-kvm-execfn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let interpreter = dir.join("interpreter");
        std::fs::write(&interpreter, test_static_elf(&[0x0f, 0x0b])).unwrap();
        std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = dir.join("script.sh");
        let script_body = format!("#!{}\n", interpreter.display());
        std::fs::write(&script, &script_body).unwrap();
        let script_name = script.to_str().unwrap();
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf(
            &mut memory,
            script_body.as_bytes(),
            &[script_name, "a"],
            &[],
            &dir,
        )
        .unwrap();
        assert_eq!(read_c_string(&memory, execfn_of(&loaded)), script_name);

        // Given explicitly, the filename is also the script's argument, even
        // under a display-only argv[0] and through a script interpreter that
        // is itself a script, whose name its `#!` line gives.
        let inner = dir.join("inner.sh");
        std::fs::write(&inner, &script_body).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o755)).unwrap();
        let inner_name = inner.to_str().unwrap();
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_with_execfn(
            &mut memory,
            format!("#!{inner_name}\n").as_bytes(),
            Some(b"./outer"),
            &["display", "a"],
            &[],
            &dir,
        )
        .unwrap();
        assert_eq!(read_c_string(&memory, execfn_of(&loaded)), "./outer");
        let word = |address: u64| {
            let mut bytes = [0; 8];
            let physical = memory.user_range_to_guest(address, 8).unwrap();
            memory.read_raw(physical, &mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        };
        let argc = word(loaded.stack_pointer);
        let argv = (1..=argc)
            .map(|index| read_c_string(&memory, word(loaded.stack_pointer + 8 * index)))
            .collect::<Vec<_>>();
        assert_eq!(
            argv,
            [interpreter.to_str().unwrap(), inner_name, "./outer", "a"]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `AT_PLATFORM` points at the platform string on the guest stack.
    #[test]
    fn loaded_auxiliary_vector_names_the_platform() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let platform = loaded
            .auxv
            .iter()
            .find(|(key, _)| *key == AT_PLATFORM)
            .unwrap()
            .1;
        let mut bytes = [0; 7];
        let platform = memory.user_range_to_guest(platform, 7).unwrap();
        memory.read_raw(platform, &mut bytes).unwrap();
        assert_eq!(&bytes, b"x86_64\0");
    }

    #[test]
    fn initial_thread_name_uses_basename_and_15_byte_limit() {
        let short = initial_thread_name(Path::new("/usr/bin/program"));
        assert_eq!(&short[..8], b"program\0");
        assert!(short[8..].iter().all(|byte| *byte == 0));
        assert_eq!(
            initial_thread_name(Path::new("/tmp/abcdefghijklmnopq")),
            *b"abcdefghijklmno\0",
        );
    }

    /// Each expected name is what native Linux 7.1.3 gave the same filename
    /// (the reverie#1106 probe, run outside any backend; its case is named):
    /// the filename's bytes after its last `/`, cut to 15 bytes.
    #[test]
    fn initial_thread_name_is_linux_kbasename_of_the_exec_filename() {
        for (execfn, expected) in [
            // direct-relative, script-shebang (AT_EXECFN is the script's).
            ("./probe", b"probe\0\0\0\0\0\0\0\0\0\0\0"),
            ("./t.sh", b"t.sh\0\0\0\0\0\0\0\0\0\0\0\0"),
            // symlink-alias-absolute: the link, not its target.
            ("/w/alias", b"alias\0\0\0\0\0\0\0\0\0\0\0"),
            // name-exactly-15, name-exactly-16, name-24.
            ("./abcdefghijklmno", b"abcdefghijklmno\0"),
            ("./abcdefghijklmnop", b"abcdefghijklmno\0"),
            ("./abcdefghijklmnopqrstuvwx", b"abcdefghijklmno\0"),
            // script-name-over-16.
            ("./script-name-over-16-bytes.sh", b"script-name-ove\0"),
            // exec-proc-self-fd, exec-dev-fd: a descriptor path is named by
            // its number.
            ("/proc/self/fd/3", b"3\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
            ("/dev/fd/3", b"3\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
            // exec-dirfd-relative-alias: Linux's bprm->filename for
            // execveat(dirfd, "alias", 0).
            ("/dev/fd/3/alias", b"alias\0\0\0\0\0\0\0\0\0\0\0"),
        ] {
            assert_eq!(
                initial_thread_name(Path::new(execfn)),
                *expected,
                "execfn={execfn}"
            );
        }
    }

    /// The loader names the task by the exec filename (`AT_EXECFN`), not by
    /// the image or its canonical path: a launcher-rewritten `#!` script is
    /// named after the script (native `script-shebang`), a script the loader
    /// resolves itself likewise, and a symlink alias after the link (native
    /// `symlink-alias-absolute`), whichever entry loads it.
    #[test]
    fn loaded_image_is_named_by_the_exec_filename() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("reverie-kvm-thread-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let interpreter = dir.join("interpreter");
        std::fs::write(&interpreter, test_static_elf(&[0x0f, 0x0b])).unwrap();
        std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o755)).unwrap();
        let alias = dir.join("alias-of-interp");
        std::os::unix::fs::symlink(&interpreter, &alias).unwrap();
        let script = dir.join("t.sh");
        let script_body = format!("#!{}\n", interpreter.display());
        std::fs::write(&script, &script_body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let interpreter_name = interpreter.to_str().unwrap();
        let alias_name = alias.to_str().unwrap();
        let script_name = script.to_str().unwrap();
        let names = |loaded: &LoadedStaticElf| {
            (
                loaded.thread_name,
                *loaded.thread_group_leader_name.lock().unwrap(),
            )
        };
        let expect = |name: &[u8; TASK_COMM_LEN]| (*name, *name);
        let image = test_static_elf(&[0x0f, 0x0b]);

        // A launcher that rewrote the script's argv to its interpreter.
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_with_execfn(
            &mut memory,
            &image,
            Some(b"./t.sh"),
            &[interpreter_name, "./t.sh"],
            &[],
            &dir,
        )
        .unwrap();
        assert_eq!(names(&loaded), expect(b"t.sh\0\0\0\0\0\0\0\0\0\0\0\0"));

        // The same through the retained-file entry, given the interpreter.
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_file_with_execfn(
            &mut memory,
            File::open(&interpreter).unwrap(),
            Some(script_name.as_bytes()),
            &[interpreter_name, script_name],
            &[],
            &dir,
        )
        .unwrap();
        assert_eq!(names(&loaded), expect(b"t.sh\0\0\0\0\0\0\0\0\0\0\0\0"));

        // A script the loader resolves itself, as an in-guest execve gives it.
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_with_execfn(
            &mut memory,
            script_body.as_bytes(),
            Some(b"./t.sh"),
            &["./t.sh"],
            &[],
            &dir,
        )
        .unwrap();
        assert_eq!(names(&loaded), expect(b"t.sh\0\0\0\0\0\0\0\0\0\0\0\0"));

        // A symlink alias: named after the link by the bytes entry, with or
        // without an explicit filename (`argv[0]` is then `AT_EXECFN`), and
        // by the file entry given the filename.
        let alias_expected = expect(b"alias-of-interp\0");
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf(&mut memory, &image, &[alias_name], &[], &dir).unwrap();
        assert_eq!(names(&loaded), alias_expected);
        // The file entry with no filename has only the opened file, whose
        // path is the link's target, so it is named after the target (this
        // is the entry's documented rule, with no exec filename for Linux to
        // compare; under an unrelated `argv[0]` the `file_script_exec_*`
        // KVM tests check it against a native `exec -a`).
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_file(
            &mut memory,
            File::open(&alias).unwrap(),
            &[alias_name],
            &[],
            &dir,
        )
        .unwrap();
        assert_eq!(names(&loaded), expect(b"interpreter\0\0\0\0\0"));
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let loaded = load_static_elf_file_with_execfn(
            &mut memory,
            File::open(&interpreter).unwrap(),
            Some(alias_name.as_bytes()),
            &[alias_name],
            &[],
            &dir,
        )
        .unwrap();
        assert_eq!(names(&loaded), alias_expected);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The mmap window ends at Linux's mmap_base, its physical end agrees with
    /// mmap_base modulo a large page, and the identity user addresses end where
    /// it begins. The window takes a quarter of memory (rounded to a large
    /// page); a large image moves the identity end above the image and its
    /// program-break headroom, shrinking the window from below, so ld.so's
    /// place at the window's top does not move.
    #[test]
    fn linux_layout_places_the_mmap_window_below_mmap_base() {
        const MIB: u64 = 1024 * 1024;
        let memory = GuestMemory::new(0, (1024 * MIB) as usize).unwrap();
        let layout = establish_linux_layout(
            &crate::provider_memory::ProviderMemory(&memory),
            0x40_5000,
            STATIC_BRK_HEADROOM,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(layout.identity_end, 758 * MIB);
        assert_eq!(layout.mmap_end, 1024 * MIB - STACK_LIMIT - PAGE_SIZE);
        assert_eq!(
            layout.mmap_end % LARGE_PAGE_SIZE,
            MMAP_BASE % LARGE_PAGE_SIZE
        );
        assert_eq!(
            memory.physical_to_user(layout.mmap_end - PAGE_SIZE),
            Some(MMAP_BASE - PAGE_SIZE)
        );
        assert_eq!(
            memory.user_range_to_guest(MMAP_BASE - PAGE_SIZE, PAGE_SIZE),
            Some(layout.mmap_end - PAGE_SIZE)
        );
        assert_eq!(memory.user_range_to_guest(MMAP_BASE, 1), None);
        assert_eq!(memory.user_range_to_guest(layout.identity_end, 1), None);
        assert_eq!(
            memory.user_range_to_guest(layout.identity_end - 1, 1),
            Some(layout.identity_end - 1)
        );

        // A 256 MiB guest keeps identity addresses past 128 MiB, where guest
        // programs map MAP_FIXED.
        let quarter = GuestMemory::new(0, (256 * MIB) as usize).unwrap();
        let layout = establish_linux_layout(
            &crate::provider_memory::ProviderMemory(&quarter),
            0x40_5000,
            STATIC_BRK_HEADROOM,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(layout.identity_end, 182 * MIB);
        assert_eq!(
            quarter.user_range_to_guest(0x0800_3000, PAGE_SIZE),
            Some(0x0800_3000)
        );

        let large = GuestMemory::new(0, (1024 * MIB) as usize).unwrap();
        let layout = establish_linux_layout(
            &crate::provider_memory::ProviderMemory(&large),
            800 * MIB + 1,
            INTERPRETED_BRK_HEADROOM,
            Some(0x3b000),
        )
        .unwrap()
        .unwrap();
        assert_eq!(layout.identity_end, 804 * MIB + PAGE_SIZE);
        assert_eq!(layout.mmap_end, 1024 * MIB - STACK_LIMIT - PAGE_SIZE);
        let small = GuestMemory::new(0, (8 * MIB) as usize).unwrap();
        assert!(
            establish_linux_layout(
                &crate::provider_memory::ProviderMemory(&small),
                0x40_5000,
                STATIC_BRK_HEADROOM,
                None
            )
            .is_err()
        );
        let overflow = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        assert!(
            establish_linux_layout(
                &crate::provider_memory::ProviderMemory(&overflow),
                u64::MAX - 1024,
                STATIC_BRK_HEADROOM,
                None
            )
            .is_err()
        );
    }

    /// The smallest memory the loader accepted before the mmap window existed
    /// still loads: a 12 MiB guest holds the boot area, a two-page static image
    /// at 2 MiB with its 1 MiB of program-break headroom, the window with the
    /// vDSO gap, and the 8 MiB stack.
    #[test]
    fn loader_fits_a_static_image_in_a_twelve_mib_guest() {
        const MIB: u64 = 1024 * 1024;
        let mut memory = GuestMemory::new(0, (12 * MIB) as usize).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        assert_eq!(loaded.mm.brk_limit, TEST_LOAD_ADDRESS + 0x2000 + MIB);
        assert_eq!(
            memory.allocation_cursors().unwrap().mmap_limit,
            4 * MIB - PAGE_SIZE
        );
        assert_eq!(
            memory.physical_to_user(memory.allocation_cursors().unwrap().mmap_limit - PAGE_SIZE),
            Some(MMAP_BASE - PAGE_SIZE)
        );
    }

    /// A minimal ELF64 x86-64 image of type `e_type`: one PT_LOAD of `memsz`
    /// bytes at `vaddr` holding `code` (entered at `vaddr`), and a PT_INTERP
    /// naming `interpreter` when given.
    fn test_elf(
        e_type: u16,
        vaddr: u64,
        memsz: u64,
        interpreter: Option<&std::path::Path>,
        code: &[u8],
    ) -> Vec<u8> {
        use std::os::unix::ffi::OsStrExt;
        let mut image = vec![0; TEST_CODE_OFFSET + code.len()];
        image[..4].copy_from_slice(b"\x7fELF");
        image[4] = ELFCLASS64;
        image[5] = ELFDATA2LSB;
        image[6] = 1;
        image[16..18].copy_from_slice(&e_type.to_le_bytes());
        image[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        image[20..24].copy_from_slice(&1_u32.to_le_bytes());
        image[24..32].copy_from_slice(&vaddr.to_le_bytes());
        image[32..40].copy_from_slice(&64_u64.to_le_bytes());
        image[52..54].copy_from_slice(&64_u16.to_le_bytes());
        image[54..56].copy_from_slice(&56_u16.to_le_bytes());
        let header = |image: &mut Vec<u8>, at: usize, fields: [u64; 6], kind: u32, flags: u32| {
            image[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            image[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            for (index, field) in fields.iter().enumerate() {
                let start = at + 8 + index * 8;
                image[start..start + 8].copy_from_slice(&field.to_le_bytes());
            }
        };
        let mut next = 64;
        if let Some(path) = interpreter {
            let path = path.as_os_str().as_bytes();
            let path_offset = 64 + 2 * 56;
            image[path_offset..path_offset + path.len()].copy_from_slice(path);
            let size = path.len() as u64 + 1;
            header(
                &mut image,
                next,
                [path_offset as u64, 0, 0, size, size, 1],
                PT_INTERP,
                4,
            );
            next += 56;
        }
        header(
            &mut image,
            next,
            [
                TEST_CODE_OFFSET as u64,
                vaddr,
                vaddr,
                code.len() as u64,
                memsz,
                PAGE_SIZE,
            ],
            PT_LOAD,
            PF_X | 4,
        );
        let headers = (next - 64) / 56 + 1;
        image[56..58].copy_from_slice(&(headers as u16).to_le_bytes());
        image[TEST_CODE_OFFSET..].copy_from_slice(code);
        image
    }

    /// Writes a small ET_DYN interpreter whose one segment spans `memsz` bytes
    /// from `vaddr`, and returns a static-address main image that names it.
    fn dynamic_program(name: &str, vaddr: u64, memsz: u64) -> (std::path::PathBuf, Vec<u8>) {
        let dir =
            std::env::temp_dir().join(format!("reverie-kvm-interp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ld.so");
        let image = test_elf(ET_DYN, vaddr, memsz, None, &[0x0f, 0x0b]);
        write_program(&path, 0o755, &image);
        let main = test_elf(
            ET_EXEC,
            TEST_LOAD_ADDRESS,
            0x2000,
            Some(&path),
            &[0x0f, 0x0b],
        );
        (dir, main)
    }

    /// The window grows to hold a large interpreter: a 70 MiB interpreter
    /// span in a 256 MiB guest loads at the window's top, as before the window
    /// existed it loaded at 16 MiB.
    #[test]
    fn loader_sizes_the_window_for_a_large_interpreter() {
        const MIB: u64 = 1024 * 1024;
        let (dir, main) = dynamic_program("large", 0, 70 * MIB);
        let mut memory = GuestMemory::new(0, (256 * MIB) as usize).unwrap();
        let loaded = load_static_elf(
            &mut memory,
            &main,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        assert_eq!(loaded.entry_point, MMAP_BASE - 70 * MIB);
        let physical = memory
            .user_range_to_guest(loaded.entry_point, 70 * MIB)
            .unwrap();
        assert!(physical >= loaded.mm.brk_limit);
        assert!(loaded.mm.brk_limit >= TEST_LOAD_ADDRESS + 0x2000 + INTERPRETED_BRK_HEADROOM);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An interpreter whose first segment lies above where the window could
    /// bias it is refused, not loaded at a wrapped address.
    #[test]
    fn loader_refuses_an_interpreter_above_the_window() {
        const MIB: u64 = 1024 * 1024;
        let (dir, main) = dynamic_program("high", 0x4000_0000, 0x2000);
        let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
        let error = load_static_elf(
            &mut memory,
            &main,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(&error, Error::UnsupportedElf(reason) if reason.contains("above the mmap window")),
            "{error:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The stack and the program-header page are known before the loader
    /// writes anything. A table past one page and arguments that can't fit
    /// the stack both leave fresh memory with no image, no window and no
    /// stack bytes, where the old order had installed the image first.
    #[test]
    fn a_stack_or_header_table_that_cant_fit_leaves_nothing_behind() {
        let wide = program_header_table_test_elf(74, 56);
        let huge = "x".repeat(9 * 1024 * 1024);
        let static_elf = test_static_elf(&[0x0f, 0x0b]);
        for (name, image, argv) in [
            ("wide table", &wide, vec!["main"]),
            ("huge argument", &static_elf, vec!["main", huge.as_str()]),
        ] {
            let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
            assert!(
                load_static_elf(
                    &mut memory,
                    image,
                    &argv,
                    &[],
                    &std::env::current_dir().unwrap()
                )
                .is_err(),
                "{name}"
            );
            let mut bytes = [0xff; 2];
            memory.read_raw(TEST_LOAD_ADDRESS, &mut bytes).unwrap();
            assert_eq!(bytes, [0, 0], "{name}: the image was installed");
            assert_eq!(
                memory.user_layout().0,
                Vec::new(),
                "{name}: a window was set"
            );
            let mut top = [0xff; 16];
            memory
                .read_raw(memory.guest_end() - PAGE_SIZE - 16, &mut top)
                .unwrap();
            assert_eq!(top, [0; 16], "{name}: stack bytes were written");
        }
    }

    /// Every image kind loads in large and in tight memory with the entry
    /// and auxiliary vector Linux's layout gives it. The existing fallback
    /// cases pin the exact limits; this one keeps the kinds side by side so
    /// a plan that only handles some of them can't pass.
    #[test]
    fn every_image_kind_loads_in_large_and_tight_memory() {
        const MIB: u64 = 1024 * 1024;
        let (pie_dir, pie) = interpreted_pie("kinds", 0, 0x3000, PAGE_SIZE);
        let (fixed_dir, fixed) = dynamic_program("kinds", 0, 0x2000);
        let kinds: Vec<(&str, Vec<u8>)> = vec![
            ("static", test_static_elf(&[0x0f, 0x0b])),
            (
                "static PIE",
                test_elf(ET_DYN, 0, 0x3000, None, &[0x0f, 0x0b]),
            ),
            ("interpreted PIE", pie),
            ("interpreted fixed", fixed),
        ];
        for (name, image) in &kinds {
            for memory_size in [256 * MIB, 16 * MIB] {
                let mut memory = GuestMemory::new(0, memory_size as usize).unwrap();
                let loaded = load(&mut memory, image)
                    .unwrap_or_else(|error| panic!("{name} in {memory_size:#x}: {error}"));
                let aux = |key: u64| loaded.auxv.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
                assert!(aux(libc::AT_ENTRY).is_some(), "{name}");
                let cursors = memory.allocation_cursors().unwrap();
                assert!(loaded.mm.brk_limit > cursors.program_break, "{name}");
                assert!(cursors.mmap_limit > cursors.mmap_base, "{name}");
                if name.contains("interpreted") {
                    assert_ne!(loaded.entry_point, aux(libc::AT_ENTRY).unwrap(), "{name}");
                    assert_ne!(aux(libc::AT_BASE), Some(0), "{name}");
                } else {
                    assert_eq!(loaded.entry_point, aux(libc::AT_ENTRY).unwrap(), "{name}");
                    assert_eq!(aux(libc::AT_BASE), Some(0), "{name}");
                }
                // The entry the guest starts at is a user address the memory
                // can actually reach, never a physical one.
                assert!(
                    memory.user_range_to_guest(loaded.entry_point, 1).is_some(),
                    "{name} in {memory_size:#x}"
                );
                // The installed stack window stops at TASK_SIZE, a page
                // below the end of the user address space. The installer
                // asserts that its start is the plan's.
                assert!(
                    memory
                        .user_layout()
                        .0
                        .iter()
                        .any(|window| window.user_end == USER_STACK_TOP),
                    "{name} in {memory_size:#x}"
                );
            }
        }
        std::fs::remove_dir_all(&pie_dir).unwrap();
        std::fs::remove_dir_all(&fixed_dir).unwrap();
    }

    /// The arena arithmetic as it stood when it set windows itself, kept
    /// until X5 so the pure plan can't drift from it. The comparison runs
    /// over deterministic pseudo-random sizes, spans and headroom, because
    /// the fallbacks live at boundaries a handful of examples won't find.
    #[test]
    fn the_pure_arena_plan_matches_the_old_arithmetic() {
        fn old_layout(
            memory_end: u64,
            main_end: u64,
            brk_headroom: u64,
            interpreter_span: Option<u64>,
        ) -> Result<Option<(LinuxLayout, UserWindow)>> {
            let stack_start = memory_end
                .checked_sub(STACK_LIMIT)
                .ok_or(Error::LongModeMemoryTooSmall)?;
            let heap_end = align_up(
                main_end.checked_add(brk_headroom).ok_or_else(|| {
                    Error::UnsupportedElf("program break headroom overflow".to_string())
                })?,
                PAGE_SIZE,
            )?;
            let needed = interpreter_span
                .unwrap_or(0)
                .checked_add(VDSO_GAP + PAGE_SIZE)
                .ok_or_else(|| Error::UnsupportedElf("interpreter span overflow".to_string()))?;
            let floor = heap_end.max(LARGE_PAGE_SIZE);
            let fits = |end: u64| floor.checked_add(needed).is_some_and(|need| need <= end);
            let candidate =
                stack_start / LARGE_PAGE_SIZE * LARGE_PAGE_SIZE + MMAP_BASE % LARGE_PAGE_SIZE;
            let preferred = if candidate <= stack_start {
                Some(candidate)
            } else {
                candidate.checked_sub(LARGE_PAGE_SIZE)
            };
            let mmap_end = match preferred {
                Some(end) if fits(end) => end,
                _ if fits(stack_start) => stack_start,
                _ if interpreter_span.is_none() && heap_end < stack_start => return Ok(None),
                _ => return Err(Error::LongModeMemoryTooSmall),
            };
            let mmap_user_end = MMAP_BASE - (MMAP_BASE - mmap_end) % LARGE_PAGE_SIZE;
            let window = (memory_end / 4).max(needed);
            let identity_end =
                (mmap_end.saturating_sub(window) / LARGE_PAGE_SIZE * LARGE_PAGE_SIZE).max(floor);
            Ok(Some((
                LinuxLayout {
                    identity_end,
                    mmap_start: identity_end,
                    mmap_end,
                    mmap_user_end,
                },
                UserWindow {
                    physical_start: identity_end,
                    physical_end: mmap_end,
                    user_start: mmap_user_end - (mmap_end - identity_end),
                    user_end: mmap_user_end,
                },
            )))
        }
        fn old_pie(
            memory_end: u64,
            layout: &LinuxLayout,
            image_start: u64,
            span: u64,
            brk_headroom: u64,
        ) -> Result<Option<(PieWindow, UserWindow)>> {
            let user_start = image_start & !(LARGE_PAGE_SIZE - 1);
            let image = (image_start - user_start)
                .checked_add(span)
                .ok_or_else(|| Error::UnsupportedElf("PIE span overflow".to_string()))?;
            let size = |headroom: u64| {
                image
                    .checked_add(headroom)
                    .ok_or_else(|| Error::UnsupportedElf("PIE span overflow".to_string()))
                    .and_then(|size| align_up(size, LARGE_PAGE_SIZE))
            };
            let end = layout.mmap_start / LARGE_PAGE_SIZE * LARGE_PAGE_SIZE;
            let preferred = size((memory_end / 4).max(brk_headroom))?;
            let least = size(brk_headroom)?;
            let start = end.saturating_sub(preferred).max(LARGE_PAGE_SIZE);
            if end < start
                || end - start < least
                || user_start
                    .checked_add(end - start)
                    .is_none_or(|end| end > MMAP_BASE)
            {
                return Ok(None);
            }
            Ok(Some((
                PieWindow {
                    physical_start: start,
                    physical_end: end,
                    user_start,
                },
                UserWindow {
                    physical_start: start,
                    physical_end: end,
                    user_start,
                    user_end: user_start + (end - start),
                },
            )))
        }
        let mut state = 0x243f_6a88_85a3_08d3_u64;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 16) % bound
        };
        let (mut windows, mut identity, mut refused, mut pies, mut fallbacks) = (0, 0, 0, 0, 0);
        for case in 0..4000 {
            let mib = 1024 * 1024;
            // A quarter of the cases sit just below the stack, where a static
            // program's headroom leaves no room for a window and its vDSO
            // gap. Uniform draws almost never find that boundary, which the
            // coverage assertion below caught.
            let (memory_end, main_end, headroom, span) = if case % 4 == 0 {
                let memory_end = (12 + next(3 * 1024 - 12)) * mib + next(64) * PAGE_SIZE;
                let stack_start = memory_end - STACK_LIMIT;
                (
                    memory_end,
                    stack_start - STATIC_BRK_HEADROOM - (1 + next(8)) * PAGE_SIZE,
                    STATIC_BRK_HEADROOM,
                    None,
                )
            } else {
                let memory_end = (8 + next(3 * 1024 - 8)) * mib + next(64) * PAGE_SIZE;
                (
                    memory_end,
                    next(memory_end / PAGE_SIZE) * PAGE_SIZE + next(PAGE_SIZE),
                    [0, STATIC_BRK_HEADROOM, INTERPRETED_BRK_HEADROOM][next(3) as usize],
                    (next(2) == 0).then(|| next(256 * mib / PAGE_SIZE) * PAGE_SIZE),
                )
            };
            let old = old_layout(memory_end, main_end, headroom, span);
            let machine = UserSpace::ending_at(USER_ADDRESS_END);
            let new = plan_arena(memory_end, memory_end, main_end, headroom, span, machine);
            match (&old, &new) {
                (Ok(None), Ok(None)) => identity += 1,
                (Err(old), Err(new)) => {
                    assert_eq!(format!("{old}"), format!("{new}"));
                    refused += 1;
                }
                (Ok(Some((layout, window))), Ok(Some(planned))) => {
                    windows += 1;
                    assert_eq!(planned.layout.as_ref(), Some(layout));
                    assert_eq!(planned.arena.windows, [*window]);
                    assert_eq!(planned.arena.identity_end, Some(layout.identity_end));
                    let start = PIE_BASE + next(16) * PAGE_SIZE;
                    let span = next(128 * mib / PAGE_SIZE) * PAGE_SIZE;
                    let old_pie = old_pie(memory_end, layout, start, span, headroom);
                    let new_pie =
                        plan_pie_window(memory_end, layout, start, span, headroom, MMAP_BASE);
                    match (&old_pie, &new_pie) {
                        (Ok(None), Ok(None)) => fallbacks += 1,
                        (Ok(Some(old)), Ok(Some(new))) => {
                            assert_eq!(old, new);
                            pies += 1;
                        }
                        (Err(old), Err(new)) => assert_eq!(format!("{old}"), format!("{new}")),
                        _ => panic!("PIE plan drifted: {old_pie:?} against {new_pie:?}"),
                    }
                }
                _ => panic!("arena plan drifted at {memory_end:#x}: {old:?} against {new:?}"),
            }
        }
        // The sweep has to reach every branch it claims to compare.
        assert!(
            windows > 0 && identity > 0 && refused > 0 && pies > 0 && fallbacks > 0,
            "{windows} windows, {identity} identity, {refused} refused, {pies} PIE, \
             {fallbacks} fallbacks"
        );
    }

    /// The working directory and executable path resolve before anything
    /// installs. A directory that can't be opened leaves fresh memory with
    /// no image or window, where the old order had written everything first.
    #[test]
    fn an_unopenable_working_directory_leaves_nothing_behind() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        load_static_elf(
            &mut memory,
            &test_static_elf(&[0x0f, 0x0b]),
            &["main"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let layout = memory.user_layout();
        assert!(!layout.0.is_empty());
        let missing =
            std::env::temp_dir().join(format!("reverie-no-such-cwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&missing);
        let error = load_static_elf(
            &mut memory,
            &test_static_elf(&[0x90, 0xc3]),
            &["main"],
            &[],
            &missing,
        )
        .unwrap_err();
        assert!(
            matches!(&error, Error::HostIo(error) if error.kind() == std::io::ErrorKind::NotFound),
            "{error:?}"
        );
        // The old image's layout outlives the refusal, which fresh memory
        // couldn't show: begin_image clears that layout, so this fails if it
        // moves back above resolution.
        assert_eq!(memory.user_layout(), layout);
        let mut bytes = [0xff; 2];
        memory.read_raw(TEST_LOAD_ADDRESS, &mut bytes).unwrap();
        assert_eq!(bytes, [0x0f, 0x0b], "the new image was installed");
    }

    /// The whole layout is known before the loader writes a byte or sets a
    /// window. An interpreter whose segment lies past its image, and one the
    /// mmap window can't hold at its linked address, both leave fresh memory
    /// exactly as they found it: no main image, no windows and no identity
    /// end beyond fresh memory's own. The first program's diagnostic still names the interpreter's own
    /// fault, even though the main image would have been installed first
    /// under the old order.
    #[test]
    fn a_refused_interpreter_leaves_no_image_or_window_behind() {
        const MIB: u64 = 1024 * 1024;
        // The interpreter's sole segment claims file contents past its image.
        let dir =
            std::env::temp_dir().join(format!("reverie-kvm-interp-past-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ld.so");
        let mut interpreter = test_elf(ET_DYN, 0, 0x2000, None, &[0x0f, 0x0b]);
        interpreter[72..80].copy_from_slice(&0x9000_u64.to_le_bytes());
        write_program(&path, 0o755, &interpreter);
        let malformed = test_elf(
            ET_EXEC,
            TEST_LOAD_ADDRESS,
            0x2000,
            Some(&path),
            &[0x0f, 0x0b],
        );
        let (high_dir, high) = dynamic_program("high-untouched", 0x4000_0000, 0x2000);
        for (name, image, expected) in [
            (
                "past the image",
                &malformed,
                "PT_LOAD extends past the ELF image",
            ),
            (
                "above the window",
                &high,
                "interpreter segments lie above the mmap window",
            ),
        ] {
            let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
            let error = load_static_elf(
                &mut memory,
                image,
                &["initial"],
                &[],
                &std::env::current_dir().unwrap(),
            )
            .unwrap_err();
            assert!(
                matches!(&error, Error::UnsupportedElf(reason) if reason == expected),
                "{name}: {error:?}"
            );
            let mut bytes = [0xff; 2];
            memory.read_raw(TEST_LOAD_ADDRESS, &mut bytes).unwrap();
            assert_eq!(bytes, [0, 0], "{name}: the main image was installed");
            assert_eq!(
                memory.user_layout(),
                (Vec::new(), 64 * MIB),
                "{name}: a window or identity end was set"
            );
            assert_eq!(memory.reserved_pages(), 0, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&high_dir).unwrap();
    }

    /// A static program in memory too small for the mmap window keeps the
    /// layout memory had before it: an 11 MiB + 12 KiB guest leaves one page
    /// between the image's program-break headroom and the stack, and mappings
    /// go there bottom-up.
    #[test]
    fn static_program_without_room_for_a_window_keeps_the_identity_layout() {
        const MIB: u64 = 1024 * 1024;
        let mut memory = GuestMemory::new(0, (11 * MIB + 0x3000) as usize).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        assert_eq!(loaded.mm.brk_limit, 0x30_2000);
        assert_eq!(memory.allocation_cursors().unwrap().mmap_base, 0x30_2000);
        assert_eq!(memory.allocation_cursors().unwrap().mmap_limit, 0x30_3000);
        assert!(!memory.has_mmap_window());
        assert_eq!(memory.user_layout().0.len(), 1, "the stack window only");
    }

    /// When memory is too tight for the window to end at the highest address
    /// congruent with mmap_base, it ends at the stack window instead, with its
    /// user end moved down (by less than a large page) to keep user and
    /// physical addresses congruent; the vDSO gap stays below it.
    #[test]
    fn tight_memory_moves_the_window_user_end_down() {
        const MIB: u64 = 1024 * 1024;
        let mut memory = GuestMemory::new(0, (11 * MIB + 0x10000) as usize).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let _loaded = load_static_elf(
            &mut memory,
            &image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        assert_eq!(memory.allocation_cursors().unwrap().mmap_limit, 0x31_0000);
        let user_end = memory
            .physical_to_user(memory.allocation_cursors().unwrap().mmap_limit - PAGE_SIZE)
            .unwrap()
            + PAGE_SIZE;
        assert_eq!(user_end, MMAP_BASE - 0xef000);
        assert_eq!(
            user_end % LARGE_PAGE_SIZE,
            memory.allocation_cursors().unwrap().mmap_limit % LARGE_PAGE_SIZE
        );
        assert_eq!(
            memory.reservation_kind(memory.allocation_cursors().unwrap().mmap_limit - VDSO_GAP),
            Some(RegionKind::Mmap)
        );
        // An interpreter that needs the whole stretch up to the stack fits too.
        let tight = GuestMemory::new(0, (11 * MIB + 0x10000) as usize).unwrap();
        let layout = establish_linux_layout(
            &crate::provider_memory::ProviderMemory(&tight),
            0x20_2000,
            STATIC_BRK_HEADROOM,
            Some(0x31_0000 - 0x30_2000 - VDSO_GAP - PAGE_SIZE),
        )
        .unwrap()
        .unwrap();
        assert_eq!(layout.mmap_end, 0x31_0000);
        assert_eq!(layout.mmap_user_end, MMAP_BASE - 0xef000);
    }

    /// An interpreted PIE main image (ET_DYN with a small interpreter) whose one
    /// segment is linked at `vaddr` with `align`, `memsz` bytes long; the
    /// interpreter file lives in the returned directory.
    fn interpreted_pie(
        name: &str,
        vaddr: u64,
        memsz: u64,
        align: u64,
    ) -> (std::path::PathBuf, Vec<u8>) {
        let dir =
            std::env::temp_dir().join(format!("reverie-kvm-pie-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ld.so");
        let interpreter = test_elf(ET_DYN, 0, 0x2000, None, &[0x0f, 0x0b]);
        write_program(&path, 0o755, &interpreter);
        let mut main = test_elf(ET_DYN, vaddr, memsz, Some(&path), &[0x0f, 0x0b]);
        // The PT_LOAD header follows the PT_INTERP one; p_align is its last word.
        let align_at = 64 + 56 + 48;
        main[align_at..align_at + 8].copy_from_slice(&align.to_le_bytes());
        (dir, main)
    }

    fn load(memory: &mut GuestMemory, image: &[u8]) -> Result<LoadedStaticElf> {
        load_static_elf(
            memory,
            image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
    }

    /// A program that a host process runs has Linux's layout below the end it
    /// was given, down to the lowest end there is: a PIE at its usual address,
    /// and the stack at the top, where its map of itself says it is. As on
    /// Linux, 128 KiB of it are mapped below the arguments.
    #[test]
    fn a_host_placed_program_is_laid_out_below_its_end() {
        use reverie_kvm_core::memory::Placement;

        let (dir, image) = interpreted_pie("host", 0, 0x3000, PAGE_SIZE);
        for end in [Placement::LOWEST_HOST_END, 0x7d00_0000_0000] {
            let placement = Placement::host(end).unwrap();
            let mut memory = GuestMemory::placed(0, 256 << 20, placement).unwrap();
            let loaded = load(&mut memory, &image).unwrap();
            let entry = loaded.auxv.iter().find(|(key, _)| *key == libc::AT_ENTRY);
            assert_eq!(entry.map(|(_, address)| *address), Some(PIE_BASE));
            let arguments = loaded.stack_pointer & !(PAGE_SIZE - 1);
            let stack = arguments - STACK_STEP..end - PAGE_SIZE;
            assert!(stack.contains(&loaded.stack_pointer));
            let maps = crate::extension::ProcFacts::of_state(&loaded).maps;
            assert_eq!(maps.len(), 1);
            assert_eq!(maps[0].start..maps[0].end, stack);
            let mapped = memory.host_ranges().unwrap().ranges;
            assert_eq!(mapped.last().unwrap().end, stack.end);
            assert!(mapped.iter().any(|range| range.start == PIE_BASE));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The stack of such a program grows down to what is touched, a step at a
    /// time, and no further than its limit or another mapping.
    #[test]
    fn a_host_placed_stack_grows_to_what_is_touched() {
        use reverie_kvm_core::memory::Placement;

        use crate::executor::ElfExecutor;

        const MIB: u64 = 1024 * 1024;
        const END: u64 = Placement::LOWEST_HOST_END;
        let (dir, image) = interpreted_pie("grows", 0, 0x3000, PAGE_SIZE);
        let placement = Placement::host(END).unwrap();
        let mut memory = GuestMemory::placed(0, 256 << 20, placement).unwrap();
        let mut loaded = load(&mut memory, &image).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // No Tool hosts this run, so the program's limit is the one here.
        let launcher = crate::credentials::LauncherIdentity::for_test(4321, 8765, &[1111]);
        let table = crate::extension::ExtensionTableBuilder::standalone(launcher).build();
        loaded.set_table_for_test(std::sync::Arc::new(table));
        memory.enable_user_access();
        let limits = loaded.resource_limits.clone();
        let mut executor =
            ElfExecutor::with_output_and_system_identity(loaded, None, SystemIdentity::default());
        let mut grow = |address: u64| {
            let grew = executor.grow_stack(&memory, address).unwrap();
            let runs = memory.user_mapping_runs().runs;
            let run = runs.into_iter().find(|run| run.stack).unwrap();
            assert_eq!(executor.state.stack_window, run.start..run.end);
            (grew, run.start)
        };

        let (grew, start) = grow(END - PAGE_SIZE - 1);
        assert!(!grew, "what is mapped needs no growth");
        let first = (start - 1) / STACK_STEP * STACK_STEP;
        assert_eq!(grow(start - 1), (true, first));

        // Another mapping 4 MiB down: the stack stops right above it, and
        // nothing below that is the stack's.
        let other = END - 4 * MIB;
        let physical = memory.user_range_to_guest(other, PAGE_SIZE).unwrap();
        memory
            .map_user_protection(physical, PAGE_SIZE, libc::PROT_READ as u8)
            .unwrap();
        assert_eq!(grow(other), (false, first));
        assert_eq!(grow(other - 1), (false, first));
        let above = other + PAGE_SIZE;
        assert_eq!(grow(above), (true, above));
        memory.unmap_user_range(physical, PAGE_SIZE).unwrap();

        // The limit, in the middle of a step.
        let lowest = END - 5 * MIB - STACK_STEP / 2;
        limits.lock().unwrap().stack.current = END - lowest;
        assert_eq!(grow(lowest - 1), (false, above));
        assert_eq!(grow(lowest), (true, lowest));
        assert_eq!(grow(END), (false, lowest), "nothing is above the stack");

        // A hole that the program made in it.
        let hole = END - 2 * MIB;
        let physical = memory.user_range_to_guest(hole, PAGE_SIZE).unwrap();
        memory.unmap_user_range(physical, PAGE_SIZE).unwrap();
        assert_eq!(grow(hole), (true, lowest));

        // A system call needs the stack at its pointer and in the 128 bytes
        // below it, as far as the limit lets it have them.
        let mut call = |pointer: u64| {
            executor.grow_stack_for_call(&memory, pointer).unwrap();
            executor.state.stack_window.start
        };
        let step = END - 6 * MIB;
        limits.lock().unwrap().stack.current = 8 * MIB;
        assert_eq!(call(step + 128), step);
        assert_eq!(call(step + 127), step - STACK_STEP);
        let lowest = step - 2 * STACK_STEP;
        limits.lock().unwrap().stack.current = END - lowest;
        assert_eq!(call(lowest), lowest);
        // Nothing grows for a stack in another mapping.
        let other = lowest - MIB;
        let physical = memory.user_range_to_guest(other, PAGE_SIZE).unwrap();
        memory
            .map_user_protection(physical, PAGE_SIZE, libc::PROT_READ as u8)
            .unwrap();
        limits.lock().unwrap().stack.current = 8 * MIB;
        assert_eq!(call(other), lowest);
    }

    /// A Tool that hosts the run answers `prlimit64` itself. So the stack grows
    /// past the limit that is known here, as far as there is room.
    #[test]
    fn a_stack_whose_limit_a_tool_keeps_grows_to_its_room() {
        use reverie_kvm_core::memory::Placement;

        use crate::executor::ElfExecutor;

        const END: u64 = Placement::LOWEST_HOST_END;
        const LOWEST: u64 = END - 64 * 1024 * 1024;
        let (dir, image) = interpreted_pie("room", 0, 0x3000, PAGE_SIZE);
        let placement = Placement::host(END).unwrap();
        let mut memory = GuestMemory::placed(0, 256 << 20, placement).unwrap();
        let loaded = load(&mut memory, &image).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        memory.enable_user_access();
        let mut executor =
            ElfExecutor::with_output_and_system_identity(loaded, None, SystemIdentity::default());
        assert!(!executor.grow_stack(&memory, LOWEST - 1).unwrap());
        assert!(executor.grow_stack(&memory, LOWEST).unwrap());
        assert_eq!(executor.state.stack_window.start, LOWEST);
    }

    /// An interpreted PIE main image loads where Linux loads it, ELF_ET_DYN_BASE,
    /// in its own window below the mmap window, and its program break follows
    /// the image there: brk grows and shrinks in the window, the window's
    /// physical pages are not identity addresses, and identity fallbacks stay
    /// below it.
    #[test]
    fn interpreted_pie_loads_at_linux_pie_base() {
        const MIB: u64 = 1024 * 1024;
        let (dir, image) = interpreted_pie("base", 0, 0x3000, PAGE_SIZE);
        let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
        let mut loaded = load(&mut memory, &image).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // The entry is ld.so's; the image's entry and headers are its auxv.
        let auxv = &loaded.auxv;
        let aux = |key: u64| auxv.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        assert_eq!(aux(libc::AT_ENTRY), Some(PIE_BASE));
        assert_eq!(
            memory.allocation_cursors().unwrap().program_break,
            PIE_BASE + 0x3000
        );
        assert_eq!(loaded.mm.heap_base, PIE_BASE + 0x3000);
        let physical = memory.user_range_to_guest(PIE_BASE, 0x3000).unwrap();
        let (windows, identity_end) = memory.user_layout();
        assert_eq!(windows.len(), 3, "PIE, mmap and stack windows");
        assert!(
            physical >= identity_end && physical < memory.allocation_cursors().unwrap().mmap_base
        );
        assert_eq!(physical % LARGE_PAGE_SIZE, PIE_BASE % LARGE_PAGE_SIZE);
        assert_eq!(memory.user_range_to_guest(physical, 1), None);
        assert!(loaded.mm.brk_limit > memory.allocation_cursors().unwrap().program_break);
        assert_eq!(
            memory.user_range_to_guest(loaded.mm.brk_limit - PAGE_SIZE, PAGE_SIZE),
            Some(memory.allocation_cursors().unwrap().mmap_base - PAGE_SIZE)
        );
        memory.enable_user_access();
        let low = crate::executor::place_mapping_user(
            &reverie_kvm_core::provider_memory::ProviderMemory(&memory),
            &loaded,
            PAGE_SIZE,
            0,
            crate::executor::MappingKind::Anonymous,
            true,
        )
        .unwrap();
        assert_eq!(low, identity_end - PAGE_SIZE);
        let grown = PIE_BASE + 0x3000 + 16 * PAGE_SIZE;
        assert_eq!(
            crate::executor::test_brk(&mut memory, &mut loaded, grown),
            grown as i64
        );
        memory.user().write(grown - 1, &[7]).unwrap();
        let shrunk = PIE_BASE + 0x3000 + PAGE_SIZE;
        assert_eq!(
            crate::executor::test_brk(&mut memory, &mut loaded, shrunk),
            shrunk as i64
        );
        assert!(memory.user().read(grown - 1, &mut [0]).is_err());
        let limit = loaded.mm.brk_limit;
        assert_eq!(
            crate::executor::test_brk(&mut memory, &mut loaded, limit),
            shrunk as i64
        );
    }

    /// A regular file's mapping without a hint is placed by its filesystem's
    /// rule, as Linux's `__get_unmapped_area` asks the file's own
    /// `get_unmapped_area`: on a filesystem with `thp_get_unmapped_area`
    /// (btrfs, ext4, XFS, ...) a range holding a whole aligned large page
    /// starts congruent to its offset modulo a large page; on any other
    /// (overlayfs, NFS, ...) it takes the default placement, the highest free
    /// gap, as an anonymous mapping of that length does.
    #[test]
    fn file_mapping_alignment_follows_its_filesystem() {
        use crate::executor::FileAlignment;
        use crate::executor::MappingKind;
        const MIB: u64 = 1024 * 1024;
        let (dir, image) = interpreted_pie("file-alignment", 0, 0x3000, PAGE_SIZE);
        let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
        let loaded = load(&mut memory, &image).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        memory.enable_user_access();
        // glibc 2.42's libc.so.6 first mapping: 2133584 bytes from offset 0,
        // page-rounded, which holds the file's first large page.
        let length = 2_134_016;
        let user = |kind, length| {
            crate::executor::place_mapping_user(
                &reverie_kvm_core::provider_memory::ProviderMemory(&memory),
                &loaded,
                length,
                0,
                kind,
                false,
            )
            .unwrap()
        };
        let file = |offset, alignment| MappingKind::RegularFile { offset, alignment };
        assert_eq!(
            user(file(0, FileAlignment::LargePage), length) % LARGE_PAGE_SIZE,
            0
        );
        // From an unaligned offset, a range long enough to hold the file's
        // second large page starts congruent to the offset.
        let long = 4 * MIB;
        assert_eq!(
            user(file(0x1000, FileAlignment::LargePage), long) % LARGE_PAGE_SIZE,
            0x1000
        );
        let default = user(MappingKind::Anonymous, length);
        assert_ne!(default % LARGE_PAGE_SIZE, 0);
        assert_eq!(user(file(0, FileAlignment::Page), length), default);
        assert_eq!(
            user(file(0x1000, FileAlignment::Page), long + PAGE_SIZE),
            user(MappingKind::Anonymous, long + PAGE_SIZE)
        );
        // A range holding no whole aligned large page is not aligned on
        // either class.
        let short = MappingKind::RegularFile {
            offset: 0x1000,
            alignment: FileAlignment::LargePage,
        };
        let placed = crate::executor::place_mapping_user(
            &reverie_kvm_core::provider_memory::ProviderMemory(&memory),
            &loaded,
            2 * MIB,
            0,
            short,
            false,
        )
        .unwrap();
        let anonymous_short = crate::executor::place_mapping_user(
            &reverie_kvm_core::provider_memory::ProviderMemory(&memory),
            &loaded,
            2 * MIB - PAGE_SIZE,
            0,
            MappingKind::Anonymous,
            false,
        )
        .unwrap();
        assert_eq!(placed + PAGE_SIZE, anonymous_short);
    }

    /// The filesystems whose regular files Linux 6.17 places with
    /// `thp_get_unmapped_area`, by `statfs` magic, and tmpfs (shmem's own
    /// large-page rule, not modelled, keeps the large-page placement); every
    /// other filesystem takes the default placement. A real file's class is
    /// its filesystem's.
    #[test]
    fn file_alignment_follows_linux_filesystems() {
        use crate::executor::FileAlignment;
        for magic in [
            0xef53,
            0x9123_683e,
            0x5846_5342,
            0x6573_5546,
            0xe0f5_e1e2,
            0xca45_1a4e,
            0x0102_1994,
        ] {
            assert_eq!(
                FileAlignment::of_filesystem(magic),
                FileAlignment::LargePage,
                "{magic:#x}"
            );
        }
        // overlayfs, NFS, 9p, ramfs, procfs, squashfs, CIFS.
        for magic in [
            0x794c_7630,
            0x6969,
            0x0102_1997,
            0x8584_58f6,
            0x9fa0,
            0x7371_7368,
            0xff53_4d42,
        ] {
            assert_eq!(
                FileAlignment::of_filesystem(magic),
                FileAlignment::Page,
                "{magic:#x}"
            );
        }
        let path = std::env::current_exe().unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let mut fs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: statfs writes one statfs to the buffer, read on success.
        assert_eq!(unsafe { libc::statfs(c_path.as_ptr(), fs.as_mut_ptr()) }, 0);
        // SAFETY: statfs succeeded.
        let magic = unsafe { fs.assume_init() }.f_type;
        assert_eq!(
            FileAlignment::of_file(&file),
            FileAlignment::of_filesystem(magic)
        );
    }

    /// Linux rounds ELF_ET_DYN_BASE down to the image's largest PT_LOAD
    /// alignment, and biases an image linked anywhere so its first segment
    /// lands there: a 2 MiB-aligned PIE starts at 0x555555400000, and ones
    /// linked at 0x08000000 and at 0x600000000000 (above the base) are moved
    /// down to ELF_ET_DYN_BASE.
    #[test]
    fn interpreted_pie_placement_follows_alignment_and_relocates_down() {
        const MIB: u64 = 1024 * 1024;
        // The segment's file offset is TEST_CODE_OFFSET, so a 2 MiB-aligned
        // segment is linked at that offset to stay congruent.
        for (name, vaddr, align, start) in [
            (
                "aligned",
                TEST_CODE_OFFSET as u64,
                LARGE_PAGE_SIZE,
                0x5555_5540_0000_u64,
            ),
            ("linked-high", 0x0800_0000, PAGE_SIZE, PIE_BASE),
            ("linked-above-base", 0x6000_0000_0000, PAGE_SIZE, PIE_BASE),
        ] {
            let (dir, image) = interpreted_pie(name, vaddr, 0x3000, align);
            let mut memory = GuestMemory::new(0, (256 * MIB) as usize).unwrap();
            let loaded = load(&mut memory, &image).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            let entry = loaded
                .auxv
                .iter()
                .find(|(key, _)| *key == libc::AT_ENTRY)
                .map(|(_, value)| *value);
            assert_eq!(entry, Some(start), "{name}");
            assert_eq!(
                memory.allocation_cursors().unwrap().program_break,
                start + 0x3000,
                "{name}"
            );
            assert!(
                memory.user_range_to_guest(start, 0x3000).is_some(),
                "{name}"
            );
        }
    }

    /// An ET_DYN image without an interpreter (a static PIE) is not placed at
    /// ELF_ET_DYN_BASE: Linux maps it through mmap placement, which is not
    /// modelled, so it keeps the identity placement at 2 MiB.
    #[test]
    fn static_pie_keeps_identity_placement() {
        const MIB: u64 = 1024 * 1024;
        let image = test_elf(ET_DYN, 0, 0x3000, None, &[0x0f, 0x0b]);
        let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
        let loaded = load(&mut memory, &image).unwrap();
        assert_eq!(loaded.entry_point, MAIN_LOAD_BIAS);
        assert_eq!(memory.user_layout().0.len(), 2, "mmap and stack windows");
    }

    /// An interpreted PIE in memory too small for its window loads in identity
    /// memory, at 2 MiB, as before the window existed.
    #[test]
    fn interpreted_pie_without_room_for_its_window_loads_in_identity_memory() {
        const MIB: u64 = 1024 * 1024;
        let (dir, image) = interpreted_pie("small", 0, 0x3000, PAGE_SIZE);
        let mut memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        let loaded = load(&mut memory, &image).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let entry = loaded
            .auxv
            .iter()
            .find(|(key, _)| *key == libc::AT_ENTRY)
            .map(|(_, value)| *value);
        assert_eq!(entry, Some(MAIN_LOAD_BIAS));
        assert_eq!(
            memory.user_range_to_guest(MAIN_LOAD_BIAS, PAGE_SIZE),
            Some(MAIN_LOAD_BIAS)
        );
        assert_eq!(memory.user_range_to_guest(PIE_BASE, 1), None);
    }

    /// brk does not go below the image's data (Linux's end_data under
    /// CONFIG_COMPAT_BRK): with a fully file-backed segment the data page
    /// survives a request below it; with bss, the break may go down to the end
    /// of the file contents, as on Linux, and no lower.
    #[test]
    fn brk_stays_at_or_above_the_image_data() {
        let mut contents = vec![0; 0x2000];
        contents[..2].copy_from_slice(&[0x0f, 0x0b]);
        contents[0x1800] = 0x5a;
        let full = test_static_elf(&contents);
        let bss = test_static_elf(&[0x0f, 0x0b]);
        for (image, min_break) in [(full, 0x20_2000_u64), (bss, 0x20_0002)] {
            let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
            let mut loaded = load_static_elf(
                &mut memory,
                &image,
                &["initial"],
                &[],
                &std::env::current_dir().unwrap(),
            )
            .unwrap();
            memory.enable_user_access();
            assert_eq!(loaded.mm.min_break, min_break);
            assert_eq!(
                memory.allocation_cursors().unwrap().program_break,
                0x20_2000
            );
            let below = min_break - 1;
            assert_eq!(
                crate::executor::test_brk(&mut memory, &mut loaded, below),
                0x20_2000
            );
            let mut byte = [0];
            memory.user().read(0x20_1800, &mut byte).unwrap();
            assert_eq!(byte, [image_byte(min_break)]);
            assert_eq!(
                crate::executor::test_brk(&mut memory, &mut loaded, min_break),
                min_break as i64
            );
        }
        fn image_byte(min_break: u64) -> u8 {
            if min_break == 0x20_2000 { 0x5a } else { 0 }
        }
    }

    /// An image whose end is a large-page boundary past the window's usual
    /// start still gets program-break headroom: the identity end moves above
    /// it, and the break grows.
    #[test]
    fn large_image_keeps_program_break_headroom() {
        const MIB: u64 = 1024 * 1024;
        let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
        let mut image = test_static_elf(&[0x0f, 0x0b]);
        image[104..112].copy_from_slice(&(48 * MIB - TEST_LOAD_ADDRESS).to_le_bytes());
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        assert_eq!(memory.allocation_cursors().unwrap().program_break, 48 * MIB);
        assert_eq!(loaded.mm.brk_limit, 49 * MIB);
        assert_eq!(
            memory.user_range_to_guest(49 * MIB - 1, 1),
            Some(49 * MIB - 1)
        );
        assert_eq!(memory.user_range_to_guest(49 * MIB, 1), None);
        memory.enable_user_access();
        let mut state = loaded;
        let grown = 48 * MIB + 16 * PAGE_SIZE;
        assert_eq!(
            crate::executor::test_brk(&mut memory, &mut state, grown),
            grown as i64
        );
        assert!(memory.user().write(grown - 1, &[1]).is_ok());
    }

    /// Exec replaces the whole layout. A program whose image needs a higher
    /// identity end than the one before it, and the reverse, both load into
    /// the memory the other left, with the same windows and identity addresses
    /// as in fresh memory.
    #[test]
    fn exec_replaces_a_layout_with_a_different_identity_end() {
        const MIB: u64 = 1024 * 1024;
        let small = test_static_elf(&[0x0f, 0x0b]);
        let mut large = test_static_elf(&[0x0f, 0x0b]);
        large[104..112].copy_from_slice(&(48 * MIB - TEST_LOAD_ADDRESS).to_le_bytes());
        let load = |memory: &mut GuestMemory, image: &[u8]| {
            load_static_elf(
                memory,
                image,
                &["initial"],
                &[],
                &std::env::current_dir().unwrap(),
            )
            .unwrap()
        };
        let fresh = |image: &[u8]| {
            let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
            let loaded = load(&mut memory, image);
            (
                memory.user_layout(),
                loaded.mm.brk_limit,
                memory.allocation_cursors().unwrap().mmap_limit,
            )
        };
        let small_layout = fresh(&small);
        let large_layout = fresh(&large);
        assert_ne!(small_layout.0.1, large_layout.0.1);

        let mut memory = GuestMemory::new(0, (64 * MIB) as usize).unwrap();
        for (image, expected) in [
            (&small, &small_layout),
            (&large, &large_layout),
            (&small, &small_layout),
        ] {
            let loaded = load(&mut memory, image);
            assert_eq!(
                (
                    memory.user_layout(),
                    loaded.mm.brk_limit,
                    memory.allocation_cursors().unwrap().mmap_limit
                ),
                *expected
            );
        }
    }

    /// A loaded program's mappings are bounded by the layout: the program break
    /// grows to the identity end, mappings fill the window below mmap_base, and
    /// the host vDSO pages' range just below mmap_base (no interpreter here) is
    /// reserved and inaccessible.
    #[test]
    fn loader_reserves_the_vdso_gap_and_bounds_mappings_by_the_layout() {
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let image = test_static_elf(&[0x0f, 0x0b]);
        let loaded = load_static_elf(
            &mut memory,
            &image,
            &["initial"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .unwrap();
        let gap = memory
            .user_range_to_guest(MMAP_BASE - VDSO_GAP, VDSO_GAP)
            .unwrap();
        assert_eq!(
            gap + VDSO_GAP,
            memory.allocation_cursors().unwrap().mmap_limit
        );
        assert_eq!(memory.reservation_kind(gap), Some(RegionKind::Mmap));
        memory.enable_user_access();
        assert!(memory.user().read(MMAP_BASE - VDSO_GAP, &mut [0]).is_err());
        assert_eq!(
            loaded.mm.brk_limit,
            memory.allocation_cursors().unwrap().mmap_base
        );
        assert_eq!(
            memory.physical_to_user(memory.allocation_cursors().unwrap().mmap_base),
            Some(
                MMAP_BASE
                    - (memory.allocation_cursors().unwrap().mmap_limit
                        - memory.allocation_cursors().unwrap().mmap_base)
            )
        );
    }

    fn write_program(path: impl AsRef<Path>, mode: u32, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        let path = path.as_ref();
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A run's first program opens an interpreter, a script's or its own, as
    /// an exec does: from the working directory and never by PATH, and only a
    /// regular file that it may execute. A script's interpreter is then run
    /// by the name that the script gave it, which a shell goes by.
    #[test]
    fn a_first_programs_interpreters_are_opened_as_an_exec_opens_them() {
        let directory = std::env::temp_dir().canonicalize().unwrap();
        let directory = directory.join(format!("reverie-kvm-interpreters-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(directory.join("bin")).unwrap();
        let path = |name: &str| directory.join(name).to_str().unwrap().to_owned();
        let program = test_static_elf(&[0x0f, 0x0b]);
        let loader = minimal_test_interpreter(&[0x0f, 0x0b], 1);
        write_program(path("first"), 0o755, b"");
        for (kind, image) in [("script", &program), ("program", &loader)] {
            write_program(path(&format!("{kind}-good")), 0o755, image);
            write_program(path(&format!("{kind}-forbidden")), 0o644, image);
            write_program(path(&format!("bin/{kind}-on-path")), 0o755, image);
            let link = path(&format!("{kind}-link"));
            std::os::unix::fs::symlink(path(&format!("{kind}-good")), link).unwrap();
            let pipe = std::ffi::CString::new(path(&format!("{kind}-pipe"))).unwrap();
            // SAFETY: mkfifo only reads the NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o755) }, 0);
            std::fs::create_dir(path(&format!("{kind}-directory"))).unwrap();
            let large = path(&format!("{kind}-large"));
            write_program(&large, 0o755, image);
            let large = OpenOptions::new().write(true).open(large).unwrap();
            large.set_len(MAX_INTERPRETER_BYTES + 1).unwrap();
        }
        let search = format!("PATH={}", path("bin"));
        // The interpreter's name to argv[0] and the executable, or the error.
        let load = |kind: &str, name: &str| {
            let image = match kind {
                "script" => format!("#!{name}\n").into_bytes(),
                _ => minimal_test_elf_with_interpreter(&[0xf4], format!("{name}\0").as_bytes()),
            };
            let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
            let first = path("first");
            load_static_elf(&mut memory, &image, &[&first], &[&search], &directory)
                .map(|loaded| {
                    let argv0 = String::from_utf8(loaded.argv0).unwrap();
                    (argv0, loaded.executable_path.to_str().unwrap().to_owned())
                })
                .map_err(|error| error.to_string())
        };
        for (name, file) in [
            ("script-good", "script-good"),
            ("script-link", "script-good"),
            ("./script-good", "script-good"),
            ("script-large", "script-large"),
        ] {
            let expected = (name.to_owned(), path(file));
            assert_eq!(load("script", name), Ok(expected), "{name}");
        }
        let first = (path("first"), path("first"));
        for name in ["program-good", "program-link", "./program-good"] {
            assert_eq!(load("program", name), Ok(first.clone()), "{name}");
        }
        for kind in ["script", "program"] {
            for (name, why) in [
                ("forbidden", "Permission denied"),
                ("pipe", "Permission denied"),
                ("directory", "Permission denied"),
                ("on-path", "No such file"),
            ] {
                let name = format!("{kind}-{name}");
                let error = load(kind, &name).unwrap_err();
                assert!(error.contains(&name) && error.contains(why), "{error}");
            }
        }
        // The loader's own limit is for a program's interpreter alone. A
        // script's is the program that runs.
        let error = load("program", "program-large").unwrap_err();
        assert!(error.contains("exceeds 16777216 bytes"), "{error}");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A run's first program follows nested scripts as an exec does: five
    /// levels, then the limit, but only once the sixth script's own
    /// interpreter has been opened.
    #[test]
    fn a_first_programs_scripts_are_followed_as_far_as_linux_follows_them() {
        let directory = std::env::temp_dir().canonicalize().unwrap();
        let directory = directory.join(format!("reverie-kvm-scripts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = |name: &str| directory.join(name).to_str().unwrap().to_owned();
        // "0" is a program, and every script names the one before it.
        write_program(path("0"), 0o755, &test_static_elf(&[0x0f, 0x0b]));
        for level in 1..=6 {
            for kind in ["", "m"] {
                let line = format!("#!{} -{level}\n", path(&format!("{kind}{}", level - 1)));
                write_program(path(&format!("{kind}{level}")), 0o755, line.as_bytes());
            }
        }
        // Loads `name` from its bytes, or from its file, and returns its argv.
        let load = |name: &str, from_file: bool| -> Result<Vec<String>> {
            let (name, tail) = (path(name), "tail");
            let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
            let loaded = if from_file {
                let file = File::open(&name).unwrap();
                load_static_elf_file(&mut memory, file, &["shown", tail], &[], &directory)
            } else {
                let image = std::fs::read(&name).unwrap();
                load_static_elf(&mut memory, &image, &[&name, tail], &[], &directory)
            }?;
            let word = |address: u64| {
                let mut bytes = [0; 8];
                let physical = memory.user_range_to_guest(address, 8).unwrap();
                memory.read_raw(physical, &mut bytes).unwrap();
                u64::from_le_bytes(bytes)
            };
            let text = |address: u64| {
                let bytes = (address..).map(|address| {
                    let mut byte = [0];
                    let physical = memory.user_range_to_guest(address, 1).unwrap();
                    memory.read_raw(physical, &mut byte).unwrap();
                    byte[0]
                });
                String::from_utf8(bytes.take_while(|byte| *byte != 0).collect()).unwrap()
            };
            let argc = word(loaded.stack_pointer);
            Ok((1..=argc)
                .map(|index| text(word(loaded.stack_pointer + 8 * index)))
                .collect())
        };
        for from_file in [false, true] {
            for levels in 1..=5 {
                let mut expected = vec![path("0")];
                for level in 1..=levels {
                    expected.extend([format!("-{level}"), path(&level.to_string())]);
                }
                expected.push("tail".to_owned());
                let argv = load(&levels.to_string(), from_file).unwrap();
                assert_eq!(argv, expected, "{levels} levels, {from_file}");
            }
            let refused = |name: &str| load(name, from_file).unwrap_err().to_string();
            assert!(refused("6").contains("recursion limit"), "{}", refused("6"));
            assert!(refused("m6").contains("m0"), "{}", refused("m6"));
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Through any number of scripts, the loaded program is the last
    /// interpreter: `/proc/self/exe` and the recorded argv[0] name it, not
    /// the script, whether the run started from a file or from bytes.
    #[test]
    fn a_first_programs_scripts_leave_the_interpreter_as_the_executable() {
        let directory = std::env::temp_dir().canonicalize().unwrap();
        let directory = directory.join(format!("reverie-kvm-script-exe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = |name: &str| directory.join(name).to_str().unwrap().to_owned();
        write_program(path("0"), 0o755, &test_static_elf(&[0x0f, 0x0b]));
        for level in 1..=5 {
            let line = format!("#!{}\n", path(&(level - 1).to_string()));
            write_program(path(&level.to_string()), 0o755, line.as_bytes());
        }
        let mut wrong = Vec::new();
        for from_file in [false, true] {
            for levels in 0..=5 {
                let name = path(&levels.to_string());
                let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
                let loaded = if from_file {
                    let file = File::open(&name).unwrap();
                    load_static_elf_file(&mut memory, file, &[&name], &[], &directory)
                } else {
                    let image = std::fs::read(&name).unwrap();
                    load_static_elf(&mut memory, &image, &[&name], &[], &directory)
                }
                .unwrap();
                let got = (
                    loaded.executable_path.to_str().unwrap().to_owned(),
                    String::from_utf8(loaded.argv0).unwrap(),
                );
                if got != (path("0"), path("0")) {
                    wrong.push((from_file, levels, got));
                }
            }
        }
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(
            wrong.is_empty(),
            "(from a file, levels, (executable, argv[0])): {wrong:#?}"
        );
    }

    // Covers PATH resolution of an initial program's argv[0] by the loader
    // when it is given no executable file. An in-guest execve never searches
    // PATH (executor::resolve_guest_exec_image).
    #[test]
    fn resolves_bare_program_name_via_path() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("reverie-kvm-execve-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("bash");
        let mut file = std::fs::File::create(&program).unwrap();
        file.write_all(b"\x7fELF").unwrap();
        let mut perms = file.metadata().unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&program, perms).unwrap();

        let path_env = format!("PATH={}", dir.display());
        let cwd = std::env::current_dir().unwrap();

        // A bare name is searched on PATH and resolves to the canonical file.
        let resolved = resolve_executable_path("bash", &[path_env.as_str()], &cwd).unwrap();
        assert_eq!(resolved, program.canonicalize().unwrap());

        // A bare name absent from PATH is unresolved, not silently joined to cwd.
        assert!(
            resolve_executable_path("definitely-not-on-path", &[path_env.as_str()], &cwd).is_err()
        );

        // A name containing a slash keeps execve(2) semantics: resolved against
        // cwd, never PATH-searched.
        let relative = program.strip_prefix(&cwd).ok();
        if let Some(relative) = relative {
            let via_cwd =
                resolve_executable_path(&relative.to_string_lossy(), &["PATH=/nonexistent"], &cwd)
                    .unwrap();
            assert_eq!(via_cwd, program.canonicalize().unwrap());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The program interpreter's open or stat failing for want of a host
    /// resource of this process's own (a descriptor, memory, the host's file
    /// table) is reported as the host error, which an exec refuses by name.
    /// Any other failure, such as a missing interpreter, stays the image's
    /// `UnsupportedElf` (ENOEXEC), as before.
    #[test]
    fn interpreter_open_failures_are_host_errors_only_for_host_resources() {
        const INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM] {
            let error = interpreter_open_error(
                INTERPRETER,
                "open",
                std::io::Error::from_raw_os_error(errno),
            );
            assert!(
                matches!(&error, Error::HostIo(host) if host.raw_os_error() == Some(errno)),
                "{error}"
            );
            assert!(error.host_resource_exhaustion().is_some(), "{error}");
        }
        for errno in [
            libc::ENOENT,
            libc::EACCES,
            libc::ELOOP,
            libc::ENOTDIR,
            libc::EIO,
        ] {
            let error = interpreter_open_error(
                INTERPRETER,
                "stat",
                std::io::Error::from_raw_os_error(errno),
            );
            assert!(
                matches!(&error, Error::UnsupportedElf(message)
                    if message.starts_with(&format!("cannot stat interpreter {INTERPRETER:?}: "))),
                "{error}"
            );
            assert!(error.host_resource_exhaustion().is_none(), "{error}");
        }
    }

    /// With no descriptor left under this process's `RLIMIT_NOFILE`, opening
    /// the program interpreter fails with EMFILE. The loader reports it as the
    /// host error, which an exec refuses by name, where it used to report the
    /// image's ENOEXEC. Runs in an isolated child, since it lowers a limit of
    /// its own process.
    #[test]
    fn an_interpreter_this_process_has_no_descriptor_to_open_is_a_host_error() {
        const CHILD_ENV: &str = "REVERIE_KVM_INTERPRETER_DESCRIPTOR_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg(
                    "elf::tests::an_interpreter_this_process_has_no_descriptor_to_open_is_a_host_error",
                )
                .arg("--exact")
                .env(CHILD_ENV, "1")
                .output()
                .expect("failed to run the isolated interpreter check");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "isolated interpreter check failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let interpreter = std::env::current_exe().unwrap();
        let interpreter = interpreter.to_str().expect("UTF-8 test binary path");
        let mut original = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes only `original`.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) },
            0
        );
        let lowered = libc::rlimit {
            rlim_cur: 0,
            rlim_max: original.rlim_max,
        };
        // SAFETY: setrlimit reads only `lowered`; only the soft limit drops,
        // so the original can be restored without privilege.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
        let result = read_interpreter_image(interpreter);
        // SAFETY: as above, with the original limits.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &original) },
            0
        );
        let error = result.expect_err("no descriptor is left to open the interpreter");
        assert!(
            matches!(&error, Error::HostIo(host) if host.raw_os_error() == Some(libc::EMFILE)),
            "{error}"
        );
        assert_eq!(
            error
                .host_resource_exhaustion()
                .map(|exhaustion| exhaustion.resource),
            Some(reverie_kvm_core::host_limits::HostResource::Descriptors)
        );
    }

    /// The loader reads an image's ELF header and program headers only, as
    /// Linux's ELF loader does: an image whose section-header table and string
    /// table fill its file (a full parse reads every entry and indexes every
    /// string) parses with no section header at all, and its program headers
    /// are the image's own.
    #[test]
    fn an_image_is_parsed_for_its_program_headers_only() {
        let image = minimal_test_elf_with_vast_metadata(&[0xf4], 1024 * 1024);
        let full = Elf::parse(&image).expect("a full parse reads the section table");
        assert_eq!(full.section_headers.len(), (512 * 1024 - 0x2000) / 64);
        assert_eq!(full.shdr_strtab.len(), 512 * 1024);
        assert_eq!(full.shdr_strtab.get_at(2), Some("a"));
        // The plan has nowhere to hold section headers. That alone wouldn't
        // prove the parse skipped them, so
        // `an_exec_of_an_image_with_vast_section_metadata_reads_only_its_program_headers`
        // carries that half, under an address-space limit with no room for
        // the tables. Here, every fact the plan does carry has to match the
        // full parse exactly, since `plan_image` copies them one by one.
        let elf = plan_image(&image, ImageKind::Main).unwrap();
        assert_eq!(elf.program_header_count(), full.program_headers.len());
        for (planned, parsed) in elf.program_headers().iter().zip(&full.program_headers) {
            assert_eq!(planned.p_type, parsed.p_type);
            assert_eq!(planned.p_flags, parsed.p_flags);
            assert_eq!(planned.p_offset, parsed.p_offset);
            assert_eq!(planned.p_vaddr, parsed.p_vaddr);
            assert_eq!(planned.p_filesz, parsed.p_filesz);
            assert_eq!(planned.p_memsz, parsed.p_memsz);
            assert_eq!(planned.p_align, parsed.p_align);
        }
        assert_eq!(elf.entry(), full.entry);
        assert_eq!(elf.program_header_offset(), full.header.e_phoff);
        assert_eq!(elf.program_header_size(), full.header.e_phentsize);
        assert_eq!(elf.is_position_independent(), full.header.e_type == ET_DYN);
    }

    /// [`minimal_test_elf`] with its program-header table moved to 0x2000 and
    /// grown to `count` entries of `entry_size` bytes: its PT_LOAD first, then
    /// PT_NULL entries.
    fn program_header_table_test_elf(count: u16, entry_size: u16) -> Vec<u8> {
        let mut image = minimal_test_elf(&[0xf4]);
        let load = image[64..120].to_vec();
        image.resize(
            0x2000 + usize::from(count) * usize::from(entry_size) + 0x1000,
            0,
        );
        image[32..40].copy_from_slice(&0x2000_u64.to_le_bytes());
        image[54..56].copy_from_slice(&entry_size.to_le_bytes());
        image[56..58].copy_from_slice(&count.to_le_bytes());
        image[0x2000..0x2000 + load.len()].copy_from_slice(&load);
        image
    }

    /// The program-header table is accepted only as Linux's
    /// `load_elf_phdrs` accepts it (fs/binfmt_elf.c): 56-byte entries, at
    /// least one, and no more than 64 KiB of them (1170 entries). Linux 6.16
    /// and earlier stopped at one page (73 entries); 6.17 lifted that (kernel
    /// commit 8030790477e8), so 74 entries parse. Any other table is not an
    /// image Linux loads.
    #[test]
    fn a_program_header_table_is_accepted_only_within_linuxs_bounds() {
        for count in [73_u16, 74, 1170] {
            let image = program_header_table_test_elf(count, 56);
            let elf = plan_image(&image, ImageKind::Main)
                .unwrap_or_else(|error| panic!("{count} entries: {error}"));
            assert_eq!(elf.program_header_count(), usize::from(count));
            assert_eq!(elf.program_headers()[0].p_type, PT_LOAD);
        }
        // The exact message matters here, because `plan_image` checks the
        // whole header: without the table bounds, a zero-entry table would
        // still be refused for having no PT_LOAD, and the bound could
        // vanish without this case noticing.
        for (count, entry_size) in [(1171, 56), (0, 56), (1, 64), (1, 32)] {
            let expected = format!(
                "program header table of {count} entries of {entry_size} bytes: Linux loads \
                 only 56-byte entries, at least one and at most 65536 bytes of them"
            );
            let error = plan_image(
                &program_header_table_test_elf(count, entry_size),
                ImageKind::Main,
            )
            .expect_err("a table outside Linux's bounds");
            assert!(
                matches!(&error, ExecImageError::Unsupported(message) if message == &expected),
                "{count} entries of {entry_size} bytes: {error}"
            );
        }
    }

    /// A main image's program-header table must also fit the one page this
    /// loader copies it to for AT_PHDR: 73 entries load, 74 are refused, with
    /// an error that names the limit as this backend's own. Linux runs both;
    /// an interpreter's table is not copied and parses up to Linux's 64 KiB.
    #[test]
    fn a_main_images_program_header_table_must_fit_the_page_this_loader_copies_it_to() {
        let cwd = std::env::current_dir().unwrap();
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        load_static_elf(
            &mut memory,
            &program_header_table_test_elf(73, 56),
            &["main"],
            &[],
            &cwd,
        )
        .expect("73 entries fit one page");
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let error = load_static_elf(
            &mut memory,
            &program_header_table_test_elf(74, 56),
            &["main"],
            &[],
            &cwd,
        )
        .expect_err("74 entries exceed the page");
        assert!(
            matches!(&error, Error::UnsupportedElf(message)
                if message.contains("a limit of this backend's own")),
            "{error}"
        );
    }

    /// A PT_INTERP is read only within Linux's bounds (`load_elf_binary`,
    /// fs/binfmt_elf.c): 2 to `PATH_MAX` (4096) bytes, its NUL included. Any
    /// other size is refused before the path is copied, so the copy is at most
    /// 4095 bytes, whatever the file holds.
    #[test]
    fn a_pt_interp_is_read_only_within_linuxs_bounds() {
        let path = |size: usize| {
            let mut contents = vec![b'a'; size];
            if let Some(first) = contents.first_mut() {
                *first = b'/';
            }
            if let Some(last) = contents.last_mut() {
                *last = 0;
            }
            contents
        };
        let read = |contents: &[u8]| {
            let image = minimal_test_elf_with_interpreter(&[0xf4], contents);
            plan_image(&image, ImageKind::Main)
                .unwrap()
                .interpreter_path(&image)
        };
        assert_eq!(read(&path(2)).unwrap().as_deref(), Some("/"));
        let longest = read(&path(4096)).unwrap().unwrap();
        assert_eq!(longest.len(), 4095);
        assert!(longest.starts_with("/a"));
        for size in [0, 1, 4097, 64 * 1024] {
            assert!(
                matches!(read(&path(size)), Err(ExecImageError::Unsupported(_))),
                "{size} bytes"
            );
        }
    }

    /// The exact diagnostic this loader gives each malformed image shape.
    /// The table pins the checks in their order, wherever they live, so
    /// moving them cannot quietly change which error a guest's exec (or an
    /// initial load's caller) sees. It includes an image with two faults a
    /// segment apart, because checking a whole image before installing any
    /// of it is exactly the change that could swap the winner.
    #[test]
    fn malformed_images_keep_their_exact_diagnostics() {
        fn put16(image: &mut [u8], offset: usize, value: u16) {
            image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put32(image: &mut [u8], offset: usize, value: u32) {
            image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put64(image: &mut [u8], offset: usize, value: u64) {
            image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        // `minimal_test_elf`'s header is at 0, its sole PT_LOAD at 64 (type
        // 64, flags 68, offset 72, vaddr 80, filesz 96, memsz 104), the
        // entry point at 24, and room for a second header at 120.
        let mut cases: Vec<(&str, Vec<u8>, String)> = Vec::new();
        let mut case = |name: &'static str, image: Vec<u8>, expected: &str| {
            cases.push((name, image, expected.to_owned()));
        };
        let mut image = minimal_test_elf(&[0xf4]);
        put16(&mut image, 18, 3);
        case(
            "machine",
            image,
            "expected a little-endian ELF64 x86-64 image",
        );
        let mut image = minimal_test_elf(&[0xf4]);
        put16(&mut image, 16, 1);
        case(
            "type",
            image,
            "only ET_EXEC and ET_DYN images are supported",
        );
        let mut image = minimal_test_elf(&[0xf4]);
        put32(&mut image, 64, 0);
        case("no load", image, "image contains no PT_LOAD segments");
        let mut image = minimal_test_elf(&[0xf4]);
        put16(&mut image, 56, 1171);
        case(
            "table",
            image,
            "program header table of 1171 entries of 56 bytes: Linux loads only \
             56-byte entries, at least one and at most 65536 bytes of them",
        );
        let mut image = minimal_test_elf(&[0xf4]);
        put64(&mut image, 96, 0x3000);
        case(
            "filesz past memsz",
            image,
            "PT_LOAD filesz 0x3000 exceeds memsz 0x2000",
        );
        let mut image = minimal_test_elf(&[0xf4]);
        put64(&mut image, 72, 0x9000);
        case("past image", image, "PT_LOAD extends past the ELF image");
        let mut image = minimal_test_elf(&[0xf4]);
        put64(&mut image, 80, 0x10_0000);
        case(
            "reserved memory",
            image,
            "PT_LOAD 0x100000..0x102000 overlaps bootstrap memory",
        );
        let mut image = minimal_test_elf(&[0xf4]);
        put64(&mut image, 80, u64::MAX - 0xfff);
        case("address overflow", image, "PT_LOAD address overflow");
        let mut image = minimal_test_elf(&[0xf4]);
        put64(&mut image, 24, TEST_LOAD_ADDRESS + 0x9000);
        case(
            "entry outside",
            image,
            "entry point is not inside an executable PT_LOAD segment",
        );
        let mut image = minimal_test_elf(&[0xf4]);
        put32(&mut image, 68, 4);
        case(
            "entry not executable",
            image,
            "entry point is not inside an executable PT_LOAD segment",
        );
        let mut image = minimal_test_elf_with_interpreter(&[0xf4], b"/x\0");
        put64(&mut image, 128, 0x9000);
        case(
            "interpreter range",
            image,
            "PT_INTERP extends past the image",
        );
        // Two faults: the entry point is outside every segment, and the
        // second segment's file contents exceed its memory. The segment
        // check has always won, because the entry check runs after every
        // segment; checking the whole image up front must not change that.
        let mut image = minimal_test_elf(&[0xf4]);
        let header = image[64..120].to_vec();
        image[120..176].copy_from_slice(&header);
        put16(&mut image, 56, 2);
        put64(&mut image, 136, 0x30_0000);
        put64(&mut image, 152, 0x3000);
        put64(&mut image, 24, 0x50_0000);
        case(
            "two faults, segment before entry",
            image,
            "PT_LOAD filesz 0x3000 exceeds memsz 0x2000",
        );

        let cwd = std::env::current_dir().unwrap();
        for (name, image, expected) in cases {
            let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
            let error = load_static_elf(&mut memory, &image, &["main"], &[], &cwd).expect_err(name);
            assert!(
                matches!(&error, Error::UnsupportedElf(message) if message == &expected),
                "{name}: {error}"
            );
        }
        // Argument NULs are checked between the header parse and the
        // PT_INTERP read, so an image that also has a bad interpreter range
        // still reports the NUL.
        let mut image = minimal_test_elf_with_interpreter(&[0xf4], b"/x\0");
        put64(&mut image, 128, 0x9000);
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let error = load_static_elf(&mut memory, &image, &["main", "a\0b"], &[], &cwd)
            .expect_err("embedded NUL and bad interpreter range");
        assert!(
            matches!(&error, Error::UnsupportedElf(message)
                if message == "an execfn/argv/envp entry contains an embedded NUL byte"),
            "{error}"
        );
    }

    /// A malformed later segment is refused by name even when an earlier
    /// segment cannot be installed at all, here one that lands past the
    /// guest memory. The loader checks the whole image before it writes a
    /// byte, so the image's own fault wins over the installation failure
    /// the old interleaved order reported first. A guest sees ENOEXEC
    /// either way (`exec_image_load_error` maps both), which the exec-path
    /// test in `exec_interpreter_tests` pins; only this diagnostic moves.
    #[test]
    fn a_later_malformed_segment_is_refused_before_an_earlier_one_is_installed() {
        let mut image = minimal_test_elf(&[0xf4]);
        let header = image[64..120].to_vec();
        image[120..176].copy_from_slice(&header);
        image[56..58].copy_from_slice(&2_u16.to_le_bytes());
        // The first segment (and the entry point) sit past the 16 MiB guest
        // memory, so installing it would fail; the second segment's file
        // contents exceed its memory.
        for offset in [24, 80, 88] {
            image[offset..offset + 8].copy_from_slice(&0x200_0000_u64.to_le_bytes());
        }
        image[136..144].copy_from_slice(&0x30_0000_u64.to_le_bytes());
        image[152..160].copy_from_slice(&0x3000_u64.to_le_bytes());
        let mut memory = GuestMemory::new(0, TEST_MEMORY_SIZE).unwrap();
        let error = load_static_elf(
            &mut memory,
            &image,
            &["main"],
            &[],
            &std::env::current_dir().unwrap(),
        )
        .expect_err("a malformed second segment");
        assert!(
            matches!(&error, Error::UnsupportedElf(message)
                if message == "PT_LOAD filesz 0x3000 exceeds memsz 0x2000"),
            "{error}"
        );
    }

    /// A vfork child's failed exec leaves its parent's stack-window record
    /// certain, as Linux leaves the parent's mappings when the child's exec
    /// fails: the child takes a record of its own before the loader clears
    /// anything, even when the load is refused before it writes a byte.
    #[test]
    fn a_vfork_childs_failed_exec_leaves_the_parents_stack_window_record() {
        const MIB: u64 = 1024 * 1024;
        let parent = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        parent.establish_user_stack_window(8 * MIB).unwrap();
        parent
            .reserve_region(8 * MIB, 8 * MIB, RegionKind::Stack)
            .unwrap()
            .commit();
        parent
            .map_user_protection(8 * MIB, 8 * MIB, (libc::PROT_READ | libc::PROT_WRITE) as u8)
            .unwrap();
        parent.watch_user_stack_window();
        let before = parent.user_stack_window_pages();
        assert!(before.is_some(), "the parent's record starts certain");

        let mut child = parent.snapshot_sharing_address_space().unwrap();
        // An embedded NUL in argv is refused before the layout is installed.
        let result = load_static_elf(
            &mut child,
            &test_static_elf(&[0x90, 0xc3]),
            &["bad\0argv"],
            &[],
            &std::env::current_dir().unwrap(),
        );
        assert!(result.is_err(), "the child's exec is refused");
        let after = parent.user_stack_window_pages();
        assert!(
            after == before,
            "the child's failed exec changed the parent's stack-window record (certain after: {})",
            after.is_some()
        );

        // Every refusal planning can make reaches the same clear, so each
        // one gets a child of its own rather than trusting the NUL case to
        // stand for them.
        let cwd = std::env::current_dir().unwrap();
        let layout = {
            // A static image linked past what this memory can hold.
            let mut image = test_static_elf(&[0x90, 0xc3]);
            image[80..88].copy_from_slice(&(15 * MIB).to_le_bytes());
            image[88..96].copy_from_slice(&(15 * MIB).to_le_bytes());
            image[24..32].copy_from_slice(&(15 * MIB).to_le_bytes());
            image
        };
        for (name, image, argv, expected) in [
            (
                "malformed",
                b"not an elf".to_vec(),
                vec!["prog"],
                "failed to parse ELF image",
            ),
            (
                "layout",
                layout,
                vec!["prog"],
                "guest memory is too small for the long-mode bootstrap",
            ),
            (
                "empty argv",
                test_static_elf(&[0x90, 0xc3]),
                Vec::new(),
                "argv must contain at least argv[0]",
            ),
        ] {
            let mut child = parent.snapshot_sharing_address_space().unwrap();
            let error = load_static_elf(&mut child, &image, &argv, &[], &cwd)
                .expect_err(&format!("{name} is refused"));
            assert!(
                error.to_string().contains(expected),
                "{name} refused for its own reason, not {error}"
            );
            assert_eq!(
                parent.user_stack_window_pages(),
                before,
                "a {name} refusal changed the parent's record"
            );
        }
    }
}
