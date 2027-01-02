/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;

use kvm_ioctls::Cap;
use kvm_ioctls::Kvm;
use reverie::provider::Access;
use reverie::syscalls::Errno;
use reverie::syscalls::MemoryAccess;
use reverie::syscalls::RemoteIoVec;

use crate::Error;
use crate::Result;
use crate::entry::Closed;
use crate::entry::CopyAccess;
use crate::entry::EntryGate;
use crate::entry::EntryOrigin;
use crate::entry::MappingGeneration;
use crate::entry::RetainedOperand;
use crate::entry::owner::OperationOrigin;
use crate::error_ext::ErrorExt;
use crate::failure::FailureContext;

const PAGE_SIZE: usize = 4096;

mod host_ranges;
mod mapping_list;
mod page_maps;
mod shared_file;
mod transport;
mod vfork;
pub use host_ranges::HostEnd;
pub use host_ranges::HostRange;
pub use host_ranges::HostRanges;
pub use host_ranges::Placement;
pub use mapping_list::MappingIdentity;
#[cfg(any(test, feature = "test-support"))]
pub use mapping_list::MappingRead;
pub use mapping_list::MappingRuns;
#[cfg(any(test, feature = "test-support"))]
pub use mapping_list::QueryLog;
pub use mapping_list::StackWindowRuns;
pub use mapping_list::UserMappingRun;
pub use mapping_list::UserMappingRuns;
pub use mapping_list::WeakGuestMemory;
use page_maps::IncarnationKeyed;
use page_maps::PageKeyed;
use page_maps::UserPages;
use page_maps::Versioned;
pub use shared_file::AllocationGuard;
#[cfg(any(test, feature = "test-support"))]
pub use shared_file::AllocationReleaseHook;
pub use shared_file::DeferredNotifications;
use shared_file::MemoryCopyAccess;
pub use shared_file::PrivateRangePlan;
pub use shared_file::SharedFileRangePlan;
#[cfg(any(test, feature = "test-support"))]
pub use shared_file::after_allocation_release_for_test;
pub use transport::ThreadTransport;
pub use vfork::VforkWriteBack;
#[cfg(any(test, feature = "test-support"))]
pub use vfork::vfork_window_steps;

#[cfg(any(test, feature = "test-support"))]
type SyscallDispatchObserver = Arc<dyn Fn(&crate::SyscallRequest) + Send + Sync>;

/// Passive injection at the new method's result boundary, after its real copy.
/// No callback or notification runs under the admitted copy for this control.
#[cfg(any(test, feature = "test-support"))]
struct TestUserCopyFailure {
    cause: Arc<Error>,
    calls: std::sync::atomic::AtomicUsize,
    copied: std::sync::atomic::AtomicUsize,
}

#[cfg(any(test, feature = "test-support"))]
type SharedMapHook = Arc<dyn Fn(usize, usize) -> Option<io::Result<usize>> + Send + Sync>;
#[cfg(any(test, feature = "test-support"))]
type SharedSyncHook = Arc<dyn Fn(usize, usize, i32) -> Option<i32> + Send + Sync>;

/// A contiguous, page-aligned guest-physical memory region.
#[derive(Clone)]
pub struct GuestMemory {
    mapping: Arc<Mapping>,
    failure_context: Option<FailureContext>,
    operation_origin: Option<OperationOrigin>,
    #[cfg(any(test, feature = "test-support"))]
    after_vector_copy: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    #[cfg(any(test, feature = "test-support"))]
    test_vector_copy_observer: Option<Arc<dyn Fn(usize, EntryOrigin) + Send + Sync>>,
    #[cfg(any(test, feature = "test-support"))]
    test_syscall_dispatch_observer: Option<SyscallDispatchObserver>,
    #[cfg(any(test, feature = "test-support"))]
    test_backing_contention: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(any(test, feature = "test-support"))]
    test_user_copy_failure: Option<Arc<TestUserCopyFailure>>,
    #[cfg(any(test, feature = "test-support"))]
    test_user_copy_backing_wait: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Runs in `read_then_write_raw` after its read and before its
    /// failure checkpoint, while the copy is still admitted.
    #[cfg(any(test, feature = "test-support"))]
    test_between_read_and_write: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(any(test, feature = "test-support"))]
    test_shared_map: Option<SharedMapHook>,
    #[cfg(any(test, feature = "test-support"))]
    test_shared_sync: Option<SharedSyncHook>,
}

impl std::fmt::Debug for GuestMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestMemory")
            .field("mapping", &self.mapping)
            .finish_non_exhaustive()
    }
}

/// A read accessor for one already admitted synchronous preparation. Its
/// private fields bind the memory and token; callers cannot substitute another
/// Mapping or retain the token beyond try_read_with's closure.
pub struct RawMemoryRead<'a> {
    memory: &'a GuestMemory,
    copy: &'a CopyAccess,
}

impl RawMemoryRead<'_> {
    pub fn read_raw(&self, address: u64, destination: &mut [u8]) -> Result<()> {
        self.memory
            .read_raw_admitted(address, destination, self.copy)
    }
}

/// What `MADV_DONTNEED` must do to a user range (see
/// `GuestMemory::dontneed_plan`).
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DontneedPlan {
    /// Physical addresses of the private anonymous pages, which then read as
    /// zeros.
    pub(crate) private_anonymous: Vec<u64>,
    /// Whether a page is a private copy of a regular file, which Linux would
    /// read from the file again.
    pub(crate) private_file: bool,
    /// Whether part of the range is not mapped.
    pub(crate) unmapped: bool,
}

/// What `GuestMemory::set_user_guards` did to a user range.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct GuardChange {
    /// Physical addresses of the private anonymous pages whose contents go,
    /// which then read as zeros: every one of the range when a guard is
    /// installed, the guard pages when it is removed.
    pub(crate) private_anonymous: Vec<u64>,
    /// Whether a guard was to be installed and a mapped page of the range is
    /// a private copy of a regular file, in which case nothing changed.
    pub(crate) private_file: bool,
    /// Whether part of the range is not mapped.
    pub(crate) unmapped: bool,
}

/// Whose contents a mapped page shows (`AddressSpaceState::page_contents`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PageContents {
    /// A shared object's: a shared file view or shared anonymous memory.
    Shared,
    /// A private copy of a regular file's.
    PrivateFile,
    /// Its own: private anonymous memory.
    PrivateAnonymous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BackingKind {
    /// Memory private to one address space: the arena itself, or a separately
    /// retained private page.
    Fixed,
    /// The shmem object behind `MAP_SHARED | MAP_ANONYMOUS` once a fork has
    /// made it reachable from more than one address space. Each holder maps
    /// the same backend-owned memfd, so a store through one is visible to all,
    /// as with Linux's shmem object. The guest cannot reach or truncate this
    /// file, so it is accessed like fixed RAM.
    SharedAnonymous,
    OrdinaryFile {
        max_writable: bool,
    },
}

impl BackingKind {
    /// Whether this backing outlives its mapping in this address space and may
    /// be shared with another: such a page cannot be zeroed, discarded or
    /// moved in place, only replaced by a physical publication.
    fn retained_shared(self) -> bool {
        !matches!(self, Self::Fixed)
    }
}

/// How a user copyout treats a destination that is not wholly writable, and
/// a truncate-capable shared-file backing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Copyout {
    /// `copy_to_user`: stores the writable prefix, through the
    /// fault-contained file copy where the backing is a shared file.
    Prefix,
    /// `put_user` of a scalar whose store must not tear: all bytes or none,
    /// and a truncate-capable file backing is refused, because it has no
    /// proven fault-contained atomic store.
    AtomicScalar,
    /// All bytes or none by page permission, through the same
    /// fault-contained file copy as [`Copyout::Prefix`].
    Whole,
}

/// The width of the user word a compare-and-exchange acts on.
const USER_WORD_LENGTH: usize = std::mem::size_of::<u32>();

/// What a compare-and-exchange of a user word found
/// (`UserMemory::exchange_user_u32_admitted`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UserWordExchange {
    /// The word held this value; the new value was stored exactly when it
    /// equals the expected one.
    Held(u32),
    /// The word lies on truncate-capable file backing, which has no proven
    /// fault-contained atomic store; nothing was stored.
    FileBacked,
}

#[derive(Debug)]
struct Backing {
    fd: OwnedFd,
    length: usize,
    host_access: Mutex<()>,
    kind: BackingKind,
}

impl Backing {
    fn new(length: usize) -> io::Result<Self> {
        Self::placed(length, Placement::Machine)
    }

    /// A backing of `length` bytes for pages that run where `placement` says.
    fn placed(length: usize, placement: Placement) -> io::Result<Self> {
        if length == 0 || !length.is_multiple_of(PAGE_SIZE) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "backing length must be nonzero and page-aligned",
            ));
        }
        let file_length = libc::off_t::try_from(length)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "backing exceeds off_t"))?;
        let fd = create_memory_backing(placement)?;
        // SAFETY: fd is a live, writable memfd and file_length fits off_t.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), file_length) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            length,
            host_access: Mutex::new(()),
            kind: BackingKind::Fixed,
        })
    }

    /// A zero-filled shmem object for shared anonymous memory.
    fn new_shared_anonymous(length: usize, placement: Placement) -> io::Result<Self> {
        Ok(Self {
            kind: BackingKind::SharedAnonymous,
            ..Self::placed(length, placement)?
        })
    }
}

/// An owned range of a fixed-size backing, independent of any mmap view.
#[derive(Clone, Debug)]
struct BackingSlice {
    backing: Arc<Backing>,
    offset: usize,
    length: usize,
}

impl BackingSlice {
    fn new(backing: Arc<Backing>, offset: usize, length: usize) -> io::Result<Self> {
        if length == 0 || !length.is_multiple_of(PAGE_SIZE) || !offset.is_multiple_of(PAGE_SIZE) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "backing slice must be nonempty and page-aligned",
            ));
        }
        let end = offset.checked_add(length).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "backing slice end overflows")
        })?;
        libc::off_t::try_from(offset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "backing offset exceeds off_t")
        })?;
        if matches!(
            backing.kind,
            BackingKind::Fixed | BackingKind::SharedAnonymous
        ) && end > backing.length
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "backing slice exceeds its backing",
            ));
        }
        Ok(Self {
            backing,
            offset,
            length,
        })
    }
}

fn next_space_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug)]
struct Mapping {
    transport_slots: Mutex<Vec<transport::Slot>>,
    mapping: NonNull<u8>,
    /// Numeric start of the stable KVM slot. The initial mmap pointer is
    /// exposed once so address-only syscalls can keep naming this range after
    /// individual pages acquire distinct mmap provenance.
    base_address: usize,
    /// Page-start pointers derived while the original whole-range mmap was
    /// intact. After a partial MAP_FIXED, Rust accesses use these only within
    /// an untouched page and never span a replaced hole.
    original_pages: Box<[NonNull<u8>]>,
    slice: BackingSlice,
    guest_base: u64,
    /// Where the pages run ([`GuestMemory::placement`]).
    placement: Placement,
    address_space: AddressSpaceLock,
    allocation: Mutex<()>,
    entry_gate: Arc<EntryGate>,
    retirement: Mutex<Option<Box<WriteAliasMapping>>>,
    deferred: Mutex<shared_file::DeferredFailures>,
    /// Whether `deferred.causes` is non-empty. Every change to that list
    /// updates this under the `deferred` lock, so reading false is equivalent
    /// to having locked while the list was empty; every guest-memory copy
    /// checks it twice.
    deferred_queued: std::sync::atomic::AtomicBool,
    sync_mmu: Mutex<Option<bool>>,
    /// Whether this memory is a vfork child's copy of an address space that
    /// the child shares with its parent on Linux
    /// ([`GuestMemory::snapshot_sharing_address_space`]), from the copy until
    /// the child's exec ([`GuestMemory::retire_shared_files_for_exec`]). While
    /// it is, the child may change a mapping only for a while: a change still
    /// in place when its window ends is refused then
    /// ([`GuestMemory::shares_parent_address_space`]).
    shares_parent_address_space: std::sync::atomic::AtomicBool,
    /// The parent of a vfork child's copy, until the child's changes to
    /// private memory go back to it ([`GuestMemory::return_vfork_changes`])
    /// or the child execs.
    vfork_parent: Mutex<Option<vfork::VforkParent>>,
    /// How many times this memory's image has been replaced by an exec
    /// ([`GuestMemory::retire_shared_files_for_exec`]).
    exec_count: std::sync::atomic::AtomicU64,
    space_id: std::sync::atomic::AtomicU64,
    /// The vfork windows open over this memory, as the exec count of the
    /// image each is open over, one entry per window: from before a copy for
    /// a vfork child reads the image
    /// ([`GuestMemory::snapshot_sharing_address_space`]) to the window's end.
    /// While one is open over the current image, a guest's own change to a
    /// shared view here is refused (`GuestMemory::publish_range_from`): on
    /// Linux the child shares this address space and would see the change,
    /// and its copy cannot. A window over an image an exec replaced does not
    /// count, since the new image is another address space on Linux too.
    open_vfork_windows: Mutex<Vec<u64>>,
}

/// The end of the x86-64 user address space with 4-level paging.
pub const USER_ADDRESS_END: u64 = 1 << 47;
/// Linux's `TASK_SIZE` and initial stack top with address randomization off.
pub const USER_STACK_TOP: u64 = USER_ADDRESS_END - PAGE_SIZE as u64;

/// Linux's `mmap_base` with address randomization off: TASK_SIZE less the
/// 128 MiB minimum stack gap. Mappings without an address are placed top-down
/// below it.
pub const MMAP_BASE: u64 = USER_STACK_TOP - 128 * 1024 * 1024;

/// A range of guest-physical memory, `[physical_start, physical_end)`, placed at
/// user addresses starting at `user_start` through the guest page tables, so
/// the guest sees Linux's layout (the stack below TASK_SIZE, mappings below
/// `mmap_base`). Only `[user_start, user_end)` are user addresses; `user_end`
/// may stop short of the physical range, as the stack window's does at
/// TASK_SIZE. A window's identity addresses are not user addresses, so one
/// physical page is never reachable at two user addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserWindow {
    pub physical_start: u64,
    pub physical_end: u64,
    pub user_start: u64,
    pub user_end: u64,
}

impl UserWindow {
    fn contains_user(self, address: u64) -> bool {
        (self.user_start..self.user_end).contains(&address)
    }

    pub fn physical(self, user: u64) -> u64 {
        user - self.user_start + self.physical_start
    }
}

/// The next mapping incarnation (`AddressSpaceState::mapping_incarnations`),
/// unique in the process, so two copies of one address space never give two
/// different mappings the same one.
static NEXT_MAPPING_INCARNATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

/// A mapping incarnation no page has had.
fn fresh_mapping_incarnation() -> u64 {
    NEXT_MAPPING_INCARNATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The stack window of `windows` ([`GuestMemory::establish_user_stack_window`])
/// in a memory placed at `placement`, once established.
fn stack_window_in(windows: &[UserWindow], placement: Placement) -> Option<UserWindow> {
    windows
        .iter()
        .copied()
        .find(|window| window.user_end == placement.stack_top())
}

/// The user address of physical address `physical`, given the user windows
/// `windows` and the identity user addresses `[identity_start,
/// identity_limit)`: where a window's physical range holds it, the window's
/// user address for it, and otherwise the address itself, if it is one of
/// the identity user addresses.
fn physical_to_user_in(
    windows: &[UserWindow],
    identity_start: u64,
    identity_limit: u64,
    physical: u64,
) -> Option<u64> {
    if let Some(window) = windows.iter().find(|window| {
        (window.physical_start..window.physical(window.user_end)).contains(&physical)
    }) {
        return Some(physical - window.physical_start + window.user_start);
    }
    (identity_start..identity_limit)
        .contains(&physical)
        .then_some(physical)
}

/// The lock over an address space's state. Its guard settles the index of
/// mapping runs ([`AddressSpaceState::settle_runs`]) as a critical section
/// that wrote a page map ends, so every write's pages are folded into the
/// index at the funnel's exit, under the same hold of the lock, and a test
/// build checks the index there (`page_maps::CheckCadence`), and against a
/// rebuild from every page when the lock is dropped: when the address
/// space's last handle drops, outside a panic.
#[derive(Debug)]
struct AddressSpaceLock(Mutex<AddressSpaceState>);

/// A test build's last check of an address space's index of mapping runs,
/// when its last handle drops ([`AddressSpaceState::check_runs_at_teardown`],
/// which a panicking thread skips). A lock poisoned by a panic is left
/// alone: that panic already fails the test. A handle leaked, or kept past
/// its test, or a process that ends without dropping it, is not checked.
#[cfg(any(test, feature = "test-support"))]
impl Drop for AddressSpaceLock {
    fn drop(&mut self) {
        if let Ok(state) = self.0.get_mut() {
            state.check_runs_at_teardown();
        }
    }
}

/// A hold of [`AddressSpaceLock`]; see there.
struct AddressSpaceGuard<'a>(MutexGuard<'a, AddressSpaceState>);

impl AddressSpaceLock {
    /// A lock over `state`, its index settled first, so that a state written
    /// while detached is folded in before any reader can see it. A state
    /// installed later by assignment through a guard (a fork's copy) is
    /// settled at that guard's release instead.
    fn new(mut state: AddressSpaceState) -> Self {
        state.settle_runs();
        Self(Mutex::new(state))
    }

    fn lock(&self) -> std::sync::LockResult<AddressSpaceGuard<'_>> {
        match self.0.lock() {
            Ok(guard) => Ok(AddressSpaceGuard(guard)),
            Err(poisoned) => Err(std::sync::PoisonError::new(AddressSpaceGuard(
                poisoned.into_inner(),
            ))),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn try_lock(&self) -> std::sync::TryLockResult<AddressSpaceGuard<'_>> {
        match self.0.try_lock() {
            Ok(guard) => Ok(AddressSpaceGuard(guard)),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                Err(std::sync::TryLockError::Poisoned(
                    std::sync::PoisonError::new(AddressSpaceGuard(poisoned.into_inner())),
                ))
            }
            Err(std::sync::TryLockError::WouldBlock) => Err(std::sync::TryLockError::WouldBlock),
        }
    }
}

impl std::ops::Deref for AddressSpaceGuard<'_> {
    type Target = AddressSpaceState;

    fn deref(&self) -> &AddressSpaceState {
        &self.0
    }
}

impl std::ops::DerefMut for AddressSpaceGuard<'_> {
    fn deref_mut(&mut self) -> &mut AddressSpaceState {
        &mut self.0
    }
}

impl Drop for AddressSpaceGuard<'_> {
    fn drop(&mut self) {
        if self.0.runs_unsettled() {
            self.0.settle_runs();
        } else {
            // A test build checks a release that noted nothing as well, so a
            // layout change that forgot its note fails at the release where
            // it happened, not at a later settle.
            #[cfg(any(test, feature = "test-support"))]
            self.0.check_layout_noted();
        }
    }
}

#[derive(Clone, Debug)]
struct AddressSpaceState {
    coverage: IdentityCoverage,
    /// Where the pages run, as the memory's own ([`GuestMemory::placement`]).
    placement: Placement,
    windows: Vec<UserWindow>,
    /// The end of the identity user addresses, once a loader fixes the layout;
    /// before that, they end where the lowest window's physical range begins.
    identity_end: Option<u64>,
    /// How often the windows or the identity end changed.
    layout_moves: u64,
    cursors: Option<AllocationCursors>,
    reservations: Versioned<BTreeMap<u64, RegionKind>>,
    /// Once bootstrap starts, paging storage belongs to the address space
    /// across image changes, even while the image's permissions are disabled.
    bootstrap_page_tables: bool,
    enabled: bool,
    pages: UserPages,
    /// The file offset of each page a regular file was mapped into, by
    /// physical page: Linux places a moved file mapping by its offset.
    file_pages: Versioned<BTreeMap<u64, u64>>,
    /// The physical pages of `MAP_SHARED | MAP_ANONYMOUS` mappings. Their
    /// contents survive `MADV_DONTNEED`, which drops private anonymous pages.
    shared_anonymous_pages: Versioned<BTreeSet<u64>>,
    /// The incarnation of the mapping each page belongs to, by physical page:
    /// one value per new mapping ([`GuestMemory::record_page_backing`]),
    /// unique in the process, which a move keeps and an unmap removes, and
    /// which a protection change does not touch. The pages a remap grows a
    /// mapping by are new pages, with an incarnation of their own
    /// ([`GuestMemory::remap_user_range`]). A page that holds the same
    /// state in two copies of one address space but another incarnation was
    /// mapped again in one of them, though nothing else about it differs: a
    /// vfork child's write-back compares them
    /// ([`GuestMemory::return_vfork_changes`]). Copies of an address space
    /// share the map until one of them changes it, so a fork does not copy
    /// it page by page.
    mapping_incarnations: PageKeyed<BTreeMap<u64, u64>>,
    /// The identity a provider gave each mapping incarnation
    /// ([`GuestMemory::describe_mapping`]), shared by copies until one of
    /// them changes it, as `mapping_incarnations` is. An incarnation no page
    /// has any more is forgotten now and then (`keep_identity`). A write
    /// names the pages whose identity it changes.
    mapping_identities: IncarnationKeyed<MappingIdentity>,
    /// How many identities `mapping_identities` held after it last forgot
    /// those of incarnations no page has.
    live_identities: usize,
    /// Facts about hidden Tool-scratch pages that let the next expose and
    /// hide skip every tree; see [`ScratchCache`].
    scratch_cache: ScratchCache,
    /// Pages whose stable slot-0 HVA now names a separately retained backing.
    /// The current source increment keeps guest placement identity-only.
    backing_pages: PageKeyed<BTreeMap<u64, InstalledBackingPage>>,
    /// The index of the mapping runs these maps hold
    /// ([`mapping_list::RunIndex`]), settled from the pages they note as
    /// changed before any read.
    runs: mapping_list::RunIndex,
    /// In a test build, what the reads of the mapping runs did since a test
    /// last took it ([`GuestMemory::take_query_log`]), counted where each
    /// read happens, so that a test can hold a query to the runs its range
    /// needs and to no page walk.
    #[cfg(any(test, feature = "test-support"))]
    query_log: std::cell::RefCell<mapping_list::QueryLog>,
}

#[derive(Clone, Debug)]
struct InstalledBackingPage {
    _generation: MappingGeneration,
    _slice: BackingSlice,
    /// Exact pointer returned by the latest MAP_FIXED for this page. Repeated
    /// replacements can expose several provenances at one numeric address, so
    /// reconstructing this pointer from the address would be ambiguous.
    mapping: NonNull<u8>,
}

#[derive(Clone)]
struct HostChunk {
    mapping: NonNull<u8>,
    length: usize,
    backing: Arc<Backing>,
}

/// The host chunks of one guest range. Nearly every copy (a syscall frame,
/// a result word) falls within one page, so that case stays off the heap.
enum HostChunks {
    One([HostChunk; 1]),
    Many(Vec<HostChunk>),
}

impl std::ops::Deref for HostChunks {
    type Target = [HostChunk];

    fn deref(&self) -> &[HostChunk] {
        match self {
            Self::One(chunk) => chunk,
            Self::Many(chunks) => chunks,
        }
    }
}

impl IntoIterator for HostChunks {
    type Item = HostChunk;
    type IntoIter = HostChunksIter;

    fn into_iter(self) -> HostChunksIter {
        match self {
            Self::One(chunk) => HostChunksIter::One(chunk.into_iter()),
            Self::Many(chunks) => HostChunksIter::Many(chunks.into_iter()),
        }
    }
}

enum HostChunksIter {
    One(std::array::IntoIter<HostChunk, 1>),
    Many(std::vec::IntoIter<HostChunk>),
}

impl Iterator for HostChunksIter {
    type Item = HostChunk;

    fn next(&mut self) -> Option<HostChunk> {
        match self {
            Self::One(chunks) => chunks.next(),
            Self::Many(chunks) => chunks.next(),
        }
    }
}

/// Compatibility placement for the current fixed physical arena. Coverage is
/// independent of reservations and user-copy permissions: a covered hole is
/// still RAM, and reserving it does not make it accessible to user copies.
#[derive(Clone, Debug)]
struct IdentityCoverage {
    start: u64,
    end: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocationCursors {
    pub program_break: u64,
    pub mmap_base: u64,
    pub mmap_next: u64,
    pub mmap_limit: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegionKind {
    Bootstrap,
    Elf,
    ProgramHeaders,
    Stack,
    Heap,
    Mmap,
    ToolScratch,
    // The existing public policy helpers also serve native memory controls.
    User,
}

impl RegionKind {
    fn permanent(self) -> bool {
        matches!(
            self,
            Self::Bootstrap | Self::ProgramHeaders | Self::ToolScratch
        )
    }
}

/// Probe points that count the Tool-scratch fast path. They are empty and
/// inlined away unless the crate is built with
/// `RUSTFLAGS=--cfg reverie_kvm_scratch_probe`, which makes each an unmangled,
/// never-inlined function a uprobe can count (`reverie_kvm_scratch_expose_hit`
/// and so on). They observe; nothing reads them.
mod scratch_probe {
    macro_rules! probe {
        ($name:ident, $symbol:literal) => {
            #[cfg_attr(reverie_kvm_scratch_probe, inline(never))]
            #[cfg_attr(reverie_kvm_scratch_probe, unsafe(export_name = $symbol))]
            #[cfg_attr(not(reverie_kvm_scratch_probe), inline(always))]
            pub(super) fn $name() {
                #[cfg(reverie_kvm_scratch_probe)]
                std::hint::black_box($symbol);
            }
        };
    }
    probe!(expose_hit, "reverie_kvm_scratch_expose_hit");
    probe!(expose_miss, "reverie_kvm_scratch_expose_miss");
    probe!(hide_hit, "reverie_kvm_scratch_hide_hit");
    probe!(hide_miss, "reverie_kvm_scratch_hide_miss");
}

/// Facts about hidden Tool-scratch pages, valid only while none of the four
/// page maps has changed since they were recorded.
///
/// For each page in `pages`: its reservation is `ToolScratch`, it is not a key
/// of the page tree (it may be in the exposed overlay), it has no file offset
/// and it is not shared anonymous memory. Those are exactly the facts that
/// make exposing it nothing but an overlay insertion and hiding it nothing
/// but an overlay removal. A [`Versioned`] version changes on every edit and
/// is shared only by clones, so equal versions mean unchanged maps; the
/// cache is part of the state and is cloned and replaced with it.
#[derive(Clone, Debug, Default)]
struct ScratchCache {
    /// Reservations, page tree, file offsets, shared anonymous pages.
    versions: [u64; 4],
    pages: Vec<u64>,
}

impl ScratchCache {
    /// Tool threads are few; past this the slow path stays exact.
    const CAPACITY: usize = 64;

    fn note(&mut self, page: u64) {
        if !self.pages.contains(&page) && self.pages.len() < Self::CAPACITY {
            self.pages.push(page);
        }
    }
}

/// What a new mapping maps, which a publication records with its
/// installation ([`GuestMemory::record_page_backing`] records it for a mapping
/// made without one).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MappingProvenance {
    /// The file offset of the mapping's first byte, when it maps a regular
    /// file.
    pub file_offset: Option<u64>,
    /// Whether the mapping is `MAP_SHARED | MAP_ANONYMOUS`.
    pub shared_anonymous: bool,
}

impl AddressSpaceState {
    /// Records what a new mapping of `pages` physical pages from `first` maps
    /// (`GuestMemory::record_page_backing`): whatever they held before goes,
    /// and they take an incarnation of their own.
    fn record_mapping(&mut self, first: u64, pages: u64, provenance: MappingProvenance) {
        for index in 0..pages {
            let page = first + index;
            match provenance
                .file_offset
                .and_then(|offset| offset.checked_add(index * PAGE_SIZE as u64))
            {
                Some(offset) => self.file_pages.insert(page, offset),
                None => self.file_pages.remove(&page),
            };
            if provenance.shared_anonymous {
                self.shared_anonymous_pages.insert(page);
            } else {
                self.shared_anonymous_pages.remove(&page);
            }
        }
        let incarnation = fresh_mapping_incarnation();
        for index in 0..pages {
            self.mapping_incarnations.insert(first + index, incarnation);
        }
    }

    /// Sets the mapping incarnation of `page`, or removes it with `None`.
    /// The map is copied out of the copies that share it only when the value
    /// changes, so an edit that changes nothing (a fork child's hidden
    /// Tool-scratch pages, which have none) copies nothing.
    fn set_mapping_incarnation(&mut self, page: u64, incarnation: Option<u64>) {
        if self.mapping_incarnations.get(&page).copied() == incarnation {
            return;
        }
        match incarnation {
            Some(incarnation) => self.mapping_incarnations.insert(page, incarnation),
            None => self.mapping_incarnations.remove(&page),
        };
    }

    fn scratch_cache_versions(&self) -> [u64; 4] {
        [
            self.reservations.version(),
            self.pages.map_version(),
            self.file_pages.version(),
            self.shared_anonymous_pages.version(),
        ]
    }

    fn scratch_cache_valid(&self) -> bool {
        self.scratch_cache.versions == self.scratch_cache_versions()
    }

    fn scratch_cache_holds(&self, page: u64) -> bool {
        self.scratch_cache_valid() && self.scratch_cache.pages.contains(&page)
    }

    /// After edits that touched only a page the cache does not name (or whose
    /// facts the caller re-establishes), carry a cache that was valid before
    /// them forward; otherwise start an empty one at the current versions.
    fn keep_scratch_cache(&mut self, was_valid: bool) {
        if !was_valid {
            self.scratch_cache.pages.clear();
        }
        self.scratch_cache.versions = self.scratch_cache_versions();
    }

    fn new(start: u64, length: usize, placement: Placement) -> Self {
        Self {
            coverage: IdentityCoverage {
                start,
                end: start + length as u64,
            },
            placement,
            windows: Vec::new(),
            identity_end: None,
            layout_moves: 0,
            cursors: None,
            reservations: Versioned::new(BTreeMap::new()),
            bootstrap_page_tables: false,
            enabled: false,
            pages: UserPages::new(),
            file_pages: Versioned::new(BTreeMap::new()),
            shared_anonymous_pages: Versioned::new(BTreeSet::new()),
            mapping_incarnations: PageKeyed::default(),
            mapping_identities: IncarnationKeyed::default(),
            live_identities: 0,
            scratch_cache: ScratchCache::default(),
            backing_pages: PageKeyed::default(),
            runs: mapping_list::RunIndex::default(),
            #[cfg(any(test, feature = "test-support"))]
            query_log: std::cell::RefCell::default(),
        }
    }

    fn invalid_address(&self, address: u64, length: usize) -> Error {
        Error::InvalidGuestAddress {
            address,
            length,
            guest_base: self.coverage.start,
            guest_end: self.coverage.end,
        }
    }

    /// The stack window ([`GuestMemory::establish_user_stack_window`]), once
    /// established.
    fn stack_window(&self) -> Option<UserWindow> {
        stack_window_in(&self.windows, self.placement)
    }

    /// The physical pages among `first..end` that a copy of this address space
    /// has to hold, as runs in address order.
    ///
    /// Once a loader has laid out a program, those are the reserved pages:
    /// what the program maps, and what this implementation keeps for itself.
    /// The others are free. Nothing reads them, and a page that is mapped
    /// there later has to read as zeros, which a hole in the copy does. The
    /// file behind them can hold data all the same: on a host that gives
    /// memory files huge pages, the first touch of a 2 MiB block fills all of
    /// it. Before there is a layout, a memory is written without reserving
    /// anything, so every page counts.
    ///
    /// Every mapped page is a reserved one too. This goes through the mapped
    /// ones all the same, which costs little: if one ever wasn't reserved, the
    /// child would read zeros there, and nobody would notice.
    fn runs_to_copy(&self, first: u64, end: u64) -> Vec<Range<u64>> {
        if self.identity_end.is_none() {
            return std::iter::once(first..end).collect();
        }
        let reserved = self.reservations.range(first..end);
        let mapped = self.pages.range(first..end);
        let mut reserved = reserved.map(|(&page, _)| page).peekable();
        let mut mapped = mapped.map(|(&page, _)| page).peekable();
        let mut runs: Vec<Range<u64>> = Vec::new();
        while let Some(&page) = [reserved.peek(), mapped.peek()].into_iter().flatten().min() {
            reserved.next_if_eq(&page);
            mapped.next_if_eq(&page);
            match runs.last_mut() {
                Some(run) if run.end == page => run.end += 1,
                _ => runs.push(page..page + 1),
            }
        }
        runs
    }

    /// The first and last physical page that `window`'s user addresses name.
    fn window_pages(window: UserWindow) -> Option<(u64, u64)> {
        let page = PAGE_SIZE as u64;
        let end = window.physical(window.user_end);
        (end > window.physical_start).then(|| (window.physical_start / page, end / page - 1))
    }

    /// The exclusive end of the identity user addresses.
    fn identity_limit(&self) -> u64 {
        self.identity_end
            .unwrap_or_else(|| {
                self.windows
                    .iter()
                    .map(|window| window.physical_start)
                    .min()
                    .unwrap_or(self.coverage.end)
            })
            .min(self.coverage.end)
    }

    /// The physical address of user address `address`, and the exclusive
    /// physical limit a copy starting there may run to: the physical address of
    /// its window's user end, or the end of the identity user addresses.
    fn user_extent(&self, address: u64, length: usize) -> Result<(u64, u64)> {
        if let Some(window) = self
            .windows
            .iter()
            .find(|window| window.contains_user(address))
        {
            return Ok((window.physical(address), window.physical(window.user_end)));
        }
        let limit = self.identity_limit();
        if (self.coverage.start..limit).contains(&address) {
            return Ok((address, limit));
        }
        Err(self.invalid_address(address, length))
    }

    fn permits_user_page(&self, physical: u64, access: Access) -> bool {
        if self.bootstrap_page_tables && crate::layout::is_bootstrap_page_table(physical) {
            return false;
        }
        !self.enabled
            || matches!(
                self.pages.get(&(physical / PAGE_SIZE as u64)),
                Some(UserPageState::Accessible { writable, .. })
                    if access == Access::Read || *writable
            )
    }

    /// Stop at the first inaccessible byte in the translated region. Keep
    /// region geometry independent of permissions for mapping queries.
    fn user_copy_prefix(&self, address: u64, length: usize, access: Access) -> Result<usize> {
        let (start, limit) = self.user_extent(address, length)?;
        let end = start.saturating_add(length as u64).min(limit);
        let mut cursor = start;
        while cursor < end {
            if !self.enabled
                && (!self.bootstrap_page_tables || cursor >= crate::layout::BOOT_RESERVED_END)
            {
                cursor = end;
                break;
            }
            if !self.permits_user_page(cursor, access) {
                break;
            }
            let page = PAGE_SIZE as u64;
            cursor += (page - cursor % page).min(end - cursor);
        }
        Ok(usize::try_from(cursor - start).expect("guest memory prefix must fit usize"))
    }

    /// Whether a page of user `[address, end)` is mapped. The range is taken
    /// one region at a time, as [`Self::user_extent`] divides the user
    /// addresses, so it may leave the identity addresses or a window; the
    /// addresses between the regions are not user addresses, have no pages,
    /// and are skipped.
    fn user_range_reaches_mapping(&self, address: u64, end: u64) -> bool {
        let page = PAGE_SIZE as u64;
        let mut cursor = address;
        while cursor < end {
            let Ok((physical, limit)) = self.user_extent(cursor, 0) else {
                let next_region = self
                    .windows
                    .iter()
                    .map(|window| window.user_start)
                    .chain(std::iter::once(self.coverage.start))
                    .filter(|start| *start > cursor)
                    .min();
                match next_region {
                    Some(start) => cursor = start,
                    None => return false,
                }
                continue;
            };
            // The region holds `cursor`, so it ends above it.
            let physical_end = limit.min(physical.saturating_add(end - cursor));
            if self
                .pages
                .range(physical / page..=(physical_end - 1) / page)
                .next()
                .is_some()
            {
                return true;
            }
            cursor += physical_end - physical;
        }
        false
    }

    /// The guest-physical bytes the user addresses in `[address, end)`
    /// translate to, from the first to the last, in whole pages: one span
    /// across every region the range meets, taken one region at a time as
    /// [`Self::user_range_reaches_mapping`] takes them. None where the range
    /// meets no region.
    fn user_physical_hull(&self, address: u64, end: u64) -> Option<(u64, u64)> {
        let page = PAGE_SIZE as u64;
        let mut hull: Option<(u64, u64)> = None;
        let mut cursor = address;
        while cursor < end {
            let Ok((physical, limit)) = self.user_extent(cursor, 0) else {
                let next_region = self
                    .windows
                    .iter()
                    .map(|window| window.user_start)
                    .chain(std::iter::once(self.coverage.start))
                    .filter(|start| *start > cursor)
                    .min();
                match next_region {
                    Some(start) => cursor = start,
                    None => break,
                }
                continue;
            };
            // The region holds `cursor`, so it ends above it.
            let physical_end = limit.min(physical.saturating_add(end - cursor));
            let low = physical - physical % page;
            let high = physical_end.div_ceil(page).saturating_mul(page);
            hull = Some(match hull {
                Some((first, last)) => (first.min(low), last.max(high)),
                None => (low, high),
            });
            cursor += physical_end - physical;
        }
        hull
    }

    /// The user address of physical address `physical`, if it has one.
    /// The mapped physical pages of the user range `[user_start, user_start +
    /// length)`, `length` whole pages, and whether part of the range is not
    /// mapped. It walks the range's pages or the mapped pages, whichever are
    /// fewer.
    fn mapped_pages_in(&self, user_start: u64, length: u64) -> (Vec<u64>, bool) {
        let page_size = PAGE_SIZE as u64;
        let range_pages = length / page_size;
        let mut pages = Vec::new();
        if range_pages <= self.pages.len() as u64 {
            for index in 0..range_pages {
                if let Ok(physical) = self.translate(user_start + index * page_size, PAGE_SIZE)
                    && self.pages.contains_key(&(physical / page_size))
                {
                    pages.push(physical / page_size);
                }
            }
        } else {
            let user_end = user_start + length;
            for &physical_page in self.pages.keys() {
                if self
                    .physical_to_user(physical_page * page_size)
                    .is_some_and(|user| (user_start..user_end).contains(&user))
                {
                    pages.push(physical_page);
                }
            }
            pages.sort_unstable();
        }
        let unmapped = (pages.len() as u64) < range_pages;
        (pages, unmapped)
    }

    /// Whose contents the mapped physical page `physical_page` shows.
    fn page_contents(&self, physical_page: u64) -> PageContents {
        let shared_file = self.backing_pages.get(&physical_page).is_some_and(|page| {
            matches!(page._slice.backing.kind, BackingKind::OrdinaryFile { .. })
        });
        if shared_file || self.shared_anonymous_pages.contains(&physical_page) {
            PageContents::Shared
        } else if self.file_pages.contains_key(&physical_page) {
            PageContents::PrivateFile
        } else {
            PageContents::PrivateAnonymous
        }
    }

    /// In a test build, checks a change of the Tool-scratch overlay
    /// (`changed`, at physical page `page`): the overlay notes nothing for
    /// the index of mapping runs, which is sound only because a page it
    /// changes has a permanent reservation, which no run includes. A product
    /// build checks nothing.
    fn check_overlay_change(&self, page: u64, changed: bool) {
        #[cfg(any(test, feature = "test-support"))]
        assert!(
            !changed
                || self
                    .reservations
                    .get(&page)
                    .copied()
                    .is_some_and(RegionKind::permanent),
            "the Tool-scratch overlay changed page {page:#x}, which has no permanent reservation"
        );
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = (page, changed);
    }

    fn physical_to_user(&self, physical: u64) -> Option<u64> {
        physical_to_user_in(
            &self.windows,
            self.coverage.start,
            self.identity_limit(),
            physical,
        )
    }

    /// The user address ranges a user store may write, in address order with
    /// adjacent pages merged: every user address of every accessible page, or,
    /// while page permissions are not enforced, every user address. A user
    /// store outside them fails.
    ///
    /// Read-only accessible pages are included because `UserMemory::write`,
    /// which still stores most syscall results, such as `clock_gettime(2)`'s,
    /// admits every accessible page.
    fn user_storable_ranges(&self) -> Vec<(u64, u64)> {
        let page = PAGE_SIZE as u64;
        let identity_limit = self.identity_limit();
        let mut ranges: Vec<(u64, u64)> = if self.enabled {
            self.pages
                .iter()
                .filter(|(_, state)| matches!(state, UserPageState::Accessible { .. }))
                .filter_map(|(&number, _)| number.checked_mul(page))
                .flat_map(|physical| {
                    // Every user address that can reach this page: its identity
                    // address, and its address in each window that maps it.
                    // Listing an identity address that a window shadows only
                    // widens the ranges.
                    let identity = (self.coverage.start..identity_limit)
                        .contains(&physical)
                        .then_some(physical);
                    let windows = self
                        .windows
                        .iter()
                        .filter(move |window| {
                            (window.physical_start..window.physical(window.user_end))
                                .contains(&physical)
                        })
                        .map(move |window| physical - window.physical_start + window.user_start);
                    identity.into_iter().chain(windows)
                })
                .filter_map(|user| Some((user, user.checked_add(page)?)))
                .collect()
        } else {
            self.windows
                .iter()
                .map(|window| (window.user_start, window.user_end))
                .chain(std::iter::once((self.coverage.start, identity_limit)))
                .collect()
        };
        ranges.retain(|(start, end)| start < end);
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    }

    fn translate(&self, address: u64, length: usize) -> Result<u64> {
        if let Some(window) = self.windows.iter().find(|window| {
            window.contains_user(address) || (length == 0 && address == window.user_end)
        }) {
            let end = address.checked_add(length as u64);
            if end.is_none_or(|end| end > window.user_end) {
                return Err(self.invalid_address(address, length));
            }
            return Ok(window.physical(address));
        }
        let end = address.checked_add(length as u64);
        if end.is_none_or(|end| end > self.identity_limit()) {
            return Err(self.invalid_address(address, length));
        }
        let offset = address.checked_sub(self.coverage.start);
        let end = offset.and_then(|offset| offset.checked_add(length as u64));
        if end.is_none_or(|end| end > self.coverage.end - self.coverage.start) {
            return Err(Error::InvalidGuestAddress {
                address,
                length,
                guest_base: self.coverage.start,
                guest_end: self.coverage.end,
            });
        }
        // This is deliberately the only production placement in this step.
        // No page-table, memslot or backing mutation accompanies translation.
        Ok(self.coverage.start + offset.unwrap())
    }
}

/// An explicit user-virtual view of a retained physical mapping. Its owner is
/// the same address-space state used by ELF allocation and permission updates.
#[derive(Clone, Debug)]
pub struct UserMemory {
    memory: GuestMemory,
}

/// A contiguous kernel operand retains its mmap and backing until the host
/// operation returns. No permission/mutation lock is held across a blocking
/// syscall. This is sound only for the current immutable identity coverage;
/// live remapping and noncontiguous operands require a later adapter protocol.
/// This contract belongs to HostMemoryOperand; UserWriteAlias below instead
/// holds permission and host-copy locks through its scoped kernel operation.
#[derive(Debug)]
pub struct HostMemoryOperand {
    _memory: GuestMemory,
    _retained: RetainedOperand,
    address: usize,
    _length: usize,
}

struct WriteAliasExtent {
    offset: usize,
    slice: BackingSlice,
}

const AMBIGUOUS_WRITE_ALIAS_PHASE: &str =
    "failed writable-alias MAP_FIXED target retained until process exit (ownership unknown)";
const UNEXPECTED_WRITE_ALIAS_ADDRESS: &str =
    "MAP_FIXED installed a writable alias at an unexpected address";

#[derive(Clone, Copy)]
struct WriteAliasRange {
    address: usize,
    length: usize,
}

#[derive(Clone, Copy)]
struct WriteAliasCleanupFailure {
    range: WriteAliasRange,
    errno: i32,
}

/// Owns only virtual addresses; every accessible page aliases retained guest
/// backing. The numeric address is passed to the kernel, never dereferenced as
/// a Rust slice spanning its distinct shared mappings.
///
/// This box is allocated before reserving an address. If Linux refuses cleanup,
/// it becomes a process-lifetime ledger entry without allocating or retaining a
/// guest-memory handle, gate, callable origin, or retained-operand token.
struct WriteAliasMapping {
    address: usize,
    length: usize,
    // A failed MAP_FIXED may retain the reservation or leave a foreign-owned
    // gap. This interval is never included in owned or retried by raw address.
    ambiguous: Option<WriteAliasRange>,
    mapping_errno: Option<i32>,
    // Diagnostic metadata only, never raw cleanup authority. A positive mmap
    // result normally names a valid aligned allocation; if even those bounds
    // are invalid, retain the observation without attempting to unmap it.
    unexpected: Option<WriteAliasRange>,
    unexpected_bounds_valid: bool,
    // The reservation, or its prefix/suffix plus a defensive wrong-address
    // positive mmap result. Each interval is cleared only after munmap succeeds.
    owned: [Option<WriteAliasRange>; 3],
    cleanup: [Option<WriteAliasCleanupFailure>; 3],
    _extents: Vec<WriteAliasExtent>,
    next: Option<Box<WriteAliasMapping>>,
}

impl std::fmt::Debug for WriteAliasMapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteAliasMapping")
            .field("address", &self.address)
            .field("length", &self.length)
            .field("ambiguous", &self.ambiguous.is_some())
            .field("backings", &self._extents.len())
            .finish()
    }
}

// Like the terminal-reader ledger, this intentionally has no process teardown
// destructor that retries uncertain addresses or forgets refused ownership.
// getdents64 bounds each reservation to 16 MiB + one page. This does not bound
// whole backing objects pinned by an alias, or accumulation across independent
// failed VMs. The poisoned gate prevents reuse by this VM; host exit finally
// retires the retained mappings. There is no global quota or retry policy.
static RETAINED_WRITE_ALIASES: Mutex<Option<Box<WriteAliasMapping>>> = Mutex::new(None);

#[derive(Default)]
struct WriteAliasRetirement {
    retention_id: usize,
    ambiguous: bool,
    mapping_errno: Option<i32>,
    cleanup: [Option<WriteAliasCleanupFailure>; 3],
}

impl WriteAliasMapping {
    fn lose_fixed_target(&mut self, offset: usize, length: usize, errno: Option<i32>) {
        // All bounds were established while constructing extents, before mmap.
        let end = offset + length;
        self.ambiguous = Some(WriteAliasRange {
            address: self.address + offset,
            length,
        });
        self.mapping_errno = errno;
        self.owned = [
            (offset != 0).then_some(WriteAliasRange {
                address: self.address,
                length: offset,
            }),
            (end != self.length).then_some(WriteAliasRange {
                address: self.address + end,
                length: self.length - end,
            }),
            None,
        ];
    }

    fn note_unexpected_address(&mut self, address: usize, length: usize) {
        self.unexpected = Some(WriteAliasRange { address, length });
        let Some(end) = address.checked_add(length) else {
            return;
        };
        if !address.is_multiple_of(PAGE_SIZE) || length > self.length {
            return;
        }
        self.unexpected_bounds_valid = true;
        let reservation_end = self.address + self.length;
        // Prefix/suffix already cover every still-owned byte inside the
        // reservation. Add only the returned allocation's outside portion,
        // excluding overlaps and the ambiguous target. Its length equals the
        // failed extent's length and cannot exceed the reservation, so it
        // cannot extend past both ends. There is at most one extra interval.
        self.owned[2] = if address < self.address {
            Some(WriteAliasRange {
                address,
                length: end.min(self.address) - address,
            })
        } else if end > reservation_end {
            let start = address.max(reservation_end);
            Some(WriteAliasRange {
                address: start,
                length: end - start,
            })
        } else {
            None
        };
    }

    fn retire(self: Box<Self>) -> WriteAliasRetirement {
        self.retire_with(|range| {
            // SAFETY: this interval remains ours. Failed fixed targets and
            // already retired intervals never enter the ownership array.
            let result = unsafe {
                libc::munmap(
                    std::ptr::with_exposed_provenance_mut::<libc::c_void>(range.address),
                    range.length,
                )
            };
            if result == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO))
            }
        })
    }

    fn retire_with(
        mut self: Box<Self>,
        mut unmap: impl FnMut(WriteAliasRange) -> std::result::Result<(), i32>,
    ) -> WriteAliasRetirement {
        for (index, owned) in self.owned.iter_mut().enumerate() {
            let Some(range) = *owned else {
                continue;
            };
            // Linux's normal munmap error paths leave these pages mapped,
            // even if a VMA split occurred before refusal (5.15 __do_munmap;
            // 7.1 do_vmi_align_munmap's explicit point of no return).
            match unmap(range) {
                Ok(()) => *owned = None,
                Err(errno) => self.cleanup[index] = Some(WriteAliasCleanupFailure { range, errno }),
            }
        }
        let retained = self.ambiguous.is_some() || self.owned.iter().any(Option::is_some);
        let outcome = WriteAliasRetirement {
            retention_id: if retained {
                std::ptr::from_ref(self.as_ref()).addr()
            } else {
                0
            },
            ambiguous: self.ambiguous.is_some(),
            mapping_errno: self.mapping_errno,
            cleanup: self.cleanup,
        };
        if retained {
            // Ownership transfer allocates nothing, invokes no destructor or
            // notification, and does not depend on formatting the later error.
            let mut head = RETAINED_WRITE_ALIASES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.next = head.take();
            *head = Some(self);
        }
        outcome
    }
}

impl WriteAliasRetirement {
    fn error(self, primary: Option<Error>) -> Option<Error> {
        let mut error = if self.ambiguous {
            let primary = primary.unwrap_or_else(|| {
                Error::MemoryMapping(match self.mapping_errno {
                    Some(errno) => io::Error::from_raw_os_error(errno),
                    None => io::Error::other(UNEXPECTED_WRITE_ALIAS_ADDRESS),
                })
            });
            Some(primary.cleanup(AMBIGUOUS_WRITE_ALIAS_PHASE))
        } else {
            primary
        };
        for failure in self.cleanup.into_iter().flatten() {
            let cleanup = Error::WriteAliasCleanup {
                source: io::Error::from_raw_os_error(failure.errno),
                address: failure.range.address,
                length: failure.range.length,
                retention_id: self.retention_id,
            };
            error = Some(match error {
                Some(primary) => primary.with_cleanup(vec![cleanup]),
                None => cleanup,
            });
        }
        error
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedWriteAliasSnapshot {
    pub retention_id: usize,
    pub address: usize,
    pub length: usize,
    // All tuples use absolute start addresses and byte lengths.
    pub ambiguous: Option<(usize, usize)>,
    // Unexpected positive return metadata, not additional cleanup authority.
    pub unexpected: Option<(usize, usize)>,
    pub unexpected_bounds_valid: bool,
    pub owned_ranges: [Option<(usize, usize)>; 3],
    pub cleanup_errors: [Option<(usize, usize, i32)>; 3],
    // Number of retained extent owners, not necessarily distinct backing files.
    pub backing_count: usize,
}

#[cfg(any(test, feature = "test-support"))]
pub fn retained_write_aliases_for_test() -> Vec<RetainedWriteAliasSnapshot> {
    let head = RETAINED_WRITE_ALIASES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut next = head.as_deref();
    let mut snapshots = Vec::new();
    while let Some(record) = next {
        snapshots.push(RetainedWriteAliasSnapshot {
            retention_id: std::ptr::from_ref(record).addr(),
            address: record.address,
            length: record.length,
            ambiguous: record.ambiguous.map(|range| (range.address, range.length)),
            unexpected: record.unexpected.map(|range| (range.address, range.length)),
            unexpected_bounds_valid: record.unexpected_bounds_valid,
            owned_ranges: record
                .owned
                .map(|range| range.map(|range| (range.address, range.length))),
            cleanup_errors: record.cleanup.map(|failure| {
                failure.map(|failure| (failure.range.address, failure.range.length, failure.errno))
            }),
            backing_count: record._extents.len(),
        });
        next = record.next.as_deref();
    }
    snapshots
}

/// A scoped kernel copyout view. Permissions and host copies are serialized
/// through the syscall, while peer vCPUs still see the exact shared-byte writes.
/// Use only for synchronous operations with bounded buffer sizes that do not
/// reenter guest memory or acquire its allocation lock. Filesystem latency is
/// not bounded: a stalled syscall keeps these locks held. This does not hold a
/// short-copy admission.
pub struct UserWriteAlias<'a> {
    // Explicit retirement makes every field optional: finish, construction
    // failure, plain Drop and unwind all use the same exactly-once finalizer.
    mapping: Option<Box<WriteAliasMapping>>,
    offset: usize,
    memory: &'a GuestMemory,
    host_access: Option<MutexGuard<'a, ()>>,
    permissions: Option<AddressSpaceGuard<'a>>,
    retained: Option<RetainedOperand>,
}

impl UserWriteAlias<'_> {
    /// Kernel-only operand for at most the requested byte count. For zero bytes
    /// this is an unowned sentinel, not a dereferenceable allocation. The caller
    /// must use a syscall whose zero-count contract never accesses that pointer.
    pub(crate) fn address(&self) -> *mut libc::c_void {
        let address = self
            .mapping
            .as_ref()
            .map_or(PAGE_SIZE, |mapping| mapping.address);
        std::ptr::with_exposed_provenance_mut(address + self.offset)
    }

    fn retire(&mut self, primary: Option<Error>) {
        let retirement = self
            .mapping
            .take()
            .map_or_else(WriteAliasRetirement::default, WriteAliasMapping::retire);
        // Neither error publication nor operand retirement may notify a waker
        // while either guest-memory lock is held. The ownership ledger has
        // already accepted every unresolved interval before these unlocks.
        drop(self.host_access.take());
        drop(self.permissions.take());
        if std::thread::panicking() {
            // The operand captures the original unwind before notifying. Do
            // not let a secondary munmap failure replace that primary cause.
            // With no cleanup error this remains the original single wake.
            drop(self.retained.take());
        }
        if let Some(error) = retirement.error(primary) {
            self.memory
                .mapping
                .entry_gate
                .poison(self.memory.entry_origin(), error);
        }
        drop(self.retained.take());
    }

    fn fail(mut self, error: Error) -> Error {
        if matches!(&error, Error::MemoryMapping(_)) {
            self.retire(Some(error));
            self.memory
                .check_copy_failure()
                .expect_err("writable alias infrastructure failure must poison its gate")
        } else {
            self.retire(None);
            self.memory.check_copy_failure().err().unwrap_or(error)
        }
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        self.retire(None);
        self.memory.check_copy_failure()
    }
}

impl Drop for UserWriteAlias<'_> {
    fn drop(&mut self) {
        self.retire(None);
    }
}

/// Proof returned only after the memory owner has retained an installed mmap
/// view. Closed admission consumes this receipt before advancing the sole
/// mapping generation.
pub struct InstalledMapping {
    generation: MappingGeneration,
}

impl InstalledMapping {
    fn new(generation: MappingGeneration) -> Self {
        Self { generation }
    }

    pub(crate) fn generation(&self) -> MappingGeneration {
        self.generation
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn gate_control(generation: MappingGeneration) -> Self {
        Self::new(generation)
    }
}

impl HostMemoryOperand {
    pub fn address(&self) -> usize {
        self.address
    }

    /// # Safety
    ///
    /// The caller excludes concurrent writers of the operand's memory.
    #[cfg(any(test, feature = "test-support"))]
    pub unsafe fn read_volatile<T: Copy>(&self) -> T {
        let length = std::mem::size_of::<T>();
        assert!(length != 0 && length <= self._length);
        assert!(self.address.is_multiple_of(std::mem::align_of::<T>()));
        let offset = self
            .address
            .checked_sub(self._memory.mapping.base_address)
            .expect("retained host operand belongs to its mapping");
        let chunks = self._memory.mapping.host_chunks(offset, length);
        assert_eq!(chunks.len(), 1, "test value crosses an mmap boundary");
        let chunk = &chunks[0];
        assert_eq!(
            chunk.backing.kind,
            BackingKind::Fixed,
            "volatile Rust dereference requires fixed backing"
        );
        // SAFETY: the caller excludes concurrent writers. The retained operand
        // prevents publication, and host_chunks returned the exact live mmap
        // pointer rather than reconstructing it from the numeric HVA.
        unsafe { chunk.mapping.as_ptr().cast::<T>().read_volatile() }
    }
}

/// One completely prepared physical page whose installation is deferred until
/// a matching address-space close token is held. The allocation guard prevents
/// another layout transaction from passing preparation before this one either
/// publishes or is abandoned.
// Not used outside tests yet: the generation-bound physical-page publisher is not activated by guest mappings yet.
pub struct PendingBackingPage<'a> {
    memory: &'a GuestMemory,
    _allocation: AllocationGuard<'a>,
    page: u64,
    expected_generation: MappingGeneration,
    slice: Option<BackingSlice>,
}

/// An allocation owns its proposed physical pages before initialization. A
/// failed initialization restores ownership metadata, without pretending to
/// undo any bytes that the historical operation already modified.
pub struct PendingReservation {
    memory: GuestMemory,
    old: Vec<(u64, Option<RegionKind>)>,
    committed: bool,
}

impl PendingReservation {
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for PendingReservation {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut state = self
            .memory
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        for (page, old) in &self.old {
            match old {
                Some(kind) => {
                    state.reservations.insert(*page, *kind);
                }
                None => {
                    state.reservations.remove(page);
                }
            }
        }
    }
}

pub use reverie::provider::DeclaredMapping;
pub use reverie::provider::WindowPage;

/// A user page's state: whether the guest can reach it and write it, and the
/// mapping it belongs to where the caller declared it (`None` otherwise:
/// [`GuestMemory::map_user_permissions`] and the shared-file paths say
/// nothing about it).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UserPageState {
    Accessible {
        writable: bool,
        declared: Option<DeclaredMapping>,
    },
    NoAccess {
        declared: Option<DeclaredMapping>,
    },
    /// A guard page (`MADV_GUARD_INSTALL`, [`GuestMemory::set_user_guards`]):
    /// no user access at all, whatever its mapping allows, until the guard is
    /// removed or the page is unmapped or mapped again. `accessible` and
    /// `writable` are the access the page has under the guard, which a
    /// protection change updates and which it gets back when the guard goes
    /// ([`UserPageState::unguarded`]). The mapping is unchanged: `declared`
    /// stays as it was, so the guard splits no mapping, as on Linux, where a
    /// guard is a page-table marker and not a mapping of its own.
    Guarded {
        accessible: bool,
        writable: bool,
        declared: Option<DeclaredMapping>,
    },
}

impl UserPageState {
    /// A page with access as `accessible` and `writable` say, and no declared
    /// mapping.
    fn undeclared(accessible: bool, writable: bool) -> Self {
        if accessible {
            Self::Accessible {
                writable,
                declared: None,
            }
        } else {
            Self::NoAccess { declared: None }
        }
    }

    /// A page of a mapping with `declared`'s protection and flags.
    fn of(declared: DeclaredMapping) -> Self {
        let prot = libc::c_int::from(declared.prot);
        if prot == libc::PROT_NONE {
            Self::NoAccess {
                declared: Some(declared),
            }
        } else {
            Self::Accessible {
                writable: prot & libc::PROT_WRITE != 0,
                declared: Some(declared),
            }
        }
    }

    fn declared(self) -> Option<DeclaredMapping> {
        match self {
            Self::Accessible { declared, .. }
            | Self::NoAccess { declared }
            | Self::Guarded { declared, .. } => declared,
        }
    }

    /// Whether `self` and `other` give the guest the same access.
    fn same_access(self, other: Self) -> bool {
        let access = |state: Self| match state {
            Self::Accessible { writable, .. } => (true, writable, false),
            Self::NoAccess { .. } => (false, false, false),
            Self::Guarded {
                accessible,
                writable,
                ..
            } => (accessible, writable, true),
        };
        access(self) == access(other)
    }

    /// Whether this is a guard page.
    fn is_guarded(self) -> bool {
        matches!(self, Self::Guarded { .. })
    }

    /// This page as a guard page, keeping its access under the guard and its
    /// mapping. A guard page stays as it is.
    fn guarded(self) -> Self {
        match self {
            Self::Accessible { writable, declared } => Self::Guarded {
                accessible: true,
                writable,
                declared,
            },
            Self::NoAccess { declared } => Self::Guarded {
                accessible: false,
                writable: false,
                declared,
            },
            guarded @ Self::Guarded { .. } => guarded,
        }
    }

    /// This page without its guard: the access it has under the guard. A page
    /// that is not a guard page stays as it is.
    fn unguarded(self) -> Self {
        match self {
            Self::Guarded {
                accessible: true,
                writable,
                declared,
            } => Self::Accessible { writable, declared },
            Self::Guarded {
                accessible: false,
                declared,
                ..
            } => Self::NoAccess { declared },
            unguarded => unguarded,
        }
    }

    /// `new`, a state this page's mapping now gives it (a protection or flag
    /// change), kept a guard page if this page is one.
    fn keeping_guard(self, new: Self) -> Self {
        if self.is_guarded() {
            new.unguarded().guarded()
        } else {
            new
        }
    }
}

// SAFETY: Mapping owns every mmap view until Drop, not a Rust reference.
// Arc<Backing> retains the shared host_access mutex and each file descriptor
// needed for backing operations. Host access through all views is serialized
// by the original backing's mutex. Rust dereferences touch only fixed RAM,
// split at mmap page boundaries with the exact live pointer for that page.
// Truncate-capable ordinary files are accessed only by fault-contained kernel
// copies using retained raw addresses, never Rust slices or raw memcpy.
// The host mutex does not stop vCPU access: other vCPUs of the address space
// may run while a host copy reads or writes guest bytes, as another thread's
// stores race a kernel copy on Linux, so host code copies bytes and never
// holds a Rust reference into guest memory. The views themselves change only
// by publication, under a Closed entry gate: every vCPU of the address space
// is outside the guest, no host copy is admitted, and no retained operand
// covers the replaced range (`EntryGate::close_blocking`, `Closed::publish`).
unsafe impl Send for Mapping {}
// SAFETY: See the Send implementation. All host reads and writes take the
// backing's mutex before dereferencing fixed RAM or issuing a contained file copy.
unsafe impl Sync for Mapping {}

/// The shortest range [`GuestMemory::zero_lazily`] discards rather than
/// writes: one large page.
pub const LAZY_ZERO_MIN_BYTES: usize = 2 * 1024 * 1024;

impl GuestMemory {
    /// Allocates a shared, memfd-backed mapping for a guest-physical address range.
    pub fn new(guest_base: u64, size: usize) -> Result<Self> {
        Self::placed(guest_base, size, Placement::Machine)
    }

    /// As [`GuestMemory::new`], for pages that run where `placement` says.
    pub fn placed(guest_base: u64, size: usize, placement: Placement) -> Result<Self> {
        Self::validate_layout(guest_base, size)?;
        let backing = Arc::new(Backing::placed(size, placement).map_err(Error::MemoryMapping)?);
        let slice = BackingSlice::new(backing, 0, size).map_err(Error::MemoryMapping)?;
        Self::place_backing_slice(guest_base, slice, placement)
    }

    /// A new memory as large as this one and placed as it is, with nothing
    /// mapped.
    pub fn empty_like(&self) -> Result<Self> {
        Self::placed(self.guest_base(), self.len(), self.placement())
    }

    /// Where this memory's pages run, and with it where its user addresses
    /// end. Copies of an address space keep it.
    pub fn placement(&self) -> Placement {
        self.mapping.placement
    }

    fn validate_layout(guest_base: u64, size: usize) -> Result<()> {
        let size_u64 = u64::try_from(size).expect("usize must fit in u64 on x86-64");
        if size == 0
            || !size.is_multiple_of(PAGE_SIZE)
            || !guest_base.is_multiple_of(PAGE_SIZE as u64)
            || guest_base.checked_add(size_u64).is_none()
            || libc::off_t::try_from(size).is_err()
        {
            return Err(Error::InvalidMemoryLayout { guest_base, size });
        }

        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    fn from_backing_slice(guest_base: u64, slice: BackingSlice) -> Result<Self> {
        Self::place_backing_slice(guest_base, slice, Placement::Machine)
    }

    fn place_backing_slice(
        guest_base: u64,
        slice: BackingSlice,
        placement: Placement,
    ) -> Result<Self> {
        Self::validate_layout(guest_base, slice.length)?;
        if slice.backing.kind != BackingKind::Fixed {
            return Err(Error::SharedFileCapability {
                operation: "initial memory image",
                reason: "ordinary files require the retained publication path",
            });
        }

        // SAFETY: slice owns a live memfd and a validated page-aligned range;
        // its offset fits off_t. The returned view is released once in Drop.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                slice.length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_NORESERVE,
                slice.backing.fd.as_raw_fd(),
                slice.offset as libc::off_t,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(Error::MemoryMapping(std::io::Error::last_os_error()));
        }

        let mapping: NonNull<u8> =
            NonNull::new(mapping.cast()).expect("mmap returned a null mapping");
        let base_address = mapping.as_ptr().expose_provenance();
        // One pointer per page, 2 MiB per GiB of guest memory: a host that
        // cannot allocate it has run out of memory like a refused mmap, so
        // report it the same way rather than abort the process.
        let page_count = slice.length / PAGE_SIZE;
        let mut original_pages = Vec::new();
        if let Err(error) = original_pages.try_reserve_exact(page_count) {
            // SAFETY: the mapping was created above and nothing refers to it.
            unsafe { libc::munmap(mapping.as_ptr().cast(), slice.length) };
            return Err(Error::MemoryMapping(io::Error::new(
                io::ErrorKind::OutOfMemory,
                error,
            )));
        }
        original_pages.extend((0..page_count).map(|page| {
            // SAFETY: this is derived while the original whole-range mmap
            // is intact, and every offset names the start of a live page.
            unsafe { NonNull::new_unchecked(mapping.as_ptr().add(page * PAGE_SIZE)) }
        }));
        // Exactly the reserved capacity, so this does not reallocate.
        let original_pages = original_pages.into_boxed_slice();
        let size = slice.length;
        Ok(Self {
            mapping: Arc::new(Mapping {
                transport_slots: Mutex::new(Vec::new()),
                mapping,
                base_address,
                original_pages,
                slice,
                guest_base,
                placement,
                address_space: AddressSpaceLock::new(AddressSpaceState::new(
                    guest_base, size, placement,
                )),
                allocation: Mutex::new(()),
                entry_gate: EntryGate::new(),
                retirement: Mutex::new(None),
                deferred: Mutex::new(shared_file::DeferredFailures::default()),
                deferred_queued: std::sync::atomic::AtomicBool::new(false),
                sync_mmu: Mutex::new(None),
                shares_parent_address_space: std::sync::atomic::AtomicBool::new(false),
                vfork_parent: Mutex::new(None),
                exec_count: std::sync::atomic::AtomicU64::new(0),
                space_id: std::sync::atomic::AtomicU64::new(next_space_id()),
                open_vfork_windows: Mutex::new(Vec::new()),
            }),
            failure_context: None,
            operation_origin: None,
            #[cfg(any(test, feature = "test-support"))]
            after_vector_copy: None,
            #[cfg(any(test, feature = "test-support"))]
            test_vector_copy_observer: None,
            #[cfg(any(test, feature = "test-support"))]
            test_syscall_dispatch_observer: None,
            #[cfg(any(test, feature = "test-support"))]
            test_backing_contention: None,
            #[cfg(any(test, feature = "test-support"))]
            test_user_copy_failure: None,
            #[cfg(any(test, feature = "test-support"))]
            test_user_copy_backing_wait: None,
            #[cfg(any(test, feature = "test-support"))]
            test_between_read_and_write: None,
            #[cfg(any(test, feature = "test-support"))]
            test_shared_map: None,
            #[cfg(any(test, feature = "test-support"))]
            test_shared_sync: None,
        })
    }

    pub fn entry_gate(&self) -> Arc<EntryGate> {
        self.mapping.entry_gate.clone()
    }

    pub fn entry_gate_ref(&self) -> &Arc<EntryGate> {
        &self.mapping.entry_gate
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_mapping_owners(&self) -> impl Fn() -> usize + Send + Sync + 'static + use<> {
        let mapping = Arc::downgrade(&self.mapping);
        move || mapping.strong_count()
    }

    /// Attribution belongs to this handle, not to every alias of the Mapping.
    pub fn set_failure_context(&mut self, context: Option<FailureContext>) {
        self.failure_context = context;
    }

    /// Retained clones keep this exact generation. Rebinding this handle does
    /// not change any other view of the Mapping.
    pub fn set_operation_origin(&mut self, origin: Option<OperationOrigin>) {
        self.operation_origin = origin;
    }

    /// Make this handle equal to `source.clone()`, cloning only the parts
    /// that are not already the same allocation.
    ///
    /// A clone of a GuestMemory is its parts' clones, and every part is a
    /// shared handle compared here by identity (or a plain value), so after
    /// this returns each part is either the very allocation `source` names
    /// or a fresh clone of it: exactly the state `*self = source.clone()`
    /// leaves. It only skips the reference-count traffic of replacing a part
    /// with itself, which a callback's two address-space bindings otherwise
    /// pay for the unchanged mapping and failure context on every syscall.
    /// The exhaustive pattern makes a new field a compile error here.
    pub fn rebind_from(&mut self, source: &GuestMemory) {
        let GuestMemory {
            mapping,
            failure_context,
            operation_origin,
            #[cfg(any(test, feature = "test-support"))]
            after_vector_copy,
            #[cfg(any(test, feature = "test-support"))]
            test_vector_copy_observer,
            #[cfg(any(test, feature = "test-support"))]
            test_syscall_dispatch_observer,
            #[cfg(any(test, feature = "test-support"))]
            test_backing_contention,
            #[cfg(any(test, feature = "test-support"))]
            test_user_copy_failure,
            #[cfg(any(test, feature = "test-support"))]
            test_user_copy_backing_wait,
            #[cfg(any(test, feature = "test-support"))]
            test_between_read_and_write,
            #[cfg(any(test, feature = "test-support"))]
            test_shared_map,
            #[cfg(any(test, feature = "test-support"))]
            test_shared_sync,
        } = source;
        if !Arc::ptr_eq(&self.mapping, mapping) {
            self.mapping = mapping.clone();
        }
        let same_failure = match (&self.failure_context, failure_context) {
            (Some(current), Some(source)) => current.same_as(source),
            (None, None) => true,
            _ => false,
        };
        if !same_failure {
            self.failure_context = failure_context.clone();
        }
        let same_origin = match (&self.operation_origin, operation_origin) {
            (Some(current), Some(source)) => current.same_as(source),
            (None, None) => true,
            _ => false,
        };
        if !same_origin {
            self.operation_origin = operation_origin.clone();
        }
        // Test-only observers are cloned unconditionally.
        #[cfg(any(test, feature = "test-support"))]
        {
            self.after_vector_copy = after_vector_copy.clone();
            self.test_vector_copy_observer = test_vector_copy_observer.clone();
            self.test_syscall_dispatch_observer = test_syscall_dispatch_observer.clone();
            self.test_backing_contention = test_backing_contention.clone();
            self.test_user_copy_failure = test_user_copy_failure.clone();
            self.test_user_copy_backing_wait = test_user_copy_backing_wait.clone();
            self.test_between_read_and_write = test_between_read_and_write.clone();
            self.test_shared_map = test_shared_map.clone();
            self.test_shared_sync = test_shared_sync.clone();
        }
    }

    /// Whether this handle and `other` are part-for-part the same: what a
    /// clone of `other` would be. Test-only observers are not compared.
    #[cfg(test)]
    pub(crate) fn same_binding_as(&self, other: &GuestMemory) -> bool {
        Arc::ptr_eq(&self.mapping, &other.mapping)
            && match (&self.failure_context, &other.failure_context) {
                (Some(left), Some(right)) => left.same_as(right),
                (None, None) => true,
                _ => false,
            }
            && match (&self.operation_origin, &other.operation_origin) {
                (Some(left), Some(right)) => left.same_as(right),
                (None, None) => true,
                _ => false,
            }
    }

    /// Move this handle's attribution out, leaving it with none: what
    /// [`Self::entry_origin`] returned, without a clone.
    pub fn take_entry_origin(&mut self) -> EntryOrigin {
        EntryOrigin {
            failure: self.failure_context.take(),
            operation: self.operation_origin.take(),
        }
    }

    /// The issuing operation alone, without cloning the whole origin.
    pub fn operation_origin(&self) -> Option<&OperationOrigin> {
        self.operation_origin.as_ref()
    }

    pub fn entry_origin(&self) -> EntryOrigin {
        EntryOrigin {
            failure: self.failure_context.clone(),
            operation: self.operation_origin.clone(),
        }
    }

    fn copy_access(&self) -> Result<MemoryCopyAccess<'_>> {
        self.check_copy_failure()?;
        self.mapping
            .entry_gate
            .copy_blocking_lazy(|| self.entry_origin())
            .map(|copy| MemoryCopyAccess::new(self, copy))
            .map_err(|failure| failure.error())
    }

    fn check_copy_failure(&self) -> Result<()> {
        match self.mapping.entry_gate.pending_failure() {
            Some(failure) => Err(failure.error()),
            None => match self.deferred_failure() {
                Some(cause) => Err(Error::SharedFailure(cause)),
                None => Ok(()),
            },
        }
    }

    fn with_copy<T>(&self, operation: impl FnOnce(&CopyAccess) -> Result<T>) -> Result<T> {
        // Admission precedes translation, permission and backing locks. An
        // enclosing allocation transaction (snapshot/mmap) may remain owned;
        // no admitted helper acquires allocation, and close never needs it.
        let copy = self.copy_access()?;
        let result = operation(&copy);
        // An admitted operation may have effects before poison. Keep them,
        // but do not turn an observed backend failure into ordinary success.
        let prior = self.check_copy_failure();
        drop(copy);
        let result = result.map_err(|error| self.capture_shared_file_error(error));
        prior?;
        self.check_copy_failure()?;
        result
    }

    /// Attempts a whole synchronous read preparation under one short token.
    /// The closure must not wait for admission or acquire allocation. It runs
    /// only after open admission, and neither accessor nor token can escape.
    pub fn try_read_with<T>(
        &self,
        operation: impl FnOnce(&RawMemoryRead<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        self.check_copy_failure()?;
        let Some(copy) = self
            .mapping
            .entry_gate
            .try_copy_lazy(|| self.entry_origin())
            .map_err(|failure| failure.error())?
        else {
            return Ok(None);
        };
        let copy = MemoryCopyAccess::new(self, copy);
        let result = operation(&RawMemoryRead {
            memory: self,
            copy: &copy,
        });
        let prior = self.check_copy_failure();
        drop(copy);
        let result = result.map_err(|error| self.capture_shared_file_error(error));
        prior?;
        self.check_copy_failure()?;
        result.map(Some)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_test_vector_copy_observer(
        &mut self,
        observer: Arc<dyn Fn(usize, EntryOrigin) + Send + Sync>,
    ) {
        self.test_vector_copy_observer = Some(observer);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_test_syscall_dispatch_observer(&mut self, observer: SyscallDispatchObserver) {
        self.test_syscall_dispatch_observer = Some(observer);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn observe_test_syscall_dispatch(&self, request: &crate::SyscallRequest) {
        if let Some(observer) = &self.test_syscall_dispatch_observer {
            observer(request);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn before_vector_copy(&self, total: usize) {
        if total == 0 {
            crate::entry::driver::test_observation::current(
                crate::entry::driver::test_observation::Event::Copy(
                    self.entry_gate(),
                    self.entry_origin(),
                ),
            );
            self.observe_test_vector_copy(total);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn observe_test_vector_copy(&self, total: usize) {
        if let Some(observer) = &self.test_vector_copy_observer {
            // Use this issuing handle's binding, not the binding that existed
            // when a public-driver fixture installed the observer.
            observer(total, self.entry_origin());
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn after_vector_copy(&self, total: usize) {
        if let Some(hook) = &self.after_vector_copy {
            hook(total);
        }
        self.observe_test_vector_copy(total);
    }

    /// A copy of this memory for a fork: another address space, which keeps a
    /// stack-window record of its own ([`GuestMemory::user_stack_window_pages`]).
    pub fn snapshot(&self) -> Result<Self> {
        self.snapshot_with_sparse_copy(copy_sparse_file)
    }

    /// A copy of this memory for a child that shares this address space on
    /// Linux (`vfork(2)`, and `clone(2)` or `clone3(2)` with
    /// `CLONE_VM|CLONE_VFORK`) but runs on a copy here: as
    /// [`GuestMemory::snapshot`], but the copy shares the stack window's
    /// record, taken with the pages it copies, so that a change either makes
    /// afterwards, which the other's pages lack, leaves the other's pages
    /// unknown ([`GuestMemory::user_stack_window_pages`]), while the child
    /// runs and after it exits, until the child's new image takes a record of
    /// its own ([`GuestMemory::detach_user_stack_window_watch`]).
    ///
    /// The copy inherits this memory's shared views (ordinary files and
    /// fork-shared anonymous memory) as a fork's does, so a store through a
    /// view on either side is visible on the other at once. The copy has its
    /// own arena and entry gate, so it adds no participant to this memory's
    /// gate, and taking it requires what a fork's copy of shared views does:
    /// this memory's one participant stopped, or none. The copy keeps this
    /// memory as its parent: when the child's window ends, its changes to
    /// private memory go back here ([`GuestMemory::return_vfork_changes`]),
    /// once the copy maps its pages as this memory did when the copy was
    /// taken ([`GuestMemory::shares_parent_address_space`]).
    pub fn snapshot_sharing_address_space(&self) -> Result<Self> {
        // The window opens before the copy reads the image. A publication
        // looks for it holding its allocation transaction, which the copy
        // holds while it reads: one that looks later finds it and is refused,
        // and one that looked earlier finished before the copy read the
        // image, so the copy has its change.
        let window = vfork::OpenVforkWindow::open(self);
        let copy = self.snapshot_keeping(copy_sparse_file, true)?;
        copy.link_vfork_parent(self, window);
        Ok(copy)
    }

    /// Whether this memory is a vfork child's copy of an address space the
    /// child shares with its parent on Linux
    /// ([`GuestMemory::snapshot_sharing_address_space`]), and the child has
    /// not exec'd since ([`GuestMemory::retire_shared_files_for_exec`]).
    ///
    /// On Linux such a child maps, unmaps and protects memory in its
    /// parent's address space; here only the changes to the contents of
    /// private memory go back to the parent, when the window ends
    /// ([`GuestMemory::return_vfork_changes`]). So the child may change a
    /// mapping only for a while: a copy that does not map its pages as when
    /// the child started, when its window ends, is refused then with
    /// [`Error::VforkChildCapability`] before anything goes back. While this
    /// holds, the provider refuses a brk that moves the break, and the
    /// creation of a thread, at the call. As a backstop below the provider, a
    /// publication that would install, replace or withdraw a shared view,
    /// and a protection change over one, are refused at once with
    /// [`Error::UnsupportedSharedFile`], so that the parent's shared views,
    /// which the copy's stores still reach, are exactly the child's when the
    /// parent resumes.
    pub fn shares_parent_address_space(&self) -> bool {
        self.mapping
            .shares_parent_address_space
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The refusal of a change to a shared view while
    /// [`GuestMemory::shares_parent_address_space`] holds: a refusal by name
    /// ([`Error::UnsupportedSharedFile`]), as is the other direction, a
    /// change by another thread of the parent while the child's window is
    /// open over the view (`publish_range_from`), and as are the vfork
    /// child's other limits (`Error::VforkChildCapability`). The program
    /// made the change; nothing failed in the backend.
    pub(crate) fn vfork_shared_view_change(operation: &'static str) -> Error {
        Error::UnsupportedSharedFile {
            operation,
            reason: "a vfork child shares its parent's address space until it execs or exits, \
                     and runs on a copy here, so it cannot change a shared view it inherited \
                     or map a new one",
        }
    }

    fn snapshot_with_sparse_copy(
        &self,
        sparse_copy: impl FnOnce(RawFd, RawFd, usize) -> io::Result<()>,
    ) -> Result<Self> {
        self.snapshot_keeping(sparse_copy, false)
    }

    /// The snapshot, keeping the stack window's record shared with this
    /// memory when `share_record` says so, and else taking one of its own.
    fn snapshot_keeping(
        &self,
        sparse_copy: impl FnOnce(RawFd, RawFd, usize) -> io::Result<()>,
        share_record: bool,
    ) -> Result<Self> {
        const COPY_CHUNK: usize = 1024 * 1024;

        self.check_copy_failure()?;
        // Shared anonymous memory becomes a separately retained object before
        // it is inherited, so the child shares it rather than copying it.
        let _allocation = self.share_anonymous_memory_for_fork()?;
        if self.contains_retained_shared() {
            return self.snapshot_with_shared_files(_allocation, share_record);
        }
        // No publication is under way while this copy reads the image: one
        // needs a close, and every closer holds the allocation transaction
        // held here, so a close found now bypassed it.
        if !self
            .entry_gate()
            .admission_open()
            .map_err(|failure| failure.error())?
        {
            return Err(Error::SharedFileCapability {
                operation: "memory snapshot",
                reason: "shared-file publication is not quiescent",
            });
        }
        let snapshot = self.empty_like()?;
        let mut user_access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .clone();
        // A fork's copy is another address space: it starts with this one's
        // stack-window record, and the two record their own changes.
        if !share_record {
            user_access.pages.detach_watch();
        }

        // The sparse copy requires whole, equal-sized files at offset zero. A
        // subset uses the existing view-relative copy without extending that
        // contract or copying bytes outside the view. A memory that no loader
        // has laid out and that has no separately backed page is copied whole,
        // by one sparse copy of the base backing. In any other, each run of
        // base pages that are in use and each separately backed page is copied
        // from its own backing, by its data extents.
        let whole =
            self.mapping.slice.offset == 0 && self.len() == self.mapping.slice.backing.length;
        let copied_sparse = if !whole {
            false
        } else if user_access.identity_end.is_some() || !user_access.backing_pages.is_empty() {
            self.copy_sparse_snapshot(&snapshot, &user_access).is_ok()
        } else {
            let _source_guard = self
                .mapping
                .slice
                .backing
                .host_access
                .lock()
                .expect("guest memory lock poisoned");
            let _destination_guard = snapshot
                .mapping
                .slice
                .backing
                .host_access
                .lock()
                .expect("guest memory lock poisoned");
            sparse_copy(
                self.mapping.slice.backing.fd.as_raw_fd(),
                snapshot.mapping.slice.backing.fd.as_raw_fd(),
                self.len(),
            )
            .is_ok()
        };

        // SEEK_DATA/SEEK_HOLE and copy_file_range are Linux optimizations, not
        // correctness requirements. If either is unavailable or cannot finish
        // an extent, overwrite the entire destination using the previous copy
        // path. This also replaces any prefix copied before the failure.
        if !copied_sparse {
            let mut buffer = vec![0; COPY_CHUNK.min(self.len())];
            let mut offset = 0;
            while offset < self.len() {
                let length = buffer.len().min(self.len() - offset);
                let address = self.guest_base() + offset as u64;
                self.read_raw(address, &mut buffer[..length])?;
                snapshot.write_raw(address, &buffer[..length])?;
                offset += length;
            }
        }
        let mut snapshot_state = user_access;
        // Snapshot copied the currently installed HVA bytes into its own one-
        // backing image. It starts an independent publication history and must
        // not claim that the source's separately retained page backings are
        // installed in the new HVA.
        snapshot_state.backing_pages.clear_noting_keys();
        *snapshot
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned") = snapshot_state;
        // The sparse fd operation is not a copy lease or a global snapshot
        // fence. Fallback byte copies each take their own short admission.
        self.check_copy_failure()?;
        snapshot.mark_shares_parent_address_space(share_record);
        Ok(snapshot)
    }

    /// Copies the pages in use of this arena, which holds no retained shared
    /// view and is in state `state`, into `snapshot`, a new arena of the same
    /// base and size, reading no hole: each run of base pages by the data
    /// extents of the base backing
    /// ([`GuestMemory::copy_sparse_base_run`]), and each separately backed
    /// page by the data extent of its own backing at that page
    /// ([`GuestMemory::copy_sparse_separate_run`]), into its place in the
    /// snapshot's base backing. A page whose backing holds no data there is a
    /// hole of the snapshot, and reads as zeros, as it does here. Reading such
    /// a page through the arena would commit it on both sides, which is why a
    /// fork used to cost as much as the whole arena once one page had a
    /// backing of its own. An error can leave part of the snapshot copied; the
    /// caller then copies every byte, which overwrites it.
    fn copy_sparse_snapshot(
        &self,
        snapshot: &GuestMemory,
        state: &AddressSpaceState,
    ) -> io::Result<()> {
        #[cfg(test)]
        tests::injected_sparse_snapshot_failure()?;
        let mut cursor = self.guest_base();
        let mut separate = state.backing_pages.iter().peekable();
        while let Some((&page, installed)) = separate.next() {
            // A run of consecutive pages at consecutive offsets of one backing,
            // as one publication installs them.
            let mut pages = 1;
            while let Some(&(&next, following)) = separate.peek()
                && next == page + pages as u64
                && Arc::ptr_eq(&following._slice.backing, &installed._slice.backing)
                && following._slice.offset == installed._slice.offset + pages * PAGE_SIZE
            {
                pages += 1;
                separate.next();
            }
            let address = page * PAGE_SIZE as u64;
            self.copy_sparse_base_run(snapshot, state, cursor, address)?;
            self.copy_sparse_separate_run(snapshot, address, installed, pages)?;
            cursor = address + (pages * PAGE_SIZE) as u64;
        }
        self.copy_sparse_base_run(snapshot, state, cursor, self.guest_end())
    }

    /// Copies the pages of `[start, end)` of this arena's base backing, none of
    /// them separately backed, into the same range of `child`'s base backing,
    /// a new arena of the same base and size. Of the pages that are in use in
    /// `state` (`AddressSpaceState::runs_to_copy`) it copies the data extents
    /// (`copy_sparse_range`). A hole is never read, and everything else stays a
    /// hole of the child. An error can leave part of the range copied.
    fn copy_sparse_base_run(
        &self,
        child: &GuestMemory,
        state: &AddressSpaceState,
        start: u64,
        end: u64,
    ) -> io::Result<()> {
        if start >= end {
            return Ok(());
        }
        let length = usize::try_from(end - start).expect("guest range must fit usize");
        let invalid = |_| io::Error::new(io::ErrorKind::InvalidInput, "range outside the arena");
        let source = self.checked_offset(start, length).map_err(invalid)?;
        let destination = child.checked_offset(start, length).map_err(invalid)?;
        let _source_guard = self
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        let _destination_guard = child
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        let page = PAGE_SIZE as u64;
        for run in state.runs_to_copy(start / page, end / page) {
            let from_start = (run.start * page - start) as usize;
            copy_sparse_range(
                self.mapping.slice.backing.fd.as_raw_fd(),
                self.mapping.slice.offset + source + from_start,
                child.mapping.slice.backing.fd.as_raw_fd(),
                child.mapping.slice.offset + destination + from_start,
                (run.end - run.start) as usize * PAGE_SIZE,
            )?;
        }
        Ok(())
    }

    /// Copies `pages` separately backed pages from `address` on, which
    /// `installed` begins (a private backing of their own, at consecutive
    /// offsets of it), into the same range of `child`'s base backing, which
    /// must read as zeros there: the data extents of their backing at those
    /// pages only (`copy_sparse_range`), from its descriptor, so a page the
    /// backing holds no data for is neither read nor written and reads as
    /// zeros in the child too. A retained shared view is never copied; the
    /// caller inherits it. An error can leave part of the range copied.
    fn copy_sparse_separate_run(
        &self,
        child: &GuestMemory,
        address: u64,
        installed: &InstalledBackingPage,
        pages: usize,
    ) -> io::Result<()> {
        if installed._slice.backing.kind != BackingKind::Fixed {
            return Err(io::Error::other(
                "a retained shared view is inherited, not copied",
            ));
        }
        let length = pages * PAGE_SIZE;
        let destination = child
            .checked_offset(address, length)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "range outside the arena"))?;
        // This arena's host-access guard serializes every host access to its
        // pages, separately backed ones included (`read_host_chunks`).
        let _source_guard = self
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        let _destination_guard = child
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        copy_sparse_range(
            installed._slice.backing.fd.as_raw_fd(),
            installed._slice.offset,
            child.mapping.slice.backing.fd.as_raw_fd(),
            child.mapping.slice.offset + destination,
            length,
        )
    }

    /// Marks a finished snapshot as a vfork child's copy when `share_record`
    /// says it is one ([`GuestMemory::shares_parent_address_space`]). The
    /// copy is not yet reachable by any vCPU, so no publication races this.
    fn mark_shares_parent_address_space(&self, share_record: bool) {
        self.mapping
            .shares_parent_address_space
            .store(share_record, std::sync::atomic::Ordering::Release);
    }

    /// The declared mapping of the page that holds physical `address`, if it
    /// is mapped and declared ([`DeclaredMapping`]).
    #[cfg(any(test, feature = "test-support"))]
    pub fn declared_mapping(&self, address: u64) -> Option<DeclaredMapping> {
        self.mapping
            .address_space
            .lock()
            .unwrap()
            .pages
            .get(&(address / PAGE_SIZE as u64))
            .and_then(|state| state.declared())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reservation_kind(&self, address: u64) -> Option<RegionKind> {
        self.mapping
            .address_space
            .lock()
            .unwrap()
            .reservations
            .get(&(address / PAGE_SIZE as u64))
            .copied()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reserved_pages(&self) -> usize {
        self.mapping
            .address_space
            .lock()
            .unwrap()
            .reservations
            .len()
    }

    pub fn user(&self) -> UserMemory {
        UserMemory {
            memory: self.clone(),
        }
    }

    /// Prepare one page replacement without changing the live HVA or KVM
    /// translation. KVM's synchronous-MMU capability is checked before the
    /// allocation transaction is retained; publication performs no allocation
    /// and has a terminal failure contract.
    // Not used outside tests yet: the generation-bound physical-page publisher is not activated by guest mappings yet.
    pub fn stage_backing_page<'a>(
        &'a self,
        guest_address: u64,
        contents: &[u8],
    ) -> Result<PendingBackingPage<'a>> {
        if !guest_address.is_multiple_of(PAGE_SIZE as u64) || contents.len() != PAGE_SIZE {
            return Err(Error::InvalidMemoryLayout {
                guest_base: guest_address,
                size: contents.len(),
            });
        }
        self.checked_offset(guest_address, PAGE_SIZE)?;
        let kvm = Kvm::new()?;
        if !kvm.check_extension(Cap::SyncMmu) {
            return Err(Error::SynchronousMmuUnsupported);
        }

        let backing = Arc::new(Backing::new(PAGE_SIZE).map_err(Error::MemoryMapping)?);
        write_backing(&backing, contents).map_err(Error::MemoryMapping)?;
        let slice = BackingSlice::new(backing, 0, PAGE_SIZE).map_err(Error::MemoryMapping)?;
        let allocation = self.allocation_guard();
        // Recheck after acquiring the transaction guard. The immutable bounds
        // cannot change today, but keeping validation here makes that ordering
        // explicit for the later virtual-map owner.
        self.checked_offset(guest_address, PAGE_SIZE)?;
        let expected_generation = self
            .mapping
            .entry_gate
            .generation()
            .map_err(|failure| failure.error())?;
        Ok(PendingBackingPage {
            memory: self,
            _allocation: allocation,
            page: guest_address / PAGE_SIZE as u64,
            expected_generation,
            slice: Some(slice),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn backing_generation(&self) -> MappingGeneration {
        self.mapping.entry_gate.generation().unwrap()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn separately_backed_pages(&self) -> usize {
        self.mapping
            .address_space
            .lock()
            .unwrap()
            .backing_pages
            .len()
    }

    pub fn allocation_cursors(&self) -> Option<AllocationCursors> {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .cursors
    }

    pub fn set_allocation_cursors(&self, cursors: AllocationCursors) {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .cursors = Some(cursors);
    }

    pub fn reserve_region(
        &self,
        address: u64,
        length: u64,
        kind: RegionKind,
    ) -> Result<PendingReservation> {
        self.reserve_region_inner(address, length, kind, false)
    }

    /// mremap historically admits a mapped PHDR range below BOOT_RESERVED_END.
    /// Preserve that guest policy without transferring or releasing ownership
    /// of the underlying supervisor frame. No new low mapping is admitted.
    pub fn reserve_remap_region(&self, address: u64, length: u64) -> Result<PendingReservation> {
        self.reserve_region_inner(address, length, RegionKind::Mmap, true)
    }

    fn reserve_region_inner(
        &self,
        address: u64,
        length: u64,
        kind: RegionKind,
        preserve_supervisor: bool,
    ) -> Result<PendingReservation> {
        let range = self.checked_page_range(address, length)?;
        let mut state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let mut old = Vec::new();
        if let Some((first, last)) = range {
            // User replacements remain admitted, including overlapping PT_LOAD
            // pages and MAP_FIXED. Supervisor replacement is only explicit PHDR
            // or Tool-scratch exposure, never an ordinary allocation.
            if !preserve_supervisor
                && !kind.permanent()
                && (first..=last).any(|page| {
                    state
                        .reservations
                        .get(&page)
                        .is_some_and(|kind| kind.permanent())
                })
            {
                return Err(Error::GuestMemoryAccessDenied {
                    address,
                    length: length as usize,
                });
            }
            for page in first..=last {
                if preserve_supervisor
                    && state
                        .reservations
                        .get(&page)
                        .is_some_and(|kind| kind.permanent())
                {
                    continue;
                }
                let previous = state.reservations.insert(page, kind);
                // A page taken over for another use has changed, even where
                // its state stays as it was (see `watch_user_stack_window`).
                if previous != Some(kind) {
                    state.pages.count_change(page, page);
                }
                old.push((page, previous));
            }
        }
        Ok(PendingReservation {
            memory: self.clone(),
            old,
            committed: false,
        })
    }

    /// Returns the first guest-physical address in the mapping.
    pub fn guest_base(&self) -> u64 {
        self.mapping.guest_base
    }

    /// Returns the mapping size in bytes.
    pub fn len(&self) -> usize {
        self.mapping.slice.length
    }

    /// Returns the address immediately after this guest-memory region.
    pub fn guest_end(&self) -> u64 {
        self.mapping.guest_base + self.mapping.slice.length as u64
    }

    /// Returns whether the mapping is empty.
    pub fn is_empty(&self) -> bool {
        self.mapping.slice.length == 0
    }

    /// Places the top `length` bytes of this memory at the top of the user
    /// address space (see [`UserWindow`]), below TASK_SIZE, and returns the
    /// window's first user address. Repeating it changes nothing. The caller
    /// maps the windows in the guest's page tables.
    pub fn establish_user_stack_window(&self, length: u64) -> Result<u64> {
        let physical_end = self.guest_end();
        let physical_start = physical_end
            .checked_sub(length)
            .filter(|start| *start >= self.guest_base() && length.is_multiple_of(PAGE_SIZE as u64))
            .ok_or(Error::LongModeMemoryTooSmall)?;
        let placement = self.placement();
        let user_start = placement
            .user_end()
            .checked_sub(length)
            .ok_or(Error::LongModeMemoryTooSmall)?;
        self.establish_user_window(UserWindow {
            physical_start,
            physical_end,
            user_start,
            user_end: placement.stack_top().max(user_start),
        })?;
        Ok(user_start)
    }

    /// Adds `window`, replacing any window with the same user start. Its
    /// physical range must lie in this memory, be whole pages, and overlap no
    /// other window's. Its user addresses must end at the placement's end or
    /// below.
    pub fn establish_user_window(&self, window: UserWindow) -> Result<()> {
        let page = PAGE_SIZE as u64;
        if window.physical_start < self.guest_base()
            || window.physical_end > self.guest_end()
            || window.physical_start >= window.physical_end
            || !window.physical_start.is_multiple_of(page)
            || !window.physical_end.is_multiple_of(page)
            || !window.user_start.is_multiple_of(page)
            || window.user_end < window.user_start
            || window.user_end > self.placement().user_end()
            || window.user_end - window.user_start > window.physical_end - window.physical_start
        {
            return Err(Error::LongModeMemoryTooSmall);
        }
        let mut state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        state
            .windows
            .retain(|existing| existing.user_start != window.user_start);
        // The window replaced is gone even where the new one is refused
        // below, so the layout moved either way.
        state.note_layout_moved();
        if state.windows.iter().any(|existing| {
            existing.physical_start < window.physical_end
                && window.physical_start < existing.physical_end
        }) {
            return Err(Error::LongModeMemoryTooSmall);
        }
        state.windows.push(window);
        state.windows.sort_by_key(|window| window.user_start);
        Ok(())
    }

    /// Ends the identity user addresses at `end`; the memory above it is reached
    /// only through windows.
    pub fn set_user_identity_end(&self, end: u64) {
        let mut state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        state.identity_end = Some(end);
        state.note_layout_moved();
    }

    /// Withdraws every window and the identity end, for a new image's loader to
    /// lay out the address space again. Like `clear_user_access`, it leaves a
    /// memory with ordinary-file views alone (that refusal is already
    /// recorded), so their pages keep their user addresses.
    pub fn clear_user_layout(&self) {
        if self.contains_retained_shared() {
            return;
        }
        let mut state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        state.windows.clear();
        state.identity_end = None;
        state.note_layout_moved();
    }

    /// Watches the stack window ([`GuestMemory::establish_user_stack_window`])
    /// from now on, with a record of its own, replacing any earlier watch. The
    /// window's pages ([`GuestMemory::user_stack_window_pages`]) are
    /// known while the record is certain: every change to a page of it, by
    /// whatever path maps, unmaps, protects, moves or publishes it or reserves
    /// it for another use, is this memory's own and is held in its page states
    /// (the page map counts each one, `UserPages::watch`, so no path can make
    /// one unseen), and nothing the states do not hold has changed
    /// ([`GuestMemory::note_user_mapping_change`]). A loader calls this once
    /// it has mapped the window for a new image. Without a stack window there
    /// is nothing to watch.
    pub fn watch_user_stack_window(&self) {
        let mut state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        if let Some((first, last)) = state
            .stack_window()
            .and_then(AddressSpaceState::window_pages)
        {
            state.pages.watch(first, last);
        }
    }

    /// The mapped pages of the stack window, lowest first, each with what this
    /// memory holds about it ([`WindowPage`]). `None` when nothing watches the
    /// window, and when its record is not certain:
    /// [`GuestMemory::note_user_mapping_change`] named part of it, or a copy
    /// that shares the record ([`GuestMemory::snapshot_sharing_address_space`])
    /// changed a page of it. While the record is certain, every change to the
    /// window since the watch began is held in these pages. What mappings they
    /// make is the provider's to decide. A fork's copy of the memory
    /// ([`GuestMemory::snapshot`]) keeps the pages and a record of its own; a
    /// new image's loader starts again.
    pub fn user_stack_window_pages(&self) -> Option<Vec<WindowPage>> {
        let state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let window = state.stack_window()?;
        let (first, last) = AddressSpaceState::window_pages(window)?;
        if state.pages.certain_watch() != Some((first, last)) {
            return None;
        }
        let page = PAGE_SIZE as u64;
        let pages: Vec<WindowPage> = state
            .pages
            .range(first..=last)
            .map(|(&number, page_state)| WindowPage {
                user_address: window.user_start + number * page - window.physical_start,
                declared: page_state.declared(),
                stack: state.reservations.get(&number) == Some(&RegionKind::Stack),
            })
            .collect();
        // A walk of the window's pages, which no query of the mapping runs
        // makes (they read the window from the index): a test build counts
        // each page it reads as a page fact, so a query that walked them
        // again would fail a test that holds it to its runs.
        #[cfg(any(test, feature = "test-support"))]
        {
            state.query_log.borrow_mut().page_facts += pages.len() as u64;
        }
        Some(pages)
    }

    /// Records that the guest changed something about the mappings of the
    /// user range `[address, address + length)` that the pages' states do not
    /// hold, as when this backend refuses by name a mapping Linux would
    /// have changed, or an edit it admitted fails. When the range overlaps
    /// the stack window, its record is no
    /// longer certain ([`GuestMemory::user_stack_window_pages`]). An empty
    /// range names nothing.
    pub fn note_user_mapping_change(&self, address: u64, length: u64) {
        let mut state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let Some(window) = state.stack_window() else {
            return;
        };
        if length > 0
            && address < window.user_end
            && address.saturating_add(length) > window.user_start
            && let Some((first, last)) = AddressSpaceState::window_pages(window)
        {
            state.pages.note_change(first, last);
        }
    }

    /// Gives this memory a stack-window record of its own, certain exactly
    /// when the shared one is for this memory now
    /// ([`GuestMemory::snapshot_sharing_address_space`]): a new image's loader
    /// calls this before it clears the old image, since the new image is a
    /// new address space, and clearing the old one changes nothing for a
    /// process that shared it.
    pub fn detach_user_stack_window_watch(&self) {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .pages
            .detach_watch();
    }

    /// The established windows, by user start, and the end of the identity
    /// user addresses.
    pub fn user_layout(&self) -> (Vec<UserWindow>, u64) {
        let state = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        (state.windows.clone(), state.identity_limit())
    }

    /// The stack window's length, once established.
    #[cfg(test)]
    pub(crate) fn user_stack_window_length(&self) -> Option<u64> {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .windows
            .iter()
            .find(|window| window.user_end == USER_STACK_TOP)
            .map(|window| window.physical_end - window.physical_start)
    }

    /// The user address of physical address `physical`, if it has one.
    pub fn physical_to_user(&self, physical: u64) -> Option<u64> {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .physical_to_user(physical)
    }

    /// The user address ranges a user store may write, in address order with
    /// adjacent pages merged: every accessible page, or, while page
    /// permissions are not enforced, every user address. A user store outside
    /// them fails; one inside them can still fail, for example on a read-only
    /// page through a path that checks writability.
    pub fn user_storable_ranges(&self) -> Vec<(u64, u64)> {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .user_storable_ranges()
    }

    /// The physical address of the user range `[address, address + length)`,
    /// or `None` when it is not one contiguous range of user addresses.
    pub fn user_range_to_guest(&self, address: u64, length: u64) -> Option<u64> {
        let length = usize::try_from(length).ok()?;
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .translate(address, length)
            .ok()
    }

    /// Whether the user range `[address, address + length)` holds an ordinary
    /// shared-file page.
    pub fn user_range_contains_shared_file(&self, address: u64, length: u64) -> bool {
        self.user_range_to_guest(address, length)
            .is_some_and(|physical| {
                self.range_contains_shared_file(physical, length.try_into().unwrap_or(usize::MAX))
            })
    }

    /// Whether the user range `[address, address + length)` holds a retained
    /// shared page: an ordinary file, or fork-shared anonymous memory.
    pub fn user_range_contains_retained_shared(&self, address: u64, length: u64) -> bool {
        self.user_range_to_guest(address, length)
            .is_some_and(|physical| {
                self.range_contains_retained_shared(
                    physical,
                    length.try_into().unwrap_or(usize::MAX),
                )
            })
    }

    /// Whether `[address, address + length)` is one contiguous range of user
    /// addresses, mapped or not.
    pub(crate) fn user_range_is_addressable(&self, address: u64, length: u64) -> bool {
        self.user_range_to_guest(address, length).is_some()
    }

    /// The physical address of user address `address`, for a copy of `length`
    /// bytes.
    fn translate_user(&self, address: u64, length: usize) -> Result<u64> {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .translate(address, length)
    }

    /// Reserve the paging pages before the builder's first raw store.
    pub(crate) fn protect_bootstrap_page_tables(&self) {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .bootstrap_page_tables = true;
    }

    // TODO-HUMAN-REVIEW(PR-132): Review the host-side KVM user mapping API.
    pub fn clear_user_access(&self) {
        if self.contains_retained_shared() {
            self.capture_shared_file_error(Error::SharedFileCapability {
                operation: "clear user access",
                reason: "ordinary-file and shared anonymous views must retire before reset",
            });
            return;
        }
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        access.enabled = false;
        access.pages.clear();
        access.file_pages.clear();
        access.shared_anonymous_pages.clear();
        access.mapping_incarnations.reset();
        access.mapping_identities.reset();
        access.live_identities = 0;
        access.reservations.clear();
        access.cursors = None;
    }

    // TODO-HUMAN-REVIEW(PR-132): Review the host-side KVM user mapping API.
    pub fn enable_user_access(&self) {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .enabled = true;
    }

    // TODO-HUMAN-REVIEW(PR-132): Review the host-side KVM user mapping API.
    pub fn map_user_range(&self, guest_address: u64, length: u64, no_access: bool) -> Result<()> {
        self.map_user_permissions(guest_address, length, !no_access, !no_access)
    }

    pub fn map_user_permissions(
        &self,
        guest_address: u64,
        length: u64,
        accessible: bool,
        writable: bool,
    ) -> Result<()> {
        let state = UserPageState::undeclared(accessible, writable);
        self.set_user_pages(guest_address, length, writable, |_| state)
    }

    /// Maps `[guest_address, guest_address + length)` as a new mapping with
    /// declared protection `prot` (`PROT_READ`, `PROT_WRITE` and `PROT_EXEC`
    /// bits) and no provider flags ([`DeclaredMapping`]). The pages are
    /// accessible unless `prot` is `PROT_NONE`, and writable with
    /// `PROT_WRITE`, as [`GuestMemory::map_user_permissions`] maps them.
    pub fn map_user_protection(&self, guest_address: u64, length: u64, prot: u8) -> Result<()> {
        let state = UserPageState::of(DeclaredMapping {
            prot,
            ..DeclaredMapping::default()
        });
        let writable = libc::c_int::from(prot) & libc::PROT_WRITE != 0;
        self.set_user_pages(guest_address, length, writable, |_| state)
    }

    /// Changes the declared protection of the mapped range `[guest_address,
    /// guest_address + length)` to `prot`, as `mprotect(2)` changes a
    /// mapping's: each page keeps its provider flags, and a page whose
    /// mapping was never declared stays undeclared, with the access `prot`
    /// gives.
    pub fn protect_user_range(&self, guest_address: u64, length: u64, prot: u8) -> Result<()> {
        let writable = libc::c_int::from(prot) & libc::PROT_WRITE != 0;
        self.set_user_pages(guest_address, length, writable, |old| {
            let new = match old.and_then(UserPageState::declared) {
                Some(declared) => UserPageState::of(DeclaredMapping { prot, ..declared }),
                None => UserPageState::undeclared(prot != 0, writable),
            };
            // A guard stays through a protection change (`change_pte_range`,
            // mm/mprotect.c, skips guard markers).
            match old {
                Some(old) => old.keeping_guard(new),
                None => new,
            }
        })
    }

    /// Sets the provider flags `set` and clears `clear`
    /// ([`DeclaredMapping::flags`]) on each declared page of the user range
    /// `[user_address, user_address + length)` that lies in the stack window
    /// ([`GuestMemory::user_stack_window_pages`]), whose pages alone keep
    /// flags. An undeclared page stays so, and an unmapped one is skipped.
    pub fn flag_user_range(&self, user_address: u64, length: u64, set: u16, clear: u16) {
        self.edit_stack_window_pages(user_address, length, |declared| DeclaredMapping {
            flags: declared.flags & !clear | set,
            ..declared
        });
    }

    /// Sets the lineage ([`DeclaredMapping::lineage`]) of each declared page
    /// of the user range `[user_address, user_address + length)` that lies in
    /// the stack window to `lineage`. An undeclared page stays so, and an
    /// unmapped one is skipped.
    pub fn set_user_stack_window_lineage(&self, user_address: u64, length: u64, lineage: u32) {
        self.edit_stack_window_pages(user_address, length, |declared| DeclaredMapping {
            lineage,
            ..declared
        });
    }

    /// Replaces the declared mapping of each declared page of the user range
    /// `[user_address, user_address + length)` that lies in the stack window
    /// with `edit(its declared mapping)`, which keeps its protection.
    fn edit_stack_window_pages(
        &self,
        user_address: u64,
        length: u64,
        edit: impl Fn(DeclaredMapping) -> DeclaredMapping,
    ) {
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let Some(window) = access.stack_window() else {
            return;
        };
        let page = PAGE_SIZE as u64;
        let start = user_address.max(window.user_start);
        let end = user_address.saturating_add(length).min(window.user_end);
        for user in (start..end).step_by(PAGE_SIZE) {
            let physical_page = window.physical(user & !(page - 1)) / page;
            if let Some(old) = access.pages.get(&physical_page).copied()
                && let Some(declared) = old.declared()
            {
                access.pages.insert(
                    physical_page,
                    old.keeping_guard(UserPageState::of(edit(declared))),
                );
            }
        }
    }

    /// Sets each page of `[guest_address, guest_address + length)` to
    /// `state(its old state)`, refusing a writable state on a page of an
    /// ordinary file the guest may not write before anything changes.
    fn set_user_pages(
        &self,
        guest_address: u64,
        length: u64,
        writable: bool,
        state: impl Fn(Option<UserPageState>) -> UserPageState,
    ) -> Result<()> {
        let Some((first_page, last_page)) = self.checked_page_range(guest_address, length)? else {
            return Ok(());
        };
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        if writable
            && access
                .backing_pages
                .range(first_page..=last_page)
                .any(|(_, page)| {
                    matches!(
                        page._slice.backing.kind,
                        BackingKind::OrdinaryFile {
                            max_writable: false
                        }
                    )
                })
        {
            return Err(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length: length as usize,
            });
        }
        for page in first_page..=last_page {
            let new = state(access.pages.get(&page).copied());
            access.pages.insert(page, new);
            access.reservations.insert_if_absent(page, RegionKind::User);
        }
        Ok(())
    }

    /// Make the Tool's scratch range `[guest_address, guest_address + length)`
    /// user-accessible and writable for one callback. The result, success or
    /// error, is exactly that of reserving the range as
    /// [`RegionKind::ToolScratch`], mapping it with `map_user_range(..,
    /// false)` and committing the reservation (a failed mapping rolls the
    /// reservation back), but under one lock acquisition and without the
    /// rollback record, which this runs for every Tool callback.
    pub fn expose_tool_scratch(&self, guest_address: u64, length: u64) -> Result<()> {
        let Some((first_page, last_page)) = self.checked_page_range(guest_address, length)? else {
            return Ok(());
        };
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        // ToolScratch is a permanent kind, so reserving it is never refused.
        // The mapping's only refusal is a writable mapping of a read-only
        // file page; the separate reservation was rolled back then, leaving
        // nothing changed, which is what returning here first leaves.
        if access
            .backing_pages
            .range(first_page..=last_page)
            .any(|(_, page)| {
                matches!(
                    page._slice.backing.kind,
                    BackingKind::OrdinaryFile {
                        max_writable: false
                    }
                )
            })
        {
            return Err(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length: length as usize,
            });
        }
        for page in first_page..=last_page {
            // Reserving ToolScratch and mapping the page Accessible+writable,
            // touching no tree when the cache already proves the reservation
            // and the page's absence from the page tree.
            let cached = access.scratch_cache_holds(page);
            if !cached {
                let valid = access.scratch_cache_valid();
                if access.reservations.get(&page) != Some(&RegionKind::ToolScratch) {
                    access.reservations.insert(page, RegionKind::ToolScratch);
                }
                // The edits above touch only this page, which the cache does
                // not name, so the cache's facts about other pages still hold.
                let changed = access.pages.expose_scratch(page, false);
                access.check_overlay_change(page, changed);
                access.keep_scratch_cache(valid);
                scratch_probe::expose_miss();
            } else {
                let changed = access.pages.expose_scratch(page, true);
                access.check_overlay_change(page, changed);
                scratch_probe::expose_hit();
            }
        }
        Ok(())
    }

    /// Hide the Tool's scratch range again after its callback: exactly
    /// [`GuestMemory::unmap_user_range`], with its retained-shared check made
    /// under the same lock acquisition as the unmapping.
    pub fn hide_tool_scratch(&self, guest_address: u64, length: u64) -> Result<()> {
        let range = self.checked_page_range(guest_address, length);
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        if length != 0 {
            let last = guest_address.saturating_add(length - 1) / PAGE_SIZE as u64;
            if access
                .backing_pages
                .range(guest_address / PAGE_SIZE as u64..=last)
                .any(|(_, page)| page._slice.backing.kind.retained_shared())
            {
                return Err(Error::SharedFileCapability {
                    operation: "metadata-only unmap",
                    reason: "ordinary-file and shared anonymous backing require physical private replacement",
                });
            }
        }
        let Some((first_page, last_page)) = range? else {
            return Ok(());
        };
        for page in first_page..=last_page {
            // Exactly unmap_user_range's removals. A page the cache names has
            // no file offset, is not shared anonymous memory, keeps its
            // permanent ToolScratch reservation, and is no page-tree key, so
            // only its overlay entry (if exposed) goes.
            if access.scratch_cache_holds(page) {
                let changed = access.pages.hide_scratch(page, true);
                access.check_overlay_change(page, changed);
                scratch_probe::hide_hit();
                continue;
            }
            scratch_probe::hide_miss();
            let valid = access.scratch_cache_valid();
            let changed = access.pages.hide_scratch(page, false);
            access.check_overlay_change(page, changed);
            if access.file_pages.contains_key(&page) {
                access.file_pages.remove(&page);
            }
            if access.shared_anonymous_pages.contains(&page) {
                access.shared_anonymous_pages.remove(&page);
            }
            if access
                .reservations
                .get(&page)
                .is_some_and(|kind| !kind.permanent())
            {
                access.reservations.remove(&page);
            }
            // Every edit above touched only this page, whose facts are now
            // the cache's: no file offset, not shared, not a tree key.
            access.keep_scratch_cache(valid);
            if access.reservations.get(&page) == Some(&RegionKind::ToolScratch) {
                access.scratch_cache.note(page);
            }
        }
        Ok(())
    }

    // TODO-HUMAN-REVIEW(PR-132): Review the host-side KVM user mapping API.
    pub fn unmap_user_range(&self, guest_address: u64, length: u64) -> Result<()> {
        if self.range_contains_retained_shared(guest_address, length as usize) {
            return Err(Error::SharedFileCapability {
                operation: "metadata-only unmap",
                reason: "ordinary-file and shared anonymous backing require physical private replacement",
            });
        }
        let Some((first_page, last_page)) = self.checked_page_range(guest_address, length)? else {
            return Ok(());
        };
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        for page in first_page..=last_page {
            access.pages.remove(&page);
            access.file_pages.remove(&page);
            access.shared_anonymous_pages.remove(&page);
            access.set_mapping_incarnation(page, None);
            if !access
                .reservations
                .get(&page)
                .is_some_and(|kind| kind.permanent())
            {
                access.reservations.remove(&page);
            }
        }
        Ok(())
    }

    /// Records that physical `[guest_address, guest_address + length)` maps a
    /// regular file from byte `offset`, or, with `None`, that it maps none.
    /// The range is not shared anonymous memory.
    pub fn record_file_pages(&self, guest_address: u64, length: u64, offset: Option<u64>) {
        self.record_page_backing(guest_address, length, offset, false);
    }

    /// Records what a new mapping of physical `[guest_address, guest_address +
    /// length)` maps: a regular file from byte `offset` (or none), and whether
    /// it is `MAP_SHARED | MAP_ANONYMOUS`. Whatever the range held before goes,
    /// and the range takes an incarnation of its own (see
    /// `AddressSpaceState::mapping_incarnations`). A mapping made by a
    /// publication records the same with its installation instead
    /// ([`PrivateRangePlan::provenance`], [`GuestMemory::publish_shared_file_range`]).
    pub fn record_page_backing(
        &self,
        guest_address: u64,
        length: u64,
        offset: Option<u64>,
        shared_anonymous: bool,
    ) {
        let Ok(Some((first_page, last_page))) = self.checked_page_range(guest_address, length)
        else {
            return;
        };
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .record_mapping(
                first_page,
                last_page - first_page + 1,
                MappingProvenance {
                    file_offset: offset,
                    shared_anonymous,
                },
            );
    }

    /// What `MADV_DONTNEED` over user `[user_start, user_start + length)` must
    /// do (both page-aligned, `length` nonzero). Computed under one lock, in
    /// time bounded by the smaller of the range's page count and the number of
    /// mapped pages.
    pub(crate) fn dontneed_plan(&self, user_start: u64, length: u64) -> DontneedPlan {
        let page_size = PAGE_SIZE as u64;
        let access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let (pages, unmapped) = access.mapped_pages_in(user_start, length);
        let mut plan = DontneedPlan {
            private_anonymous: Vec::new(),
            private_file: false,
            unmapped,
        };
        for physical_page in pages {
            match access.page_contents(physical_page) {
                // Shared contents survive: nothing to do.
                PageContents::Shared => {}
                PageContents::PrivateFile => plan.private_file = true,
                PageContents::PrivateAnonymous => {
                    plan.private_anonymous.push(physical_page * page_size)
                }
            }
        }
        plan
    }

    /// Makes every mapped page of the user range `[user_start, user_start +
    /// length)` a guard page ([`UserPageState::Guarded`]), with `guard`, or,
    /// without, makes every guard page of it an ordinary page of its mapping
    /// again. A guard is installed only if no mapped page of the range is a
    /// private copy of a regular file, whose contents this memory cannot read
    /// from the file again when the guard goes; otherwise nothing changes and
    /// the result says so. Such a page is therefore never a guard page, and a
    /// removal skips it. The caller discards the pages' contents
    /// ([`GuardChange::private_anonymous`]).
    pub(crate) fn set_user_guards(&self, user_start: u64, length: u64, guard: bool) -> GuardChange {
        let page_size = PAGE_SIZE as u64;
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let (mut pages, unmapped) = access.mapped_pages_in(user_start, length);
        let mut change = GuardChange {
            private_anonymous: Vec::new(),
            private_file: false,
            unmapped,
        };
        if guard
            && pages
                .iter()
                .any(|&page| access.page_contents(page) == PageContents::PrivateFile)
        {
            change.private_file = true;
            return change;
        }
        pages.sort_unstable();
        for physical_page in pages {
            let Some(old) = access.pages.get(&physical_page).copied() else {
                continue;
            };
            let new = if guard {
                old.guarded()
            } else {
                old.unguarded()
            };
            // Install discards every page's contents; remove discards those of
            // the guard pages, which no access could have filled.
            if (guard || old.is_guarded())
                && access.page_contents(physical_page) == PageContents::PrivateAnonymous
            {
                change.private_anonymous.push(physical_page * page_size);
            }
            if new != old {
                access.pages.insert(physical_page, new);
            }
        }
        change
    }

    /// Makes each mapped physical page of `pages` a guard page again, after a
    /// publication that maps it anew with its access under the guard (a
    /// fork's shared views).
    pub(crate) fn guard_physical_pages(&self, pages: impl IntoIterator<Item = u64>) {
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        for page in pages {
            if let Some(state) = access.pages.get(&page).copied() {
                access.pages.insert(page, state.guarded());
            }
        }
    }

    /// Whether the page at physical `guest_address` is a guard page: one that
    /// `madvise(MADV_GUARD_INSTALL)` covered
    /// ([`reverie::provider::AddressSpace::guard_install`]).
    pub fn is_guard_page(&self, guest_address: u64) -> bool {
        let access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        access
            .pages
            .get(&(guest_address / PAGE_SIZE as u64))
            .is_some_and(|state| state.is_guarded())
    }

    /// The file offset of the regular-file page at physical `guest_address`.
    pub fn file_offset(&self, guest_address: u64) -> Option<u64> {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .file_pages
            .get(&(guest_address / PAGE_SIZE as u64))
            .map(|offset| offset + guest_address % PAGE_SIZE as u64)
    }

    // TODO-HUMAN-REVIEW(PR-132): Review the host-side KVM user mapping API.
    /// Whether any page of physical `[guest_address, guest_address + length)`
    /// is mapped.
    pub fn user_range_has_mapping(&self, guest_address: u64, length: u64) -> bool {
        let Ok(Some((first_page, last_page))) = self.checked_page_range(guest_address, length)
        else {
            return false;
        };
        let access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        access.pages.range(first_page..=last_page).next().is_some()
    }

    /// Bytes this address space maps, from its own page table. A
    /// guest's resident peak comes from here rather than the host's.
    pub fn mapped_bytes(&self) -> u64 {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .pages
            .len() as u64
            * PAGE_SIZE as u64
    }

    pub fn user_range_is_mapped(&self, guest_address: u64, length: u64) -> bool {
        let Ok(Some((first_page, last_page))) = self.checked_page_range(guest_address, length)
        else {
            return false;
        };
        let access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        (first_page..=last_page).all(|page| access.pages.contains_key(&page))
    }

    /// Whether any page of user `[address, address + length)` is mapped,
    /// wherever the range lies. Unlike [`Self::user_range_to_guest`], the
    /// range need not lie in one region (the identity addresses, or a window):
    /// it may span several and the addresses between them, which are not user
    /// addresses and are never mapped. A range that would pass the end of the
    /// address space stops there. The cost grows with the number of regions,
    /// not with the length.
    pub fn user_range_reaches_mapping(&self, address: u64, length: u64) -> bool {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .user_range_reaches_mapping(address, address.saturating_add(length))
    }

    /// The highest page-aligned `length`-byte range of unmapped physical pages in
    /// `[start, end)`, as Linux's top-down allocator chooses the highest free gap
    /// below mmap_base.
    pub fn find_unmapped_user_range_topdown(
        &self,
        start: u64,
        end: u64,
        length: u64,
    ) -> Option<u64> {
        let page_size = PAGE_SIZE as u64;
        if length == 0
            || !start.is_multiple_of(page_size)
            || !end.is_multiple_of(page_size)
            || !length.is_multiple_of(page_size)
            || start < self.guest_base()
            || end > self.guest_end()
            || start >= end
        {
            return None;
        }
        let pages_needed = length / page_size;
        let start_page = start / page_size;
        let access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let mut top = end / page_size;
        for (&occupied, _) in access.pages.range(start_page..top).rev() {
            if top - (occupied + 1) >= pages_needed {
                return (top - pages_needed).checked_mul(page_size);
            }
            top = occupied;
        }
        (top - start_page >= pages_needed).then(|| (top - pages_needed) * page_size)
    }

    /// Whether a loader has given this memory Linux's layout: an identity end
    /// and an mmap window above it, whatever the window's user end (mmap_base,
    /// or below it in memory too tight for that).
    pub fn has_mmap_window(&self) -> bool {
        self.mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .identity_end
            .is_some()
    }

    // AUTONOMOUS-BOT-IMPLEMENTED: Reuse deterministic holes in the KVM guest arena.
    // TODO-HUMAN-REVIEW(PR-176): Review mmap hole-selection semantics.
    pub fn find_unmapped_user_range(&self, start: u64, end: u64, length: u64) -> Option<u64> {
        let page_size = PAGE_SIZE as u64;
        if length == 0
            || !start.is_multiple_of(page_size)
            || !end.is_multiple_of(page_size)
            || !length.is_multiple_of(page_size)
            || start < self.guest_base()
            || end > self.guest_end()
            || start >= end
        {
            return None;
        }

        let pages_needed = length / page_size;
        let end_page = end / page_size;
        let mut candidate = start / page_size;
        if candidate.checked_add(pages_needed)? > end_page {
            return None;
        }

        let access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        for (&occupied, _) in access.pages.range(candidate..end_page) {
            if candidate.checked_add(pages_needed)? <= occupied {
                return candidate.checked_mul(page_size);
            }
            candidate = occupied.checked_add(1)?;
            if candidate.checked_add(pages_needed)? > end_page {
                return None;
            }
        }
        candidate.checked_mul(page_size)
    }

    // TODO-HUMAN-REVIEW(PR-132): Review the host-side KVM user mapping API.
    pub fn remap_user_range(
        &self,
        old_address: u64,
        old_length: u64,
        new_address: u64,
        new_length: u64,
    ) -> Result<()> {
        if self.range_contains_retained_shared(old_address, old_length as usize)
            || self.range_contains_retained_shared(new_address, new_length as usize)
        {
            return Err(Error::SharedFileCapability {
                operation: "memory remap",
                reason: "ordinary-file or fork-shared anonymous source or destination is not supported by the private-copy remapper",
            });
        }
        let Some((old_first, old_last)) = self.checked_page_range(old_address, old_length)? else {
            return Ok(());
        };
        let Some((new_first, new_last)) = self.checked_page_range(new_address, new_length)? else {
            return Ok(());
        };
        let mut access = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let old_states = (old_first..=old_last)
            .map(|page| access.pages.get(&page).copied())
            .collect::<Vec<_>>();
        if old_states.iter().any(Option::is_none) {
            return Err(Error::GuestMemoryAccessDenied {
                address: old_address,
                length: usize::try_from(old_length).unwrap_or(usize::MAX),
            });
        }
        let old_kinds = (old_first..=old_last)
            .map(|page| {
                access
                    .reservations
                    .get(&page)
                    .copied()
                    .unwrap_or(RegionKind::User)
            })
            .collect::<Vec<_>>();
        // The pages a grow adds are fresh pages of the mapping: a guard on the
        // last page does not extend to them.
        let extension_state = old_states
            .last()
            .copied()
            .flatten()
            .expect("nonempty mapped range has a last page")
            .unguarded();
        // A file mapping's offsets move with it, and a grown one continues its
        // file past the last page, as Linux grows the file mapping.
        let old_offsets = (old_first..=old_last)
            .map(|page| access.file_pages.get(&page).copied())
            .collect::<Vec<_>>();
        // Shared anonymous memory stays shared where it moves, and a grown
        // mapping is shared like its last page.
        let old_shared_anonymous = (old_first..=old_last)
            .map(|page| access.shared_anonymous_pages.contains(&page))
            .collect::<Vec<_>>();
        // A moved mapping is the same mapping, and so are the pages a shrink
        // keeps. The pages a grow adds are new, as on Linux, where they are
        // fresh pages: they take an incarnation of their own, as a new mapping
        // does, so a page that a shrink removed and a grow brought back is not
        // the page it replaced (a vfork write-back compares them).
        let old_incarnations = (old_first..=old_last)
            .map(|page| access.mapping_incarnations.get(&page).copied())
            .collect::<Vec<_>>();
        let grown_incarnation =
            (new_last - new_first > old_last - old_first).then(fresh_mapping_incarnation);
        // The pages a grow adds belong to the mapping they grow, and so name
        // what it maps (`MappingIdentity`).
        let grown_identity = access.identity_of(old_last);
        for page in old_first..=old_last {
            access.pages.remove(&page);
            access.file_pages.remove(&page);
            access.shared_anonymous_pages.remove(&page);
            access.set_mapping_incarnation(page, None);
            if !access
                .reservations
                .get(&page)
                .is_some_and(|kind| kind.permanent())
            {
                access.reservations.remove(&page);
            }
        }
        for (index, page) in (new_first..=new_last).enumerate() {
            let state = old_states
                .get(index)
                .copied()
                .flatten()
                .unwrap_or(extension_state);
            access.pages.insert(page, state);
            let offset = match old_offsets.get(index) {
                Some(offset) => *offset,
                None => old_offsets.last().copied().flatten().and_then(|last| {
                    last.checked_add((index + 1 - old_offsets.len()) as u64 * PAGE_SIZE as u64)
                }),
            };
            // The destination's old provenance goes: a page that is no longer
            // a file's keeps no offset.
            match offset {
                Some(offset) => access.file_pages.insert(page, offset),
                None => access.file_pages.remove(&page),
            };
            let shared_anonymous = old_shared_anonymous
                .get(index)
                .or(old_shared_anonymous.last())
                .copied()
                .unwrap_or(false);
            if shared_anonymous {
                access.shared_anonymous_pages.insert(page);
            } else {
                access.shared_anonymous_pages.remove(&page);
            }
            access.set_mapping_incarnation(
                page,
                old_incarnations
                    .get(index)
                    .copied()
                    .unwrap_or(grown_incarnation),
            );
            if !access
                .reservations
                .get(&page)
                .is_some_and(|kind| kind.permanent())
            {
                let kind = old_kinds
                    .get(index)
                    .copied()
                    .unwrap_or(*old_kinds.last().unwrap());
                // A low exposed supervisor page may supply the original user
                // policy; its physical reservation does not move with bytes.
                access.reservations.insert(
                    page,
                    if kind.permanent() {
                        RegionKind::Mmap
                    } else {
                        kind
                    },
                );
            }
        }
        access.grow_identity(new_first, new_last, grown_identity, grown_incarnation);
        Ok(())
    }

    /// Copies bytes from guest memory into a host buffer.
    // TODO-HUMAN-REVIEW(PR-132): Review user-map enforcement on this public API.
    pub fn read(&self, guest_address: u64, destination: &mut [u8]) -> Result<()> {
        self.with_copy(|copy| {
            let physical = self.translate_user(guest_address, destination.len())?;
            self.checked_offset(physical, destination.len())?;
            if self.user().user_accessible_prefix_admitted(
                guest_address,
                destination.len(),
                copy,
            )? != destination.len()
            {
                return Err(Error::GuestMemoryAccessDenied {
                    address: guest_address,
                    length: destination.len(),
                });
            }
            self.read_raw_admitted(physical, destination, copy)
        })
    }

    // TODO-HUMAN-REVIEW(PR-132): Review internal copies that bypass the user map.
    pub fn read_raw(&self, guest_address: u64, destination: &mut [u8]) -> Result<()> {
        self.with_copy(|copy| self.read_raw_admitted(guest_address, destination, copy))
    }

    fn read_raw_admitted(
        &self,
        guest_address: u64,
        destination: &mut [u8],
        _copy: &CopyAccess,
    ) -> Result<()> {
        let offset = self.checked_offset(guest_address, destination.len())?;
        let chunks = self.mapping.host_chunks(offset, destination.len());
        #[cfg(any(test, feature = "test-support"))]
        if let Some(observe) = &self.test_backing_contention {
            // Record a real failed lock attempt while the actual short-copy
            // admission remains owned. The normal blocking lock below is
            // unchanged; successful or poisoned probes do not report waiting.
            let contended = matches!(
                self.mapping.slice.backing.host_access.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            );
            if contended {
                observe();
            }
        }
        self.read_host_chunks(&chunks, guest_address, destination)
    }

    /// Copies bytes from a host slice into guest memory.
    // TODO-HUMAN-REVIEW(PR-132): Review user-map enforcement on this public API.
    pub fn write(&mut self, guest_address: u64, source: &[u8]) -> Result<()> {
        self.with_copy(|copy| {
            let physical = self.translate_user(guest_address, source.len())?;
            self.checked_offset(physical, source.len())?;
            if self
                .user()
                .user_accessible_prefix_admitted(guest_address, source.len(), copy)?
                != source.len()
            {
                return Err(Error::GuestMemoryAccessDenied {
                    address: guest_address,
                    length: source.len(),
                });
            }
            self.write_raw_admitted(physical, source, copy)
        })
    }

    #[cfg(test)]
    pub(crate) fn copy_to_user(&self, guest_address: u64, source: &[u8]) -> Result<()> {
        self.user().copy_to_user(guest_address, source)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn put_user_i32(&self, guest_address: u64, value: i32) -> Result<()> {
        self.user().put_user_i32(guest_address, value)
    }

    /// Copies and returns the writable prefix while retaining the permission
    /// lock through the copy. Callers that consume a stream must advance only
    /// by this actual count, including a partial fault.
    #[cfg(test)]
    pub(crate) fn copy_to_user_prefix(&self, guest_address: u64, source: &[u8]) -> Result<usize> {
        self.user().copy_to_user_prefix(guest_address, source)
    }

    // TODO-HUMAN-REVIEW(PR-132): Review internal copies that bypass the user map.
    pub fn write_raw(&self, guest_address: u64, source: &[u8]) -> Result<()> {
        self.with_copy(|copy| self.write_raw_admitted(guest_address, source, copy))
    }

    /// `read_raw` then `write_raw`, under one admission instead of two.
    ///
    /// Between the read and the write this keeps the refusal checkpoint the
    /// two separate calls had: after a successful read it checks for a
    /// recorded or deferred failure (as `read_raw`'s completion did) and
    /// then for a gate failure under the gate lock (as `write_raw`'s
    /// admission did, serialized with failure publication), and on a
    /// failure it returns that failure without writing. A read error
    /// returns exactly as `read_raw`'s, before anything is written. What one
    /// admission removes is the gate's other refusal at the write: a close
    /// begun after the read can no longer park the write until the gate
    /// reopens, because a close cannot complete while this copy is
    /// admitted; the write then sees the image the read saw.
    pub(crate) fn read_then_write_raw(
        &self,
        read_address: u64,
        destination: &mut [u8],
        write_address: u64,
        source: &[u8],
    ) -> Result<()> {
        let copy = self.copy_access()?;
        let read = self.read_raw_admitted(read_address, destination, &copy);
        let result = match read {
            Err(error) => Err(error),
            Ok(()) => {
                #[cfg(any(test, feature = "test-support"))]
                if let Some(between) = &self.test_between_read_and_write {
                    between();
                }
                let checkpoint = self.check_copy_failure().and_then(|()| {
                    self.mapping
                        .entry_gate
                        .admit_operation()
                        .map_err(|failure| failure.error())
                });
                if let Err(failure) = checkpoint {
                    // As `read_raw` returning its failure after its copy
                    // retired, or `write_raw` refused at admission.
                    drop(copy);
                    return Err(failure);
                }
                self.write_raw_admitted(write_address, source, &copy)
            }
        };
        // The completion checks of `with_copy`, for whichever operation ran last.
        let prior = self.check_copy_failure();
        drop(copy);
        let result = result.map_err(|error| self.capture_shared_file_error(error));
        prior?;
        self.check_copy_failure()?;
        result
    }

    /// `read_raw` of `destination`, then, under the same admission, an
    /// attempt to read `speculative` too. The first read is exactly
    /// `read_raw`, errors included. The second is only an attempt: if it
    /// fails, its error is dropped (it never reaches
    /// `capture_shared_file_error`) and it reports false, so a caller that
    /// later needs those bytes must read them again through an ordinary
    /// admission. Returns the mapping generation the admission saw; no
    /// publication can change the mapping while an admission is held, so
    /// both reads observe that generation.
    pub fn read_raw_and_try_read(
        &self,
        guest_address: u64,
        destination: &mut [u8],
        speculative_address: u64,
        speculative: &mut [u8],
    ) -> Result<(crate::entry::MappingGeneration, bool)> {
        self.with_copy(|copy| {
            self.read_raw_admitted(guest_address, destination, copy)?;
            let read = self
                .read_raw_admitted(speculative_address, speculative, copy)
                .is_ok();
            Ok((copy.generation(), read))
        })
    }

    /// The checks an admitted copy makes before and after it runs (a
    /// recorded gate failure, or a shared-file failure deferred behind a
    /// notification scope), without admitting a copy. For a caller that
    /// reuses bytes an earlier admission already read.
    pub fn check_copy_failures(&self) -> Result<()> {
        self.check_copy_failure()
    }

    /// Attempts one short copy without parking the calling executor. A closed
    /// gate returns None before inspecting layout or taking a backing lock.
    /// The owner must subscribe, recheck its stop predicates and await before
    /// retrying; None is neither a completed copy nor a guest memory fault.
    pub(crate) fn try_write_raw(&self, guest_address: u64, source: &[u8]) -> Result<Option<()>> {
        self.check_copy_failure()?;
        let Some(copy) = self
            .mapping
            .entry_gate
            .try_copy_lazy(|| self.entry_origin())
            .map_err(|failure| failure.error())?
        else {
            return Ok(None);
        };
        let copy = MemoryCopyAccess::new(self, copy);
        let result = self.write_raw_admitted(guest_address, source, &copy);
        let prior = self.check_copy_failure();
        drop(copy);
        let result = result.map_err(|error| self.capture_shared_file_error(error));
        prior?;
        self.check_copy_failure()?;
        result.map(Some)
    }

    fn write_raw_admitted(
        &self,
        guest_address: u64,
        source: &[u8],
        _copy: &CopyAccess,
    ) -> Result<()> {
        let offset = self.checked_offset(guest_address, source.len())?;
        let chunks = self.mapping.host_chunks(offset, source.len());
        self.write_host_chunks(&chunks, guest_address, source)
    }

    /// Write through pointers already resolved under the caller's applicable
    /// address-space guard. Keeping resolution separate lets permission-aware
    /// copyout retain that guard through the actual write without re-locking.
    fn write_host_chunks(&self, chunks: &[HostChunk], address: u64, source: &[u8]) -> Result<()> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(observed) = &self.test_user_copy_backing_wait {
            // Passive observation of an actual failed lock attempt. The test
            // controller can inspect the still-owned permission guard without
            // introducing a callback under a copy token or memory lock.
            if matches!(
                self.mapping.slice.backing.host_access.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ) {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _guard = self
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        let mut copied = 0;
        for chunk in chunks {
            let local = unsafe { source.as_ptr().add(copied).cast_mut() };
            match chunk.backing.kind {
                BackingKind::OrdinaryFile { .. } => {
                    self.copy_file_chunk(chunk, local, true, address, source.len(), copied)?
                }
                BackingKind::Fixed | BackingKind::SharedAnonymous => unsafe {
                    std::ptr::copy_nonoverlapping(local, chunk.mapping.as_ptr(), chunk.length);
                },
            }
            copied += chunk.length;
        }
        debug_assert_eq!(copied, source.len());
        Ok(())
    }
    /// Zeros a range of user addresses, as [`GuestMemory::write`] writes one.
    // TODO-HUMAN-REVIEW(PR-132): Review user-map enforcement on this public API.
    pub fn zero(&mut self, guest_address: u64, length: usize) -> Result<()> {
        self.with_copy(|copy| {
            let physical = self.translate_user(guest_address, length)?;
            self.checked_offset(physical, length)?;
            if self
                .user()
                .user_accessible_prefix_admitted(guest_address, length, copy)?
                != length
            {
                return Err(Error::GuestMemoryAccessDenied {
                    address: guest_address,
                    length,
                });
            }
            self.zero_raw_admitted(physical, length, copy)
        })
    }

    // TODO-HUMAN-REVIEW(PR-132): Review internal copies that bypass the user map.
    pub fn zero_raw(&self, guest_address: u64, length: usize) -> Result<()> {
        self.with_copy(|copy| self.zero_raw_admitted(guest_address, length, copy))
    }

    fn zero_raw_admitted(
        &self,
        guest_address: u64,
        length: usize,
        _copy: &CopyAccess,
    ) -> Result<()> {
        let offset = self.checked_offset(guest_address, length)?;
        let chunks = self.mapping.host_chunks(offset, length);
        let _guard = self
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        let mut zeroed = 0;
        let mut zeros = [0_u8; PAGE_SIZE];
        for chunk in chunks {
            match chunk.backing.kind {
                BackingKind::OrdinaryFile { .. } => {
                    debug_assert!(chunk.length <= zeros.len());
                    self.copy_file_chunk(
                        &chunk,
                        zeros.as_mut_ptr(),
                        true,
                        guest_address,
                        length,
                        zeroed,
                    )?;
                }
                BackingKind::Fixed | BackingKind::SharedAnonymous => unsafe {
                    std::ptr::write_bytes(chunk.mapping.as_ptr(), 0, chunk.length);
                },
            }
            zeroed += chunk.length;
        }
        debug_assert_eq!(zeroed, length);
        Ok(())
    }

    /// Zeroes `[guest_address, guest_address + length)` as [`Self::zero_raw`]
    /// does, but discards whole pages with [`Self::discard_pages`] instead of
    /// writing them, so a range the guest never touches again costs the host
    /// no memory. Linux only reserves address space for a new anonymous
    /// mapping; writing zeros over it made every reserved byte resident, so a
    /// runtime's large PROT_NONE reservations cost their full size.
    ///
    /// A range shorter than [`LAZY_ZERO_MIN_BYTES`], or not whole pages, is
    /// written with zeros: a page discarded here is refaulted on its next
    /// touch, and for a small mapping the guest maps, touches and unmaps over
    /// and over (as malloc above glibc's mmap threshold does) that refault
    /// costs more than rewriting the resident page. Measured under KVM, 5000
    /// rounds of a 256 KiB mapping took 2.67 s of CPU written and 3.75 s
    /// discarded (<https://github.com/rrnewton/reverie/issues/1058>).
    ///
    /// A range that holds a retained shared view (an ordinary-file or shared
    /// anonymous mapping) is refused with [`Error::SharedFileCapability`] and
    /// nothing is changed. Such views are retired by publication, and both
    /// discarding and writing zeros would zero the shared object for every
    /// other holder; [`Self::discard_pages`] refuses them too, but inside its
    /// copy access, which poisons this memory's entry gate. mmap and munmap
    /// send ranges that hold one to the shared-file paths before they get
    /// here, so the refusal is a guard, not a path either takes.
    pub fn zero_lazily(&self, guest_address: u64, length: usize) -> Result<()> {
        if self.range_contains_retained_shared(guest_address, length) {
            return Err(Error::SharedFileCapability {
                operation: "zero lazily",
                reason: "the range holds a retained shared view, which only publication retires",
            });
        }
        if length >= LAZY_ZERO_MIN_BYTES
            && guest_address.is_multiple_of(PAGE_SIZE as u64)
            && length.is_multiple_of(PAGE_SIZE)
        {
            self.discard_pages(guest_address, length)
        } else {
            self.zero_raw(guest_address, length)
        }
    }

    /// Discards complete host pages while preserving this mapping's identity.
    ///
    /// Every mapping of this backing range observes zero-filled pages after
    /// the discard. Callers must stop all vCPUs in every VM that can access
    /// the backing range, including through another mapping, just as they
    /// must for [`Self::zero_raw`].
    pub fn discard_pages(&self, guest_address: u64, length: usize) -> Result<()> {
        self.with_copy(|copy| self.discard_pages_admitted(guest_address, length, copy))
    }

    fn discard_pages_admitted(
        &self,
        guest_address: u64,
        length: usize,
        _copy: &CopyAccess,
    ) -> Result<()> {
        let offset = self.checked_offset(guest_address, length)?;
        if length == 0 {
            return Ok(());
        }
        if !guest_address.is_multiple_of(PAGE_SIZE as u64) || !length.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidMemoryLayout {
                guest_base: guest_address,
                size: length,
            });
        }
        let chunks = self.mapping.host_chunks(offset, length);
        if chunks
            .iter()
            .any(|chunk| chunk.backing.kind.retained_shared())
        {
            // Discarding would zero the shared object for every other holder.
            return Err(Error::SharedFileCapability {
                operation: "discard pages",
                reason: "ordinary-file and shared anonymous views must be physically retired before reset",
            });
        }
        let _guard = self
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        // Once a page has a backing of its own, the range comes back one chunk
        // per page; an exec's discard of the whole user range then made one
        // call per page of the arena. Consecutive chunks of one backing at
        // consecutive host addresses go in one call instead.
        let mut chunks = chunks.into_iter().peekable();
        while let Some(first) = chunks.next() {
            let mut run = vec![first];
            while let Some(next) = chunks.peek() {
                let last = run.last().expect("a run has a chunk");
                if !Arc::ptr_eq(&next.backing, &last.backing)
                    || last.mapping.as_ptr().addr() + last.length != next.mapping.as_ptr().addr()
                {
                    break;
                }
                run.push(chunks.next().expect("peeked"));
            }
            let address = run[0].mapping.as_ptr().expose_provenance();
            let length: usize = run.iter().map(|chunk| chunk.length).sum();
            #[cfg(test)]
            tests::note_discard_call(length);
            // SAFETY: checked_offset proved that every page of the run lies in a
            // live MAP_SHARED memfd view, and the run's chunks are consecutive
            // in host addresses. madvise consumes only its numeric address
            // range; Rust dereferences below retain each chunk's exact mmap
            // pointer.
            let result = unsafe {
                libc::madvise(
                    std::ptr::with_exposed_provenance_mut::<u8>(address).cast(),
                    length,
                    libc::MADV_REMOVE,
                )
            };
            if result != 0 {
                // MADV_REMOVE is an optimization. Preserve reset semantics on
                // kernels that reject it by zeroing each exact mapping chunk.
                for chunk in &run {
                    // SAFETY: host_chunks supplied the current pointer and
                    // length, and the host-access guard serializes this write.
                    unsafe {
                        std::ptr::write_bytes(chunk.mapping.as_ptr(), 0, chunk.length);
                    }
                }
            }
        }
        Ok(())
    }

    /// Mirror current writable guest pages into a bounded kernel-only alias.
    /// Invalid and protected addresses remain PROT_NONE so the actual syscall
    /// decides whether it needs to touch them, including at EOF or zero count.
    pub(crate) fn writable_alias(&self, address: u64, length: usize) -> Result<UserWriteAlias<'_>> {
        // Retire the short copy before taking either alias lock: retirement
        // notifies subscribers synchronously and their wakers may read memory.
        // The retained operand still prevents a publication over its range,
        // the bytes the syscall may write. `address` is a user address: its
        // pages translate to the arena bytes the syscall may write, under the
        // copy, which no publication passes.
        let retained = self.with_copy(|copy| {
            let range = self.user_arena_range(address, length);
            self.mapping
                .entry_gate
                .retain_operand_with(copy, range, || self.entry_origin())
                .map_err(|failure| failure.error())
        })?;
        let mut alias = UserWriteAlias {
            mapping: None,
            offset: address as usize % PAGE_SIZE,
            memory: self,
            host_access: None,
            permissions: None,
            retained: Some(retained),
        };
        let result = (|| {
            // Match permission-aware copyout's lock order. Keeping both guards
            // through the syscall prevents stale mprotect/munmap permissions
            // and simultaneous Rust dereferences of kernel-written memory.
            alias.permissions = Some(
                self.mapping
                    .address_space
                    .lock()
                    .expect("guest memory access map lock poisoned"),
            );
            alias.host_access = Some(
                self.mapping
                    .slice
                    .backing
                    .host_access
                    .lock()
                    .expect("guest memory lock poisoned"),
            );
            let permissions = alias.permissions.as_ref().unwrap();
            let offset = alias.offset;
            let mapping_length = if length == 0 {
                0
            } else {
                offset
                    .checked_add(length)
                    .and_then(|size| size.checked_add(PAGE_SIZE - 1))
                    .map(|size| size & !(PAGE_SIZE - 1))
                    .ok_or(Error::GuestMemoryAccessDenied { address, length })?
            };
            let mut extents: Vec<WriteAliasExtent> = Vec::new();
            let first_page = address - offset as u64;
            for alias_offset in (0..mapping_length).step_by(PAGE_SIZE) {
                let Some(page_address) = first_page.checked_add(alias_offset as u64) else {
                    break;
                };
                let Ok((physical, _)) = permissions.user_extent(page_address, PAGE_SIZE) else {
                    continue;
                };
                let page = physical / PAGE_SIZE as u64;
                if !permissions.permits_user_page(physical, Access::Write) {
                    continue;
                }
                let slice = match permissions.backing_pages.get(&page) {
                    Some(installed) => installed._slice.clone(),
                    None => BackingSlice {
                        backing: self.mapping.slice.backing.clone(),
                        offset: self.mapping.slice.offset + (physical - self.guest_base()) as usize,
                        length: PAGE_SIZE,
                    },
                };
                if let Some(last) = extents.last_mut()
                    && last.offset + last.slice.length == alias_offset
                    && Arc::ptr_eq(&last.slice.backing, &slice.backing)
                    && last.slice.offset + last.slice.length == slice.offset
                {
                    last.slice.length += slice.length;
                } else {
                    extents.push(WriteAliasExtent {
                        offset: alias_offset,
                        slice,
                    });
                }
            }
            if mapping_length == 0 {
                // The unowned sentinel still retains admission and both locks.
                return Ok(());
            }
            // Preallocate both the normal owner and its terminal ledger link
            // before acquiring any address that might later refuse retirement.
            alias.mapping = Some(Box::new(WriteAliasMapping {
                address: 0,
                length: mapping_length,
                ambiguous: None,
                mapping_errno: None,
                unexpected: None,
                unexpected_bounds_valid: false,
                owned: [None; 3],
                cleanup: [None; 3],
                _extents: extents,
                next: None,
            }));
            let mapping = alias.mapping.as_mut().unwrap();
            // SAFETY: this anonymous inaccessible reservation owns no guest
            // bytes; shared extents below replace only its own pages.
            let reservation = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    mapping_length,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if reservation == libc::MAP_FAILED {
                return Err(Error::MemoryMapping(io::Error::last_os_error()));
            }
            mapping.address = reservation.expose_provenance();
            mapping.owned[0] = Some(WriteAliasRange {
                address: mapping.address,
                length: mapping_length,
            });
            for index in 0..mapping._extents.len() {
                let extent = &mapping._extents[index];
                let offset = extent.offset;
                let length = extent.slice.length;
                let target = mapping.address + offset;
                // SAFETY: this range is still ours and the memfd slice remains
                // retained. Atomic MAP_FIXED replacement does not expose a
                // successful-path hole to another ordinary host allocator.
                let installed = unsafe {
                    libc::mmap(
                        std::ptr::with_exposed_provenance_mut::<libc::c_void>(target),
                        length,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_SHARED | libc::MAP_FIXED,
                        extent.slice.backing.fd.as_raw_fd(),
                        extent.slice.offset as libc::off_t,
                    )
                };
                if installed == libc::MAP_FAILED {
                    let error = io::Error::last_os_error();
                    // Linux 5.15 mmap_region and Linux 7.1 __mmap_setup /
                    // __mmap_new_vma / vms_abort_munmap_vmas can leave a gap
                    // after a failed fixed replacement. It may already have a
                    // foreign occupant. Earlier failures can retain the old
                    // reservation. Never unmap or retry this ambiguous target.
                    mapping.lose_fixed_target(offset, length, error.raw_os_error());
                    return Err(Error::MemoryMapping(error));
                }
                if installed.expose_provenance() != target {
                    // MAP_FIXED must return its exact target. Partition a
                    // defensive positive result into disjoint owned ranges,
                    // excluding the requested ambiguous interval throughout.
                    mapping.lose_fixed_target(offset, length, None);
                    mapping.note_unexpected_address(installed.expose_provenance(), length);
                    return Err(Error::MemoryMapping(io::Error::other(
                        UNEXPECTED_WRITE_ALIAS_ADDRESS,
                    )));
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            return Err(alias.fail(error));
        }
        // A preparation notification may have poisoned admission. Retire first
        // so the returned failure includes any newly refused cleanup as well.
        if let Err(primary) = self.check_copy_failure() {
            return Err(alias.finish().err().unwrap_or(primary));
        }
        Ok(alias)
    }

    pub fn host_address(&self) -> u64 {
        self.mapping.base_address as u64
    }

    /// Where `length` bytes of the boot area at `address` are in this process.
    pub(crate) fn boot_area(&self, address: u64, length: usize) -> Result<*mut u8> {
        let offset = self.checked_offset(address, length)?;
        if address + length as u64 > crate::layout::BOOT_RESERVED_END {
            return Err(Error::InvalidGuestAddress {
                address,
                length,
                guest_base: self.mapping.guest_base,
                guest_end: crate::layout::BOOT_RESERVED_END,
            });
        }
        Ok(std::ptr::with_exposed_provenance_mut(
            self.mapping.base_address + offset,
        ))
    }

    fn checked_offset(&self, guest_address: u64, length: usize) -> Result<usize> {
        let relative = guest_address.checked_sub(self.mapping.guest_base);
        let length_u64 = u64::try_from(length).expect("usize must fit in u64 on x86-64");
        let end = relative.and_then(|offset| offset.checked_add(length_u64));
        if end.is_none_or(|end| end > self.mapping.slice.length as u64) {
            return Err(Error::InvalidGuestAddress {
                address: guest_address,
                length,
                guest_base: self.mapping.guest_base,
                guest_end: self.mapping.guest_base + self.mapping.slice.length as u64,
            });
        }
        Ok(relative.unwrap() as usize)
    }

    /// The arena byte range of the guest-physical range
    /// `[guest_address, guest_address + length)`, clipped to the arena: what
    /// a host operation on that range may touch here. Empty where none of it
    /// lies in the arena.
    fn arena_range(&self, guest_address: u64, length: usize) -> std::ops::Range<usize> {
        let start = guest_address.max(self.mapping.guest_base);
        let end = guest_address
            .saturating_add(length as u64)
            .min(self.mapping.guest_base + self.mapping.slice.length as u64);
        if start >= end {
            return 0..0;
        }
        let relative = |address: u64| (address - self.mapping.guest_base) as usize;
        relative(start)..relative(end)
    }

    /// The arena byte range a host operation on user `[address, address +
    /// length)` may touch: from the first to the last byte of that range's
    /// pages that translate to guest-physical memory (identity addresses or a
    /// window's), whole pages, and across the gap where the range spans
    /// several windows. Empty for an empty range, and where no page
    /// translates.
    fn user_arena_range(&self, address: u64, length: usize) -> std::ops::Range<usize> {
        if length == 0 {
            return 0..0;
        }
        let hull = self
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .user_physical_hull(address, address.saturating_add(length as u64));
        match hull {
            Some((low, high)) => self.arena_range(low, (high - low) as usize),
            None => 0..0,
        }
    }

    fn checked_page_range(&self, guest_address: u64, length: u64) -> Result<Option<(u64, u64)>> {
        if length == 0 {
            return Ok(None);
        }
        let length = usize::try_from(length).map_err(|_| Error::InvalidGuestAddress {
            address: guest_address,
            length: usize::MAX,
            guest_base: self.guest_base(),
            guest_end: self.guest_end(),
        })?;
        self.checked_offset(guest_address, length)?;
        let first_page = guest_address / PAGE_SIZE as u64;
        let last_page = (guest_address + length as u64 - 1) / PAGE_SIZE as u64;
        Ok(Some((first_page, last_page)))
    }

    // TODO-HUMAN-REVIEW(PR-132): Review partial user-range validation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn user_accessible_prefix(&self, guest_address: u64, length: usize) -> Result<usize> {
        self.user().user_accessible_prefix(guest_address, length)
    }

    /// Returns the writable prefix of a guest userspace range.
    #[cfg(test)]
    pub(crate) fn user_writable_prefix(&self, guest_address: u64, length: usize) -> Result<usize> {
        self.user().user_writable_prefix(guest_address, length)
    }
}

impl PendingBackingPage<'_> {
    /// Replace the stable HVA page and bind it to the next gate generation.
    /// Linux KVM specifies that mmap changes to a registered userspace memory
    /// region are reflected immediately; keeping every vCPU outside KVM_RUN
    /// makes the transition one deterministic boundary for all VMs sharing the
    /// Mapping. MAP_FIXED failure is terminal because the previous host mapping
    /// may already have been disturbed.
    // Not used outside tests yet: the generation-bound page publisher is not activated by guest mappings yet.
    pub fn publish(mut self, closed: &mut Closed) -> Result<MappingGeneration> {
        let gate = self.memory.entry_gate();
        if !closed.belongs_to(&gate) {
            return Err(Error::MappingPublicationGateMismatch);
        }
        let page = self.page;
        let expected_generation = self.expected_generation;
        let slice = self.slice.take().unwrap();
        let mapping = &self.memory.mapping;
        let offset = usize::try_from(
            page.checked_mul(PAGE_SIZE as u64)
                .and_then(|address| address.checked_sub(mapping.guest_base))
                .expect("staged page remains inside its mapping"),
        )
        .expect("mapping offset must fit usize");
        let origin = self.memory.entry_origin();
        let memory = self.memory;
        let allocation = self._allocation;
        let (mut prepared, ledger) = {
            let old = mapping.address_space.lock().unwrap();
            let mut prepared = old.clone();
            prepared.backing_pages.insert(
                page,
                InstalledBackingPage {
                    _generation: expected_generation,
                    _slice: slice.clone(),
                    mapping: mapping.original_pages[offset / PAGE_SIZE],
                },
            );
            let ledger = self.memory.prepare_mapping_retirement(&prepared, &old);
            (prepared, ledger)
        };
        let generation = closed
            .publish(
                origin,
                expected_generation,
                offset..offset + PAGE_SIZE,
                move |generation| {
                    let outcome = (|| {
                        let mut ownership = mapping.retirement.lock().unwrap();
                        *ownership = Some(ledger);
                        let target_address = mapping.base_address + offset;
                        // All cleanup authority and metadata nodes are already
                        // allocated. The target becomes ambiguous on any failure.
                        ownership
                            .as_mut()
                            .unwrap()
                            .lose_fixed_target(offset, PAGE_SIZE, None);
                        let installed = memory.map_shared_image(
                            target_address,
                            &slice,
                            libc::PROT_READ | libc::PROT_WRITE,
                        );
                        let installed = match installed {
                            Ok(installed) => installed,
                            Err(error) => {
                                ownership.as_mut().unwrap().mapping_errno = error.raw_os_error();
                                return Err(Error::MemoryMapping(error));
                            }
                        };
                        if installed.expose_provenance() != target_address {
                            ownership
                                .as_mut()
                                .unwrap()
                                .note_unexpected_address(installed.expose_provenance(), PAGE_SIZE);
                            return Err(Error::MemoryMapping(io::Error::other(
                                "MAP_FIXED installed a guest page at an unexpected address",
                            )));
                        }
                        let owner = ownership.as_mut().unwrap();
                        owner.ambiguous = None;
                        owner.owned = [
                            Some(WriteAliasRange {
                                address: mapping.base_address,
                                length: mapping.slice.length,
                            }),
                            None,
                            None,
                        ];
                        // The page's entry was inserted above, which noted
                        // the page and unshared the map, so this edit
                        // allocates nothing.
                        let page_state = prepared.backing_pages.get_mut(&page).unwrap();
                        page_state._generation = generation;
                        page_state.mapping =
                            NonNull::new(installed.cast()).expect("nonzero fixed arena");
                        *mapping.address_space.lock().unwrap() = prepared;
                        Ok(InstalledMapping::new(generation))
                    })();
                    drop(allocation);
                    outcome
                },
            )
            .map_err(|failure| failure.error())?;
        Ok(generation)
    }
}

impl UserMemory {
    fn translate_admitted(&self, address: u64, length: usize, _copy: &CopyAccess) -> Result<u64> {
        self.memory
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned")
            .translate(address, length)
    }

    fn read_translated_raw_admitted(
        &self,
        address: u64,
        destination: &mut [u8],
        copy: &CopyAccess,
    ) -> Result<()> {
        let physical = self.translate_admitted(address, destination.len(), copy)?;
        self.memory.read_raw_admitted(physical, destination, copy)
    }

    fn write_translated_raw_admitted(
        &self,
        address: u64,
        source: &[u8],
        copy: &CopyAccess,
    ) -> Result<()> {
        let physical = self.translate_admitted(address, source.len(), copy)?;
        self.memory.write_raw_admitted(physical, source, copy)
    }

    /// Tool scratch is initialized before it is temporarily exposed to the
    /// injected syscall. Preserve that existing privileged staging operation.
    pub fn write_injection(&self, address: u64, source: &[u8]) -> Result<()> {
        self.memory
            .with_copy(|copy| self.write_translated_raw_admitted(address, source, copy))
    }

    pub fn host_operand(&self, address: u64, length: usize) -> Result<HostMemoryOperand> {
        self.memory
            .with_copy(|copy| self.host_operand_admitted(address, length, copy))
    }

    /// Mirror current writable guest pages into a bounded kernel-only alias.
    /// See [`GuestMemory::writable_alias`].
    #[cfg(test)]
    pub(crate) fn writable_alias(&self, address: u64, length: usize) -> Result<UserWriteAlias<'_>> {
        self.memory.writable_alias(address, length)
    }

    fn host_operand_admitted(
        &self,
        address: u64,
        length: usize,
        copy: &CopyAccess,
    ) -> Result<HostMemoryOperand> {
        // The accessible probe, including its actual read. Futex words add
        // their own check before this, in `futex_operand`.
        let mut probe = vec![0; length];
        self.read_admitted(address, &mut probe, copy)?;
        self.retain_translated_range_admitted(address, length, copy)
    }

    /// A futex word: the readable probe `host_operand` makes, plus, where
    /// the command stores, the writable check in the same admission. The
    /// retained arena address is the word's one address, and no lock stays
    /// held across the host call.
    pub fn futex_operand(&self, address: u64, stores: bool) -> Result<HostMemoryOperand> {
        self.memory.with_copy(|copy| {
            if stores && self.user_writable_prefix_admitted(address, 4, copy)? != 4 {
                return Err(Error::GuestMemoryAccessDenied { address, length: 4 });
            }
            self.host_operand_admitted(address, 4, copy)
        })
    }

    /// Retain a range already admitted by the caller's exact copy/check. This
    /// adds no second permission observation before a best-effort clear-TID wake.
    pub fn retain_translated_range(
        &self,
        address: u64,
        length: usize,
    ) -> Result<HostMemoryOperand> {
        self.memory
            .with_copy(|copy| self.retain_translated_range_admitted(address, length, copy))
    }

    fn retain_translated_range_admitted(
        &self,
        address: u64,
        length: usize,
        copy: &CopyAccess,
    ) -> Result<HostMemoryOperand> {
        let physical = self.translate_admitted(address, length, copy)?;
        let offset = self.memory.checked_offset(physical, length)?;
        let retained = self
            .memory
            .mapping
            .entry_gate
            .retain_operand_with(copy, offset..offset + length, || self.memory.entry_origin())
            .map_err(|failure| failure.error())?;
        Ok(HostMemoryOperand {
            _memory: self.memory.clone(),
            _retained: retained,
            address: (self.memory.host_address() as usize) + offset,
            _length: length,
        })
    }
    pub fn read(&self, guest_address: u64, destination: &mut [u8]) -> Result<()> {
        self.memory
            .with_copy(|copy| self.read_admitted(guest_address, destination, copy))
    }

    fn read_admitted(
        &self,
        guest_address: u64,
        destination: &mut [u8],
        copy: &CopyAccess,
    ) -> Result<()> {
        self.translate_admitted(guest_address, destination.len(), copy)?;
        if self.user_accessible_prefix_admitted(guest_address, destination.len(), copy)?
            != destination.len()
        {
            return Err(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length: destination.len(),
            });
        }
        self.read_translated_raw_admitted(guest_address, destination, copy)
    }

    pub fn write(&mut self, guest_address: u64, source: &[u8]) -> Result<()> {
        self.memory
            .with_copy(|copy| self.write_admitted(guest_address, source, copy))
    }

    fn write_admitted(&self, guest_address: u64, source: &[u8], copy: &CopyAccess) -> Result<()> {
        self.translate_admitted(guest_address, source.len(), copy)?;
        if self.user_accessible_prefix_admitted(guest_address, source.len(), copy)? != source.len()
        {
            return Err(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length: source.len(),
            });
        }
        self.write_translated_raw_admitted(guest_address, source, copy)
    }

    pub fn copy_to_user(&self, guest_address: u64, source: &[u8]) -> Result<()> {
        self.write_user(guest_address, source, Copyout::Prefix)
    }

    pub(crate) fn put_user_i16(&self, guest_address: u64, value: i16) -> Result<()> {
        self.write_user(guest_address, &value.to_ne_bytes(), Copyout::AtomicScalar)
    }

    pub fn put_user_i32(&self, guest_address: u64, value: i32) -> Result<()> {
        self.write_user(guest_address, &value.to_ne_bytes(), Copyout::AtomicScalar)
    }

    /// Linux's eight-byte `put_user` as `gettimeofday(2)` and `time(2)` use
    /// it: stores all of `value` only when every byte is on a writable user
    /// page, and otherwise stores nothing. Unlike [`Self::put_user_i32`], a
    /// writable shared-file destination is supported, through the same
    /// fault-contained file copy that [`Self::copy_to_user`] and
    /// [`Self::write`] use. A fault in that copy (a truncated file) is the
    /// terminal `SharedFileCopy` failure those report, not EFAULT.
    pub(crate) fn store_user_u64(&self, guest_address: u64, value: u64) -> Result<()> {
        self.write_user(guest_address, &value.to_ne_bytes(), Copyout::Whole)
    }

    pub fn copy_to_user_prefix(&self, guest_address: u64, source: &[u8]) -> Result<usize> {
        self.write_user_prefix(guest_address, source, Copyout::Prefix)
    }

    /// Copy the readable prefix under one admission and one permission/backing
    /// transaction. Unlike a separate probe followed by read, mappings cannot
    /// change between deciding the prefix and consuming its actual bytes.
    pub fn copy_from_user_prefix(
        &self,
        guest_address: u64,
        destination: &mut [u8],
    ) -> Result<usize> {
        self.memory.with_copy(|copy| {
            if destination.is_empty() {
                return Ok(0);
            }
            self.translate_admitted(guest_address, 1, copy)?;
            guest_address.checked_add(destination.len() as u64).ok_or(
                Error::GuestMemoryAccessDenied {
                    address: guest_address,
                    length: destination.len(),
                },
            )?;
            let access = self
                .memory
                .mapping
                .address_space
                .lock()
                .expect("guest memory access map lock poisoned");
            let length = access.user_copy_prefix(guest_address, destination.len(), Access::Read)?;
            if length != 0 {
                let physical = access.translate(guest_address, length)?;
                let offset = self.memory.checked_offset(physical, length)?;
                let chunks = self
                    .memory
                    .mapping
                    .host_chunks_from_state(&access, offset, length);
                self.memory
                    .read_host_chunks(&chunks, guest_address, &mut destination[..length])?;
            }
            drop(access);
            Ok(length)
        })
    }

    /// Atomically compare-and-exchange the aligned 32-bit user word at
    /// `guest_address`, returning the value it held. Admission, the
    /// writability check and the exchange run under one copy admission and
    /// one address-space lock, as a permission-aware copyout does. A word on
    /// truncate-capable file backing is refused as an atomic scalar store is.
    /// No executor handler performs a guest compare-exchange yet; futex words
    /// still go to the host kernel.
    pub(crate) fn compare_exchange_u32(
        &self,
        guest_address: u64,
        current: u32,
        new: u32,
    ) -> Result<u32> {
        if !guest_address.is_multiple_of(USER_WORD_LENGTH as u64) {
            return Err(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length: USER_WORD_LENGTH,
            });
        }
        self.memory.with_copy(|copy| {
            match self.exchange_user_u32_admitted(guest_address, current, new, copy)? {
                UserWordExchange::Held(observed) => Ok(observed),
                UserWordExchange::FileBacked => Err(Error::SharedFileCapability {
                    operation: "atomic compare-exchange",
                    reason: "truncate-capable file backing has no proven fault-contained atomic store",
                }),
            }
        })
    }

    /// [`Self::compare_exchange_u32`] for a Tool's
    /// [`MemoryAccess::compare_exchange_u32`], which must be able to tell a
    /// missing capability from a fault: a word on truncate-capable file
    /// backing is reported as [`UserWordExchange::FileBacked`], with nothing
    /// stored, rather than as the terminal shared-file failure the provider
    /// path makes of it. The caller checks the alignment first.
    fn exchange_user_u32(
        &self,
        guest_address: u64,
        current: u32,
        new: u32,
    ) -> Result<UserWordExchange> {
        self.memory
            .with_copy(|copy| self.exchange_user_u32_admitted(guest_address, current, new, copy))
    }

    /// The exchange itself, under the caller's copy admission: the
    /// translation, the writability check and the atomic exchange run under
    /// one address-space lock. `guest_address` is four-byte aligned.
    fn exchange_user_u32_admitted(
        &self,
        guest_address: u64,
        current: u32,
        new: u32,
        copy: &CopyAccess,
    ) -> Result<UserWordExchange> {
        let denied = Error::GuestMemoryAccessDenied {
            address: guest_address,
            length: USER_WORD_LENGTH,
        };
        self.translate_admitted(guest_address, USER_WORD_LENGTH, copy)?;
        let access = self
            .memory
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let (start, _) = access.user_extent(guest_address, USER_WORD_LENGTH)?;
        if !access.permits_user_page(start, Access::Write) {
            return Err(denied);
        }
        let physical = access.translate(guest_address, USER_WORD_LENGTH)?;
        let offset = self.memory.checked_offset(physical, USER_WORD_LENGTH)?;
        let chunks = self
            .memory
            .mapping
            .host_chunks_from_state(&access, offset, USER_WORD_LENGTH);
        // An aligned word never crosses a page, so it is one chunk.
        let [chunk] = &chunks[..] else {
            return Err(denied);
        };
        if matches!(chunk.backing.kind, BackingKind::OrdinaryFile { .. }) {
            return Ok(UserWordExchange::FileBacked);
        }
        let host_access = self
            .memory
            .mapping
            .slice
            .backing
            .host_access
            .lock()
            .expect("guest memory lock poisoned");
        // SAFETY: host_chunks_from_state returned the live mmap pointer
        // for exactly these four bytes, which are four-byte aligned
        // because the guest address and every chunk start are; the
        // address-space lock keeps the mapping installed until the
        // exchange completes. Guest vCPUs access the same bytes only
        // through hardware atomics or plain stores, which an atomic RMW
        // tolerates.
        let word = unsafe { std::sync::atomic::AtomicU32::from_ptr(chunk.mapping.as_ptr().cast()) };
        let observed = match word.compare_exchange(
            current,
            new,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(value) | Err(value) => value,
        };
        drop(host_access);
        drop(access);
        Ok(UserWordExchange::Held(observed))
    }

    fn write_user(&self, guest_address: u64, source: &[u8], mode: Copyout) -> Result<()> {
        if self.write_user_prefix(guest_address, source, mode)? != source.len() {
            return Err(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length: source.len(),
            });
        }
        Ok(())
    }

    fn write_user_prefix(&self, guest_address: u64, source: &[u8], mode: Copyout) -> Result<usize> {
        self.memory
            .with_copy(|copy| self.write_user_prefix_admitted(guest_address, source, mode, copy))
    }

    fn write_user_prefix_admitted(
        &self,
        guest_address: u64,
        source: &[u8],
        mode: Copyout,
        copy: &CopyAccess,
    ) -> Result<usize> {
        if source.is_empty() {
            return Ok(0);
        }
        self.translate_admitted(guest_address, 1, copy)?;
        guest_address
            .checked_add(source.len() as u64)
            .ok_or(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length: source.len(),
            })?;
        let access = self
            .memory
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        let length = access.user_copy_prefix(guest_address, source.len(), Access::Write)?;
        if length == source.len() || (mode == Copyout::Prefix && length != 0) {
            let physical = access.translate(guest_address, length)?;
            let offset = self.memory.checked_offset(physical, length)?;
            let chunks = self
                .memory
                .mapping
                .host_chunks_from_state(&access, offset, length);
            // Permission failure takes precedence. A scalar must refuse the
            // entire destination before even a preceding private chunk changes.
            if mode == Copyout::AtomicScalar
                && chunks
                    .iter()
                    .any(|chunk| matches!(chunk.backing.kind, BackingKind::OrdinaryFile { .. }))
            {
                return Err(Error::SharedFileCapability {
                    operation: "atomic scalar store",
                    reason: "truncate-capable file backing has no proven fault-contained atomic store",
                });
            }
            self.memory
                .write_host_chunks(&chunks, guest_address, &source[..length])?;
        }
        // Preserve the API's permission-atomicity contract through the write.
        drop(access);
        Ok(length)
    }

    #[cfg(test)]
    pub fn zero(&mut self, guest_address: u64, length: usize) -> Result<()> {
        self.memory
            .with_copy(|copy| self.zero_admitted(guest_address, length, copy))
    }

    #[cfg(test)]
    fn zero_admitted(&self, guest_address: u64, length: usize, copy: &CopyAccess) -> Result<()> {
        self.translate_admitted(guest_address, length, copy)?;
        if self.user_accessible_prefix_admitted(guest_address, length, copy)? != length {
            return Err(Error::GuestMemoryAccessDenied {
                address: guest_address,
                length,
            });
        }
        self.memory.zero_raw_admitted(
            self.translate_admitted(guest_address, length, copy)?,
            length,
            copy,
        )
    }

    pub fn user_accessible_prefix(&self, guest_address: u64, length: usize) -> Result<usize> {
        self.memory
            .with_copy(|copy| self.user_accessible_prefix_admitted(guest_address, length, copy))
    }

    fn user_accessible_prefix_admitted(
        &self,
        guest_address: u64,
        length: usize,
        _copy: &CopyAccess,
    ) -> Result<usize> {
        if length == 0 {
            return Ok(0);
        }
        let access = self
            .memory
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        access.user_copy_prefix(guest_address, length, Access::Read)
    }

    pub fn user_writable_prefix(&self, guest_address: u64, length: usize) -> Result<usize> {
        self.memory
            .with_copy(|copy| self.user_writable_prefix_admitted(guest_address, length, copy))
    }

    fn user_writable_prefix_admitted(
        &self,
        guest_address: u64,
        length: usize,
        _copy: &CopyAccess,
    ) -> Result<usize> {
        if length == 0 {
            return Ok(0);
        }
        let access = self
            .memory
            .mapping
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        access.user_copy_prefix(guest_address, length, Access::Write)
    }
}

impl MemoryAccess for GuestMemory {
    fn write_with_user_access(
        &mut self,
        addr: reverie::syscalls::AddrMut<u8>,
        buf: &[u8],
    ) -> std::result::Result<usize, Errno> {
        self.user().write_with_user_access(addr, buf)
    }

    fn read_remote_vectored(
        &self,
        read_from: &[RemoteIoVec],
        write_to: &mut [std::io::IoSliceMut],
    ) -> std::result::Result<usize, Errno> {
        let mut source_index = 0;
        let mut source_offset = 0;
        let mut destination_index = 0;
        let mut destination_offset = 0;
        let mut total = 0;

        while source_index < read_from.len() && destination_index < write_to.len() {
            if source_offset == read_from[source_index].length() {
                source_index += 1;
                source_offset = 0;
                continue;
            }
            if destination_offset == write_to[destination_index].len() {
                destination_index += 1;
                destination_offset = 0;
                continue;
            }

            // Admission errors are backend failures, never ordinary faults.
            // The admitted helpers below can only produce layout/access
            // faults; poison is checked separately even after a real prefix.
            #[cfg(any(test, feature = "test-support"))]
            self.before_vector_copy(total);
            let copy = self.copy_access().map_err(|_| Errno::EIO)?;
            let requested = (read_from[source_index].length() - source_offset)
                .min(write_to[destination_index].len() - destination_offset);
            let address = read_from[source_index].address() as u64 + source_offset as u64;
            let count = self
                .user()
                .user_accessible_prefix_admitted(address, requested, &copy)
                .unwrap_or_default();
            self.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count == 0 {
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            let destination =
                &mut write_to[destination_index][destination_offset..destination_offset + count];
            let physical = self
                .translate_user(address, count)
                .map_err(|_| Errno::EFAULT)?;
            if let Err(error) = self.read_raw_admitted(physical, destination, &copy) {
                drop(copy);
                if matches!(
                    error.primary(),
                    Error::SharedFileCopy { .. } | Error::SharedFileCapability { .. }
                ) {
                    self.capture_shared_file_error(shared_file::vector_copy_error(error, total));
                    return Err(Errno::EIO);
                }
                self.check_copy_failure().map_err(|_| Errno::EIO)?;
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            source_offset += count;
            destination_offset += count;
            total += count;
            #[cfg(any(test, feature = "test-support"))]
            self.after_vector_copy(total);
            self.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count < requested {
                return Ok(total);
            }
        }
        Ok(total)
    }

    fn write_remote_vectored(
        &mut self,
        read_from: &[std::io::IoSlice],
        write_to: &[RemoteIoVec],
    ) -> std::result::Result<usize, Errno> {
        let mut source_index = 0;
        let mut source_offset = 0;
        let mut destination_index = 0;
        let mut destination_offset = 0;
        let mut total = 0;

        while source_index < read_from.len() && destination_index < write_to.len() {
            if source_offset == read_from[source_index].len() {
                source_index += 1;
                source_offset = 0;
                continue;
            }
            if destination_offset == write_to[destination_index].length() {
                destination_index += 1;
                destination_offset = 0;
                continue;
            }

            #[cfg(any(test, feature = "test-support"))]
            self.before_vector_copy(total);
            let copy = self.copy_access().map_err(|_| Errno::EIO)?;
            let count = (read_from[source_index].len() - source_offset)
                .min(write_to[destination_index].length() - destination_offset);
            let address = write_to[destination_index].address() as u64 + destination_offset as u64;
            let requested = count;
            let count = self
                .user()
                .user_accessible_prefix_admitted(address, requested, &copy)
                .unwrap_or_default();
            self.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count == 0 {
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            let source = &read_from[source_index][source_offset..source_offset + count];
            let physical = self
                .translate_user(address, source.len())
                .map_err(|_| Errno::EFAULT)?;
            if let Err(error) = self.write_raw_admitted(physical, source, &copy) {
                drop(copy);
                if matches!(
                    error.primary(),
                    Error::SharedFileCopy { .. } | Error::SharedFileCapability { .. }
                ) {
                    self.capture_shared_file_error(shared_file::vector_copy_error(error, total));
                    return Err(Errno::EIO);
                }
                self.check_copy_failure().map_err(|_| Errno::EIO)?;
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            source_offset += count;
            destination_offset += count;
            total += count;
            #[cfg(any(test, feature = "test-support"))]
            self.after_vector_copy(total);
            self.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count < requested {
                return Ok(total);
            }
        }
        Ok(total)
    }
}

fn write_backing(backing: &Backing, bytes: &[u8]) -> io::Result<()> {
    write_backing_at(backing, 0, bytes)
}

fn write_backing_at(backing: &Backing, start: usize, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        let offset = start
            .checked_add(written)
            .and_then(|offset| libc::off_t::try_from(offset).ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "backing offset overflow")
            })?;
        // SAFETY: backing owns a writable memfd for at least bytes.len()
        // bytes, and this live slice supplies the remaining initialized input.
        let result = unsafe {
            libc::pwrite(
                backing.fd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
                offset,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "guest backing write made no progress",
            ));
        }
        written += usize::try_from(result).expect("positive pwrite result must fit usize");
    }
    Ok(())
}

fn create_memory_backing(placement: Placement) -> io::Result<OwnedFd> {
    let name = c"reverie-kvm-guest-memory";
    // A virtual machine's RAM is never executable in the host mapping, and
    // pages the host itself runs always are. Say which, since a host may
    // refuse a memfd that doesn't, but retain compatibility with kernels
    // predating both flags.
    let executable = match placement {
        Placement::Machine => libc::MFD_NOEXEC_SEAL,
        Placement::Host(_) => libc::MFD_EXEC,
    };
    // SAFETY: name is a live, NUL-terminated C string.
    let mut fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | executable) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINVAL) {
            return Err(error);
        }
        // SAFETY: name is a live, NUL-terminated C string. Old kernels reject
        // either flag with EINVAL but accept the original flag set.
        fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: memfd_create returned a new descriptor owned by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Copies every data extent from one equal-sized sparse file to another.
///
/// The destination must initially be entirely zero-filled; source holes are
/// neither written nor cleared in the destination.
///
/// A filesystem may conservatively report holes as data, which only makes
/// this slower. It must not report stored data as a hole. The caller falls
/// back to a byte-for-byte mapping copy on every error or incomplete extent.
fn copy_sparse_file(source: RawFd, destination: RawFd, length: usize) -> io::Result<()> {
    copy_sparse_range(source, 0, destination, 0, length)
}

/// Copies the data extents (`SEEK_DATA`/`SEEK_HOLE`) of the `length` bytes of
/// `source` at `source_start` to `destination` at `destination_start`, with
/// `copy_file_range`, and skips the holes: the caller's destination range must
/// already read as zeros, as a new file's does. An error can leave part of the
/// range copied; the caller then overwrites the whole range.
fn copy_sparse_range(
    source: RawFd,
    source_start: usize,
    destination: RawFd,
    destination_start: usize,
    length: usize,
) -> io::Result<()> {
    let exceeds = || io::Error::new(io::ErrorKind::InvalidInput, "mapping exceeds off_t");
    let offset = |value: usize| libc::off_t::try_from(value).map_err(|_| exceeds());
    let start = offset(source_start)?;
    let end = start.checked_add(offset(length)?).ok_or_else(exceeds)?;
    let destination_base = offset(destination_start)?;
    destination_base
        .checked_add(offset(length)?)
        .ok_or_else(exceeds)?;
    // Where a source offset lands in the destination.
    let shift = destination_base - start;
    let mut cursor = start;

    while cursor < end {
        // SAFETY: source is a live descriptor owned by the source Mapping.
        let data = unsafe { libc::lseek(source, cursor, libc::SEEK_DATA) };
        if data < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                return Ok(());
            }
            return Err(error);
        }
        if data < cursor || data >= end {
            return if data >= end {
                Ok(())
            } else {
                Err(io::Error::other("SEEK_DATA moved backwards"))
            };
        }

        // SAFETY: source is a live descriptor owned by the source Mapping.
        let hole = unsafe { libc::lseek(source, data, libc::SEEK_HOLE) };
        if hole <= data {
            return Err(if hole < 0 {
                io::Error::last_os_error()
            } else {
                io::Error::other("SEEK_HOLE returned an empty extent")
            });
        }
        let extent_end = hole.min(end);
        let mut source_offset = data;
        let mut destination_offset = data + shift;
        while source_offset < extent_end {
            let remaining = usize::try_from(extent_end - source_offset)
                .expect("nonnegative extent length must fit usize");
            // SAFETY: both descriptors are live for the call, the offsets are
            // within the caller's ranges of the two files, and both offset
            // pointers are valid.
            let copied = unsafe {
                libc::copy_file_range(
                    source,
                    &mut source_offset,
                    destination,
                    &mut destination_offset,
                    remaining,
                    0,
                )
            };
            if copied < 0 {
                return Err(io::Error::last_os_error());
            }
            if copied == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "copy_file_range stopped before the end of an extent",
                ));
            }
            if destination_offset - source_offset != shift || source_offset > extent_end {
                return Err(io::Error::other(
                    "copy_file_range returned inconsistent offsets",
                ));
            }
        }
        cursor = extent_end;
    }
    Ok(())
}

impl Mapping {
    /// Resolve a validated relative range into exact live mmap pointers. Once a
    /// page has been replaced, no Rust operation may cross that mapping
    /// boundary with a pointer derived from the original whole-arena mmap.
    fn host_chunks(&self, offset: usize, length: usize) -> HostChunks {
        let state = self
            .address_space
            .lock()
            .expect("guest memory access map lock poisoned");
        self.host_chunks_from_state(&state, offset, length)
    }

    /// Resolve while a caller-owned address-space guard remains live. This is
    /// used by permission-aware copyout so validation and write stay atomic.
    fn host_chunks_from_state(
        &self,
        state: &AddressSpaceState,
        offset: usize,
        length: usize,
    ) -> HostChunks {
        let end = offset
            .checked_add(length)
            .expect("validated guest-memory range cannot overflow");
        debug_assert!(end <= self.slice.length);
        if length == 0 {
            return HostChunks::Many(Vec::new());
        }

        if state.backing_pages.is_empty() {
            // SAFETY: no page of the original whole-range mmap has ever been
            // replaced, and the validated range remains within that mapping.
            let mapping = unsafe { NonNull::new_unchecked(self.mapping.as_ptr().add(offset)) };
            return HostChunks::One([HostChunk {
                mapping,
                length,
                backing: self.slice.backing.clone(),
            }]);
        }

        let chunk_at = |cursor: usize| {
            let relative_page = cursor / PAGE_SIZE;
            let within_page = cursor % PAGE_SIZE;
            let chunk_length = (PAGE_SIZE - within_page).min(end - cursor);
            let page = self.guest_base / PAGE_SIZE as u64 + relative_page as u64;
            let (page_start, backing) = match state.backing_pages.get(&page) {
                Some(installed) => (installed.mapping, installed._slice.backing.clone()),
                None => (
                    self.original_pages[relative_page],
                    self.slice.backing.clone(),
                ),
            };
            // SAFETY: page_start is the exact live pointer for this page and
            // chunk_length cannot cross the page boundary.
            let mapping = unsafe { NonNull::new_unchecked(page_start.as_ptr().add(within_page)) };
            HostChunk {
                mapping,
                length: chunk_length,
                backing,
            }
        };
        let first = chunk_at(offset);
        if first.length == length {
            return HostChunks::One([first]);
        }
        let mut chunks = Vec::with_capacity(length.div_ceil(PAGE_SIZE) + 1);
        let mut cursor = offset + first.length;
        chunks.push(first);
        while cursor < end {
            let chunk = chunk_at(cursor);
            cursor += chunk.length;
            chunks.push(chunk);
        }
        HostChunks::Many(chunks)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        if let Some(ledger) = self
            .retirement
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let retired = ledger.retire();
            if let Some(error) = retired.error(None) {
                self.entry_gate.poison(None, error);
            }
            return;
        }
        // No MAP_FIXED has ever affected this arena. Only that untouched
        // initial case still owns the complete original interval.
        unsafe {
            libc::munmap(
                std::ptr::with_exposed_provenance_mut::<u8>(self.base_address).cast(),
                self.slice.length,
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod user_copy_tests {
    use std::future::Future;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Wake;
    use std::task::Waker;
    use std::time::Duration;
    use std::time::Instant;

    use futures::FutureExt;
    use reverie::syscalls::AddrMut;

    use super::*;
    use crate::entry::PendingFailure;
    use crate::entry::owner::DriverScope;

    const BASE: u64 = 0x1000;
    const SOURCE: &[u8] = b"12345678";

    fn fixture() -> GuestMemory {
        let memory = GuestMemory::new(BASE, 3 * PAGE_SIZE).unwrap();
        memory.write_raw(BASE, &vec![0xa5; 3 * PAGE_SIZE]).unwrap();
        memory
            .map_user_permissions(BASE, (3 * PAGE_SIZE) as u64, true, true)
            .unwrap();
        memory.enable_user_access();
        memory
    }

    fn observer(memory: &GuestMemory) -> GuestMemory {
        // Existing test-only independent gate over stable backing. It only
        // observes effects after the subject gate refuses any further access.
        GuestMemory::from_backing_slice(BASE, memory.mapping.slice.clone()).unwrap()
    }

    fn copy(
        memory: &GuestMemory,
        user: bool,
        address: u64,
        bytes: &[u8],
    ) -> std::result::Result<usize, Errno> {
        let address = AddrMut::from_raw(address as usize).unwrap();
        if user {
            memory.user().write_with_user_access(address, bytes)
        } else {
            memory.clone().write_with_user_access(address, bytes)
        }
    }

    fn assert_bytes(memory: &GuestMemory, offset: usize, source: &[u8]) {
        let mut actual = vec![0; 3 * PAGE_SIZE];
        memory.read_raw(BASE, &mut actual).unwrap();
        let mut expected = vec![0xa5; 3 * PAGE_SIZE];
        expected[offset..offset + source.len()].copy_from_slice(source);
        assert_eq!(actual, expected);
    }

    fn assert_released(memory: &GuestMemory) {
        assert_eq!(memory.entry_gate().test_state().copies, 0);
        assert!(memory.mapping.address_space.try_lock().is_ok());
        assert!(memory.mapping.slice.backing.host_access.try_lock().is_ok());
        assert!(memory.mapping.allocation.try_lock().is_ok());
    }

    fn primary(failure: &PendingFailure) -> Arc<Error> {
        assert_eq!(failure.causes().len(), 1, "unexpected cleanup growth");
        match failure.error() {
            Error::SharedFailure(primary) => primary,
            error => panic!("expected exactly one retained primary: {error:?}"),
        }
    }

    fn assert_same_failure(
        memory: &GuestMemory,
        pending: &Arc<PendingFailure>,
        original: &Arc<Error>,
    ) {
        let current = memory.entry_gate().pending_failure().unwrap();
        assert!(Arc::ptr_eq(&current, pending));
        assert!(Arc::ptr_eq(&primary(&current), original));
    }

    fn cause(operation: &'static str) -> Error {
        Error::EntryControl {
            operation,
            source: io::Error::from_raw_os_error(libc::EBUSY),
        }
    }

    fn until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "controlled copy state was not reached"
            );
            std::thread::yield_now();
        }
    }

    #[test]
    fn user_copy_permissions_counts_and_all_bytes() {
        for user in [false, true] {
            for accessible in [false, true] {
                for offset in [0, PAGE_SIZE - 3, PAGE_SIZE] {
                    for length in [0, 1, 7, 8, 9, PAGE_SIZE + 8] {
                        let memory = fixture();
                        memory
                            .map_user_permissions(
                                BASE + PAGE_SIZE as u64,
                                PAGE_SIZE as u64,
                                accessible,
                                false,
                            )
                            .unwrap();
                        let source: Vec<_> = (0..length).map(|i| (19 + 37 * i) as u8).collect();
                        let count = if offset < PAGE_SIZE {
                            length.min(PAGE_SIZE - offset)
                        } else {
                            0
                        };
                        assert_eq!(
                            copy(&memory, user, BASE + offset as u64, &source),
                            if count != 0 || length == 0 {
                                Ok(count)
                            } else {
                                Err(Errno::EFAULT)
                            }
                        );
                        assert_bytes(&memory, offset, &source[..count]);
                        assert_released(&memory);
                    }
                }
            }
        }
    }

    /// A Tool's compare-and-exchange (`MemoryAccess::compare_exchange_u32`)
    /// stores only over the expected value and returns what the word held;
    /// a misaligned word is `EINVAL`, and a read-only page, an inaccessible
    /// page and an address outside user memory are `EFAULT`, each with
    /// nothing stored and every guard released.
    #[test]
    fn user_compare_exchange_is_conditional_and_reports_faults_as_the_trait_states() {
        let memory = fixture();
        memory
            .map_user_permissions(BASE + PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory
            .map_user_permissions(BASE + 2 * PAGE_SIZE as u64, PAGE_SIZE as u64, false, false)
            .unwrap();
        let mut user = memory.user();
        let word = |address: u64| AddrMut::<u32>::from_raw(address as usize).unwrap();
        let mut exchange = |address: u64, expected: u32, desired: u32| {
            MemoryAccess::compare_exchange_u32(&mut user, word(address), expected, desired)
        };
        // The fixture fills every byte with 0xa5.
        assert_eq!(exchange(BASE + 8, 0xa5a5_a5a5, 9), Ok(0xa5a5_a5a5));
        assert_bytes(&memory, 8, &9_u32.to_ne_bytes());
        assert_eq!(exchange(BASE + 8, 0xa5a5_a5a5, 11), Ok(9));
        assert_eq!(exchange(BASE + 10, 9, 1), Err(Errno::EINVAL));
        assert_eq!(
            exchange(BASE + PAGE_SIZE as u64, 0xa5a5_a5a5, 1),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            exchange(BASE + 2 * PAGE_SIZE as u64, 0xa5a5_a5a5, 1),
            Err(Errno::EFAULT)
        );
        assert_eq!(exchange(memory.guest_end(), 0, 1), Err(Errno::EFAULT));
        assert_bytes(&memory, 8, &9_u32.to_ne_bytes());
        assert_released(&memory);
    }

    #[test]
    fn user_copy_geometry_empty_and_disabled_access_contract() {
        for user in [false, true] {
            let memory = fixture();
            for address in [1, BASE - 1, memory.guest_end(), u64::MAX - 3, u64::MAX] {
                assert_eq!(copy(&memory, user, address, &[]), Ok(0));
                assert_eq!(copy(&memory, user, address, SOURCE), Err(Errno::EFAULT));
                assert_bytes(&memory, 0, &[]);
                assert_released(&memory);
            }
            assert_eq!(copy(&memory, user, memory.guest_end() - 3, SOURCE), Ok(3));
            assert_bytes(&memory, 3 * PAGE_SIZE - 3, &SOURCE[..3]);
            assert_released(&memory);

            let memory = fixture();
            memory.clear_user_access();
            memory
                .map_user_permissions(BASE, PAGE_SIZE as u64, true, false)
                .unwrap();
            assert_eq!(copy(&memory, user, BASE, SOURCE), Ok(8));
            assert_bytes(&memory, 0, SOURCE);
            assert_released(&memory);
            memory.enable_user_access();
            assert_eq!(copy(&memory, user, BASE, b"muststay"), Err(Errno::EFAULT));
            assert_bytes(&memory, 0, SOURCE);
            assert_released(&memory);
        }
    }

    #[test]
    fn user_copy_retained_poison_has_exact_identity_without_cleanup_growth() {
        for user in [false, true] {
            for copied in [0, 3, 8] {
                let mut memory = fixture();
                memory
                    .map_user_permissions(BASE + PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
                    .unwrap();
                let observation = observer(&memory);
                let gate = memory.entry_gate();
                if copied == 0 {
                    gate.poison(None, cause("before usercopy admission"));
                } else {
                    let gate = gate.clone();
                    memory.after_vector_copy = Some(Arc::new(move |count| {
                        assert_eq!(count, copied);
                        assert_eq!(gate.test_state().copies, 0);
                        gate.poison(None, cause("after usercopy effects"));
                    }));
                }
                let offset = if copied == 3 { PAGE_SIZE - 3 } else { 0 };
                assert_eq!(
                    copy(&memory, user, BASE + offset as u64, SOURCE),
                    Err(Errno::EIO)
                );
                let pending = gate.pending_failure().unwrap();
                let original = primary(&pending);
                assert_bytes(&observation, offset, &SOURCE[..copied]);
                for bytes in [&[][..], SOURCE, b"again"] {
                    assert_eq!(copy(&memory, user, BASE, bytes), Err(Errno::EIO));
                    assert_same_failure(&memory, &pending, &original);
                    assert_bytes(&observation, offset, &SOURCE[..copied]);
                    assert_released(&memory);
                }
                assert_eq!(copy(&memory, user, u64::MAX, &[]), Err(Errno::EIO));
                assert_same_failure(&memory, &pending, &original);
            }
        }
    }

    #[test]
    fn user_copy_poison_after_admission_overrides_readonly_fault_and_written_prefix() {
        for user in [false, true] {
            for (offset, copied) in [(PAGE_SIZE, 0), (PAGE_SIZE - 3, 3), (0, 8)] {
                let memory = fixture();
                memory
                    .map_user_permissions(BASE + PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
                    .unwrap();
                let observation = observer(&memory);
                let gate = memory.entry_gate();
                std::thread::scope(|scope| {
                    // The method can acquire its real token, but its first
                    // translation cannot run until this guard is released.
                    let access = memory.mapping.address_space.lock().unwrap();
                    let worker = scope.spawn(|| copy(&memory, user, BASE + offset as u64, SOURCE));
                    until(|| gate.test_state().copies == 1);
                    let pending =
                        gate.poison(memory.entry_origin(), cause("poison after admission"));
                    let original = primary(&pending);
                    drop(access);
                    assert_eq!(worker.join().unwrap(), Err(Errno::EIO));
                    assert_same_failure(&memory, &pending, &original);
                    assert_eq!(copy(&memory, user, BASE, SOURCE), Err(Errno::EIO));
                    assert_same_failure(&memory, &pending, &original);
                });
                assert_bytes(&observation, offset, &SOURCE[..copied]);
                assert_released(&memory);
            }
        }
    }

    #[test]
    fn user_copy_waits_without_memory_locks_and_reopens_or_retains_poison() {
        for user in [false, true] {
            for poison in [false, true] {
                let memory = fixture();
                let observation = observer(&memory);
                let gate = memory.entry_gate();
                let closed = gate
                    .try_close()
                    .unwrap()
                    .unwrap()
                    .finish()
                    .now_or_never()
                    .unwrap()
                    .unwrap();
                std::thread::scope(|scope| {
                    let worker = scope.spawn(|| copy(&memory, user, BASE, SOURCE));
                    until(|| !gate.test_state().copy_waiters.is_empty());
                    assert_released(&memory);
                    let pending = poison.then(|| gate.poison(None, cause("closed copy refused")));
                    drop(closed);
                    assert_eq!(
                        worker.join().unwrap(),
                        if poison { Err(Errno::EIO) } else { Ok(8) }
                    );
                    if let Some(pending) = pending {
                        let original = primary(&pending);
                        assert_eq!(copy(&memory, user, BASE, SOURCE), Err(Errno::EIO));
                        assert_same_failure(&memory, &pending, &original);
                    }
                });
                assert_bytes(&observation, 0, if poison { &[] } else { SOURCE });
                assert_released(&memory);
            }
        }
    }

    #[test]
    fn user_copy_keeps_permission_guard_through_actual_backing_contention() {
        for user in [false, true] {
            let mut memory = fixture();
            let waiting = Arc::new(AtomicBool::new(false));
            memory.test_user_copy_backing_wait = Some(waiting.clone());
            std::thread::scope(|scope| {
                let backing = memory.mapping.slice.backing.host_access.lock().unwrap();
                let writer = scope.spawn(|| copy(&memory, user, BASE, SOURCE));
                until(|| waiting.load(Ordering::SeqCst));
                assert_eq!(memory.entry_gate().test_state().copies, 1);
                assert!(matches!(
                    memory.mapping.address_space.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                let (started, start) = std::sync::mpsc::channel();
                let (done, completion) = std::sync::mpsc::channel();
                let memory = &memory;
                let updater = scope.spawn(move || {
                    started.send(()).unwrap();
                    memory
                        .map_user_permissions(BASE, PAGE_SIZE as u64, true, false)
                        .unwrap();
                    done.send(()).unwrap();
                });
                start.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(matches!(
                    completion.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ));
                drop(backing);
                assert_eq!(writer.join().unwrap(), Ok(8));
                completion.recv_timeout(Duration::from_secs(5)).unwrap();
                updater.join().unwrap();
            });
            assert_bytes(&memory, 0, SOURCE);
            assert_eq!(copy(&memory, user, BASE, b"muststay"), Err(Errno::EFAULT));
            assert_bytes(&memory, 0, SOURCE);
            assert_released(&memory);
        }
    }

    struct WakeObservation {
        copies: usize,
        address_unlocked: bool,
        backing_unlocked: bool,
        returned: bool,
        pending: Option<Arc<PendingFailure>>,
    }

    struct ObserveWake {
        memory: GuestMemory,
        returned: Arc<AtomicBool>,
        observations: Mutex<Vec<WakeObservation>>,
        peer: Mutex<Option<EntryOrigin>>,
    }

    impl Wake for ObserveWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            let gate = self.memory.entry_gate();
            let observation = WakeObservation {
                copies: gate.test_state().copies,
                address_unlocked: self.memory.mapping.address_space.try_lock().is_ok(),
                backing_unlocked: self
                    .memory
                    .mapping
                    .slice
                    .backing
                    .host_access
                    .try_lock()
                    .is_ok(),
                returned: self.returned.load(Ordering::SeqCst),
                pending: gate.pending_failure(),
            };
            self.observations.lock().unwrap().push(observation);
            // Release even the test-only observation/peer locks before poison
            // can synchronously notify another registered waker.
            let peer = self.peer.lock().unwrap().take();
            if let Some(origin) = peer {
                gate.poison(origin, cause("peer captures at copy retirement"));
            }
        }
    }

    fn wake_probe(memory: &GuestMemory, returned: &Arc<AtomicBool>) -> Arc<ObserveWake> {
        Arc::new(ObserveWake {
            memory: memory.clone(),
            returned: returned.clone(),
            observations: Mutex::new(Vec::new()),
            peer: Mutex::new(None),
        })
    }

    #[test]
    fn user_copy_fresh_failure_notifies_after_retirement_with_exact_origin_and_effects() {
        for user in [false, true] {
            for (offset, copied) in [(PAGE_SIZE, 0), (PAGE_SIZE - 3, 3), (0, 8)] {
                for other_copy in [false, true] {
                    let driver = DriverScope::new();
                    let owner = driver.owner();
                    let first = owner.begin_callback(None).unwrap();
                    let first_origin = first.origin();
                    let second = owner.begin_callback(None).unwrap();
                    let global = Arc::new(());
                    let run = crate::failure::RunFailure::new(&global);
                    let other_run = crate::failure::RunFailure::new(&global);
                    let mut memory = fixture();
                    memory
                        .map_user_permissions(
                            BASE + PAGE_SIZE as u64,
                            PAGE_SIZE as u64,
                            true,
                            false,
                        )
                        .unwrap();
                    memory.set_operation_origin(Some(first_origin.clone()));
                    memory.set_failure_context(Some(FailureContext::new(
                        run.clone(),
                        reverie::Pid::from_raw(3),
                        reverie::Pid::from_raw(5),
                    )));
                    let original = Arc::new(cause("usercopy unexpected-error control"));
                    let injection = Arc::new(TestUserCopyFailure {
                        cause: original.clone(),
                        calls: AtomicUsize::new(0),
                        copied: AtomicUsize::new(usize::MAX),
                    });
                    memory.test_user_copy_failure = Some(injection.clone());
                    let issuing = memory.clone();
                    memory.set_operation_origin(Some(second.origin()));
                    memory.set_failure_context(Some(FailureContext::new(
                        other_run.clone(),
                        reverie::Pid::from_raw(7),
                        reverie::Pid::from_raw(9),
                    )));
                    let observation = observer(&memory);
                    let gate = memory.entry_gate();
                    let peer_copy = other_copy.then(|| gate.try_copy(None).unwrap().unwrap());
                    let returned = Arc::new(AtomicBool::new(false));
                    let gate_probe = wake_probe(&memory, &returned);
                    let owner_probe = wake_probe(&memory, &returned);
                    let mut gate_change = Box::pin(gate.subscribe());
                    let mut owner_change = Box::pin(owner.subscribe());
                    assert!(
                        gate_change
                            .as_mut()
                            .poll(&mut Context::from_waker(&Waker::from(gate_probe.clone())))
                            .is_pending()
                    );
                    assert!(
                        owner_change
                            .as_mut()
                            .poll(&mut Context::from_waker(&Waker::from(owner_probe.clone())))
                            .is_pending()
                    );
                    assert_eq!(
                        copy(&issuing, user, BASE + offset as u64, SOURCE),
                        Err(Errno::EIO)
                    );
                    returned.store(true, Ordering::SeqCst);
                    let pending = gate.pending_failure().unwrap();
                    let captured = primary(&pending);
                    match captured.as_ref() {
                        Error::SharedFailure(retained) => assert!(Arc::ptr_eq(retained, &original)),
                        error => panic!("injected typed cause lost: {error:?}"),
                    }
                    assert!(
                        matches!(captured.primary(), Error::EntryControl { operation: "usercopy unexpected-error control", source } if source.raw_os_error() == Some(libc::EBUSY))
                    );
                    assert!(
                        pending
                            .operation
                            .as_ref()
                            .unwrap()
                            .same_callback(&first_origin)
                    );
                    assert!(
                        !pending
                            .operation
                            .as_ref()
                            .unwrap()
                            .same_callback(&second.origin())
                    );
                    assert!(Arc::ptr_eq(
                        &pending.origin.as_ref().unwrap().run.upgrade().unwrap(),
                        &run
                    ));
                    assert!(pending.owner_registered());
                    assert_eq!(owner.pending().len(), 1);
                    assert!(Arc::ptr_eq(&owner.pending()[0], &pending));
                    assert!(run.primary().is_none() && other_run.primary().is_none());
                    for probe in [&gate_probe, &owner_probe] {
                        let events = probe.observations.lock().unwrap();
                        assert!(!events.is_empty(), "actual notification was not observed");
                        for event in events.iter() {
                            assert_eq!(event.copies, usize::from(other_copy));
                            assert!(
                                event.address_unlocked && event.backing_unlocked && !event.returned
                            );
                        }
                    }
                    assert!(
                        owner_probe
                            .observations
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|event| event
                                .pending
                                .as_ref()
                                .is_some_and(|seen| Arc::ptr_eq(seen, &pending)))
                    );
                    assert_eq!(injection.calls.load(Ordering::SeqCst), 1);
                    assert_eq!(injection.copied.load(Ordering::SeqCst), copied);
                    assert_bytes(&observation, offset, &SOURCE[..copied]);
                    for (address, bytes) in [(BASE, SOURCE), (u64::MAX, &[][..])] {
                        assert_eq!(copy(&issuing, user, address, bytes), Err(Errno::EIO));
                        assert_same_failure(&issuing, &pending, &captured);
                        assert_bytes(&observation, offset, &SOURCE[..copied]);
                    }
                    assert_eq!(injection.calls.load(Ordering::SeqCst), 1);
                    drop((gate_change, owner_change, gate_probe, owner_probe));
                    drop(peer_copy);
                    assert_released(&memory);
                    drop((first, second));
                    let retirement = driver.retire();
                    retirement.result.unwrap();
                    assert_eq!(retirement.pending.len(), 1);
                    assert!(Arc::ptr_eq(&retirement.pending[0], &pending));
                    retirement.notification.notify();
                }
            }
        }
    }

    #[test]
    fn user_copy_retirement_capture_race_keeps_distinct_local_cause_once() {
        for user in [false, true] {
            let driver = DriverScope::new();
            let owner = driver.owner();
            let first = owner.begin_callback(None).unwrap();
            let peer = owner.begin_callback(None).unwrap();
            let mut memory = fixture();
            memory.set_operation_origin(Some(first.origin()));
            let local_cause = Arc::new(cause("local usercopy failure"));
            memory.test_user_copy_failure = Some(Arc::new(TestUserCopyFailure {
                cause: local_cause.clone(),
                calls: AtomicUsize::new(0),
                copied: AtomicUsize::new(0),
            }));
            let observation = observer(&memory);
            let returned = Arc::new(AtomicBool::new(false));
            let probe = wake_probe(&memory, &returned);
            *probe.peer.lock().unwrap() = Some(EntryOrigin {
                failure: None,
                operation: Some(peer.origin()),
            });
            let gate = memory.entry_gate();
            let mut changed = Box::pin(gate.subscribe());
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&Waker::from(probe.clone())))
                    .is_pending()
            );
            assert_eq!(copy(&memory, user, BASE, SOURCE), Err(Errno::EIO));
            let pending = gate.pending_failure().unwrap();
            assert!(
                pending
                    .operation
                    .as_ref()
                    .unwrap()
                    .same_callback(&peer.origin())
            );
            assert!(matches!(
                pending.error().primary(),
                Error::EntryControl {
                    operation: "peer captures at copy retirement",
                    ..
                }
            ));
            let causes = pending.causes();
            assert_eq!(causes.len(), 2);
            match causes[1].as_ref() {
                Error::SharedFailure(retained) => assert!(Arc::ptr_eq(retained, &local_cause)),
                error => panic!("distinct local cause was rewrapped or replaced: {error:?}"),
            }
            for bytes in [SOURCE, &[][..]] {
                assert_eq!(copy(&memory, user, BASE, bytes), Err(Errno::EIO));
                let retained = pending.causes();
                assert_eq!(retained.len(), 2);
                assert!(retained.iter().zip(&causes).all(|(a, b)| Arc::ptr_eq(a, b)));
            }
            for event in probe.observations.lock().unwrap().iter() {
                assert_eq!(event.copies, 0);
                assert!(event.address_unlocked && event.backing_unlocked && !event.returned);
            }
            assert_bytes(&observation, 0, SOURCE);
            assert_released(&memory);
            drop((changed, probe, first, peer));
            let retirement = driver.retire();
            retirement.result.unwrap();
            assert_eq!(retirement.pending.len(), 1);
            assert!(Arc::ptr_eq(&retirement.pending[0], &pending));
            retirement.notification.notify();
        }
    }
}

// TODO-HUMAN-REVIEW(PR-132): Review KVM partial user-copy semantics.
impl MemoryAccess for UserMemory {
    /// Admission can wait for a closer. The caller must not already own this
    /// gate's CopyAccess/Closed token or a dependency needed by its closer.
    /// Disabled user-access tracking leaves ordinary pages to coverage
    /// alone, but a bootstrapped memory's paging pages stay refused either
    /// way; installed ELF guests enable tracking before execution.
    fn write_with_user_access(
        &mut self,
        addr: reverie::syscalls::AddrMut<u8>,
        buf: &[u8],
    ) -> std::result::Result<usize, Errno> {
        let gate = self.memory.entry_gate();
        let origin = self.memory.entry_origin();
        #[cfg(any(test, feature = "test-support"))]
        self.memory.before_vector_copy(0);
        let (local_result, post_copy_failure) = {
            // Admission failures are already retained. Do not classify them
            // together with fresh helper errors and poison the same cause again.
            self.memory.check_copy_failure().map_err(|_| Errno::EIO)?;
            let copy = MemoryCopyAccess::new(
                &self.memory,
                gate.copy_blocking(origin.clone()).map_err(|_| Errno::EIO)?,
            );
            let local_result =
                self.write_user_prefix_admitted(addr.as_raw() as u64, buf, Copyout::Prefix, &copy);
            #[cfg(any(test, feature = "test-support"))]
            let local_result = match (local_result, &self.memory.test_user_copy_failure) {
                (Ok(copied), Some(injection)) => {
                    use std::sync::atomic::Ordering;
                    injection.calls.fetch_add(1, Ordering::SeqCst);
                    injection.copied.store(copied, Ordering::SeqCst);
                    Err(Error::SharedFailure(injection.cause.clone()))
                }
                (result, _) => result,
            };
            // Poison after admission may coexist with prefix/full effects.
            // Keep those bytes, but never return ordinary success or EFAULT
            // in place of an observed terminal failure, even for an empty copy.
            let post_copy_failure = gate.pending_failure();
            // The helper has released address/backing guards and host chunks.
            // Retirement itself can wake subscribers; they must see this copy
            // already uncounted before a fresh-error capture notifies owners.
            drop(copy);
            (local_result, post_copy_failure)
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Ok(copied) = &local_result {
            self.memory.after_vector_copy(*copied);
        }
        let ordinary = match local_result {
            Ok(0) if !buf.is_empty() => Err(Errno::EFAULT),
            Ok(copied) => Ok(copied),
            Err(Error::InvalidGuestAddress { .. } | Error::GuestMemoryAccessDenied { .. }) => {
                Err(Errno::EFAULT)
            }
            Err(error) => {
                // This admitted helper does not capture gate failures itself.
                // Its fresh unexpected error must remain typed. Capture only
                // after our token/guards retire; a peer may have captured first,
                // in which case the gate retains this distinct cause as cleanup.
                if matches!(
                    error.primary(),
                    Error::SharedFileCopy { .. } | Error::SharedFileCapability { .. }
                ) {
                    self.memory.capture_shared_file_error(error);
                } else {
                    // SharedFailure also wraps unrelated typed failures. They
                    // still require the original unexpected-copy capture.
                    gate.poison(origin, error);
                }
                return Err(Errno::EIO);
            }
        };
        if post_copy_failure.is_some() || self.memory.check_copy_failure().is_err() {
            Err(Errno::EIO)
        } else {
            ordinary
        }
    }

    /// The exchange Linux's `futex_atomic_cmpxchg_inatomic` makes, atomic
    /// with respect to every vCPU that can access the word: an aligned,
    /// writable user word only. A misaligned address is `EINVAL` and a word
    /// that is not writable user memory `EFAULT`, both with nothing stored.
    /// A word on truncate-capable file backing, which this backend has no
    /// proven fault-contained atomic store for, is `ENOSYS`, the missing
    /// capability, with nothing stored and no failure recorded. An admission
    /// or backend failure is `EIO`, never an ordinary fault.
    fn compare_exchange_u32(
        &mut self,
        addr: reverie::syscalls::AddrMut<u32>,
        expected: u32,
        desired: u32,
    ) -> std::result::Result<u32, Errno> {
        let address = addr.as_raw() as u64;
        if !address.is_multiple_of(USER_WORD_LENGTH as u64) {
            return Err(Errno::EINVAL);
        }
        match self.exchange_user_u32(address, expected, desired) {
            Ok(UserWordExchange::Held(observed)) => Ok(observed),
            Ok(UserWordExchange::FileBacked) => Err(Errno::ENOSYS),
            Err(Error::InvalidGuestAddress { .. } | Error::GuestMemoryAccessDenied { .. }) => {
                Err(Errno::EFAULT)
            }
            Err(_) => Err(Errno::EIO),
        }
    }

    fn read_remote_vectored(
        &self,
        read_from: &[RemoteIoVec],
        write_to: &mut [std::io::IoSliceMut],
    ) -> std::result::Result<usize, Errno> {
        let mut source_index = 0;
        let mut source_offset = 0;
        let mut destination_index = 0;
        let mut destination_offset = 0;
        let mut total = 0;

        while source_index < read_from.len() && destination_index < write_to.len() {
            if source_offset == read_from[source_index].length() {
                source_index += 1;
                source_offset = 0;
                continue;
            }
            if destination_offset == write_to[destination_index].len() {
                destination_index += 1;
                destination_offset = 0;
                continue;
            }

            // Keep gate failure out of the ordinary EFAULT/partial mapping.
            #[cfg(any(test, feature = "test-support"))]
            self.memory.before_vector_copy(total);
            let copy = self.memory.copy_access().map_err(|_| Errno::EIO)?;
            let requested = (read_from[source_index].length() - source_offset)
                .min(write_to[destination_index].len() - destination_offset);
            let address = read_from[source_index].address() as u64 + source_offset as u64;
            let count = self
                .user_accessible_prefix_admitted(address, requested, &copy)
                .unwrap_or_default();
            self.memory.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count == 0 {
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            let destination =
                &mut write_to[destination_index][destination_offset..destination_offset + count];
            if let Err(error) = self.read_translated_raw_admitted(address, destination, &copy) {
                drop(copy);
                if matches!(
                    error.primary(),
                    Error::SharedFileCopy { .. } | Error::SharedFileCapability { .. }
                ) {
                    self.memory
                        .capture_shared_file_error(shared_file::vector_copy_error(error, total));
                    return Err(Errno::EIO);
                }
                self.memory.check_copy_failure().map_err(|_| Errno::EIO)?;
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            source_offset += count;
            destination_offset += count;
            total += count;
            #[cfg(any(test, feature = "test-support"))]
            self.memory.after_vector_copy(total);
            self.memory.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count < requested {
                return Ok(total);
            }
        }
        Ok(total)
    }

    fn write_remote_vectored(
        &mut self,
        read_from: &[std::io::IoSlice],
        write_to: &[RemoteIoVec],
    ) -> std::result::Result<usize, Errno> {
        let mut source_index = 0;
        let mut source_offset = 0;
        let mut destination_index = 0;
        let mut destination_offset = 0;
        let mut total = 0;

        while source_index < read_from.len() && destination_index < write_to.len() {
            if source_offset == read_from[source_index].len() {
                source_index += 1;
                source_offset = 0;
                continue;
            }
            if destination_offset == write_to[destination_index].length() {
                destination_index += 1;
                destination_offset = 0;
                continue;
            }

            #[cfg(any(test, feature = "test-support"))]
            self.memory.before_vector_copy(total);
            let copy = self.memory.copy_access().map_err(|_| Errno::EIO)?;
            let count = (read_from[source_index].len() - source_offset)
                .min(write_to[destination_index].length() - destination_offset);
            let address = write_to[destination_index].address() as u64 + destination_offset as u64;
            let requested = count;
            let count = self
                .user_accessible_prefix_admitted(address, requested, &copy)
                .unwrap_or_default();
            self.memory.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count == 0 {
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            let source = &read_from[source_index][source_offset..source_offset + count];
            if let Err(error) = self.write_translated_raw_admitted(address, source, &copy) {
                drop(copy);
                if matches!(
                    error.primary(),
                    Error::SharedFileCopy { .. } | Error::SharedFileCapability { .. }
                ) {
                    self.memory
                        .capture_shared_file_error(shared_file::vector_copy_error(error, total));
                    return Err(Errno::EIO);
                }
                self.memory.check_copy_failure().map_err(|_| Errno::EIO)?;
                return if total == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(total)
                };
            }
            source_offset += count;
            destination_offset += count;
            total += count;
            #[cfg(any(test, feature = "test-support"))]
            self.memory.after_vector_copy(total);
            self.memory.check_copy_failure().map_err(|_| Errno::EIO)?;
            if count < requested {
                return Ok(total);
            }
        }
        Ok(total)
    }
}

#[cfg(test)]
#[path = "memory/entry_snapshot_tests.rs"]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod entry_snapshot_tests;

#[cfg(any(test, feature = "test-support"))]
impl GuestMemory {
    /// Independent admission for observing the initial backing in alias
    /// failure fixtures. This intentionally does not mirror installed
    /// replacement pages; callers create it before arming the interposer.
    pub fn test_alias_backing_observer(&self) -> Self {
        let observer =
            Self::from_backing_slice(self.guest_base(), self.mapping.slice.clone()).unwrap();
        assert!(!Arc::ptr_eq(&self.entry_gate(), &observer.entry_gate()));
        observer
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod tests {
    use reverie::syscalls::AddrMut;

    use super::*;

    std::thread_local! {
        static FAIL_SPARSE_SNAPSHOT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static DISCARD_CALLS: std::cell::RefCell<Option<Vec<usize>>> = const { std::cell::RefCell::new(None) };
    }

    /// The failure the plain snapshot's sparse copy of an arena with
    /// separately backed pages reports, when a test asks for one on this
    /// thread (`FAIL_SPARSE_SNAPSHOT`).
    pub(super) fn injected_sparse_snapshot_failure() -> io::Result<()> {
        if FAIL_SPARSE_SNAPSHOT.with(std::cell::Cell::get) {
            Err(io::Error::other("injected sparse snapshot failure"))
        } else {
            Ok(())
        }
    }

    /// Notes the length of one discard call, while a test records them on
    /// this thread (`DISCARD_CALLS`).
    pub(super) fn note_discard_call(length: usize) {
        DISCARD_CALLS.with(|calls| {
            if let Some(calls) = calls.borrow_mut().as_mut() {
                calls.push(length);
            }
        });
    }

    mod entry_copy_tests {
        use std::sync::atomic::AtomicUsize;
        use std::sync::atomic::Ordering;

        use futures::FutureExt;
        use reverie::syscalls::Addr;

        use super::*;

        const BASE: u64 = 0x1000;

        fn cause() -> Arc<Error> {
            Arc::new(Error::EntryControl {
                operation: "controlled memory-copy poison",
                source: io::Error::other("controlled memory-copy poison"),
            })
        }

        fn assert_cause<T>(result: Result<T>, cause: &Arc<Error>) {
            match result {
                Err(error) => assert!(error.retains_primary(cause), "{error}"),
                Ok(_) => panic!("poison became typed success"),
            }
        }

        #[test]
        fn clones_share_gate_but_new_views_and_snapshots_do_not() {
            let mut memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            memory.write_raw(BASE, b"data").unwrap();
            let mut clone = memory.clone();
            let global = Arc::new(());
            let run = crate::failure::RunFailure::new(&global);
            clone.set_failure_context(Some(FailureContext::new(
                run.clone(),
                reverie::Pid::from_raw(3),
                reverie::Pid::from_raw(4),
            )));
            assert!(memory.failure_context.is_none());
            assert!(clone.clone().failure_context.is_some());
            assert!(Arc::ptr_eq(&memory.entry_gate(), &clone.entry_gate()));
            assert!(format!("{clone:?}").contains("GuestMemory"));

            let view = GuestMemory::from_backing_slice(BASE, memory.mapping.slice.clone()).unwrap();
            let sparse = clone.snapshot().unwrap();
            let fallback = clone
                .snapshot_with_sparse_copy(|_, _, _| Err(io::Error::other("forced fallback")))
                .unwrap();
            for fresh in [&view, &sparse, &fallback] {
                assert!(!Arc::ptr_eq(&memory.entry_gate(), &fresh.entry_gate()));
                assert!(fresh.failure_context.is_none());
            }
            let original = cause();
            let pending = clone
                .entry_gate()
                .poison(None, Error::SharedFailure(original.clone()));
            assert!(Arc::ptr_eq(
                &pending,
                &memory.entry_gate().pending_failure().unwrap()
            ));
            assert_cause(memory.write(BASE, b"stop"), &original);
            for fresh in [&view, &sparse, &fallback] {
                let mut bytes = [0; 4];
                fresh.read_raw(BASE, &mut bytes).unwrap();
                assert_eq!(&bytes, b"data");
            }
            assert!(
                run.primary().is_none(),
                "memory must not publish Tool failure"
            );
        }

        #[test]
        fn typed_access_poison_preserves_cause_bytes_and_empty_distinctions() {
            let mut memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            memory.write_raw(BASE, b"keep").unwrap();
            // A separate test view observes effects without bypassing the
            // poisoned Mapping's admission. No production shared-view claim.
            let observer =
                GuestMemory::from_backing_slice(BASE, memory.mapping.slice.clone()).unwrap();
            let original = cause();
            memory
                .entry_gate()
                .poison(None, Error::SharedFailure(original.clone()));
            let mut user = memory.user();
            assert_cause(memory.read(BASE, &mut [0; 4]), &original);
            assert_cause(memory.read_raw(BASE, &mut [0; 4]), &original);
            assert_cause(memory.write(BASE, b"lost"), &original);
            assert_cause(memory.write_raw(BASE, b"lost"), &original);
            assert_cause(memory.zero(BASE, 4), &original);
            assert_cause(memory.zero_raw(BASE, 4), &original);
            assert_cause(memory.discard_pages(BASE, PAGE_SIZE), &original);
            assert_cause(user.read(BASE, &mut [0; 4]), &original);
            assert_cause(user.write(BASE, b"lost"), &original);
            assert_cause(user.zero(BASE, 4), &original);
            assert_cause(user.write_injection(BASE, b"lost"), &original);
            assert_cause(user.copy_to_user(BASE, b"lost"), &original);
            assert_cause(user.copy_to_user_prefix(BASE, b"lost"), &original);
            assert_cause(user.put_user_i32(BASE, 0), &original);
            assert_cause(user.store_user_u64(BASE, 0), &original);
            assert_cause(user.user_accessible_prefix(BASE, 4), &original);
            assert_cause(user.user_writable_prefix(BASE, 4), &original);
            assert_cause(user.host_operand(BASE, 4), &original);
            assert_cause(user.retain_translated_range(BASE, 4), &original);
            assert_cause(memory.snapshot(), &original);
            assert_cause(memory.read(u64::MAX, &mut []), &original);
            assert_cause(user.copy_to_user_prefix(u64::MAX, &[]), &original);
            assert_cause(user.user_accessible_prefix(u64::MAX, 0), &original);
            let mut bytes = [0; 4];
            observer.read_raw(BASE, &mut bytes).unwrap();
            assert_eq!(&bytes, b"keep");
        }

        fn vector_poison_case<M: MemoryAccess>(
            mut adapter: M,
            memory: &GuestMemory,
            observer: &GuestMemory,
            original: &Arc<Error>,
            poison_after: usize,
            write: bool,
        ) {
            let mut output = [0xa5; 4];
            let result = if write {
                let source = [io::IoSlice::new(b"AB"), io::IoSlice::new(b"CD")];
                // A numeric guest range: the adapter translates it.
                let destination = [RemoteIoVec::from_raw(BASE as usize, 4).unwrap()];
                adapter.write_remote_vectored(&source, &destination)
            } else {
                let source = [RemoteIoVec::from_raw(BASE as usize, 4).unwrap()];
                let (left, right) = output.split_at_mut(2);
                adapter.read_remote_vectored(
                    &source,
                    &mut [io::IoSliceMut::new(left), io::IoSliceMut::new(right)],
                )
            };
            assert_eq!(result, Err(Errno::EIO));
            let mut expected = [0xa5; 4];
            expected[..poison_after].copy_from_slice(&b"ABCD"[..poison_after]);
            if write {
                observer.read_raw(BASE, &mut output).unwrap();
            }
            assert_eq!(
                output, expected,
                "actual prefix must remain; suffix must not change"
            );
            assert_cause(memory.read(BASE, &mut [0]), original);
            assert_eq!(
                MemoryAccess::read(&adapter, Addr::from_raw(BASE as usize).unwrap(), &mut [0]),
                Err(Errno::EIO)
            );
            assert_eq!(
                MemoryAccess::write(
                    &mut adapter,
                    AddrMut::from_raw(BASE as usize).unwrap(),
                    b"x"
                ),
                Err(Errno::EIO)
            );
            // Empty trait transfers do not acquire admission or erase poison.
            assert_eq!(adapter.read_remote_vectored(&[], &mut []), Ok(0));
            assert_eq!(adapter.write_remote_vectored(&[], &[]), Ok(0));
            assert_eq!(
                MemoryAccess::read(&adapter, Addr::from_raw(usize::MAX).unwrap(), &mut []),
                Ok(0)
            );
            assert_eq!(
                MemoryAccess::write(&mut adapter, AddrMut::from_raw(usize::MAX).unwrap(), &[]),
                Ok(0)
            );
            assert!(memory.entry_gate().pending_failure().is_some());
        }

        #[test]
        fn both_vectored_adapters_return_eio_before_between_and_after_actual_portions() {
            for user in [false, true] {
                for write in [false, true] {
                    for poison_after in [0, 2, 4] {
                        let mut memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
                        memory
                            .write_raw(BASE, if write { &[0xa5; 4] } else { b"ABCD" })
                            .unwrap();
                        let observer =
                            GuestMemory::from_backing_slice(BASE, memory.mapping.slice.clone())
                                .unwrap();
                        let original = cause();
                        let gate = memory.entry_gate();
                        let calls = Arc::new(AtomicUsize::new(0));
                        let hook_calls = calls.clone();
                        let hook_cause = original.clone();
                        memory.after_vector_copy = Some(Arc::new(move |total| {
                            hook_calls.fetch_add(1, Ordering::Relaxed);
                            if total == poison_after {
                                gate.poison(None, Error::SharedFailure(hook_cause.clone()));
                            }
                        }));
                        if poison_after == 0 {
                            memory
                                .entry_gate()
                                .poison(None, Error::SharedFailure(original.clone()));
                        }
                        if user {
                            vector_poison_case(
                                memory.user(),
                                &memory,
                                &observer,
                                &original,
                                poison_after,
                                write,
                            );
                        } else {
                            vector_poison_case(
                                memory.clone(),
                                &memory,
                                &observer,
                                &original,
                                poison_after,
                                write,
                            );
                        }
                        assert_eq!(calls.load(Ordering::Relaxed), poison_after / 2);
                    }
                }
            }
        }

        fn healthy_adapter<M: MemoryAccess>(mut adapter: M) {
            let address = AddrMut::from_raw(BASE as usize).unwrap();
            assert_eq!(MemoryAccess::write(&mut adapter, address, b"RO"), Ok(2));
            let boundary = BASE as usize + PAGE_SIZE - 2;
            assert_eq!(
                MemoryAccess::write(&mut adapter, AddrMut::from_raw(boundary).unwrap(), b"ABCD"),
                Ok(2)
            );
            let mut bytes = [0xa5; 4];
            assert_eq!(
                MemoryAccess::read(&adapter, Addr::from_raw(boundary).unwrap(), &mut bytes),
                Ok(2)
            );
            assert_eq!(bytes, [b'A', b'B', 0xa5, 0xa5]);
            assert_eq!(
                MemoryAccess::read(
                    &adapter,
                    Addr::from_raw(BASE as usize - 1).unwrap(),
                    &mut [0]
                ),
                Err(Errno::EFAULT)
            );
            assert_eq!(
                MemoryAccess::write(
                    &mut adapter,
                    AddrMut::from_raw(BASE as usize - 1).unwrap(),
                    b"x"
                ),
                Err(Errno::EFAULT)
            );
            assert_eq!(adapter.read_remote_vectored(&[], &mut []), Ok(0));
            assert_eq!(adapter.write_remote_vectored(&[], &[]), Ok(0));
        }

        #[test]
        fn healthy_adapters_keep_accessible_writes_faults_and_partial_counts() {
            for user in [false, true] {
                let memory = GuestMemory::new(BASE, 2 * PAGE_SIZE).unwrap();
                memory
                    .map_user_permissions(BASE, PAGE_SIZE as u64, true, false)
                    .unwrap();
                memory
                    .map_user_range(BASE + PAGE_SIZE as u64, PAGE_SIZE as u64, true)
                    .unwrap();
                memory.enable_user_access();
                if user {
                    healthy_adapter(memory.user());
                } else {
                    healthy_adapter(memory.clone());
                }
                assert!(memory.user().copy_to_user(BASE, b"denied").is_err());
                assert!(memory.user().put_user_i32(BASE, 0).is_err());
                let mut bytes = [0; 2];
                memory.read_raw(BASE, &mut bytes).unwrap();
                assert_eq!(&bytes, b"RO");
                assert!(memory.user().read(memory.guest_end(), &mut []).is_ok());
                assert!(memory.user().read(u64::MAX, &mut []).is_err());
                assert_eq!(memory.user().copy_to_user_prefix(u64::MAX, &[]).unwrap(), 0);
            }
        }

        #[test]
        fn admitted_nested_copies_finish_and_retained_operands_do_not_block_unchanged_close() {
            let memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            memory.write_raw(BASE, b"data").unwrap();
            let gate = memory.entry_gate();
            let copy = memory.copy_access().unwrap();
            let closing = gate.try_close().unwrap().unwrap();
            let mut finish = Box::pin(closing.finish());
            assert!(finish.as_mut().now_or_never().is_none());
            let user = memory.user();
            let mut bytes = [0; 4];
            user.read_admitted(BASE, &mut bytes, &copy).unwrap();
            assert_eq!(&bytes, b"data");
            assert_eq!(
                user.write_user_prefix_admitted(BASE, b"next", Copyout::Prefix, &copy)
                    .unwrap(),
                4
            );
            user.zero_admitted(BASE + 4, 4, &copy).unwrap();
            assert!(finish.as_mut().now_or_never().is_none());
            drop(copy);
            let closed = finish
                .now_or_never()
                .expect("last copy did not retire")
                .unwrap();
            assert!(gate.try_copy(None).unwrap().is_none());
            drop(closed);
            let operand = user.host_operand(BASE, 4).unwrap();
            assert_eq!(gate.test_state().retained_operands, 1);
            let closed = gate
                .try_close()
                .unwrap()
                .unwrap()
                .finish()
                .now_or_never()
                .expect("retained operand blocked an unchanged close")
                .unwrap();
            assert!(memory.mapping.address_space.try_lock().is_ok());
            assert!(memory.mapping.slice.backing.host_access.try_lock().is_ok());
            assert_eq!(operand.address(), memory.host_address() as usize);
            drop(closed);
            memory.read_raw(BASE, &mut bytes).unwrap();
            assert_eq!(&bytes, b"next");
        }

        #[test]
        fn copy_unwind_captures_handle_origin_without_publishing_tool_failure() {
            let mut memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            let global = Arc::new(());
            let run = crate::failure::RunFailure::new(&global);
            memory.set_failure_context(Some(FailureContext::new(
                run.clone(),
                reverie::Pid::from_raw(3),
                reverie::Pid::from_raw(5),
            )));
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _copy = memory.copy_access().unwrap();
                    panic!("controlled admitted-copy unwind");
                }))
                .is_err()
            );
            let failure = memory.entry_gate().pending_failure().unwrap();
            assert!(failure.origin.is_some());
            assert!(matches!(
                failure.error().primary(),
                Error::EntryControl {
                    operation: "host copy unwound",
                    ..
                }
            ));
            assert!(
                run.primary().is_none(),
                "memory helpers must capture, never publish"
            );
        }

        #[test]
        fn queued_lazy_copy_retirement_keeps_its_issuing_context_alive() {
            // Alias A defers notifications while alias B, which alone owns a
            // FailureContext, completes a copy. B's retirement is queued past
            // its borrow. If B then drops its context, the queued retirement
            // must still keep it alive, so it is destroyed only on delivery,
            // after A's scope ends, never while A still holds its locks.
            let deferring = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            let mut issuer = deferring.clone();
            let global = Arc::new(());
            let run = crate::failure::RunFailure::new(&global);
            issuer.set_failure_context(Some(FailureContext::new(
                run.clone(),
                reverie::Pid::from_raw(3),
                reverie::Pid::from_raw(5),
            )));
            let alone = Arc::strong_count(&run);
            let scope = deferring.defer_notifications();
            issuer.read_raw(BASE, &mut [0; 8]).unwrap();
            issuer.set_failure_context(None);
            assert_eq!(
                Arc::strong_count(&run),
                alone,
                "the queued retirement released its issuing context"
            );
            drop(scope);
            assert_eq!(Arc::strong_count(&run), alone - 1);
        }

        #[test]
        fn retained_memory_copy_keeps_its_issuing_callback_generation() {
            use crate::entry::owner::DriverScope;

            let driver = DriverScope::new();
            let owner = driver.owner();
            let first = owner.begin_callback(None).unwrap();
            let first_origin = first.origin();
            let mut memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            memory.set_operation_origin(Some(first_origin.clone()));
            let retained = memory.clone();
            drop(first);
            let second = owner.begin_callback(None).unwrap();
            let second_origin = second.origin();
            memory.set_operation_origin(Some(second_origin.clone()));
            let snapshot = memory.snapshot().unwrap();
            assert!(snapshot.operation_origin.is_none());

            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _copy = retained.copy_access().unwrap();
                    panic!("retained callback copy unwind");
                }))
                .is_err()
            );
            let pending = memory.entry_gate().pending_failure().unwrap();
            let captured = pending.operation.as_ref().unwrap();
            assert!(captured.same_callback(&first_origin));
            assert!(!captured.same_callback(&second_origin));
            assert!(captured.callback_dropped());
            assert!(!second_origin.callback_dropped());
            assert!(Arc::ptr_eq(&owner.pending()[0], &pending));
            assert!(matches!(
                memory.read_raw(BASE, &mut [0]).unwrap_err().primary(),
                Error::EntryControl {
                    operation: "host copy unwound",
                    ..
                }
            ));
            drop(second);
            let retirement = driver.retire();
            retirement.result.unwrap();
            assert_eq!(retirement.pending.len(), 1);
            assert!(Arc::ptr_eq(&retirement.pending[0], &pending));
            retirement.notification.notify();
        }

        #[test]
        fn retired_memory_origin_retains_cause_without_expired_publisher() {
            use crate::entry::owner::DriverLifecycle;
            use crate::entry::owner::DriverScope;

            let driver = DriverScope::new();
            let owner = driver.owner();
            let callback = owner.begin_callback(None).unwrap();
            let origin = callback.origin();
            let mut memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            let global = Arc::new(());
            let run = crate::failure::RunFailure::new(&global);
            memory.set_failure_context(Some(FailureContext::new(
                run.clone(),
                reverie::Pid::from_raw(7),
                reverie::Pid::from_raw(9),
            )));
            memory.set_operation_origin(Some(origin.clone()));
            drop(callback);
            let retirement = driver.retire();
            retirement.result.unwrap();
            assert!(retirement.pending.is_empty());
            retirement.notification.notify();
            drop(global);
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _copy = memory.copy_access().unwrap();
                    panic!("copy after owner retirement");
                }))
                .is_err()
            );
            let pending = memory.entry_gate().pending_failure().unwrap();
            assert_eq!(
                pending.operation.as_ref().unwrap().lifecycle(),
                DriverLifecycle::Retired
            );
            assert!(pending.operation.as_ref().unwrap().same_callback(&origin));
            assert!(
                owner.pending().is_empty(),
                "closed registration accepted a cause"
            );
            assert!(
                run.primary().is_none(),
                "copy called an expired Tool publisher"
            );
            assert!(matches!(
                pending.error().primary(),
                Error::EntryControl {
                    operation: "host copy unwound",
                    ..
                }
            ));
            assert!(matches!(
                memory.read_raw(BASE, &mut [0]).unwrap_err().primary(),
                Error::EntryControl {
                    operation: "host copy unwound",
                    ..
                }
            ));
        }

        #[test]
        fn snapshot_fallback_refuses_a_retained_failure_before_copying() {
            let memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            memory.write_raw(BASE, b"keep").unwrap();
            let original = cause();
            let result = memory.snapshot_with_sparse_copy(|_, _, _| {
                memory
                    .entry_gate()
                    .poison(None, Error::SharedFailure(original.clone()));
                Err(io::Error::other("force fallback after poison"))
            });
            assert_cause(result, &original);
            assert!(memory.mapping.allocation.try_lock().is_ok());
            assert!(memory.mapping.address_space.try_lock().is_ok());
            assert!(memory.mapping.slice.backing.host_access.try_lock().is_ok());
        }

        #[test]
        fn try_raw_write_defers_closed_copy_and_retains_poison_and_bounds() {
            let memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            memory.write_raw(BASE, b"keep").unwrap();
            // This separate test view observes the bytes while the original
            // Mapping is closed; it grants no production shared-view policy.
            let observer =
                GuestMemory::from_backing_slice(BASE, memory.mapping.slice.clone()).unwrap();
            let gate = memory.entry_gate();
            let closed = gate
                .try_close()
                .unwrap()
                .unwrap()
                .finish()
                .now_or_never()
                .expect("idle Mapping did not close")
                .unwrap();
            // Holding these locks makes any premature backing/state access a
            // test deadlock rather than a falsely successful admission check.
            {
                let _state = memory.mapping.address_space.lock().unwrap();
                let _backing = memory.mapping.slice.backing.host_access.lock().unwrap();
                assert_eq!(memory.try_write_raw(BASE, b"lost").unwrap(), None);
                assert_eq!(memory.try_write_raw(u64::MAX, b"x").unwrap(), None);
            }
            let mut bytes = [0; 4];
            observer.read_raw(BASE, &mut bytes).unwrap();
            assert_eq!(&bytes, b"keep");
            drop(closed);
            assert_eq!(memory.try_write_raw(BASE, b"next").unwrap(), Some(()));
            observer.read_raw(BASE, &mut bytes).unwrap();
            assert_eq!(&bytes, b"next");
            assert_eq!(
                memory.try_write_raw(memory.guest_end(), &[]).unwrap(),
                Some(())
            );
            for (address, source) in [
                (BASE - 1, b"x".as_slice()),
                (memory.guest_end() - 1, b"xy".as_slice()),
            ] {
                let expected = memory.write_raw(address, source).unwrap_err();
                let actual = memory.try_write_raw(address, source).unwrap_err();
                assert_eq!(actual.to_string(), expected.to_string());
                assert!(matches!(
                    actual,
                    Error::InvalidGuestAddress {
                        address: found_address,
                        length,
                        guest_base,
                        guest_end,
                    } if found_address == address
                        && length == source.len()
                        && guest_base == BASE
                        && guest_end == memory.guest_end()
                ));
            }
            observer.read_raw(BASE, &mut bytes).unwrap();
            assert_eq!(&bytes, b"next");
            let original = cause();
            gate.poison(None, Error::SharedFailure(original.clone()));
            assert_cause(memory.try_write_raw(BASE, b"lost"), &original);
            assert_cause(memory.try_write_raw(u64::MAX, &[]), &original);
            observer.read_raw(BASE, &mut bytes).unwrap();
            assert_eq!(&bytes, b"next");
        }

        #[test]
        fn read_preparation_runs_once_with_one_token_and_preserves_poison() {
            let memory = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
            memory.write_raw(BASE, b"data").unwrap();
            let gate = memory.entry_gate();
            let closed = gate
                .try_close()
                .unwrap()
                .unwrap()
                .finish()
                .now_or_never()
                .unwrap()
                .unwrap();
            let calls = std::cell::Cell::new(0);
            assert_eq!(
                memory
                    .try_read_with(|_| {
                        calls.set(calls.get() + 1);
                        Ok(())
                    })
                    .unwrap(),
                None
            );
            assert_eq!(calls.get(), 0);
            drop(closed);
            let mut closing = None;
            let result = memory
                .try_read_with(|access| {
                    calls.set(calls.get() + 1);
                    // A nested read must use this token even after close starts.
                    closing = Some(gate.try_close().unwrap().unwrap());
                    let mut bytes = [0; 4];
                    access.read_raw(BASE, &mut bytes)?;
                    access.read_raw(BASE, &mut bytes)?;
                    Ok(bytes)
                })
                .unwrap();
            assert_eq!(result, Some(*b"data"));
            assert_eq!(calls.get(), 1);
            let closed = closing
                .unwrap()
                .finish()
                .now_or_never()
                .expect("read token escaped")
                .unwrap();
            drop(closed);
            let original = cause();
            assert_cause(
                memory.try_read_with(|access| {
                    let mut bytes = [0; 4];
                    access.read_raw(BASE, &mut bytes)?;
                    assert_eq!(&bytes, b"data");
                    gate.poison(None, Error::SharedFailure(original.clone()));
                    Ok(bytes)
                }),
                &original,
            );
            assert_cause(
                memory.try_read_with(|_| -> Result<()> {
                    panic!("poison ran the preparation closure")
                }),
                &original,
            );
        }
    }

    /// The heap's first page never joins the image page below it, even when
    /// every field a run reports agrees. Linux lists the heap from where the
    /// break started, so merging them would move that line.
    #[test]
    fn the_heap_never_joins_the_image_page_below_it() {
        let page = PAGE_SIZE as u64;
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        let start = 8 * page;
        for (at, kind) in [(start, RegionKind::Elf), (start + page, RegionKind::Heap)] {
            memory.reserve_region(at, page, kind).unwrap().commit();
            memory.map_user_permissions(at, page, true, true).unwrap();
            memory.describe_mapping(at, page, Some(3), 1, None);
        }
        memory.enable_user_access();
        let runs = memory.user_mapping_runs().runs;
        let touching: Vec<_> = runs
            .iter()
            .filter(|r| r.end > start && r.start < start + 2 * page)
            .collect();
        assert_eq!(touching.len(), 2, "{runs:?}");
        assert_eq!(touching[1].start, start + page);
    }

    /// The storable ranges hold every user address of every page a user store
    /// is admitted to: all user addresses before permissions are enforced,
    /// then each accessible page (read-only ones too, which `UserMemory::write`
    /// admits) under every user address that reaches it.
    #[test]
    fn user_storable_ranges_cover_every_user_address_of_each_accessible_page() {
        const MIB: u64 = 1024 * 1024;
        let page = PAGE_SIZE as u64;
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        let window = memory.establish_user_stack_window(8 * MIB).unwrap();
        assert_eq!(
            memory.user_storable_ranges(),
            vec![(0, 8 * MIB), (window, USER_STACK_TOP)]
        );

        // Two adjacent writable pages, a read-only page after a gap, an
        // inaccessible page, the window's first page, and the window's last
        // physical page, which has no user address.
        memory
            .map_user_permissions(page, 2 * page, true, true)
            .unwrap();
        memory
            .map_user_permissions(4 * page, page, true, false)
            .unwrap();
        memory.map_user_range(5 * page, page, true).unwrap();
        memory
            .map_user_permissions(8 * MIB, page, true, true)
            .unwrap();
        memory
            .map_user_permissions(16 * MIB - page, page, true, true)
            .unwrap();
        memory.enable_user_access();
        assert_eq!(
            memory.user_storable_ranges(),
            vec![
                (page, 3 * page),
                (4 * page, 5 * page),
                (window, window + page)
            ]
        );
        memory.user().write(4 * page, &[1; 8]).unwrap();
        assert!(memory.user().write(5 * page, &[1; 8]).is_err());
        assert!(memory.user().write(3 * page, &[1; 8]).is_err());

        // A page reached both through the identity addresses and through the
        // window is listed under both.
        memory.set_user_identity_end(9 * MIB);
        assert_eq!(
            memory.user_storable_ranges(),
            vec![
                (page, 3 * page),
                (4 * page, 5 * page),
                (8 * MIB, 8 * MIB + page),
                (window, window + page),
            ]
        );
        memory.user().write(8 * MIB, &[2; 8]).unwrap();
        memory.user().write(window + 8, &[3; 8]).unwrap();
        let mut bytes = [0; 16];
        memory.read_raw(8 * MIB, &mut bytes).unwrap();
        assert_eq!(bytes, [[2; 8], [3; 8]].concat()[..]);
    }

    /// A mapped page is found anywhere in a range that leaves one region: from
    /// an identity address or from an address between the regions, into the
    /// stack window, and past the end of the user addresses, however long the
    /// range. A physical page with no user address is never found, and the
    /// identity addresses find a window's physical page once they reach it.
    #[test]
    fn user_range_reaches_mapping_across_regions() {
        let page = PAGE_SIZE as u64;
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        let window = memory.establish_user_stack_window(8 * MIB).unwrap();
        // An identity page, the window's third page, and the window's last
        // physical page, which has no user address.
        for physical in [4 * page, 8 * MIB + 2 * page, 16 * MIB - page] {
            memory
                .map_user_permissions(physical, page, true, true)
                .unwrap();
        }
        let reaches = |start: u64, end: u64| memory.user_range_reaches_mapping(start, end - start);
        // Within one region.
        assert!(reaches(4 * page, 5 * page));
        assert!(!reaches(5 * page, 8 * MIB));
        assert!(reaches(window, window + 3 * page));
        assert!(!reaches(window, window + 2 * page));
        assert!(!reaches(window + 3 * page, USER_STACK_TOP));
        // From an identity address, or from between the regions, into the
        // window.
        assert!(reaches(5 * page, window + 3 * page));
        assert!(!reaches(5 * page, window + 2 * page));
        assert!(reaches(8 * MIB, window + 3 * page));
        assert!(!reaches(8 * MIB, window + 2 * page));
        // Past the end of the user addresses, however long the range.
        assert!(!reaches(window + 3 * page, window + 3 * page + (1 << 46)));
        assert!(!memory.user_range_reaches_mapping(USER_STACK_TOP, u64::MAX));
        assert!(memory.user_range_reaches_mapping(5 * page, 1 << 47));
        assert!(memory.user_range_reaches_mapping(0, u64::MAX));
        // Identity addresses that end above the window's physical start reach
        // its pages there.
        memory.set_user_identity_end(9 * MIB);
        assert!(reaches(8 * MIB, 8 * MIB + 3 * page));
        assert!(!reaches(8 * MIB, 8 * MIB + 2 * page));
    }

    const MIB: u64 = 1024 * 1024;
    const R: u8 = libc::PROT_READ as u8;
    const RW: u8 = (libc::PROT_READ | libc::PROT_WRITE) as u8;
    const RWX: u8 = (libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u8;

    fn declared(prot: u8, flags: u16) -> DeclaredMapping {
        DeclaredMapping {
            prot,
            flags,
            lineage: 0,
        }
    }

    /// The window's pages as extents of equal declared mapping, `(user
    /// start, user end, declared)`, for brief assertions. A page that is not
    /// declared or not reserved for the stack ends an extent and is not
    /// shown. `None` while the window's record is not certain.
    fn held(memory: &GuestMemory) -> Option<Vec<(u64, u64, DeclaredMapping)>> {
        let page = PAGE_SIZE as u64;
        let mut extents: Vec<(u64, u64, DeclaredMapping)> = Vec::new();
        for window_page in memory.user_stack_window_pages()? {
            let Some(declared) = window_page.declared.filter(|_| window_page.stack) else {
                continue;
            };
            match extents.last_mut() {
                Some((_, end, last)) if *end == window_page.user_address && *last == declared => {
                    *end += page;
                }
                _ => extents.push((
                    window_page.user_address,
                    window_page.user_address + page,
                    declared,
                )),
            }
        }
        Some(extents)
    }

    /// A stack window mapped as a loader maps it: 16 MiB of memory, the top
    /// 8 MiB reserved for the stack and mapped as one read-write mapping,
    /// then watched. Returns the memory and the window's user start.
    fn watched_stack_window() -> (GuestMemory, u64) {
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        let window = memory.establish_user_stack_window(8 * MIB).unwrap();
        memory
            .reserve_region(8 * MIB, 8 * MIB, RegionKind::Stack)
            .unwrap()
            .commit();
        memory.map_user_protection(8 * MIB, 8 * MIB, RW).unwrap();
        assert_eq!(memory.user_stack_window_pages(), None, "not watched");
        memory.watch_user_stack_window();
        assert_eq!(
            held(&memory),
            Some(vec![(window, USER_STACK_TOP, declared(RW, 0))])
        );
        (memory, window)
    }

    /// The index of mapping runs is derived from the page maps and the user
    /// layout alone, and a release of the lock that noted nothing checks the
    /// layout, in a test build: a window written without its note fails at
    /// that release, not at a later settle.
    #[test]
    #[should_panic(expected = "the user layout moved without a note")]
    fn a_window_written_without_its_note_fails_at_that_release() {
        let (memory, _) = watched_stack_window();
        memory.user_mapping_runs();
        let mut access = memory.mapping.address_space.lock().unwrap();
        let window = access.windows[0];
        access.windows.push(UserWindow {
            user_start: window.user_start - MIB,
            user_end: window.user_start - MIB + PAGE_SIZE as u64,
            ..window
        });
        drop(access);
    }

    /// A layout written with its note settles at that release, and the
    /// settle's check against a rebuild holds.
    #[test]
    fn a_layout_written_with_its_note_settles_at_that_release() {
        let (memory, _) = watched_stack_window();
        memory.user_mapping_runs();
        let mut access = memory.mapping.address_space.lock().unwrap();
        let end = access.coverage.start + 16 * MIB;
        access.identity_end = Some(end);
        access.note_layout_moved();
        drop(access);
        memory.user_mapping_runs();
    }

    /// A fork's copy of the memory shares the parent's index of mapping runs
    /// and derives no page to install it, where it has no shared-file backing
    /// to clear: the settle's count of pages read is zero.
    #[test]
    fn a_fork_takes_the_index_of_mapping_runs_without_deriving_a_page() {
        let page = PAGE_SIZE as u64;
        let (memory, _) = watched_stack_window();
        let low = MIB;
        memory
            .reserve_region(low, 64 * page, RegionKind::Mmap)
            .unwrap()
            .commit();
        memory.map_user_protection(low, 64 * page, RW).unwrap();
        memory.protect_user_range(low + page, page, R).unwrap();
        let runs = memory.user_mapping_runs().runs;
        assert!(runs.len() >= 3, "{runs:?}");
        memory.take_query_log();
        let child = memory.snapshot().unwrap();
        let log = child.take_query_log();
        assert_eq!(log.settle_pages, 0, "installing the fork's copy: {log:?}");
        assert_eq!(
            format!("{:?}", child.user_mapping_runs().runs),
            format!("{runs:?}")
        );
    }

    /// A stack window of one page has no user page (its user range ends where
    /// it starts), and the index of mapping runs settles over it.
    #[test]
    fn a_window_of_no_user_page_settles_the_index_of_mapping_runs() {
        let page = PAGE_SIZE as u64;
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        memory.establish_user_stack_window(page).unwrap();
        memory
            .reserve_region(MIB, page, RegionKind::Mmap)
            .unwrap()
            .commit();
        memory.map_user_protection(MIB, page, RW).unwrap();
        assert_eq!(memory.user_mapping_runs().runs.len(), 1);
    }

    /// Provider flags wider than a byte (`DeclaredMapping::flags` is a u16)
    /// are kept on the pages and counted per bit as the pages change
    /// (`GuestMemory::flagged_pages`), in each copy of the address space for
    /// itself; a run query over a range (`GuestMemory::user_mapping_runs_in`)
    /// gives the runs the whole query gives, cut at its ends.
    #[test]
    fn wide_provider_flags_are_kept_counted_and_cleared_per_address_space() {
        let page = PAGE_SIZE as u64;
        let (memory, window) = watched_stack_window();
        // Four pages of identity memory, whose user addresses are physical.
        let low = MIB;
        memory
            .reserve_region(low, 4 * page, RegionKind::Mmap)
            .unwrap()
            .commit();
        memory.map_user_protection(low, 4 * page, RW).unwrap();
        memory.describe_mapping(low, 4 * page, None, 0x1200, None);
        assert_eq!(memory.declared_mapping(low), Some(declared(RW, 0x1200)));
        assert_eq!(memory.flagged_pages(0x1000), 4);
        assert_eq!(memory.flagged_pages(0x1200), 8);
        assert_eq!(memory.flagged_pages(0x0400), 0);
        // A window page carries 0x200 too, and a protection change keeps it.
        memory.flag_user_range(window, page, 0x200, 0);
        assert_eq!(memory.flagged_pages(0x200), 5);
        memory.protect_user_range(low, page, R).unwrap();
        assert_eq!(memory.declared_mapping(low), Some(declared(R, 0x1200)));
        assert_eq!(memory.flagged_pages(0x200), 5);
        // An unmapped page carries nothing.
        memory.unmap_user_range(low + 3 * page, page).unwrap();
        assert_eq!(memory.flagged_pages(0x1000), 3);
        assert_eq!(memory.flagged_pages(0x200), 4);
        let _ = memory.set_user_guards(low + page, page, true);
        assert!(memory.is_guard_page(low + page));

        // A fork's copy keeps the counts; clearing a flag there leaves the
        // parent's pages and counts as they were.
        let child = memory.snapshot().unwrap();
        assert_eq!(child.flagged_pages(0x200), 4);
        child.edit_user_declared(low, 4 * page, |declared, _| DeclaredMapping {
            flags: declared.flags & !0x200,
            ..declared
        });
        child.flag_user_range(window, page, 0, 0x200);
        assert_eq!(child.flagged_pages(0x200), 0);
        assert_eq!(child.flagged_pages(0x1000), 3);
        assert_eq!(child.declared_mapping(low), Some(declared(R, 0x1000)));
        assert_eq!(
            child.declared_mapping(low + page),
            Some(declared(RW, 0x1000))
        );
        assert!(child.is_guard_page(low + page), "the guard stays");
        assert_eq!(
            held(&child),
            Some(vec![(window, USER_STACK_TOP, declared(RW, 0))]),
            "the window's page lost the flag too, and the record stays certain"
        );
        assert_eq!(memory.flagged_pages(0x200), 4);
        assert_eq!(memory.declared_mapping(low), Some(declared(R, 0x1200)));
        assert_eq!(
            held(&memory),
            Some(vec![
                (window, window + page, declared(RW, 0x200)),
                (window + page, USER_STACK_TOP, declared(RW, 0)),
            ])
        );
        // The ranged query: the runs of the whole query inside the range,
        // cut at its ends.
        let whole: Vec<(u64, u64, Option<DeclaredMapping>)> = memory
            .user_mapping_runs()
            .runs
            .iter()
            .map(|run| (run.start, run.end, run.declared))
            .collect();
        assert!(whole.contains(&(low, low + page, Some(declared(R, 0x1200)))));
        assert!(whole.contains(&(low + page, low + 3 * page, Some(declared(RW, 0x1200)))));
        let cut: Vec<(u64, u64, Option<DeclaredMapping>)> = memory
            .user_mapping_runs_in(low + 2 * page, 8 * page)
            .runs
            .iter()
            .map(|run| (run.start, run.end, run.declared))
            .collect();
        assert_eq!(
            cut,
            vec![(low + 2 * page, low + 3 * page, Some(declared(RW, 0x1200)))]
        );
        let top: Vec<(u64, u64)> = memory
            .user_mapping_runs_in(window, 2 * page)
            .runs
            .iter()
            .map(|run| (run.start, run.end))
            .collect();
        assert_eq!(
            top,
            vec![(window, window + page), (window + page, window + 2 * page)]
        );
        assert!(memory.user_mapping_runs_in(low, 0).runs.is_empty());
    }

    /// The window's pages hold the mapping declared for them: a protection
    /// change keeps a page's flags and lineage, flags and lineages are set on
    /// the window's declared pages only, an unmapped page leaves a gap, a move
    /// in place keeps each page's mapping, and a new mapping has no flags and
    /// lineage zero.
    #[test]
    fn the_stack_windows_pages_hold_their_declared_mappings() {
        let page = PAGE_SIZE as u64;
        // A page of the window, physically, and user addresses.
        let inside = 12 * MIB;
        let (memory, window) = watched_stack_window();
        let user = |physical: u64| window + physical - 8 * MIB;
        let (low, high) = (user(inside), user(inside) + page);
        let around = |middle: DeclaredMapping| {
            Some(vec![
                (window, low, declared(RW, 0)),
                (low, high, middle),
                (high, USER_STACK_TOP, declared(RW, 0)),
            ])
        };
        let whole = Some(vec![(window, USER_STACK_TOP, declared(RW, 0))]);
        for prot in [0, R, RWX] {
            memory.protect_user_range(inside, page, prot).unwrap();
            assert_eq!(held(&memory), around(declared(prot, 0)));
        }
        memory.protect_user_range(inside, page, RW).unwrap();
        assert_eq!(held(&memory), whole);
        // Flags and a lineage, which a protection change keeps.
        memory.flag_user_range(low, page, 5, 0);
        assert_eq!(held(&memory), around(declared(RW, 5)));
        memory.set_user_stack_window_lineage(low, page, 7);
        let lineaged = |prot: u8, flags: u16| DeclaredMapping {
            prot,
            flags,
            lineage: 7,
        };
        assert_eq!(held(&memory), around(lineaged(RW, 5)));
        memory.protect_user_range(inside, page, RWX).unwrap();
        assert_eq!(held(&memory), around(lineaged(RWX, 5)));
        memory.flag_user_range(low, page, 0, 5);
        assert_eq!(held(&memory), around(lineaged(RWX, 0)));
        memory.flag_user_range(low, page, 5, 0);
        memory.protect_user_range(inside, page, RW).unwrap();
        memory.set_user_stack_window_lineage(low, page, 0);
        // Setting and clearing some flags keeps the others: the page's flag
        // 4, which the call does not name, stays.
        memory.flag_user_range(low - page, 3 * page, 2, 1);
        assert_eq!(
            held(&memory),
            Some(vec![
                (window, low - page, declared(RW, 0)),
                (low - page, low, declared(RW, 2)),
                (low, high, declared(RW, 6)),
                (high, high + page, declared(RW, 2)),
                (high + page, USER_STACK_TOP, declared(RW, 0)),
            ])
        );
        memory.flag_user_range(low - page, 3 * page, 0, 6);
        assert_eq!(held(&memory), whole);
        // Flags and lineages outside the window, and on unmapped pages,
        // change nothing.
        memory.flag_user_range(window - page, page, 1, 0);
        memory.flag_user_range(USER_STACK_TOP, page, 1, 0);
        memory.set_user_stack_window_lineage(window - page, page, 3);
        memory.set_user_stack_window_lineage(USER_STACK_TOP, page, 3);
        assert_eq!(held(&memory), whole);
        // An unmapped page leaves the pages on either side.
        memory.unmap_user_range(inside, page).unwrap();
        let split = Some(vec![
            (window, low, declared(RW, 0)),
            (high, USER_STACK_TOP, declared(RW, 0)),
        ]);
        assert_eq!(held(&memory), split);
        memory.flag_user_range(low, page, 1, 0);
        memory.set_user_stack_window_lineage(low, page, 1);
        assert_eq!(held(&memory), split);
        // A move in place keeps each page's mapping.
        memory
            .remap_user_range(inside + page, page, inside + page, page)
            .unwrap();
        assert_eq!(held(&memory), split);
        // A new mapping has no flags, and lineage zero.
        memory.flag_user_range(high, page, 1, 0);
        memory.set_user_stack_window_lineage(high, page, 4);
        memory.map_user_protection(inside + page, page, RW).unwrap();
        assert_eq!(held(&memory), split);
        // With nothing mapped there is nothing to hold.
        memory.clear_user_access();
        assert_eq!(memory.user_stack_window_pages(), Some(Vec::new()));
        // Without a stack window nothing is watched or held.
        let plain = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        plain.map_user_protection(8 * MIB, page, RW).unwrap();
        plain.watch_user_stack_window();
        plain.note_user_mapping_change(0, u64::MAX);
        assert_eq!(plain.user_stack_window_pages(), None);
    }

    /// A page moved out of the window leaves a gap where it was, between the
    /// pages on either side, and takes its declared mapping (protection,
    /// flags and lineage) to where it goes.
    #[test]
    fn a_page_moved_out_of_the_window_takes_its_mapping_along() {
        let page = PAGE_SIZE as u64;
        let inside = 12 * MIB;
        let below = 4 * MIB;
        let (memory, window) = watched_stack_window();
        let user = |physical: u64| window + physical - 8 * MIB;
        let (low, high) = (user(inside), user(inside) + page);
        memory.protect_user_range(inside, page, R).unwrap();
        memory.flag_user_range(low, page, 3, 0);
        memory.set_user_stack_window_lineage(low, page, 9);
        let moved = DeclaredMapping {
            prot: R,
            flags: 3,
            lineage: 9,
        };
        assert_eq!(memory.declared_mapping(inside), Some(moved));
        memory.remap_user_range(inside, page, below, page).unwrap();
        assert_eq!(
            held(&memory),
            Some(vec![
                (window, low, declared(RW, 0)),
                (high, USER_STACK_TOP, declared(RW, 0)),
            ])
        );
        assert_eq!(memory.declared_mapping(inside), None);
        assert_eq!(memory.declared_mapping(below), Some(moved));
    }

    /// The window's pages tell what this memory does not know: a page mapped
    /// without a declared protection, reserved for another use, or exposed
    /// as a Tool's scratch page reports so, and the pages around it are as
    /// they were. A change the pages do not hold leaves them unknown.
    #[test]
    fn the_stack_windows_pages_tell_what_is_not_known() {
        let page = PAGE_SIZE as u64;
        let inside = 12 * MIB;
        type Change = fn(&GuestMemory, u64);
        let changes: [(&str, Change, Option<DeclaredMapping>, Option<RegionKind>); 4] = [
            (
                "undeclared",
                |memory, inside| {
                    memory
                        .map_user_permissions(inside, PAGE_SIZE as u64, true, true)
                        .unwrap();
                },
                None,
                Some(RegionKind::Stack),
            ),
            (
                "protected undeclared",
                |memory, inside| {
                    memory
                        .map_user_permissions(inside, PAGE_SIZE as u64, true, true)
                        .unwrap();
                    memory
                        .protect_user_range(inside, PAGE_SIZE as u64, RW)
                        .unwrap();
                },
                None,
                Some(RegionKind::Stack),
            ),
            (
                "reserved for a mapping",
                |memory, inside| {
                    memory
                        .reserve_region(inside, PAGE_SIZE as u64, RegionKind::Mmap)
                        .unwrap()
                        .commit();
                },
                Some(declared(RW, 0)),
                Some(RegionKind::Mmap),
            ),
            (
                "exposed as scratch",
                |memory, inside| {
                    memory
                        .expose_tool_scratch(inside, PAGE_SIZE as u64)
                        .unwrap();
                },
                None,
                Some(RegionKind::ToolScratch),
            ),
        ];
        for (name, change, declared_now, reservation) in changes {
            let (memory, window) = watched_stack_window();
            let user = |physical: u64| window + physical - 8 * MIB;
            change(&memory, inside);
            let pages = memory.user_stack_window_pages().unwrap();
            assert_eq!(
                pages.len() as u64,
                (USER_STACK_TOP - window) / page,
                "{name}"
            );
            let changed = pages
                .iter()
                .find(|window_page| window_page.user_address == user(inside))
                .unwrap();
            assert_eq!(changed.declared, declared_now, "{name}");
            assert_eq!(
                changed.stack,
                reservation == Some(RegionKind::Stack),
                "{name}"
            );
            assert_eq!(
                memory
                    .mapping
                    .address_space
                    .lock()
                    .unwrap()
                    .reservations
                    .get(&(inside / page))
                    .copied(),
                reservation,
                "{name}"
            );
            assert!(
                pages
                    .iter()
                    .filter(|window_page| window_page.user_address != user(inside))
                    .all(|window_page| window_page.declared == Some(declared(RW, 0))
                        && window_page.stack),
                "{name}"
            );
        }
        // A reservation changed without the page map's knowledge, as no path
        // here changes one, is found all the same.
        let (memory, window) = watched_stack_window();
        memory
            .mapping
            .address_space
            .lock()
            .unwrap()
            .reservations
            .insert(inside / page, RegionKind::Mmap);
        let pages = memory.user_stack_window_pages().unwrap();
        let found = pages
            .iter()
            .find(|window_page| window_page.user_address == window + inside - 8 * MIB)
            .unwrap();
        assert!(!found.stack);
        // A change the pages do not hold, noted where it reaches the window.
        let (memory, window) = watched_stack_window();
        memory.note_user_mapping_change(window - page, page);
        memory.note_user_mapping_change(USER_STACK_TOP, page);
        memory.note_user_mapping_change(window + page, 0);
        assert_ne!(memory.user_stack_window_pages(), None);
        memory.note_user_mapping_change(USER_STACK_TOP - 4096, 1);
        assert_eq!(memory.user_stack_window_pages(), None);
        // ... until a new watch, as a new image's loader takes.
        memory.watch_user_stack_window();
        assert_eq!(
            held(&memory),
            Some(vec![(window, USER_STACK_TOP, declared(RW, 0))])
        );
    }

    /// A fork's copy of the memory keeps the window's pages, their lineages
    /// included, and a record of its own: each holds its own changes, not
    /// the other's. A copy that stands for the same address space, as a vfork
    /// child's does (`snapshot_sharing_address_space`), shares the record with
    /// its source, taken with the pages it copies: a change either makes to
    /// the window leaves the other's pages unknown, while its own show the
    /// change, until one takes a record of its own, as a new image does
    /// before it clears the old one.
    #[test]
    fn a_copy_that_shares_the_address_space_shares_the_windows_record() {
        let page = PAGE_SIZE as u64;
        let inside = 12 * MIB;
        // The memory that changes, and the other one.
        fn sides<'a>(
            copy_changes: bool,
            memory: &'a GuestMemory,
            copy: &'a GuestMemory,
        ) -> (&'a GuestMemory, &'a GuestMemory) {
            if copy_changes {
                (copy, memory)
            } else {
                (memory, copy)
            }
        }
        for copy_changes in [true, false] {
            let label = format!("copy changes: {copy_changes}");
            let (memory, window) = watched_stack_window();
            let whole = Some(vec![(window, USER_STACK_TOP, declared(RW, 0))]);
            let low = window + inside - 8 * MIB;
            let changed = Some(vec![
                (window, low, declared(RW, 0)),
                (low, low + page, declared(R, 0)),
                (low + page, USER_STACK_TOP, declared(RW, 0)),
            ]);

            // A fork's copy.
            let copy = memory.snapshot().unwrap();
            assert_eq!(held(&copy), whole, "{label}");
            let (changing, other) = sides(copy_changes, &memory, &copy);
            changing.protect_user_range(inside, page, R).unwrap();
            assert_eq!(held(changing), changed, "{label}");
            assert_eq!(held(other), whole, "{label}");
            // A fork of the changed memory starts with its change.
            assert_eq!(held(&changing.snapshot().unwrap()), changed, "{label}");

            // A sharing copy.
            let (memory, _) = watched_stack_window();
            let copy = memory.snapshot_sharing_address_space().unwrap();
            assert_eq!(held(&copy), whole, "{label}");
            let (changing, other) = sides(copy_changes, &memory, &copy);
            changing.protect_user_range(inside, page, R).unwrap();
            assert_eq!(held(changing), changed, "{label}");
            assert_eq!(other.user_stack_window_pages(), None, "{label}");
            // A fork of the other memory inherits the unknown pages.
            assert_eq!(other.snapshot().unwrap().user_stack_window_pages(), None);

            // A sharing copy that took a record of its own.
            let (memory, _) = watched_stack_window();
            let copy = memory.snapshot_sharing_address_space().unwrap();
            copy.detach_user_stack_window_watch();
            let (changing, other) = sides(copy_changes, &memory, &copy);
            changing.clear_user_access();
            assert_eq!(held(other), whole, "{label}");
        }
        // A page of the window taken over for another use is a change too.
        let (memory, _) = watched_stack_window();
        let copy = memory.snapshot_sharing_address_space().unwrap();
        copy.reserve_region(inside, page, RegionKind::Mmap)
            .unwrap()
            .commit();
        assert_eq!(memory.user_stack_window_pages(), None);
        // A copy keeps the lineages it is given, a fork's and a sharing one.
        let (memory, window) = watched_stack_window();
        let low = window + inside - 8 * MIB;
        memory.set_user_stack_window_lineage(low, page, 2);
        memory.set_user_stack_window_lineage(low + page, USER_STACK_TOP - low - page, 1);
        let lineaged = |lineage: u32| DeclaredMapping {
            prot: RW,
            flags: 0,
            lineage,
        };
        let given = Some(vec![
            (window, low, lineaged(0)),
            (low, low + page, lineaged(2)),
            (low + page, USER_STACK_TOP, lineaged(1)),
        ]);
        assert_eq!(held(&memory), given);
        assert_eq!(held(&memory.snapshot().unwrap()), given);
        assert_eq!(
            held(&memory.snapshot_sharing_address_space().unwrap()),
            given
        );
        // A sharing copy of a memory that changed its window holds the change.
        let (memory, _) = watched_stack_window();
        memory.protect_user_range(inside, page, R).unwrap();
        let copy = memory.snapshot_sharing_address_space().unwrap();
        let listed = held(&memory);
        assert_eq!(listed.as_ref().map(Vec::len), Some(3));
        assert_eq!(held(&copy), listed);
        // A sharing copy of a memory whose record is not certain starts so.
        let (memory, _) = watched_stack_window();
        memory.note_user_mapping_change(USER_STACK_TOP - page, page);
        let copy = memory.snapshot_sharing_address_space().unwrap();
        assert_eq!(copy.user_stack_window_pages(), None);
        copy.detach_user_stack_window_watch();
        assert_eq!(copy.user_stack_window_pages(), None);
    }

    /// The stack window places the top of guest memory at the top of the user
    /// address space; its identity addresses stop being user addresses, and
    /// only addresses below Linux's TASK_SIZE are.
    #[test]
    fn stack_window_translates_only_its_user_addresses() {
        const MIB: u64 = 1024 * 1024;
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        assert_eq!(memory.user_range_to_guest(8 * MIB, 1), Some(8 * MIB));
        let window = memory.establish_user_stack_window(8 * MIB).unwrap();
        assert_eq!(window, USER_ADDRESS_END - 8 * MIB);
        assert_eq!(memory.user_stack_window_length(), Some(8 * MIB));

        assert_eq!(memory.user_range_to_guest(window, 1), Some(8 * MIB));
        assert_eq!(
            memory.user_range_to_guest(USER_STACK_TOP - 8, 8),
            Some(16 * MIB - PAGE_SIZE as u64 - 8)
        );
        assert_eq!(memory.user_range_to_guest(USER_STACK_TOP, 1), None);
        assert_eq!(memory.user_range_to_guest(USER_STACK_TOP - 1, 2), None);
        assert_eq!(memory.user_range_to_guest(window - 1, 1), None);
        // The window's identity addresses are not user addresses.
        assert_eq!(memory.user_range_to_guest(8 * MIB, 1), None);
        assert_eq!(memory.user_range_to_guest(16 * MIB - 1, 1), None);
        assert_eq!(memory.user_range_to_guest(8 * MIB - 1, 2), None);
        assert_eq!(
            memory.user_range_to_guest(8 * MIB - 1, 1),
            Some(8 * MIB - 1)
        );

        // A copy below the window stops where the window's identity range
        // begins, even when the physical pages beyond it are mapped.
        memory
            .map_user_range(8 * MIB - PAGE_SIZE as u64, 2 * PAGE_SIZE as u64, false)
            .unwrap();
        memory.enable_user_access();
        let user = memory.user();
        assert_eq!(
            user.user_accessible_prefix(8 * MIB - PAGE_SIZE as u64, 2 * PAGE_SIZE)
                .unwrap(),
            PAGE_SIZE
        );
        assert!(user.user_accessible_prefix(8 * MIB, 1).is_err());
        // The window's first page is physical 8 MiB, mapped above; its second
        // is not.
        assert_eq!(
            user.user_accessible_prefix(window, 2 * PAGE_SIZE).unwrap(),
            PAGE_SIZE
        );

        // The public copies name the window by its user addresses.
        let mut memory = memory;
        memory.write(window, &[0x5a; 8]).unwrap();
        let mut bytes = [0; 8];
        memory.read_raw(8 * MIB, &mut bytes).unwrap();
        assert_eq!(bytes, [0x5a; 8]);
        memory.zero(window, 8).unwrap();
        memory.read(window, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 8]);
        assert!(memory.zero(8 * MIB, 8).is_err());
    }

    #[test]
    fn identity_view_preserves_tool_writes_copyout_faults_and_partial_reads() {
        use reverie::syscalls::Addr;
        let memory = GuestMemory::new(0x1_0000, 3 * PAGE_SIZE).unwrap();
        memory
            .map_user_permissions(0x1_0000, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory
            .map_user_range(0x1_1000, PAGE_SIZE as u64, false)
            .unwrap();
        memory.enable_user_access();
        let mut user = memory.user();
        user.write(0x1_0000, b"tool").unwrap();
        assert!(user.copy_to_user(0x1_0000, b"bad!").is_err());
        let mut bytes = [0; 4];
        memory.read_raw(0x1_0000, &mut bytes).unwrap();
        assert_eq!(&bytes, b"tool");
        assert!(user.copy_to_user(0x1_1ffe, b"abcd").is_err());
        memory.read_raw(0x1_1ffe, &mut bytes).unwrap();
        assert_eq!(&bytes, b"ab\0\0");
        assert_eq!(user.copy_to_user_prefix(0x1_1ffe, b"wxyz").unwrap(), 2);
        assert!(user.put_user_i32(0x1_1ffe, 0x01020304).is_err());
        memory.read_raw(0x1_1ffe, &mut bytes).unwrap();
        assert_eq!(&bytes, b"wx\0\0");
        let mut output = [0; 4];
        assert_eq!(
            MemoryAccess::read(&user, Addr::from_raw(0x1_1ffe).unwrap(), &mut output).unwrap(),
            2
        );
        assert_eq!(&output, b"wx\0\0");
        assert!(user.read(0x1_2000, &mut [0]).is_err());
        assert!(user.read(u64::MAX, &mut [0; 2]).is_err());
        assert!(user.read(0x1_3000, &mut []).is_ok());
        assert!(user.read(u64::MAX, &mut []).is_err());
        assert_eq!(user.copy_to_user_prefix(u64::MAX, &[]).unwrap(), 0);
        // Reservation classes must not turn a physically covered hole into
        // accessible userspace, and physical compatibility remains unchanged.
        memory.write_raw(0x1_2000, b"physical").unwrap();
        assert!(memory.read(0x1_2000, &mut [0]).is_err());
    }

    #[test]
    fn identity_reservations_validate_transactionally_and_keep_coverage_distinct() {
        let memory = GuestMemory::new(0, 4 * PAGE_SIZE).unwrap();
        memory
            .reserve_region(0, PAGE_SIZE as u64, RegionKind::Bootstrap)
            .unwrap()
            .commit();
        assert!(
            memory
                .reserve_region(0, PAGE_SIZE as u64, RegionKind::Heap)
                .is_err()
        );
        assert!(
            memory
                .reserve_region(u64::MAX - 1, 4, RegionKind::Mmap)
                .is_err()
        );
        assert!(
            memory
                .reserve_region(4 * PAGE_SIZE as u64, PAGE_SIZE as u64, RegionKind::Mmap)
                .is_err()
        );
        assert_eq!(memory.reserved_pages(), 1);
        {
            let _proposed = memory
                .reserve_region(PAGE_SIZE as u64, 2 * PAGE_SIZE as u64, RegionKind::Mmap)
                .unwrap();
            assert_eq!(memory.reserved_pages(), 3);
        }
        assert_eq!(memory.reserved_pages(), 1);
        memory
            .reserve_region(PAGE_SIZE as u64, 2 * PAGE_SIZE as u64, RegionKind::Elf)
            .unwrap()
            .commit();
        memory
            .reserve_region(PAGE_SIZE as u64, PAGE_SIZE as u64, RegionKind::Elf)
            .unwrap()
            .commit();
        assert_eq!(memory.reserved_pages(), 3); // overlapping load pages count once
        memory.enable_user_access();
        assert!(memory.user().read(PAGE_SIZE as u64, &mut [0]).is_err());
        assert!(memory.read_raw(3 * PAGE_SIZE as u64, &mut [0]).is_ok());
        memory
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, true)
            .unwrap();
        assert!(memory.user().read(PAGE_SIZE as u64, &mut [0]).is_err());
        memory
            .unmap_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64)
            .unwrap();
        assert_eq!(memory.reservation_kind(PAGE_SIZE as u64), None);
        assert_eq!(memory.reservation_kind(0), Some(RegionKind::Bootstrap));
    }

    #[test]
    fn retained_host_operand_keeps_view_alive_without_a_sleeping_layout_lock() {
        let mut memory = GuestMemory::new(0x2_0000, PAGE_SIZE).unwrap();
        memory
            .map_user_range(0x2_0000, PAGE_SIZE as u64, false)
            .unwrap();
        memory.enable_user_access();
        memory.write(0x2_0000, &7_u32.to_ne_bytes()).unwrap();
        let weak = Arc::downgrade(&memory.mapping);
        let operand = memory.user().host_operand(0x2_0000, 4).unwrap();
        // Resolving an operand must not hold either owner lock across futex.
        assert!(memory.mapping.allocation.try_lock().is_ok());
        assert!(memory.mapping.address_space.try_lock().is_ok());
        memory.unmap_user_range(0x2_0000, PAGE_SIZE as u64).unwrap();
        drop(memory);
        assert!(weak.upgrade().is_some());
        // SAFETY: no guest or host thread writes this exact retained word.
        assert_eq!(unsafe { operand.read_volatile::<u32>() }, 7);
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_futex,
                    operand.address(),
                    libc::FUTEX_WAKE,
                    1,
                    0,
                    0,
                    0,
                )
            },
            0
        );
        drop(operand);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn private_snapshot_copies_one_allocation_owner_and_keeps_policy_independent() {
        let memory = GuestMemory::new(0, 4 * PAGE_SIZE).unwrap();
        let cursors = AllocationCursors {
            program_break: 4096,
            mmap_base: 8192,
            mmap_next: 8192,
            mmap_limit: 16384,
        };
        memory.set_allocation_cursors(cursors);
        memory
            .reserve_region(4096, 4096, RegionKind::Heap)
            .unwrap()
            .commit();
        memory.map_user_range(4096, 4096, false).unwrap();
        memory.enable_user_access();
        memory.user().copy_to_user(4096, b"private").unwrap();
        let shared = memory.clone();
        let snapshot = memory
            .snapshot_with_sparse_copy(|_, _, _| Err(io::Error::other("forced fallback")))
            .unwrap();
        assert_eq!(snapshot.allocation_cursors(), Some(cursors));
        assert_eq!(snapshot.reservation_kind(4096), Some(RegionKind::Heap));
        shared.set_allocation_cursors(AllocationCursors {
            mmap_next: 12288,
            ..cursors
        });
        shared.unmap_user_range(4096, 4096).unwrap();
        assert_eq!(memory.allocation_cursors().unwrap().mmap_next, 12288);
        assert!(memory.user().read(4096, &mut [0]).is_err());
        assert_eq!(snapshot.allocation_cursors(), Some(cursors));
        let mut bytes = [0; 7];
        snapshot.user().read(4096, &mut bytes).unwrap();
        assert_eq!(&bytes, b"private");
        snapshot.user().copy_to_user(4096, b"changed").unwrap();
        memory.read_raw(4096, &mut bytes).unwrap();
        assert_eq!(&bytes, b"private");
    }

    #[test]
    fn provider_cannot_copy_through_bootstrap_page_tables() {
        use crate::bootstrap;
        use crate::layout;
        use crate::provider_memory::GuestMemoryAccess;
        use crate::provider_memory::ProviderMemory;

        // Bootstrap precedes activation of the image's user permission map.
        // Even in that interval the provider must leave paging storage alone.
        let mut memory = GuestMemory::new(0, 4 * 1024 * 1024).unwrap();
        bootstrap::write_page_tables(&mut memory).unwrap();
        bootstrap::map_user_stack_window(&mut memory, 4 * layout::PAGE_SIZE).unwrap();
        let provider = ProviderMemory(&memory);
        let mut normal = [0];
        provider
            .copy_to_user(layout::LARGE_PAGE_SIZE, &[0xa5])
            .unwrap();
        provider
            .read_exact(layout::LARGE_PAGE_SIZE, &mut normal)
            .unwrap();
        assert_eq!(normal, [0xa5]);

        let pool = (0..layout::WINDOW_TABLE_POOL_PAGES)
            .map(|i| layout::WINDOW_TABLE_POOL_ADDRESS + i * layout::PAGE_SIZE);
        let pages = [layout::PML4_ADDRESS, layout::PDPT_ADDRESS]
            .into_iter()
            .chain(layout::PAGE_DIRECTORY_ADDRESSES)
            .chain([layout::FIRST_PAGE_TABLE_ADDRESS])
            .chain(pool);
        let mut exposed = Vec::new();
        for page in pages {
            let mut before = [0];
            memory.read_raw(page, &mut before).unwrap();
            let changed = [!before[0]];
            let mut observed = changed;
            let read = provider.read_exact(page, &mut observed);
            let write = provider.copy_to_user(page, &changed);
            let mut after = [0];
            memory.read_raw(page, &mut after).unwrap();
            // Preserve the evidence, then undo any write before the next probe.
            if after != before {
                memory.write_raw(page, &before).unwrap();
            }
            let denied = |result: &Result<()>| {
                matches!(
                    result,
                    Err(Error::GuestMemoryAccessDenied { address, length: 1 }) if *address == page
                )
            };
            if !denied(&read) || !denied(&write) || observed != changed || after != before {
                exposed.push(format!(
                    "{page:#x} read={read:?} copy={write:?} \
                     before={before:?} observed={observed:?} after={after:?}"
                ));
            }
        }
        assert!(
            exposed.is_empty(),
            "provider_exposes_bootstrap_page_tables first={}",
            exposed.join(", ")
        );
    }

    #[test]
    fn an_independently_installed_stack_window_protects_its_tables() {
        use crate::bootstrap;
        use crate::layout;
        use crate::provider_memory::GuestMemoryAccess;
        use crate::provider_memory::ProviderMemory;

        let mut memory = GuestMemory::new(0, 4 * 1024 * 1024).unwrap();
        bootstrap::map_user_stack_window(&mut memory, 4 * layout::PAGE_SIZE).unwrap();
        let provider = ProviderMemory(&memory);
        provider
            .copy_to_user(layout::LARGE_PAGE_SIZE, &[0xa5])
            .unwrap();
        let mut normal = [0];
        provider
            .read_exact(layout::LARGE_PAGE_SIZE, &mut normal)
            .unwrap();
        assert_eq!(normal, [0xa5]);
        for page in [
            layout::PML4_ADDRESS,
            layout::WINDOW_TABLE_POOL_ADDRESS,
            layout::BOOT_RESERVED_END - layout::PAGE_SIZE,
        ] {
            let mut before = [0];
            memory.read_raw(page, &mut before).unwrap();
            let mut observed = [!before[0]];
            assert!(matches!(
                provider.read_exact(page, &mut observed),
                Err(Error::GuestMemoryAccessDenied { address, length: 1 }) if address == page
            ));
            assert_eq!(observed, [!before[0]]);
            assert!(matches!(
                provider.copy_to_user(page, &[!before[0]]),
                Err(Error::GuestMemoryAccessDenied { address, length: 1 }) if address == page
            ));
            let mut after = [0];
            memory.read_raw(page, &mut after).unwrap();
            assert_eq!(after, before);
        }
    }

    /// A planted case on every copy route the reservation claims, not only
    /// the prefix funnel the provider test exercises. The writable alias and
    /// the atomic exchange call `permits_user_page` directly, so reverting
    /// either check to its old enabled-only form has to turn a case here
    /// red, in each permission state it could hide in.
    ///
    /// The boundary is three contiguous paging pages with ordinary RAM on
    /// both sides: GDT, then PML4/PDPT/first directory, then the syscall
    /// trampoline page. The test pins that geometry first, so a layout move
    /// fails by name rather than quietly testing other pages. Ordinary
    /// markers are 0xa5 and paging markers 0x5a; only raw stores, which stay
    /// privileged by design, plant either one.
    #[test]
    fn bootstrap_paging_boundary_holds_on_every_copy_route() {
        use crate::bootstrap;
        use crate::layout;
        use crate::provider_memory::Access;
        use crate::provider_memory::GuestMemoryAccess;
        use crate::provider_memory::ProviderMemory;

        const PAGING: u64 = layout::PML4_ADDRESS;
        const AFTER: u64 = layout::SYSCALL_TRAMPOLINE_ADDRESS;
        assert_eq!(layout::GDT_ADDRESS + layout::PAGE_SIZE, PAGING);
        assert_eq!(PAGING + layout::PAGE_SIZE, layout::PDPT_ADDRESS);
        assert_eq!(
            layout::PDPT_ADDRESS + layout::PAGE_SIZE,
            layout::PAGE_DIRECTORY_ADDRESSES[0]
        );
        assert_eq!(
            layout::PAGE_DIRECTORY_ADDRESSES[0] + layout::PAGE_SIZE,
            AFTER
        );
        assert!(!layout::is_bootstrap_page_table(layout::GDT_ADDRESS));
        assert!(!layout::is_bootstrap_page_table(AFTER));

        fn seed(memory: &GuestMemory) {
            memory.write_raw(PAGING - 16, &[0xa5; 16]).unwrap();
            memory.write_raw(PAGING, &[0x5a; 16]).unwrap();
            memory.write_raw(AFTER - 16, &[0x5a; 16]).unwrap();
            memory.write_raw(AFTER, &[0xa5; 16]).unwrap();
        }
        fn raw(memory: &GuestMemory, address: u64, length: usize) -> Vec<u8> {
            let mut bytes = vec![0; length];
            memory.read_raw(address, &mut bytes).unwrap();
            bytes
        }
        fn assert_denied<T: std::fmt::Debug>(
            result: Result<T>,
            address: u64,
            length: usize,
            what: &str,
        ) {
            assert!(
                matches!(
                    &result,
                    Err(Error::GuestMemoryAccessDenied { address: denied, length: denied_length })
                        if *denied == address && *denied_length == length
                ),
                "{what}: expected denial of {length} bytes at {address:#x}, got {result:?}"
            );
        }
        /// The alias hole: ordinary pages on both sides take a kernel write,
        /// and every paging page between them faults it.
        fn check_alias(memory: &GuestMemory, state: &str) {
            check_alias_at(memory, state, PAGING);
        }
        /// As [`check_alias`], naming the paging page by `paging_user`, so a
        /// window alias of the same physical page takes the same case.
        fn check_alias_at(memory: &GuestMemory, state: &str, paging_user: u64) {
            seed(memory);
            let view = ProviderMemory(memory);
            let start = paging_user - 4;
            let alias = view
                .lend_mut(start, 4 + 3 * PAGE_SIZE + 4)
                .unwrap_or_else(|error| panic!("{state}: alias refused: {error}"));
            let zero = std::fs::File::open("/dev/zero").unwrap();
            let kernel_write = |offset: usize| {
                let destination = alias.address().cast::<u8>().wrapping_add(offset).cast();
                // SAFETY: the alias retains its reservation and extents
                // through each one-byte kernel copy; a hole faults rather
                // than naming other memory.
                let read = unsafe { libc::read(zero.as_raw_fd(), destination, 1) };
                (read, io::Error::last_os_error().raw_os_error())
            };
            assert_eq!(kernel_write(0).0, 1, "{state}: ordinary page before");
            for (what, offset) in [
                ("PML4 first byte", 4),
                ("PDPT first byte", 4 + PAGE_SIZE),
                ("directory last byte", 4 + 3 * PAGE_SIZE - 1),
            ] {
                assert_eq!(
                    kernel_write(offset),
                    (-1, Some(libc::EFAULT)),
                    "{state}: kernel write to the alias hole ({what})"
                );
            }
            assert_eq!(
                kernel_write(4 + 3 * PAGE_SIZE).0,
                1,
                "{state}: ordinary page after"
            );
            alias.finish().unwrap();
            let mut before = [0xa5; 4];
            before[0] = 0;
            assert_eq!(raw(memory, PAGING - 4, 4), before, "{state}: alias before");
            assert_eq!(
                raw(memory, PAGING, 16),
                [0x5a; 16],
                "{state}: paging head survived the alias"
            );
            assert_eq!(
                raw(memory, AFTER - 16, 16),
                [0x5a; 16],
                "{state}: paging tail survived the alias"
            );
            let mut after = [0xa5; 4];
            after[0] = 0;
            assert_eq!(raw(memory, AFTER, 4), after, "{state}: alias after");
        }
        /// Both vectored adapters, in both directions, plus the
        /// permission-respecting single write each one exposes. A clean
        /// first portion precedes the portion that meets the boundary, and
        /// a copy that starts in a paging page faults outright.
        fn check_vectored<M: MemoryAccess>(adapter: &mut M, memory: &GuestMemory, name: &str) {
            seed(memory);
            let mut output = [0xee; 14];
            let source = [RemoteIoVec::from_raw((PAGING - 7) as usize, 14).unwrap()];
            let (left, right) = output.split_at_mut(3);
            assert_eq!(
                adapter.read_remote_vectored(
                    &source,
                    &mut [io::IoSliceMut::new(left), io::IoSliceMut::new(right)],
                ),
                Ok(7),
                "{name}: vectored read stops at the boundary"
            );
            assert_eq!(&output[..7], &[0xa5; 7], "{name}: vectored read bytes");
            assert_eq!(&output[7..], &[0xee; 7], "{name}: vectored read suffix");
            let mut denied = [0xee; 4];
            assert_eq!(
                adapter.read_remote_vectored(
                    &[RemoteIoVec::from_raw(PAGING as usize, 4).unwrap()],
                    &mut [io::IoSliceMut::new(&mut denied)],
                ),
                Err(Errno::EFAULT),
                "{name}: vectored read starting in a paging page"
            );
            assert_eq!(denied, [0xee; 4], "{name}: denied vectored read bytes");

            seed(memory);
            assert_eq!(
                adapter.write_remote_vectored(
                    &[io::IoSlice::new(b"ABC"), io::IoSlice::new(b"DEFGHIJKLMN")],
                    &[RemoteIoVec::from_raw((PAGING - 7) as usize, 14).unwrap()],
                ),
                Ok(7),
                "{name}: vectored write stops at the boundary"
            );
            assert_eq!(
                raw(memory, PAGING - 7, 14),
                [b"ABCDEFG".as_slice(), &[0x5a; 7]].concat(),
                "{name}: vectored write bytes"
            );
            assert_eq!(
                adapter.write_remote_vectored(
                    &[io::IoSlice::new(b"wxyz")],
                    &[RemoteIoVec::from_raw(PAGING as usize, 4).unwrap()],
                ),
                Err(Errno::EFAULT),
                "{name}: vectored write starting in a paging page"
            );
            assert_eq!(
                raw(memory, PAGING, 4),
                [0x5a; 4],
                "{name}: denied vectored write bytes"
            );

            seed(memory);
            assert_eq!(
                adapter.write_with_user_access(
                    AddrMut::from_raw((PAGING - 7) as usize).unwrap(),
                    b"ABCDEFGHIJKLMN",
                ),
                Ok(7),
                "{name}: write_with_user_access stops at the boundary"
            );
            assert_eq!(
                raw(memory, PAGING - 7, 14),
                [b"ABCDEFG".as_slice(), &[0x5a; 7]].concat(),
                "{name}: write_with_user_access bytes"
            );
            assert_eq!(
                adapter
                    .write_with_user_access(AddrMut::from_raw(PAGING as usize).unwrap(), b"wxyz",),
                Err(Errno::EFAULT),
                "{name}: write_with_user_access in a paging page"
            );
        }
        /// The denials a permission state has to preserve: the funnel, both
        /// direct callers, and the lent operand that probes through it.
        fn check_reservation(memory: &GuestMemory, state: &str) {
            seed(memory);
            let provider = ProviderMemory(memory);
            let mut buffer = [0xee; 4];
            assert_denied(provider.read_exact(PAGING, &mut buffer), PAGING, 4, state);
            assert_eq!(buffer, [0xee; 4], "{state}: read destination");
            assert_eq!(
                provider
                    .copy_to_user_prefix(PAGING - 7, b"ABCDEFGHIJKLMN")
                    .unwrap(),
                7,
                "{state}: counted copyout"
            );
            assert_denied(
                provider.compare_exchange_u32(PAGING, 0x5a5a_5a5a, 0),
                PAGING,
                4,
                state,
            );
            assert_denied(provider.lend(PAGING, 4), PAGING, 4, state);
            assert_eq!(raw(memory, PAGING, 16), [0x5a; 16], "{state}: paging bytes");
            check_alias(memory, state);
        }

        let mut memory = GuestMemory::new(0, 4 * 1024 * 1024).unwrap();
        bootstrap::write_page_tables(&mut memory).unwrap();
        bootstrap::map_user_stack_window(&mut memory, 4 * layout::PAGE_SIZE).unwrap();
        seed(&memory);
        let provider = ProviderMemory(&memory);

        // The prefix walk itself, in both accesses: a boundary inside the
        // range, a range that starts in paging (including one that runs
        // back into ordinary RAM, and the pool's last page against the
        // fast path's bound), and ordinary controls on both sides of that
        // bound.
        for access in [Access::Read, Access::Write] {
            for (what, address, length, expected) in [
                ("into PML4", PAGING - 7, 14, 7),
                ("starting in PML4", PAGING, 14, 0),
                ("out of the directory", AFTER - 7, 14, 0),
                ("ordinary after", AFTER, 14, 14),
                (
                    "into the window pool",
                    layout::WINDOW_TABLE_POOL_ADDRESS - 7,
                    14,
                    7,
                ),
                (
                    "pool tail against the bound",
                    layout::BOOT_RESERVED_END - 7,
                    14,
                    0,
                ),
                ("at the bound", layout::BOOT_RESERVED_END, 14, 14),
            ] {
                assert_eq!(
                    provider.accessible_prefix(address, length, access).unwrap(),
                    expected,
                    "prefix {what} ({access:?})"
                );
            }
        }

        // Counted copies stop exactly at the boundary and keep the ordinary
        // prefix Linux would have moved; the legacy copyout reports the
        // fault after the same prefix, while exact copies move nothing.
        let mut buffer = [0xee; 14];
        assert_eq!(
            provider
                .copy_from_user_prefix(PAGING - 7, &mut buffer)
                .unwrap(),
            7
        );
        assert_eq!(&buffer[..7], &[0xa5; 7]);
        assert_eq!(&buffer[7..], &[0xee; 7]);
        assert_eq!(
            provider.copy_from_user_prefix(PAGING, &mut buffer).unwrap(),
            0
        );
        assert_eq!(
            provider
                .copy_to_user_prefix(PAGING - 7, b"ABCDEFGHIJKLMN")
                .unwrap(),
            7
        );
        assert_eq!(
            raw(&memory, PAGING - 7, 14),
            [b"ABCDEFG".as_slice(), &[0x5a; 7]].concat()
        );
        assert_eq!(provider.copy_to_user_prefix(PAGING, b"wxyz").unwrap(), 0);
        seed(&memory);
        assert_denied(
            provider.copy_to_user(PAGING - 2, b"wxyz"),
            PAGING - 2,
            4,
            "legacy copyout",
        );
        assert_eq!(raw(&memory, PAGING - 2, 4), [b'w', b'x', 0x5a, 0x5a]);
        seed(&memory);
        assert_denied(
            provider.write_exact(PAGING - 2, b"wxyz"),
            PAGING - 2,
            4,
            "exact write straddling in",
        );
        let mut exact = [0xee; 4];
        assert_denied(
            provider.read_exact(PAGING - 2, &mut exact),
            PAGING - 2,
            4,
            "exact read straddling in",
        );
        assert_eq!(exact, [0xee; 4]);
        assert_eq!(raw(&memory, PAGING - 2, 4), [0xa5, 0xa5, 0x5a, 0x5a]);

        // Scalars stay all-or-nothing at every width the provider exposes,
        // in both directions; the eight-byte store takes the whole mode
        // rather than the atomic one, so it needs its own case.
        assert_denied(
            provider.put_user_i16(PAGING - 1, 0),
            PAGING - 1,
            2,
            "i16 straddling in",
        );
        assert_denied(
            provider.put_user_i32(PAGING - 2, 0),
            PAGING - 2,
            4,
            "i32 straddling in",
        );
        assert_denied(
            provider.put_user_u64(PAGING - 4, 0),
            PAGING - 4,
            8,
            "u64 straddling in",
        );
        assert_denied(
            provider.put_user_i32(PAGING, 0),
            PAGING,
            4,
            "i32 in a paging page",
        );
        assert_denied(
            provider.put_user_i32(AFTER - 2, 0),
            AFTER - 2,
            4,
            "i32 straddling out",
        );
        assert_eq!(
            raw(&memory, PAGING - 4, 8),
            [0xa5, 0xa5, 0xa5, 0xa5, 0x5a, 0x5a, 0x5a, 0x5a]
        );
        assert_eq!(raw(&memory, AFTER - 2, 4), [0x5a, 0x5a, 0xa5, 0xa5]);
        provider.put_user_i32(AFTER, 0x0102_0304).unwrap();
        assert_eq!(raw(&memory, AFTER, 4), 0x0102_0304_i32.to_ne_bytes());
        seed(&memory);

        // The aligned-word exchange, through the provider and through the
        // Tool-facing adapter, with an ordinary control that really stores.
        assert_denied(
            provider.compare_exchange_u32(PAGING, 0x5a5a_5a5a, 0),
            PAGING,
            4,
            "exchange in a paging page",
        );
        assert_eq!(raw(&memory, PAGING, 4), [0x5a; 4]);
        assert_eq!(
            provider
                .compare_exchange_u32(AFTER, 0xa5a5_a5a5, 7)
                .unwrap(),
            0xa5a5_a5a5
        );
        assert_eq!(raw(&memory, AFTER, 4), 7_u32.to_ne_bytes());
        seed(&memory);
        let mut user = memory.user();
        assert_eq!(
            MemoryAccess::compare_exchange_u32(
                &mut user,
                AddrMut::<u32>::from_raw(PAGING as usize).unwrap(),
                0x5a5a_5a5a,
                0,
            ),
            Err(Errno::EFAULT)
        );
        assert_eq!(raw(&memory, PAGING, 4), [0x5a; 4]);

        // The lent operand the futex path retains, and the writable alias.
        assert_denied(provider.lend(PAGING, 4), PAGING, 4, "lend in a paging page");
        assert_denied(
            provider.lend(PAGING - 2, 4),
            PAGING - 2,
            4,
            "lend straddling in",
        );
        drop(provider.lend(AFTER, 4).unwrap());
        check_alias(&memory, "permissions disabled");

        // GuestMemory's own read, write and zero, plus UserMemory's zero:
        // each one checks the prefix before its raw bytes, so none of them
        // moves a byte on either side.
        seed(&memory);
        let mut buffer = [0xee; 4];
        assert_denied(
            memory.read(PAGING - 2, &mut buffer),
            PAGING - 2,
            4,
            "GuestMemory::read",
        );
        assert_eq!(buffer, [0xee; 4]);
        assert_denied(
            memory.write(PAGING - 2, b"wxyz"),
            PAGING - 2,
            4,
            "GuestMemory::write",
        );
        assert_denied(
            memory.zero(PAGING - 2, 4),
            PAGING - 2,
            4,
            "GuestMemory::zero",
        );
        assert_denied(user.zero(PAGING - 2, 4), PAGING - 2, 4, "UserMemory::zero");
        assert_eq!(raw(&memory, PAGING - 2, 4), [0xa5, 0xa5, 0x5a, 0x5a]);

        let mut guest_adapter = memory.clone();
        check_vectored(&mut guest_adapter, &memory, "GuestMemory");
        check_vectored(&mut user, &memory, "UserMemory");

        // The image map doesn't get a vote. It calls every page here
        // accessible and writable, then it's cleared along with the layout,
        // and each state keeps the same denials.
        memory
            .map_user_permissions(layout::GDT_ADDRESS, 5 * layout::PAGE_SIZE, true, true)
            .unwrap();
        memory.enable_user_access();
        check_reservation(&memory, "image map accessible and enabled");
        memory.clear_user_access();
        check_reservation(&memory, "after clear_user_access");
        memory.clear_user_layout();
        check_reservation(&memory, "after clear_user_layout");

        // Copies carry it: the plain snapshot, a vfork copy of that
        // snapshot, and the shared-view snapshot branch, which the shared
        // store below proves the copy really took.
        let plain = memory.snapshot().unwrap();
        assert!(!plain.contains_retained_shared());
        check_reservation(&plain, "plain snapshot");
        let vfork = plain.snapshot_sharing_address_space().unwrap();
        assert!(vfork.shares_parent_address_space());
        check_reservation(&vfork, "vfork copy");

        memory
            .map_user_permissions(layout::GDT_ADDRESS, 5 * layout::PAGE_SIZE, true, true)
            .unwrap();
        memory
            .map_user_range(layout::LARGE_PAGE_SIZE, layout::PAGE_SIZE, false)
            .unwrap();
        memory.record_page_backing(layout::LARGE_PAGE_SIZE, layout::PAGE_SIZE, None, true);
        memory.enable_user_access();
        let shared = memory.snapshot().unwrap();
        assert!(memory.contains_retained_shared());
        assert!(shared.contains_retained_shared());
        shared
            .write_raw(layout::LARGE_PAGE_SIZE, b"shared")
            .unwrap();
        assert_eq!(
            raw(&memory, layout::LARGE_PAGE_SIZE, 6),
            b"shared",
            "the snapshot took the shared-view branch"
        );
        check_reservation(&shared, "shared-view snapshot");

        // Two user addresses for one physical page can't disagree about
        // it. The check takes a physical address, so a window that names
        // the same paging pages at a high user address -- which no loader
        // here builds, but the public window API admits -- meets the same
        // denials, alias hole included. A fresh memory keeps the window's
        // effect on the identity limit out of the cases above.
        let mut windowed = GuestMemory::new(0, 4 * 1024 * 1024).unwrap();
        bootstrap::write_page_tables(&mut windowed).unwrap();
        const WINDOW: u64 = 0x4000_0000;
        windowed
            .establish_user_window(UserWindow {
                physical_start: layout::GDT_ADDRESS,
                physical_end: AFTER + layout::PAGE_SIZE,
                user_start: WINDOW,
                user_end: WINDOW + AFTER + layout::PAGE_SIZE - layout::GDT_ADDRESS,
            })
            .unwrap();
        let paging_user = WINDOW + PAGING - layout::GDT_ADDRESS;
        seed(&windowed);
        let provider = ProviderMemory(&windowed);
        let mut buffer = [0xee; 4];
        assert_denied(
            provider.read_exact(paging_user, &mut buffer),
            paging_user,
            4,
            "window alias read",
        );
        assert_eq!(buffer, [0xee; 4]);
        assert_eq!(
            provider
                .copy_to_user_prefix(paging_user - 7, b"ABCDEFGHIJKLMN")
                .unwrap(),
            7,
            "window alias counted copyout"
        );
        assert_denied(
            provider.compare_exchange_u32(paging_user, 0x5a5a_5a5a, 0),
            paging_user,
            4,
            "window alias exchange",
        );
        assert_denied(
            provider.lend(paging_user, 4),
            paging_user,
            4,
            "window alias lend",
        );
        assert_eq!(raw(&windowed, PAGING, 16), [0x5a; 16]);
        check_alias_at(&windowed, "window alias", paging_user);
    }

    #[test]
    fn reads_and_writes_guest_memory() {
        let mut memory = GuestMemory::new(0x1000, PAGE_SIZE).unwrap();
        memory.write(0x1123, b"hello").unwrap();

        let mut bytes = [0; 5];
        memory.read(0x1123, &mut bytes).unwrap();
        assert_eq!(&bytes, b"hello");
    }

    #[test]
    fn permits_access_to_last_byte() {
        let mut memory = GuestMemory::new(0x2000, PAGE_SIZE).unwrap();
        memory.write(0x2fff, &[0x5a]).unwrap();

        let mut byte = [0];
        memory.read(0x2fff, &mut byte).unwrap();
        assert_eq!(byte, [0x5a]);
    }

    #[test]
    fn rejects_address_below_mapping() {
        let memory = GuestMemory::new(0x2000, PAGE_SIZE).unwrap();
        let error = memory.read(0x1fff, &mut [0]).unwrap_err();
        assert!(matches!(error, Error::InvalidGuestAddress { .. }));
    }

    #[test]
    fn rejects_access_past_mapping() {
        let mut memory = GuestMemory::new(0x2000, PAGE_SIZE).unwrap();
        let error = memory.write(0x2fff, &[1, 2]).unwrap_err();
        assert!(matches!(error, Error::InvalidGuestAddress { .. }));
    }

    #[test]
    fn cloned_handles_share_memory() {
        let mut first = GuestMemory::new(0x1000, PAGE_SIZE).unwrap();
        let mut second = first.clone();

        first.write(0x1100, b"shared").unwrap();
        let mut bytes = [0; 6];
        second.read(0x1100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"shared");

        second.write(0x1200, b"api").unwrap();
        let mut bytes = [0; 3];
        first.read(0x1200, &mut bytes).unwrap();
        assert_eq!(&bytes, b"api");
    }

    #[test]
    fn independent_views_retain_shared_backing_after_drop() {
        let backing = Arc::new(Backing::new(PAGE_SIZE).unwrap());
        let weak_backing = Arc::downgrade(&backing);
        let slice = BackingSlice::new(backing.clone(), 0, PAGE_SIZE).unwrap();
        let first = GuestMemory::from_backing_slice(0x1000, slice.clone()).unwrap();
        let second = GuestMemory::from_backing_slice(0x2000, slice).unwrap();
        let weak_first = Arc::downgrade(&first.mapping);
        assert_ne!(first.host_address(), second.host_address());
        assert!(Arc::ptr_eq(
            &first.mapping.slice.backing,
            &second.mapping.slice.backing,
        ));

        first.write_raw(0x1100, b"first!").unwrap();
        let mut bytes = [0; 6];
        second.read_raw(0x2100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"first!");
        second.write_raw(0x2100, b"second").unwrap();
        first.read_raw(0x1100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"second");
        {
            let _guard = first.mapping.slice.backing.host_access.lock().unwrap();
            assert!(matches!(
                second.mapping.slice.backing.host_access.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            let unrelated = GuestMemory::new(0, PAGE_SIZE).unwrap();
            assert!(
                unrelated
                    .mapping
                    .slice
                    .backing
                    .host_access
                    .try_lock()
                    .is_ok()
            );
        }

        drop(backing);
        drop(first);
        assert!(weak_first.upgrade().is_none());
        assert!(weak_backing.upgrade().is_some());
        second.read_raw(0x2100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"second");
        second.write_raw(0x2100, b"alive!").unwrap();
        second.read_raw(0x2100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"alive!");
        drop(second);
        assert!(weak_backing.upgrade().is_none());
    }

    #[test]
    fn backing_slices_validate_alignment_bounds_and_overflow() {
        let backing = Arc::new(Backing::new(PAGE_SIZE * 3).unwrap());
        let whole = BackingSlice::new(backing.clone(), 0, PAGE_SIZE * 3).unwrap();
        assert_eq!((whole.offset, whole.length), (0, PAGE_SIZE * 3));
        let tail = BackingSlice::new(backing.clone(), PAGE_SIZE, PAGE_SIZE * 2).unwrap();
        assert_eq!((tail.offset, tail.length), (PAGE_SIZE, PAGE_SIZE * 2));
        let unrepresentable = libc::off_t::MAX as usize + 1;
        for (offset, length) in [
            (0, 0),
            (1, PAGE_SIZE),
            (0, PAGE_SIZE - 1),
            (PAGE_SIZE * 2, PAGE_SIZE * 2),
            (PAGE_SIZE * 4, PAGE_SIZE),
            (usize::MAX - (PAGE_SIZE - 1), PAGE_SIZE),
            (unrepresentable, PAGE_SIZE),
        ] {
            let error = BackingSlice::new(backing.clone(), offset, length).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        for size in [0, PAGE_SIZE - 1, unrepresentable] {
            assert_eq!(
                Backing::new(size).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for (guest_base, size) in [
            (0, 0),
            (0, PAGE_SIZE - 1),
            (1, PAGE_SIZE),
            (u64::MAX - (PAGE_SIZE as u64 - 1), PAGE_SIZE),
            (0, unrepresentable),
        ] {
            assert!(matches!(
                GuestMemory::new(guest_base, size),
                Err(Error::InvalidMemoryLayout { .. })
            ));
        }
        assert!(matches!(
            GuestMemory::from_backing_slice(1, whole.clone()),
            Err(Error::InvalidMemoryLayout { .. })
        ));
        assert!(matches!(
            GuestMemory::from_backing_slice(u64::MAX - (PAGE_SIZE as u64 - 1), tail),
            Err(Error::InvalidMemoryLayout { .. })
        ));
    }

    #[test]
    fn independent_view_permissions_do_not_alias_clone_permissions() {
        let first = GuestMemory::new(0, PAGE_SIZE * 2).unwrap();
        let second = GuestMemory::from_backing_slice(0, first.mapping.slice.clone()).unwrap();
        let clone = first.clone();
        first.write_raw(0, &[0xa5; PAGE_SIZE * 2]).unwrap();
        first.map_user_range(0, PAGE_SIZE as u64, false).unwrap();
        first
            .map_user_permissions(PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
            .unwrap();
        first.enable_user_access();
        second
            .map_user_range(0, (PAGE_SIZE * 2) as u64, false)
            .unwrap();
        second.enable_user_access();

        second.copy_to_user(PAGE_SIZE as u64, b"shared").unwrap();
        let mut bytes = [0; 6];
        first.read(PAGE_SIZE as u64, &mut bytes).unwrap();
        assert_eq!(&bytes, b"shared");
        assert!(first.copy_to_user(PAGE_SIZE as u64, b"denied").is_err());
        assert_eq!(
            clone.copy_to_user_prefix(PAGE_SIZE as u64, b"x").unwrap(),
            0
        );
        let boundary = PAGE_SIZE as u64 - 2;
        assert!(clone.put_user_i32(boundary, 0).is_err());
        let mut scalar_bytes = [0; 4];
        second.read_raw(boundary, &mut scalar_bytes).unwrap();
        assert_eq!(scalar_bytes, [0xa5, 0xa5, b's', b'h']);
        assert_eq!(clone.copy_to_user_prefix(boundary, b"ABCD").unwrap(), 2);
        second.read_raw(boundary, &mut scalar_bytes).unwrap();
        assert_eq!(&scalar_bytes, b"ABsh");

        clone
            .map_user_permissions(0, PAGE_SIZE as u64, true, false)
            .unwrap();
        assert!(first.put_user_i32(0, 0).is_err());
        second.put_user_i32(0, 0).unwrap();
        clone
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, true)
            .unwrap();
        assert!(first.read(PAGE_SIZE as u64, &mut bytes).is_err());
        second.read(PAGE_SIZE as u64, &mut bytes).unwrap();
        assert_eq!(&bytes, b"shared");
        first
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, false)
            .unwrap();
        clone.copy_to_user(PAGE_SIZE as u64, b"cloned").unwrap();
        second.read(PAGE_SIZE as u64, &mut bytes).unwrap();
        assert_eq!(&bytes, b"cloned");
    }

    #[test]
    fn snapshot_of_nonzero_slice_copies_view_and_stays_private() {
        // Both an offset-zero subset and an interior slice must bypass the
        // whole-file sparse helper. The public allocation path remains whole.
        for backing_offset in [0, PAGE_SIZE] {
            let parent = GuestMemory::new(0, PAGE_SIZE * 4).unwrap();
            let mut original = vec![0; PAGE_SIZE * 4];
            for (page, bytes) in original.chunks_mut(PAGE_SIZE).enumerate() {
                bytes.fill(0x11 * (page as u8 + 1));
            }
            parent.write_raw(0, &original).unwrap();
            let slice = BackingSlice::new(
                parent.mapping.slice.backing.clone(),
                backing_offset,
                PAGE_SIZE * 2,
            )
            .unwrap();
            let base = 0x10000;
            let view = GuestMemory::from_backing_slice(base, slice).unwrap();
            view.map_user_range(base, PAGE_SIZE as u64, false).unwrap();
            view.map_user_permissions(base + PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
                .unwrap();
            view.enable_user_access();
            let snapshot = view
                .snapshot_with_sparse_copy(|_, _, _| panic!("subset reached sparse file copy"))
                .unwrap();
            assert!(!Arc::ptr_eq(
                &view.mapping.slice.backing,
                &snapshot.mapping.slice.backing,
            ));
            assert_eq!(snapshot.guest_base(), base);
            assert_eq!(snapshot.len(), PAGE_SIZE * 2);
            let mut expected = original[backing_offset..backing_offset + PAGE_SIZE * 2].to_vec();
            let mut actual = vec![0; PAGE_SIZE * 2];
            snapshot.read(base, &mut actual).unwrap();
            assert_eq!(actual, expected);
            assert!(snapshot.read_raw(base - 1, &mut [0]).is_err());
            assert!(snapshot.read_raw(snapshot.guest_end(), &mut [0]).is_err());
            assert!(snapshot.put_user_i32(base + PAGE_SIZE as u64, 0).is_err());
            snapshot.write_raw(base, &[0xa1]).unwrap();
            expected[0] = 0xa1;
            view.write_raw(base + PAGE_SIZE as u64, &[0xb2]).unwrap();
            original[backing_offset + PAGE_SIZE] = 0xb2;
            snapshot.read_raw(base, &mut actual).unwrap();
            assert_eq!(actual, expected);
            let mut parent_bytes = vec![0; original.len()];
            parent.read_raw(0, &mut parent_bytes).unwrap();
            assert_eq!(parent_bytes, original);
            snapshot
                .map_user_range(base + PAGE_SIZE as u64, PAGE_SIZE as u64, false)
                .unwrap();
            snapshot.put_user_i32(base + PAGE_SIZE as u64, 0).unwrap();
            assert!(view.put_user_i32(base + PAGE_SIZE as u64, 0).is_err());
        }
    }

    #[test]
    fn discarded_pages_are_lazy_zeroes_in_every_cloned_handle() {
        let memory = GuestMemory::new(0x1000, PAGE_SIZE * 3).unwrap();
        let clone = memory.clone();
        memory.write_raw(0x1000, &[0x11; PAGE_SIZE]).unwrap();
        memory.write_raw(0x2000, &[0x5a; PAGE_SIZE]).unwrap();
        memory.write_raw(0x3000, &[0x33; PAGE_SIZE]).unwrap();

        memory.discard_pages(0x2000, PAGE_SIZE).unwrap();
        let mut bytes = vec![0xff; PAGE_SIZE];
        clone.read_raw(0x2000, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0; PAGE_SIZE]);
        let mut boundary = [0; 1];
        clone.read_raw(0x1000, &mut boundary).unwrap();
        assert_eq!(boundary, [0x11]);
        clone.read_raw(0x3000, &mut boundary).unwrap();
        assert_eq!(boundary, [0x33]);
        assert_eq!(memory.host_address(), clone.host_address());
    }

    #[test]
    fn discard_pages_rejects_unaligned_ranges() {
        let memory = GuestMemory::new(0x1000, PAGE_SIZE * 2).unwrap();
        assert!(matches!(
            memory.discard_pages(0x1001, PAGE_SIZE),
            Err(Error::InvalidMemoryLayout { .. })
        ));
        assert!(matches!(
            memory.discard_pages(0x1000, PAGE_SIZE - 1),
            Err(Error::InvalidMemoryLayout { .. })
        ));
    }

    #[test]
    fn snapshot_copies_without_sharing_memory() {
        let mut parent = GuestMemory::new(0x1000, PAGE_SIZE * 3).unwrap();
        parent.write(0x1100, b"parent").unwrap();
        parent.write(0x3100, b"tail!!").unwrap();

        let mut child = parent.snapshot().unwrap();
        let mut bytes = [0; 6];
        child.read(0x1100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"parent");
        child.read(0x3100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"tail!!");

        child.write(0x1100, b"child!").unwrap();
        parent.write(0x3100, b"source").unwrap();
        parent.read(0x1100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"parent");
        child.read(0x1100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"child!");
        parent.read(0x3100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"source");
        child.read(0x3100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"tail!!");
    }

    /// A snapshot holds the allocation transaction, as every production
    /// closer does, so a close it finds held bypassed that transaction and a
    /// publication may be changing the image: the snapshot fails, as the
    /// backend's own failure (`Error::SharedFileCapability`, not a refusal by
    /// name), and copies nothing. Once admission reopens, the same snapshot
    /// succeeds.
    #[test]
    fn snapshot_refuses_while_a_close_is_held() {
        let mut parent = GuestMemory::new(0x1000, PAGE_SIZE * 2).unwrap();
        parent.write(0x1100, b"parent").unwrap();
        let gate = parent.entry_gate();
        let closed =
            futures::executor::block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
        let Err(error) = parent.snapshot() else {
            panic!("a snapshot copied the image while a close was held");
        };
        assert!(matches!(
            error,
            Error::SharedFileCapability {
                operation: "memory snapshot",
                reason: "shared-file publication is not quiescent",
            }
        ));
        drop(closed);
        let child = parent.snapshot().unwrap();
        let mut bytes = [0; 6];
        child.read_raw(0x1100, &mut bytes).unwrap();
        assert_eq!(&bytes, b"parent");
        assert!(gate.pending_failure().is_none());
    }

    #[test]
    fn sparse_snapshot_copies_distant_extents_and_page_boundaries() {
        const MAPPING_PAGES: usize = 16 * 1024;
        let mut parent = GuestMemory::new(0, PAGE_SIZE * MAPPING_PAGES).unwrap();
        let boundary = PAGE_SIZE as u64 - 2;
        let middle = (PAGE_SIZE * (MAPPING_PAGES / 2)) as u64 + 37;
        let tail = (PAGE_SIZE * MAPPING_PAGES - 4) as u64;

        parent.write(boundary, b"edge").unwrap();
        parent.write(middle, b"middle").unwrap();
        parent.write(tail, b"last").unwrap();

        let snapshot = parent.snapshot().unwrap();
        let mut bytes = [0; 6];
        snapshot.read(boundary, &mut bytes[..4]).unwrap();
        assert_eq!(&bytes[..4], b"edge");
        snapshot.read(middle, &mut bytes).unwrap();
        assert_eq!(&bytes, b"middle");
        snapshot.read(tail, &mut bytes[..4]).unwrap();
        assert_eq!(&bytes[..4], b"last");
        snapshot
            .read((PAGE_SIZE * (MAPPING_PAGES / 4)) as u64, &mut bytes)
            .unwrap();
        assert_eq!(bytes, [0; 6]);

        let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: stat points to writable storage and the backing descriptor is live.
        assert_eq!(
            unsafe {
                libc::fstat(
                    snapshot.mapping.slice.backing.fd.as_raw_fd(),
                    stat.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: fstat succeeded and initialized the structure.
        let allocated_bytes = unsafe { stat.assume_init() }.st_blocks as u64 * 512;
        assert!(
            allocated_bytes < (snapshot.len() / 2) as u64,
            "snapshot unexpectedly became dense: {allocated_bytes} allocated bytes"
        );
    }

    #[test]
    fn sparse_snapshot_failure_falls_back_after_a_partial_copy() {
        let mut parent = GuestMemory::new(0, PAGE_SIZE * 4).unwrap();
        parent.write(0, &[0x11; PAGE_SIZE]).unwrap();
        parent
            .write((PAGE_SIZE * 3) as u64, &[0x44; PAGE_SIZE])
            .unwrap();

        let snapshot = parent
            .snapshot_with_sparse_copy(|source, destination, _| {
                let mut source_offset = (PAGE_SIZE * 3) as libc::loff_t;
                let mut destination_offset: libc::loff_t = 0;
                while destination_offset < PAGE_SIZE as libc::loff_t {
                    // SAFETY: snapshot_with_sparse_copy supplies two live,
                    // equal-sized backing descriptors and valid offset pointers.
                    let copied = unsafe {
                        libc::copy_file_range(
                            source,
                            &mut source_offset,
                            destination,
                            &mut destination_offset,
                            PAGE_SIZE - destination_offset as usize,
                            0,
                        )
                    };
                    assert!(copied > 0);
                }
                assert_eq!(source_offset, (PAGE_SIZE * 4) as libc::loff_t);
                assert_eq!(destination_offset, PAGE_SIZE as libc::loff_t);
                Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
            })
            .unwrap();

        let mut bytes = vec![0; PAGE_SIZE * 4];
        snapshot.read(0, &mut bytes).unwrap();
        assert_eq!(&bytes[..PAGE_SIZE], &[0x11; PAGE_SIZE]);
        assert_eq!(&bytes[PAGE_SIZE..PAGE_SIZE * 3], &[0; PAGE_SIZE * 2]);
        assert_eq!(&bytes[PAGE_SIZE * 3..], &[0x44; PAGE_SIZE]);
        let mut parent_bytes = vec![0; PAGE_SIZE * 4];
        parent.read(0, &mut parent_bytes).unwrap();
        assert_eq!(parent_bytes, bytes);
    }

    #[test]
    fn untouched_snapshot_is_zero_filled_and_independent() {
        let mut parent = GuestMemory::new(0, PAGE_SIZE * 4).unwrap();
        let mut snapshot = parent
            .snapshot_with_sparse_copy(|source, destination, length| {
                let data = unsafe { libc::lseek(source, 0, libc::SEEK_DATA) };
                let error = (data < 0).then(io::Error::last_os_error);
                let initial_enxio = error
                    .as_ref()
                    .is_some_and(|error| error.raw_os_error() == Some(libc::ENXIO));
                let result = copy_sparse_file(source, destination, length);
                eprintln!(
                    "untouched snapshot: SEEK_DATA(0)={data}, error={error:?}, initial_enxio={initial_enxio}, sparse_copy={result:?}"
                );
                if initial_enxio {
                    assert!(result.is_ok());
                }
                result
            })
            .unwrap();

        let mut parent_bytes = vec![0xff; PAGE_SIZE * 4];
        let mut snapshot_bytes = vec![0xff; PAGE_SIZE * 4];
        parent.read(0, &mut parent_bytes).unwrap();
        snapshot.read(0, &mut snapshot_bytes).unwrap();
        assert_eq!(parent_bytes, vec![0; PAGE_SIZE * 4]);
        assert_eq!(snapshot_bytes, vec![0; PAGE_SIZE * 4]);

        snapshot.write(0, &[0x22; PAGE_SIZE]).unwrap();
        parent
            .write((PAGE_SIZE * 3) as u64, &[0x44; PAGE_SIZE])
            .unwrap();
        parent.read(0, &mut parent_bytes).unwrap();
        snapshot.read(0, &mut snapshot_bytes).unwrap();
        let mut expected_parent = vec![0; PAGE_SIZE * 4];
        expected_parent[PAGE_SIZE * 3..].fill(0x44);
        let mut expected_snapshot = vec![0; PAGE_SIZE * 4];
        expected_snapshot[..PAGE_SIZE].fill(0x22);
        assert_eq!(parent_bytes, expected_parent);
        assert_eq!(snapshot_bytes, expected_snapshot);
    }

    #[test]
    fn sparse_snapshot_copies_file_data_after_dontneed() {
        let mut parent = GuestMemory::new(0, PAGE_SIZE * 4).unwrap();
        parent
            .write(PAGE_SIZE as u64, b"backed after dontneed")
            .unwrap();

        // MAP_SHARED writes belong to the memfd. Flushing followed by
        // MADV_DONTNEED gives the kernel permission to discard the resident
        // mapping pages; sparse copying must enumerate file data, not PTEs.
        // MADV_DONTNEED is only a hint, so this checks correctness after the
        // transition without claiming that the kernel actually evicted it.
        // SAFETY: the address and length identify a page-aligned live mapping.
        assert_eq!(
            unsafe {
                libc::msync(
                    parent.mapping.mapping.as_ptr().add(PAGE_SIZE).cast(),
                    PAGE_SIZE,
                    libc::MS_SYNC,
                )
            },
            0
        );
        // SAFETY: the address and length identify a page-aligned live mapping.
        assert_eq!(
            unsafe {
                libc::madvise(
                    parent.mapping.mapping.as_ptr().add(PAGE_SIZE).cast(),
                    PAGE_SIZE,
                    libc::MADV_DONTNEED,
                )
            },
            0
        );

        let snapshot = parent.snapshot().unwrap();
        let mut bytes = [0; 21];
        snapshot.read(PAGE_SIZE as u64, &mut bytes).unwrap();
        assert_eq!(&bytes, b"backed after dontneed");
    }

    /// The allocated bytes of the file behind `fd`.
    fn allocated_bytes(fd: RawFd) -> u64 {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: stat points to writable storage and fd is a live descriptor.
        assert_eq!(unsafe { libc::fstat(fd, stat.as_mut_ptr()) }, 0);
        // SAFETY: fstat succeeded and initialized the structure.
        unsafe { stat.assume_init() }.st_blocks as u64 * 512
    }

    const SEPARATE_BASE: u64 = 0x10000;
    const SEPARATE_PAGES: u64 = 16384;

    /// The address of page `index` of the arena of [`separately_backed_arena`].
    fn separate_page(index: u64) -> u64 {
        SEPARATE_BASE + index * PAGE_SIZE as u64
    }

    /// Gives `pages` pages of `memory` from `address` on a private backing of
    /// their own, holding `contents` from its start.
    fn give_own_backing(memory: &GuestMemory, address: u64, pages: usize, contents: Option<&[u8]>) {
        memory
            .publish_private_range(
                memory.allocation_guard(),
                PrivateRangePlan {
                    address,
                    length: pages * PAGE_SIZE,
                    contents,
                    permissions: Some((true, true)),
                    cursors: None,
                    provenance: None,
                },
            )
            .unwrap();
    }

    /// A 64 MiB arena with every page mapped writable (`map_user_range`'s
    /// last argument is "no access") and pages of every kind a fork must
    /// copy, in three of its 32 huge-page-sized regions:
    /// - base pages: page 1 written in full, page 7000 in part, page 9
    ///   written with zeros (a data extent that holds zeros), and page 5
    ///   written by the kernel, as `read(2)` into a guest buffer writes;
    /// - separately backed pages: 3 and 4, two pages of one backing, of which
    ///   only the first holds data; 9000, given a backing with no data and
    ///   then written through the arena; and 15000, a hole of its backing;
    /// - under 3 and 9000, base bytes the arena no longer shows, as an exec
    ///   that retires a view over written pages leaves them;
    /// - and every other page a hole.
    fn separately_backed_arena() -> GuestMemory {
        let memory = GuestMemory::new(SEPARATE_BASE, SEPARATE_PAGES as usize * PAGE_SIZE).unwrap();
        memory
            .map_user_range(SEPARATE_BASE, SEPARATE_PAGES * PAGE_SIZE as u64, false)
            .unwrap();
        memory.enable_user_access();
        memory
            .write_raw(separate_page(1), &[0x11; PAGE_SIZE])
            .unwrap();
        memory
            .write_raw(separate_page(7000) + 100, b"partial")
            .unwrap();
        memory.write_raw(separate_page(9), &[0; PAGE_SIZE]).unwrap();
        memory
            .write_raw(separate_page(3), &[0x33; PAGE_SIZE])
            .unwrap();
        memory
            .write_raw(separate_page(9000), &[0x20; PAGE_SIZE])
            .unwrap();
        // The kernel's write for the guest, through the writable alias.
        let mut pipe = [0; 2];
        // SAFETY: pipe points to two writable descriptors' storage.
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        let message = b"the kernel wrote this";
        // SAFETY: the message is a live buffer of the given length.
        assert_eq!(
            unsafe { libc::write(pipe[1], message.as_ptr().cast(), message.len()) },
            message.len() as isize
        );
        let alias = memory
            .writable_alias(separate_page(5), message.len())
            .unwrap();
        // SAFETY: the alias is a writable kernel operand of message.len() bytes.
        assert_eq!(
            unsafe { libc::read(pipe[0], alias.address(), message.len()) },
            message.len() as isize
        );
        alias.finish().unwrap();
        // SAFETY: both descriptors are owned here and closed once.
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        give_own_backing(&memory, separate_page(3), 2, Some(b"separate page 3"));
        give_own_backing(&memory, separate_page(9000), 1, None);
        memory
            .write_raw(separate_page(9000) + 8, b"written later")
            .unwrap();
        give_own_backing(&memory, separate_page(15000), 1, None);
        memory
    }

    /// The descriptors of `memory`'s separately backed pages' backings, one
    /// for each backing.
    fn separate_backing_fds(memory: &GuestMemory) -> Vec<RawFd> {
        let state = memory.mapping.address_space.lock().unwrap();
        let mut fds: Vec<RawFd> = state
            .backing_pages
            .values()
            .map(|installed| installed._slice.backing.fd.as_raw_fd())
            .collect();
        fds.dedup();
        fds
    }

    /// Every byte of `memory`'s arena, read through it (which commits holes,
    /// so measure allocations first).
    fn arena_bytes(memory: &GuestMemory) -> Vec<u8> {
        let mut bytes = vec![0; memory.len()];
        memory.read_raw(memory.guest_base(), &mut bytes).unwrap();
        bytes
    }

    /// A fork's copy of an arena with separately backed pages copies only data
    /// extents, of the base backing and of each page's own backing, and reads
    /// no hole on either side, yet reads exactly as the arena does on every
    /// page: base pages written in full, in part, with zeros and by the
    /// kernel; separately backed pages with data, written later, and holes;
    /// and holes. Before, one page with a backing of its own made the copy
    /// read and write every byte of the arena, committing every hole on both
    /// sides. The copy has no separately backed page, and the two are
    /// independent afterwards.
    #[test]
    fn a_snapshot_with_separately_backed_pages_copies_data_and_reads_no_hole() {
        let memory = separately_backed_arena();
        let base = memory.mapping.slice.backing.fd.as_raw_fd();
        let separate = separate_backing_fds(&memory);
        assert_eq!(separate.len(), 3);
        let before: Vec<u64> = std::iter::once(base)
            .chain(separate.iter().copied())
            .map(allocated_bytes)
            .collect();
        let snapshot = memory.snapshot().unwrap();
        let after: Vec<u64> = std::iter::once(base)
            .chain(separate.iter().copied())
            .map(allocated_bytes)
            .collect();
        assert_eq!(after, before, "the copy committed a hole of the source");
        // Pages 1, 3, 5, 7000, 9 and 9000 hold data, in 3 of the arena's 32
        // huge-page-sized regions; the stale base bytes under 3 and 9000 are
        // not copied, and nothing else is: neither the hole at 15000, alone
        // in its region, nor any other. A shared-memory file may take a folio
        // as large as a huge page for a write within its size, so a region's
        // one page can cost 2 MiB; a copy of every byte costs 64.
        let copied = allocated_bytes(snapshot.mapping.slice.backing.fd.as_raw_fd());
        assert!(
            copied <= 6 * 1024 * 1024,
            "the copy allocated {copied} bytes for 6 pages of data in 3 regions"
        );
        assert!(
            snapshot
                .mapping
                .address_space
                .lock()
                .unwrap()
                .backing_pages
                .is_empty()
        );
        let expected = arena_bytes(&memory);
        assert_eq!(
            &expected[3 * PAGE_SIZE..3 * PAGE_SIZE + 15],
            b"separate page 3"
        );
        assert_eq!(&expected[4 * PAGE_SIZE..5 * PAGE_SIZE], &[0; PAGE_SIZE]);
        assert_eq!(
            &expected[5 * PAGE_SIZE..5 * PAGE_SIZE + 21],
            b"the kernel wrote this"
        );
        assert_eq!(&expected[9000 * PAGE_SIZE..9000 * PAGE_SIZE + 8], &[0; 8]);
        assert_eq!(
            &expected[9000 * PAGE_SIZE + 8..9000 * PAGE_SIZE + 21],
            b"written later"
        );
        assert_eq!(arena_bytes(&snapshot), expected);
        // Independent afterwards.
        snapshot.write_raw(separate_page(3), b"child").unwrap();
        memory
            .write_raw(separate_page(9000) + 8, b"parent")
            .unwrap();
        let mut bytes = [0; 15];
        memory.read_raw(separate_page(3), &mut bytes).unwrap();
        assert_eq!(&bytes, b"separate page 3");
        snapshot
            .read_raw(separate_page(9000) + 8, &mut bytes[..13])
            .unwrap();
        assert_eq!(&bytes[..13], b"written later");
    }

    /// A fork of a program copies the pages in use, the program's own and those
    /// this implementation keeps, and nothing else. The file can hold data in
    /// other pages too, as it does where the host gives memory files huge pages.
    /// Bytes written there stand for that here, whatever this host does. A
    /// program that shares memory with its child takes another path to the
    /// same copy.
    #[test]
    fn a_fork_of_a_program_copies_only_pages_in_use() {
        const PAGE: u64 = PAGE_SIZE as u64;
        for shares_memory in [false, true] {
            let memory = GuestMemory::new(0, 64 * MIB as usize).unwrap();
            for (address, length, kind) in [
                (0, 2 * PAGE, RegionKind::Bootstrap),
                (4 * MIB, PAGE, RegionKind::ToolScratch),
            ] {
                memory
                    .reserve_region(address, length, kind)
                    .unwrap()
                    .commit();
            }
            memory.set_user_identity_end(48 * MIB);
            memory.map_user_protection(8 * MIB, 2 * PAGE, RW).unwrap();
            memory
                .map_user_protection(8 * MIB + 3 * PAGE, PAGE, R)
                .unwrap();
            if shares_memory {
                memory.map_user_protection(12 * MIB, PAGE, RW).unwrap();
                memory.record_page_backing(12 * MIB, PAGE, None, true);
            }
            memory.enable_user_access();
            let used = [
                0,
                PAGE,
                4 * MIB,
                8 * MIB,
                8 * MIB + PAGE,
                8 * MIB + 3 * PAGE,
            ];
            // One between pages in use, and the rest in blocks of their own.
            let free = [
                8 * MIB + 2 * PAGE,
                16 * MIB,
                24 * MIB,
                32 * MIB,
                40 * MIB,
                56 * MIB,
            ];
            for address in used.into_iter().chain(free) {
                memory.write_raw(address, &address.to_le_bytes()).unwrap();
                memory.write_raw(address + 8, b"written").unwrap();
            }

            let child = memory.snapshot().unwrap();
            // At most a 2 MiB block for each of the three places in use.
            let copied = allocated_bytes(child.mapping.slice.backing.fd.as_raw_fd());
            assert!(copied <= 6 * MIB, "the copy takes {copied} bytes");
            let mut bytes = [0; 15];
            for address in used {
                child.read_raw(address, &mut bytes).unwrap();
                assert_eq!(bytes[..8], address.to_le_bytes(), "at {address:#x}");
                assert_eq!(&bytes[8..], b"written", "at {address:#x}");
            }
            for address in free {
                child.read_raw(address, &mut bytes).unwrap();
                assert_eq!(bytes, [0; 15], "at {address:#x}");
            }
        }
    }

    /// A mapped page is a reserved one. But the copy doesn't rely on that: the
    /// child would read zeros there, and nobody would notice.
    #[test]
    fn a_fork_of_a_program_copies_a_mapped_page_that_nobody_reserved() {
        const PAGE: u64 = PAGE_SIZE as u64;
        let memory = GuestMemory::new(0, 16 * MIB as usize).unwrap();
        memory.set_user_identity_end(12 * MIB);
        // Alone, right before a reserved page, and right after one.
        let unreserved = [4 * MIB, 6 * MIB, 8 * MIB + PAGE];
        let reserved = [6 * MIB + PAGE, 8 * MIB];
        for address in unreserved.into_iter().chain(reserved) {
            memory.map_user_protection(address, PAGE, RW).unwrap();
            memory.write_raw(address, &address.to_le_bytes()).unwrap();
        }
        for address in unreserved {
            let mut state = memory.mapping.address_space.lock().unwrap();
            let kind = state.reservations.remove(&(address / PAGE));
            assert_eq!(kind, Some(RegionKind::User));
        }
        let child = memory.snapshot().unwrap();
        for address in unreserved.into_iter().chain(reserved) {
            let mut bytes = [0; 8];
            child.read_raw(address, &mut bytes).unwrap();
            assert_eq!(bytes, address.to_le_bytes(), "at {address:#x}");
        }
    }

    /// Before a loader has laid out a program, nothing says which pages are in
    /// use. So a copy of such a memory has the bytes of pages that nobody
    /// reserved too.
    #[test]
    fn a_copy_of_a_memory_without_a_layout_has_every_page() {
        let memory = GuestMemory::new(SEPARATE_BASE, 4 * PAGE_SIZE).unwrap();
        give_own_backing(&memory, separate_page(1), 1, Some(b"on its own"));
        memory
            .write_raw(separate_page(2), b"reserved by nobody")
            .unwrap();
        let child = memory.snapshot().unwrap();
        let bytes = arena_bytes(&child);
        assert_eq!(bytes, arena_bytes(&memory));
        assert!(bytes[2 * PAGE_SIZE..].starts_with(b"reserved by nobody"));
    }

    /// A sparse copy that cannot finish falls back to copying every byte,
    /// which gives the same copy.
    #[test]
    fn a_failed_sparse_snapshot_of_separately_backed_pages_falls_back_to_bytes() {
        let memory = separately_backed_arena();
        FAIL_SPARSE_SNAPSHOT.with(|fail| fail.set(true));
        let snapshot = memory.snapshot();
        FAIL_SPARSE_SNAPSHOT.with(|fail| fail.set(false));
        let snapshot = snapshot.unwrap();
        assert_eq!(arena_bytes(&snapshot), arena_bytes(&memory));
    }

    /// Discarding a range with separately backed pages makes one call for
    /// each run of consecutive pages of one backing, not one for each page:
    /// an exec's discard of the whole user range made one call per page of
    /// the arena once a page had a backing of its own. Every page reads as
    /// zeros afterwards.
    #[test]
    fn discarding_separately_backed_pages_coalesces_runs() {
        let memory = separately_backed_arena();
        DISCARD_CALLS.with(|calls| *calls.borrow_mut() = Some(Vec::new()));
        let discarded = memory.discard_pages(SEPARATE_BASE, memory.len());
        let calls = DISCARD_CALLS.with(|calls| calls.borrow_mut().take().unwrap());
        discarded.unwrap();
        let p = PAGE_SIZE;
        assert_eq!(calls, [3 * p, 2 * p, 8995 * p, p, 5999 * p, p, 1383 * p]);
        assert_eq!(arena_bytes(&memory), vec![0; memory.len()]);
    }

    /// Pages in huge-page folios, where the host gives shared memory huge
    /// pages (shmem THP), copy as exactly as small ones, a separately backed
    /// page inside such a folio's range included.
    #[test]
    fn a_snapshot_copies_huge_page_ranges_exactly() {
        const HUGE: usize = 2 * 1024 * 1024;
        let memory = GuestMemory::new(0, 4 * HUGE).unwrap();
        memory.map_user_range(0, (4 * HUGE) as u64, false).unwrap();
        memory.enable_user_access();
        // SAFETY: the range is page-aligned and lies in the live arena mapping.
        unsafe {
            libc::madvise(
                memory.mapping.mapping.as_ptr().add(HUGE).cast(),
                2 * HUGE,
                libc::MADV_HUGEPAGE,
            );
        }
        let pattern: Vec<u8> = (0..HUGE).map(|byte| (byte % 251) as u8).collect();
        memory.write_raw(HUGE as u64, &pattern).unwrap();
        memory
            .write_raw((2 * HUGE + 4096) as u64, b"second folio")
            .unwrap();
        give_own_backing(
            &memory,
            (HUGE + 64 * PAGE_SIZE) as u64,
            1,
            Some(b"own page in a folio"),
        );
        let snapshot = memory.snapshot().unwrap();
        assert_eq!(arena_bytes(&snapshot), arena_bytes(&memory));
    }

    #[test]
    fn tracked_user_access_faults_and_returns_partial_copies() {
        let mut memory = GuestMemory::new(0, PAGE_SIZE * 3).unwrap();
        memory
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, false)
            .unwrap();
        memory
            .map_user_range((PAGE_SIZE * 2) as u64, PAGE_SIZE as u64, true)
            .unwrap();
        memory.enable_user_access();

        assert!(matches!(
            memory.write(1, &[0x11]),
            Err(Error::GuestMemoryAccessDenied { .. })
        ));
        let address = AddrMut::from_raw(PAGE_SIZE * 2 - 8).unwrap();
        let written = MemoryAccess::write(&mut memory, address, &[0x5a; 16]).unwrap();
        assert_eq!(written, 8);

        let mut bytes = [0; 8];
        memory.read((PAGE_SIZE * 2 - 8) as u64, &mut bytes).unwrap();
        assert_eq!(bytes, [0x5a; 8]);
        assert!(matches!(
            memory.read((PAGE_SIZE * 2) as u64, &mut [0]),
            Err(Error::GuestMemoryAccessDenied { .. })
        ));
    }

    #[test]
    fn snapshot_preserves_user_access_map() {
        let mut parent = GuestMemory::new(0, PAGE_SIZE * 2).unwrap();
        parent
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, false)
            .unwrap();
        parent.enable_user_access();
        parent.write(PAGE_SIZE as u64, b"mapped").unwrap();

        let mut child = parent.snapshot().unwrap();
        assert!(matches!(
            child.write(1, &[1]),
            Err(Error::GuestMemoryAccessDenied { .. })
        ));
        child.write(PAGE_SIZE as u64, b"child!").unwrap();
        let mut bytes = [0; 6];
        parent.read(PAGE_SIZE as u64, &mut bytes).unwrap();
        assert_eq!(&bytes, b"mapped");
    }

    #[test]
    fn counted_copyout_reports_exact_writable_prefix_without_weakening_scalar_copy() {
        let memory = GuestMemory::new(0, PAGE_SIZE * 2).unwrap();
        memory.write_raw(0, &[0xa5; PAGE_SIZE * 2]).unwrap();
        memory
            .map_user_permissions(0, PAGE_SIZE as u64, true, true)
            .unwrap();
        memory
            .map_user_permissions(PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory.enable_user_access();
        assert_eq!(memory.copy_to_user_prefix(u64::MAX, b"").unwrap(), 0);
        assert_eq!(
            memory
                .copy_to_user_prefix(PAGE_SIZE as u64, b"refused")
                .unwrap(),
            0
        );
        assert_eq!(
            memory
                .copy_to_user_prefix(PAGE_SIZE as u64 - 7, b"ABCDEFGHIJKLMN")
                .unwrap(),
            7
        );
        let mut actual = [0; PAGE_SIZE * 2];
        memory.read_raw(0, &mut actual).unwrap();
        let mut expected = [0xa5; PAGE_SIZE * 2];
        expected[PAGE_SIZE - 7..PAGE_SIZE].copy_from_slice(b"ABCDEFG");
        assert_eq!(actual, expected);
        assert!(memory.put_user_i32(PAGE_SIZE as u64 - 2, 0).is_err());
        memory.read_raw(0, &mut actual).unwrap();
        assert_eq!(actual, expected, "scalar copy must remain all-or-nothing");
        assert!(memory.copy_to_user(PAGE_SIZE as u64 - 2, b"1234").is_err());
        expected[PAGE_SIZE - 2..PAGE_SIZE].copy_from_slice(b"12");
        memory.read_raw(0, &mut actual).unwrap();
        assert_eq!(
            actual, expected,
            "legacy partial-copy side effect must remain"
        );
        memory
            .map_user_permissions(PAGE_SIZE as u64, PAGE_SIZE as u64, true, true)
            .unwrap();
        assert_eq!(
            memory
                .copy_to_user_prefix(PAGE_SIZE as u64 - 7, b"ABCDEFGHIJKLMN")
                .unwrap(),
            14
        );
        memory.read_raw(0, &mut actual).unwrap();
        expected[PAGE_SIZE - 7..PAGE_SIZE + 7].copy_from_slice(b"ABCDEFGHIJKLMN");
        assert_eq!(actual, expected);
        assert!(
            memory
                .copy_to_user_prefix(2 * PAGE_SIZE as u64, b"x")
                .is_err()
        );
    }

    mod writable_alias_notification_tests {
        use std::future::Future;
        use std::task::Context;
        use std::task::Wake;
        use std::task::Waker;

        use super::*;

        enum WakeAction {
            SetWritable(bool),
            Poison(Arc<Error>),
        }

        #[derive(Debug)]
        struct Observation {
            copies: usize,
            retained: usize,
            permissions_available: bool,
            host_access_available: bool,
            read: Option<Result<[u8; 4]>>,
        }

        struct ObserveAliasWake {
            memory: GuestMemory,
            action: Mutex<Option<WakeAction>>,
            observations: Mutex<Vec<Observation>>,
        }

        impl Wake for ObserveAliasWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                let state = self.memory.entry_gate().test_state();
                let permissions_available = !matches!(
                    self.memory.mapping.address_space.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                );
                let host_access_available = !matches!(
                    self.memory.mapping.slice.backing.host_access.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                );
                // Do not hang the baseline: record lock contention instead of
                // reentering a mutex held by the notifying thread. On the fixed
                // path this performs a real public GuestMemory read. Both
                // try_lock temporaries have retired before that operation.
                // Unwinding may poison an unlocked mutex; the real read then
                // observes the already-retained gate failure before locking.
                let read = if permissions_available && host_access_available {
                    let mut bytes = [0; 4];
                    Some(self.memory.read(0, &mut bytes).map(|()| bytes))
                } else {
                    None
                };
                self.observations.lock().unwrap().push(Observation {
                    copies: state.copies,
                    retained: state.retained_operands,
                    permissions_available,
                    host_access_available,
                    read,
                });
                // No observation lock crosses a permission update or poison,
                // which can itself notify another registered subscriber.
                let action = if permissions_available && host_access_available {
                    self.action.lock().unwrap().take()
                } else {
                    None
                };
                match action {
                    Some(WakeAction::SetWritable(writable)) => self
                        .memory
                        .map_user_permissions(0, PAGE_SIZE as u64, true, writable)
                        .unwrap(),
                    Some(WakeAction::Poison(cause)) => {
                        self.memory
                            .entry_gate()
                            .poison(self.memory.entry_origin(), Error::SharedFailure(cause));
                    }
                    None => {}
                }
            }
        }

        fn fixture(writable: bool) -> GuestMemory {
            let memory = GuestMemory::new(0, PAGE_SIZE).unwrap();
            memory.write_raw(0, &[0xa5; PAGE_SIZE]).unwrap();
            memory
                .map_user_permissions(0, PAGE_SIZE as u64, true, writable)
                .unwrap();
            memory.enable_user_access();
            memory
        }

        fn probe(memory: &GuestMemory, action: Option<WakeAction>) -> Arc<ObserveAliasWake> {
            Arc::new(ObserveAliasWake {
                memory: memory.clone(),
                action: Mutex::new(action),
                observations: Mutex::new(Vec::new()),
            })
        }

        fn assert_preparation_notification(probe: &ObserveAliasWake) {
            let observations = probe.observations.lock().unwrap();
            assert_eq!(observations.len(), 1, "{observations:?}");
            let observed = &observations[0];
            assert_eq!(observed.copies, 0);
            assert_eq!(observed.retained, 1);
            assert!(observed.permissions_available, "{observed:?}");
            assert!(observed.host_access_available, "{observed:?}");
            assert_eq!(
                observed
                    .read
                    .as_ref()
                    .expect("reentrant read was not attempted")
                    .as_ref()
                    .unwrap(),
                &[0xa5; 4]
            );
            assert!(probe.action.lock().unwrap().is_none());
        }

        fn assert_retired(memory: &GuestMemory) {
            let state = memory.entry_gate().test_state();
            assert_eq!(state.copies, 0);
            assert_eq!(state.retained_operands, 0);
            assert!(memory.mapping.address_space.try_lock().is_ok());
            assert!(memory.mapping.slice.backing.host_access.try_lock().is_ok());
            assert_eq!(Arc::strong_count(&memory.mapping.slice.backing), 1);
        }

        #[test]
        fn successful_preparation_notifies_before_alias_locks() {
            for (address, length) in [(u64::MAX, 0), (3, 17)] {
                let memory = fixture(true);
                let mapping = Arc::downgrade(&memory.mapping);
                let generation = memory.entry_gate().test_state().generation;
                let probe = probe(&memory, None);
                let waker = Waker::from(probe.clone());
                // The gate's ordinary change channel, which this preparation's
                // copy retirement completes. (The checked Tool driver's
                // private-failure future now waits on the gate's failure
                // channel, which an ordinary retirement does not complete.)
                let mut changed = Box::pin(memory.entry_gate().subscribe());
                assert!(
                    changed
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                let user = memory.user();
                let alias = user.writable_alias(address, length).unwrap();
                assert_eq!(memory.entry_gate().test_state().copies, 0);
                assert_eq!(memory.entry_gate().test_state().retained_operands, 1);
                assert_eq!(memory.entry_gate().test_state().generation, generation);
                assert!(memory.mapping.address_space.try_lock().is_err());
                assert!(memory.mapping.slice.backing.host_access.try_lock().is_err());
                alias.finish().unwrap();
                assert_preparation_notification(&probe);
                assert_retired(&memory);
                let mut actual = [0; PAGE_SIZE];
                memory.read(0, &mut actual).unwrap();
                assert_eq!(actual, [0xa5; PAGE_SIZE]);
                drop(changed);
                drop(waker);
                drop(probe);
                drop(user);
                drop(memory);
                assert!(mapping.upgrade().is_none());
            }
        }

        #[test]
        fn preparation_uses_permissions_changed_by_notification() {
            for writable in [false, true] {
                let memory = fixture(!writable);
                let probe = probe(&memory, Some(WakeAction::SetWritable(writable)));
                let waker = Waker::from(probe.clone());
                let mut changed = Box::pin(memory.entry_gate().subscribe());
                assert!(
                    changed
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                let zero = std::fs::File::open("/dev/zero").unwrap();
                let user = memory.user();
                let alias = user.writable_alias(3, 1).unwrap();
                // SAFETY: the alias owns this kernel destination until finish;
                // protected pages are deliberately inaccessible to the kernel.
                let copied = unsafe { libc::read(zero.as_raw_fd(), alias.address(), 1) };
                let errno = io::Error::last_os_error().raw_os_error();
                alias.finish().unwrap();
                assert_preparation_notification(&probe);
                assert_retired(&memory);
                if writable {
                    assert_eq!(copied, 1);
                } else {
                    assert_eq!(copied, -1);
                    assert_eq!(errno, Some(libc::EFAULT));
                }
                let mut actual = [0; PAGE_SIZE];
                memory.read(0, &mut actual).unwrap();
                let mut expected = [0xa5; PAGE_SIZE];
                if writable {
                    expected[3] = 0;
                }
                assert_eq!(actual, expected);
            }
        }

        #[test]
        fn preparation_preserves_poison_from_notification() {
            for length in [0, 1, usize::MAX] {
                let memory = fixture(true);
                let cause = Arc::new(Error::UnexpectedVcpuExit(
                    "alias preparation notification poison".to_owned(),
                ));
                let probe = probe(&memory, Some(WakeAction::Poison(cause.clone())));
                let waker = Waker::from(probe.clone());
                let mut changed = Box::pin(memory.entry_gate().subscribe());
                assert!(
                    changed
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                let user = memory.user();
                let error = user
                    .writable_alias(3, length)
                    .err()
                    .expect("poison became success");
                assert!(error.retains_primary(&cause), "{error}");
                assert!(
                    memory
                        .entry_gate()
                        .pending_failure()
                        .unwrap()
                        .error()
                        .retains_primary(&cause)
                );
                assert_preparation_notification(&probe);
                assert_retired(&memory);
            }
        }

        #[test]
        fn unwinding_alias_releases_locks_before_retained_notification() {
            let memory = fixture(true);
            let user = memory.user();
            let alias = user.writable_alias(3, 1).unwrap();
            let probe = probe(&memory, None);
            let waker = Waker::from(probe.clone());
            let watch = crate::entry::driver::EntryDriverWatch::for_memory(&memory);
            let mut changed = Box::pin(watch.wait());
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _alias = alias;
                panic!("controlled alias unwind");
            }));
            assert!(result.is_err());
            let observations = probe.observations.lock().unwrap();
            assert_eq!(observations.len(), 1, "{observations:?}");
            let observed = &observations[0];
            assert_eq!((observed.copies, observed.retained), (0, 0));
            assert!(
                observed.permissions_available && observed.host_access_available,
                "{observed:?}"
            );
            let error = observed
                .read
                .as_ref()
                .expect("reentrant read was not attempted")
                .as_ref()
                .unwrap_err();
            assert!(matches!(
                error.primary(),
                Error::EntryControl {
                    operation: "retained host operand unwound",
                    ..
                }
            ));
            let state = memory.entry_gate().test_state();
            assert_eq!((state.copies, state.retained_operands), (0, 0));
            // Guard destruction during unwind preserves ordinary Mutex poison.
            // Poisoned means try_lock acquired the now-unlocked mutex, unlike
            // WouldBlock; do not clear either mutex's poison for this control.
            assert!(matches!(
                memory.mapping.address_space.try_lock(),
                Err(std::sync::TryLockError::Poisoned(_))
            ));
            assert!(matches!(
                memory.mapping.slice.backing.host_access.try_lock(),
                Err(std::sync::TryLockError::Poisoned(_))
            ));
            assert_eq!(Arc::strong_count(&memory.mapping.slice.backing), 1);
        }
    }

    /// A writable alias of user memory in a window retains the arena bytes
    /// the window's addresses translate to, so a publication over them waits
    /// for the system call that writes through the alias; not the bytes at
    /// the user address taken as a physical one, which lie outside the arena.
    #[test]
    fn a_window_alias_retains_the_bytes_its_addresses_translate_to() {
        // Physical pages 1 to 3 at the top of the user addresses; the first
        // two are user pages, below the stack top.
        let memory = GuestMemory::new(0, 4 * PAGE_SIZE).unwrap();
        let user_start = memory
            .establish_user_stack_window(3 * PAGE_SIZE as u64)
            .unwrap();
        memory
            .map_user_permissions(PAGE_SIZE as u64, 3 * PAGE_SIZE as u64, true, true)
            .unwrap();
        memory.enable_user_access();
        let user = memory.user();
        let alias = user
            .writable_alias(user_start + PAGE_SIZE as u64 + 8, 16)
            .unwrap();
        assert_eq!(
            memory.entry_gate().retained_operand_ranges_for_test(),
            vec![2 * PAGE_SIZE..3 * PAGE_SIZE]
        );
        alias.finish().unwrap();
        // Across the window's two user pages.
        let alias = user
            .writable_alias(user_start + PAGE_SIZE as u64 - 4, 8)
            .unwrap();
        assert_eq!(
            memory.entry_gate().retained_operand_ranges_for_test(),
            vec![PAGE_SIZE..3 * PAGE_SIZE]
        );
        alias.finish().unwrap();
        assert!(
            memory
                .entry_gate()
                .retained_operand_ranges_for_test()
                .is_empty()
        );
    }

    #[test]
    fn writable_alias_shares_live_bytes_and_holds_copyout_permissions() {
        use std::sync::atomic::AtomicU64;
        use std::sync::atomic::Ordering;

        const BASE: u64 = 0x1000;
        let backing = Arc::new(Backing::new(4 * PAGE_SIZE).unwrap());
        let slice = BackingSlice::new(backing, PAGE_SIZE, 3 * PAGE_SIZE).unwrap();
        let memory = GuestMemory::from_backing_slice(BASE, slice).unwrap();
        memory.write_raw(BASE, &[0xa5; 3 * PAGE_SIZE]).unwrap();
        memory
            .map_user_range(BASE, PAGE_SIZE as u64, false)
            .unwrap();
        memory
            .map_user_permissions(BASE + PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory
            .map_user_range(BASE + 2 * PAGE_SIZE as u64, PAGE_SIZE as u64, true)
            .unwrap();
        memory.enable_user_access();
        // This atomic is a controlled peer-vCPU store, which deliberately does
        // not acquire the host-copy mutex. It is naturally aligned and remains
        // in this live mapping, disjoint from the kernel's one-byte output.
        let marker = unsafe { &*memory.mapping.mapping.as_ptr().add(512).cast::<AtomicU64>() };
        marker.store(41, Ordering::SeqCst);
        let zero = std::fs::File::open("/dev/zero").unwrap();
        let user = memory.user();
        let alias = user.writable_alias(BASE + 3, 3 * PAGE_SIZE - 3).unwrap();
        assert_eq!(alias.address() as usize % PAGE_SIZE, 3);
        assert_eq!(memory.entry_gate().test_state().copies, 0);
        assert_eq!(memory.entry_gate().test_state().retained_operands, 1);
        assert!(memory.mapping.address_space.try_lock().is_err());
        assert!(memory.mapping.slice.backing.host_access.try_lock().is_err());
        // SAFETY: the alias retains every mapping through these kernel copies.
        assert_eq!(
            unsafe { libc::read(zero.as_raw_fd(), alias.address(), 1) },
            1
        );
        for offset in [PAGE_SIZE - 3, 2 * PAGE_SIZE - 3] {
            let destination = alias.address().cast::<u8>().wrapping_add(offset).cast();
            assert_eq!(unsafe { libc::read(zero.as_raw_fd(), destination, 1) }, -1);
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EFAULT)
            );
        }
        std::thread::scope(|scope| {
            scope
                .spawn(|| marker.store(42, Ordering::SeqCst))
                .join()
                .unwrap();
        });
        alias.finish().unwrap();
        assert_eq!(marker.load(Ordering::SeqCst), 42);
        assert_eq!(memory.entry_gate().test_state().retained_operands, 0);
        let mut actual = vec![0; 3 * PAGE_SIZE];
        memory.read_raw(BASE, &mut actual).unwrap();
        let mut expected = vec![0xa5; 3 * PAGE_SIZE];
        expected[3] = 0;
        expected[512..520].copy_from_slice(&42_u64.to_ne_bytes());
        assert_eq!(actual, expected);
    }

    #[test]
    fn writable_alias_uses_installed_backings_across_page_boundaries() {
        match Kvm::new() {
            Ok(_) => {}
            Err(error) if matches!(error.errno(), libc::ENOENT | libc::EACCES | libc::EPERM) => {
                assert!(
                    std::env::var_os("REVERIE_REQUIRE_KVM").is_none(),
                    "installed-backing alias test requires /dev/kvm: {error}"
                );
                eprintln!(
                    "skipping KVM installed-backing alias test: cannot open /dev/kvm: {error}"
                );
                return;
            }
            Err(error) => panic!("failed to probe /dev/kvm: {error}"),
        }

        let memory = GuestMemory::new(0, 3 * PAGE_SIZE).unwrap();
        memory.write_raw(0, &[0xa5; 3 * PAGE_SIZE]).unwrap();
        memory
            .map_user_range(0, 3 * PAGE_SIZE as u64, false)
            .unwrap();
        memory.enable_user_access();
        let pending = memory
            .stage_backing_page(PAGE_SIZE as u64, &[0x5a; PAGE_SIZE])
            .unwrap();
        let gate = memory.entry_gate();
        let mut closed =
            futures::executor::block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
        pending.publish(&mut closed).unwrap();
        drop(closed);
        let zero = std::fs::File::open("/dev/zero").unwrap();
        let user = memory.user();
        let alias = user.writable_alias(0, 3 * PAGE_SIZE).unwrap();
        for offset in [PAGE_SIZE - 1, 2 * PAGE_SIZE - 1] {
            let destination = alias.address().cast::<u8>().wrapping_add(offset).cast();
            // SAFETY: both bytes are writable in the retained alias, crossing
            // from one separately mapped backing to another only in the kernel.
            assert_eq!(unsafe { libc::read(zero.as_raw_fd(), destination, 2) }, 2);
        }
        alias.finish().unwrap();
        let mut actual = vec![0; 3 * PAGE_SIZE];
        memory.read_raw(0, &mut actual).unwrap();
        let mut expected = vec![0xa5; 3 * PAGE_SIZE];
        expected[PAGE_SIZE..2 * PAGE_SIZE].fill(0x5a);
        expected[PAGE_SIZE - 1..PAGE_SIZE + 1].fill(0);
        expected[2 * PAGE_SIZE - 1..2 * PAGE_SIZE + 1].fill(0);
        assert_eq!(actual, expected);
    }

    fn alias_failure_memory(fault: &crate::alias_failure::Fault) -> (GuestMemory, GuestMemory) {
        let length = fault.pages() * PAGE_SIZE;
        let memory = GuestMemory::new(0, length).unwrap();
        memory.write_raw(0, &vec![0xa5; length]).unwrap();
        if fault.case() != crate::alias_failure::Case::CleanupAtEof {
            for page in (0..fault.pages()).step_by(2) {
                memory
                    .map_user_range((page * PAGE_SIZE) as u64, PAGE_SIZE as u64, false)
                    .unwrap();
            }
        }
        memory.enable_user_access();
        let observer = memory.test_alias_backing_observer();
        (memory, observer)
    }

    fn assert_alias_ledger(
        fault: &crate::alias_failure::Fault,
        before: &[RetainedWriteAliasSnapshot],
    ) -> Option<RetainedWriteAliasSnapshot> {
        use crate::alias_failure::Case;
        let after = retained_write_aliases_for_test();
        if matches!(fault.case(), Case::Reservation | Case::AtomicCollision) {
            assert_eq!(after, before);
            return None;
        }
        assert_eq!(after.len(), before.len() + 1);
        assert_eq!(&after[1..], before, "earlier retained records changed");
        let actual = &after[0];
        let addresses = fault.addresses();
        assert_ne!(actual.retention_id, 0);
        assert!(
            before
                .iter()
                .all(|prior| prior.retention_id != actual.retention_id)
        );
        assert_ne!(addresses.base, 0);
        assert_eq!(addresses.length, fault.pages() * PAGE_SIZE);
        let ambiguous = matches!(
            fault.case(),
            Case::SecondExtent
                | Case::Foreign
                | Case::WrongAddress
                | Case::MiddleExtent
                | Case::ConstructionCleanup
                | Case::SuffixCleanup
        );
        let mut expected = RetainedWriteAliasSnapshot {
            retention_id: actual.retention_id,
            address: addresses.base,
            length: addresses.length,
            ambiguous: ambiguous.then_some((addresses.base + 2 * PAGE_SIZE, PAGE_SIZE)),
            unexpected: (fault.case() == Case::WrongAddress)
                .then_some((addresses.wrong, PAGE_SIZE)),
            unexpected_bounds_valid: fault.case() == Case::WrongAddress,
            owned_ranges: [None; 3],
            cleanup_errors: [None; 3],
            backing_count: if fault.case() == Case::CleanupAtEof {
                0
            } else {
                fault.pages().div_ceil(2)
            },
        };
        assert_eq!(
            addresses.ambiguous,
            expected.ambiguous.map_or(0, |range| range.0)
        );
        let refused = match fault.case() {
            Case::CleanupAfterSuccess | Case::PersistentCleanup | Case::CleanupAtEof => {
                Some((0, addresses.base, addresses.length))
            }
            Case::ConstructionCleanup => Some((0, addresses.base, 2 * PAGE_SIZE)),
            Case::SuffixCleanup => Some((1, addresses.base + 3 * PAGE_SIZE, 2 * PAGE_SIZE)),
            _ => None,
        };
        if let Some((slot, address, length)) = refused {
            expected.owned_ranges[slot] = Some((address, length));
            expected.cleanup_errors[slot] = Some((address, length, libc::ENOMEM));
        }
        if fault.case() == Case::WrongAddress {
            assert_ne!(addresses.wrong, 0);
            assert!(
                addresses.wrong + PAGE_SIZE <= addresses.base
                    || addresses.base + addresses.length <= addresses.wrong
            );
        } else {
            assert_eq!(addresses.wrong, 0);
        }
        assert_eq!(*actual, expected, "case {:?}", fault.case());
        Some(actual.clone())
    }

    fn alias_expected_cause<'a>(
        fault: &crate::alias_failure::Fault,
        error: &'a Error,
        retained: Option<&RetainedWriteAliasSnapshot>,
    ) -> &'a Error {
        let cause = match retained {
            Some(record) => fault.cause(error, Some(record.retention_id)),
            None => fault.cause(error, None),
        };
        cause.unwrap_or_else(|| panic!("wrong alias cause for {:?}: {error:?}", fault.case()))
    }

    fn assert_alias_terminal_identity(
        fault: &crate::alias_failure::Fault,
        memory: &GuestMemory,
        error: &Error,
        retained: Option<&RetainedWriteAliasSnapshot>,
    ) {
        let cause = alias_expected_cause(fault, error, retained);
        let pending = memory.entry_gate().pending_failure().unwrap();
        let sticky = pending.error();
        assert!(std::ptr::eq(
            cause,
            alias_expected_cause(fault, &sticky, retained)
        ));
        let mut bytes = [0; 4];
        let read = memory.read_raw(0, &mut bytes).unwrap_err();
        assert!(std::ptr::eq(
            cause,
            alias_expected_cause(fault, &read, retained)
        ));
        let user = memory.user();
        let retry = user
            .writable_alias(0, PAGE_SIZE)
            .err()
            .expect("poison allowed another alias");
        assert!(std::ptr::eq(
            cause,
            alias_expected_cause(fault, &retry, retained)
        ));
        let state = memory.entry_gate().test_state();
        assert_eq!((state.copies, state.retained_operands), (0, 0));
        assert!(memory.mapping.address_space.try_lock().is_ok());
        assert!(memory.mapping.slice.backing.host_access.try_lock().is_ok());
    }

    fn release_alias_test_handles(
        memory: GuestMemory,
        observer: GuestMemory,
        error: Option<Error>,
        expected: &[RetainedWriteAliasSnapshot],
        retained_backings: usize,
    ) {
        let mapping = Arc::downgrade(&memory.mapping);
        let observed_mapping = Arc::downgrade(&observer.mapping);
        let gate = Arc::downgrade(&memory.entry_gate());
        let observed_gate = Arc::downgrade(&observer.entry_gate());
        let backing = Arc::downgrade(&memory.mapping.slice.backing);
        drop(error);
        drop(observer);
        drop(memory);
        assert!(
            mapping.upgrade().is_none(),
            "ledger retained a guest Mapping"
        );
        assert!(observed_mapping.upgrade().is_none());
        assert!(gate.upgrade().is_none(), "ledger retained an entry gate");
        assert!(observed_gate.upgrade().is_none());
        assert_eq!(backing.strong_count(), retained_backings);
        assert_eq!(
            retained_write_aliases_for_test(),
            expected,
            "ordinary teardown changed retained ownership"
        );
    }

    fn writable_alias_construction_failure_case(fault: crate::alias_failure::Fault) {
        assert!(!fault.case().setup_succeeds());
        let before = retained_write_aliases_for_test();
        assert!(before.is_empty(), "fault child was not isolated");
        let (memory, observer) = alias_failure_memory(&fault);
        fault.arm();
        let error = {
            let user = memory.user();
            user.writable_alias(u64::MAX, 0).unwrap().finish().unwrap();
            user.writable_alias(0, fault.pages() * PAGE_SIZE)
                .err()
                .unwrap()
        };
        let retained = assert_alias_ledger(&fault, &before);
        assert_alias_terminal_identity(&fault, &memory, &error, retained.as_ref());
        let mut actual = vec![0; fault.pages() * PAGE_SIZE];
        observer.read_raw(0, &mut actual).unwrap();
        assert_eq!(actual, vec![0xa5; actual.len()]);
        let after = retained_write_aliases_for_test();
        release_alias_test_handles(
            memory,
            observer,
            Some(error),
            &after,
            retained.as_ref().map_or(0, |record| record.backing_count),
        );
        fault.assert_fired();
        assert_eq!(retained_write_aliases_for_test(), after);
    }

    #[test]
    fn writable_alias_construction_failure_has_exact_ownership() {
        let Some(fault) = crate::alias_failure::child(
            "memory::tests::writable_alias_construction_failure_has_exact_ownership",
        ) else {
            return;
        };
        writable_alias_construction_failure_case(fault);
    }

    #[test]
    fn writable_alias_foreign_mapping_preserves_ownership() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_foreign_mapping_preserves_ownership",
            crate::alias_failure::Case::Foreign,
        ) else {
            return;
        };
        writable_alias_construction_failure_case(fault);
    }

    #[test]
    fn writable_alias_unexpected_address_preserves_ownership() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_unexpected_address_preserves_ownership",
            crate::alias_failure::Case::WrongAddress,
        ) else {
            return;
        };
        writable_alias_construction_failure_case(fault);
    }

    #[test]
    fn writable_alias_middle_extent_preserves_ownership() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_middle_extent_preserves_ownership",
            crate::alias_failure::Case::MiddleExtent,
        ) else {
            return;
        };
        writable_alias_construction_failure_case(fault);
    }

    #[test]
    fn writable_alias_construction_cleanup_retains_prefix_and_primary() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_construction_cleanup_retains_prefix_and_primary",
            crate::alias_failure::Case::ConstructionCleanup,
        ) else {
            return;
        };
        writable_alias_construction_failure_case(fault);
    }

    #[test]
    fn writable_alias_suffix_cleanup_never_retries_reallocated_prefix() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_suffix_cleanup_never_retries_reallocated_prefix",
            crate::alias_failure::Case::SuffixCleanup,
        ) else {
            return;
        };
        writable_alias_construction_failure_case(fault);
    }

    #[test]
    fn writable_alias_atomic_replacement_survives_allocator_contention() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_atomic_replacement_survives_allocator_contention",
            crate::alias_failure::Case::AtomicCollision,
        ) else {
            return;
        };
        // The old NOREPLACE collision control expected terminal EEXIST. This
        // distinct positive control requires our fixed replacement to succeed
        // while the real competing allocator receives EEXIST instead.
        assert!(fault.succeeds());
        let before = retained_write_aliases_for_test();
        assert!(before.is_empty());
        let (memory, observer) = alias_failure_memory(&fault);
        let zero = std::fs::File::open("/dev/zero").unwrap();
        fault.arm();
        {
            let user = memory.user();
            user.writable_alias(u64::MAX, 0).unwrap().finish().unwrap();
            let alias = user.writable_alias(0, fault.pages() * PAGE_SIZE).unwrap();
            // SAFETY: the alias remains live for this synchronous kernel write.
            assert_eq!(
                unsafe { libc::read(zero.as_raw_fd(), alias.address(), 1) },
                1
            );
            alias.finish().unwrap();
            user.writable_alias(u64::MAX, 0).unwrap().finish().unwrap();
        }
        let mut expected = vec![0xa5; fault.pages() * PAGE_SIZE];
        expected[0] = 0;
        for view in [&memory, &observer] {
            let mut actual = vec![0; expected.len()];
            view.read_raw(0, &mut actual).unwrap();
            assert_eq!(actual, expected);
            view.check_copy_failure().unwrap();
        }
        assert!(assert_alias_ledger(&fault, &before).is_none());
        drop(zero);
        release_alias_test_handles(memory, observer, None, &before, 0);
        let observed = fault.assert_fired();
        assert_eq!(observed.case, crate::alias_failure::Case::AtomicCollision);
        assert_eq!(
            observed.counters[18], 1,
            "allocator did not observe real EEXIST"
        );
        assert_eq!(
            observed.counters[3], 0,
            "successful install was mislabeled failure"
        );
    }

    struct AliasEofDirectory {
        file: std::fs::File,
        path: std::path::PathBuf,
    }

    impl AliasEofDirectory {
        fn drained() -> Self {
            let path =
                std::env::temp_dir().join(format!("reverie-alias-eof-{}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            let directory = Self {
                file: std::fs::File::open(&path).unwrap(),
                path,
            };
            let mut buffer = [0_u8; 256];
            let mut calls = 0;
            loop {
                // SAFETY: this stack buffer is writable for its stated size.
                let count = unsafe {
                    libc::syscall(
                        libc::SYS_getdents64,
                        directory.file.as_raw_fd(),
                        buffer.as_mut_ptr(),
                        buffer.len(),
                    )
                };
                assert!(
                    count >= 0,
                    "directory drain: {}",
                    io::Error::last_os_error()
                );
                calls += 1;
                assert!(calls <= 4, "empty test directory did not reach EOF");
                if count == 0 {
                    break;
                }
            }
            assert!(calls >= 2, "empty directory lacked dot entries");
            directory
        }
    }

    impl Drop for AliasEofDirectory {
        fn drop(&mut self) {
            let removed = std::fs::remove_dir(&self.path);
            if !std::thread::panicking() {
                removed.unwrap();
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum AliasRetirementMode {
        Finish,
        Drop,
        Unwind,
        PriorFailure,
    }

    #[derive(Debug)]
    struct AliasRetirementObservation {
        copies: usize,
        retained: usize,
        permissions_available: bool,
        backing_available: bool,
        read: Option<Result<[u8; 4]>>,
        ledger: Vec<RetainedWriteAliasSnapshot>,
    }

    struct AliasRetirementWake {
        memory: GuestMemory,
        observations: Mutex<Vec<AliasRetirementObservation>>,
    }

    impl std::task::Wake for AliasRetirementWake {
        fn wake(self: Arc<Self>) {
            std::task::Wake::wake_by_ref(&self);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            let state = self.memory.entry_gate().test_state();
            let permissions_available = !matches!(
                self.memory.mapping.address_space.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            );
            let backing_available = !matches!(
                self.memory.mapping.slice.backing.host_access.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            );
            let ledger = retained_write_aliases_for_test();
            let read = if permissions_available && backing_available {
                let mut bytes = [0; 4];
                Some(self.memory.read_raw(0, &mut bytes).map(|()| bytes))
            } else {
                None
            };
            self.observations
                .lock()
                .unwrap()
                .push(AliasRetirementObservation {
                    copies: state.copies,
                    retained: state.retained_operands,
                    permissions_available,
                    backing_available,
                    read,
                    ledger,
                });
        }
    }

    fn writable_alias_cleanup_case(
        fault: &crate::alias_failure::Fault,
        mode: AliasRetirementMode,
        before: &[RetainedWriteAliasSnapshot],
    ) -> RetainedWriteAliasSnapshot {
        use std::future::Future;
        use std::os::unix::fs::FileExt;
        use std::task::Context;
        use std::task::Waker;
        assert!(fault.case().setup_succeeds() && !fault.succeeds());
        assert_eq!(retained_write_aliases_for_test(), before);
        let (memory, observer) = alias_failure_memory(fault);
        let backing_file =
            std::fs::File::from(memory.mapping.slice.backing.fd.try_clone().unwrap());
        let zero = std::fs::File::open("/dev/zero").unwrap();
        let eof = (fault.case() == crate::alias_failure::Case::CleanupAtEof)
            .then(AliasEofDirectory::drained);
        let original = (mode == AliasRetirementMode::PriorFailure).then(|| {
            Arc::new(Error::UnexpectedVcpuExit(
                "prior alias cleanup failure".to_owned(),
            ))
        });
        fault.arm();
        let user = memory.user();
        user.writable_alias(u64::MAX, 0).unwrap().finish().unwrap();
        let alias = user.writable_alias(0, fault.pages() * PAGE_SIZE).unwrap();
        let mut expected = vec![0xa5; fault.pages() * PAGE_SIZE];
        if let Some(directory) = &eof {
            // SAFETY: the positive alias is entirely PROT_NONE; Linux at an
            // actually drained directory must return EOF without touching it.
            assert_eq!(
                unsafe {
                    libc::syscall(
                        libc::SYS_getdents64,
                        directory.file.as_raw_fd(),
                        alias.address(),
                        expected.len(),
                    )
                },
                0
            );
        } else {
            // SAFETY: first page is writable and retained through the syscall.
            assert_eq!(
                unsafe { libc::read(zero.as_raw_fd(), alias.address(), 1) },
                1
            );
            expected[0] = 0;
        }
        if let Some(primary) = &original {
            // No notification observer is armed yet. The cleanup must preserve
            // this already-sticky cause, rather than publishing a replacement.
            memory
                .entry_gate()
                .poison(None, Error::SharedFailure(primary.clone()));
        }
        let wake = Arc::new(AliasRetirementWake {
            memory: memory.clone(),
            observations: Mutex::new(Vec::new()),
        });
        let waker = Waker::from(wake.clone());
        let watch = crate::entry::driver::EntryDriverWatch::for_memory(&memory);
        let mut changed = Box::pin(watch.wait());
        if original.is_none() {
            assert!(
                changed
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        let error = match mode {
            AliasRetirementMode::Finish | AliasRetirementMode::PriorFailure => {
                alias.finish().unwrap_err()
            }
            AliasRetirementMode::Drop => {
                drop(alias);
                memory.check_copy_failure().unwrap_err()
            }
            AliasRetirementMode::Unwind => {
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _alias = alias;
                    panic!("controlled cleanup alias unwind");
                }))
                .expect_err("alias unwind was swallowed");
                assert_eq!(
                    panic.downcast_ref::<&str>(),
                    Some(&"controlled cleanup alias unwind")
                );
                drop(panic);
                memory.check_copy_failure().unwrap_err()
            }
        };
        drop(user);
        let record = assert_alias_ledger(fault, before).unwrap();
        let after = retained_write_aliases_for_test();
        let gate = memory.entry_gate();
        let pending = gate.pending_failure().unwrap();
        let causes = pending.causes();
        let alias_cause = if matches!(
            mode,
            AliasRetirementMode::Unwind | AliasRetirementMode::PriorFailure
        ) {
            assert_eq!(
                causes.len(),
                2,
                "primary or cleanup was duplicated: {error:?}"
            );
            if let Some(primary) = &original {
                assert!(error.retains_primary(primary));
                assert!(causes[0].retains_primary(primary));
                assert!(std::ptr::eq(error.primary(), primary.primary()));
            } else {
                assert!(matches!(
                    error.primary(),
                    Error::EntryControl {
                        operation: "retained host operand unwound",
                        ..
                    }
                ));
                assert!(std::ptr::eq(error.primary(), causes[0].primary()));
            }
            alias_expected_cause(fault, &causes[1], Some(&record))
        } else {
            assert_eq!(causes.len(), 1, "cleanup was published twice: {error:?}");
            assert_alias_terminal_identity(fault, &memory, &error, Some(&record));
            let cause = alias_expected_cause(fault, &error, Some(&record));
            assert!(std::ptr::eq(
                cause,
                alias_expected_cause(fault, &causes[0], Some(&record))
            ));
            cause
        };
        assert!(
            matches!(alias_cause, Error::WriteAliasCleanup { source, address, length, retention_id }
            if source.raw_os_error() == Some(libc::ENOMEM) && *address == record.address && *length == record.length && *retention_id == record.retention_id)
        );
        let denied = memory.read_raw(0, &mut [0; 4]).unwrap_err();
        assert!(std::ptr::eq(denied.primary(), error.primary()));
        let retry = memory
            .user()
            .writable_alias(0, PAGE_SIZE)
            .err()
            .expect("poison allowed an alias retry");
        assert!(std::ptr::eq(retry.primary(), error.primary()));
        assert_eq!(retained_write_aliases_for_test(), after);
        let state = gate.test_state();
        assert_eq!((state.copies, state.retained_operands), (0, 0));
        {
            let observations = wake.observations.lock().unwrap();
            if mode == AliasRetirementMode::PriorFailure {
                assert!(observations.is_empty());
            } else {
                assert_eq!(
                    observations.len(),
                    1,
                    "unexpected notification count: {observations:?}"
                );
                let observed = &observations[0];
                assert_eq!(observed.copies, 0);
                assert_eq!(
                    observed.retained,
                    usize::from(mode != AliasRetirementMode::Unwind)
                );
                assert!(observed.permissions_available && observed.backing_available);
                assert_eq!(
                    observed.ledger, after,
                    "notification preceded ownership transfer"
                );
                let observed_error = observed
                    .read
                    .as_ref()
                    .expect("waker could not reenter memory")
                    .as_ref()
                    .unwrap_err();
                assert!(std::ptr::eq(observed_error.primary(), error.primary()));
            }
        }
        let mut actual = vec![0; expected.len()];
        if mode == AliasRetirementMode::Unwind {
            assert!(matches!(
                memory.mapping.address_space.try_lock(),
                Err(std::sync::TryLockError::Poisoned(_))
            ));
            assert!(matches!(
                memory.mapping.slice.backing.host_access.try_lock(),
                Err(std::sync::TryLockError::Poisoned(_))
            ));
            // Original Mutex poison remains. A preowned duplicate backing fd
            // observes bytes without reopening guest admission or clearing it.
            backing_file.read_exact_at(&mut actual, 0).unwrap();
        } else {
            observer.read_raw(0, &mut actual).unwrap();
        }
        assert_eq!(actual, expected);
        drop(retry);
        drop(denied);
        drop(causes);
        drop(pending);
        drop(gate);
        drop(original);
        drop(changed);
        drop(watch);
        drop(waker);
        drop(wake);
        drop(backing_file);
        drop(zero);
        drop(eof);
        release_alias_test_handles(memory, observer, Some(error), &after, record.backing_count);
        fault.assert_fired();
        assert_eq!(retained_write_aliases_for_test(), after);
        record
    }

    #[test]
    fn writable_alias_finish_cleanup_failure_is_terminal_after_unlock() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_finish_cleanup_failure_is_terminal_after_unlock",
            crate::alias_failure::Case::CleanupAfterSuccess,
        ) else {
            return;
        };
        assert!(retained_write_aliases_for_test().is_empty());
        writable_alias_cleanup_case(&fault, AliasRetirementMode::Finish, &[]);
    }

    #[test]
    fn writable_alias_drop_cleanup_failure_retains_ownership_once() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_drop_cleanup_failure_retains_ownership_once",
            crate::alias_failure::Case::CleanupAfterSuccess,
        ) else {
            return;
        };
        assert!(retained_write_aliases_for_test().is_empty());
        writable_alias_cleanup_case(&fault, AliasRetirementMode::Drop, &[]);
    }

    #[test]
    fn writable_alias_unwind_cleanup_preserves_primary_before_notification() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_unwind_cleanup_preserves_primary_before_notification",
            crate::alias_failure::Case::CleanupAfterSuccess,
        ) else {
            return;
        };
        assert!(retained_write_aliases_for_test().is_empty());
        writable_alias_cleanup_case(&fault, AliasRetirementMode::Unwind, &[]);
    }

    #[test]
    fn writable_alias_cleanup_preserves_existing_primary_identity() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_cleanup_preserves_existing_primary_identity",
            crate::alias_failure::Case::CleanupAfterSuccess,
        ) else {
            return;
        };
        assert!(retained_write_aliases_for_test().is_empty());
        writable_alias_cleanup_case(&fault, AliasRetirementMode::PriorFailure, &[]);
    }

    #[test]
    fn writable_alias_eof_cleanup_failure_retains_inaccessible_reservation() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_eof_cleanup_failure_retains_inaccessible_reservation",
            crate::alias_failure::Case::CleanupAtEof,
        ) else {
            return;
        };
        assert!(retained_write_aliases_for_test().is_empty());
        writable_alias_cleanup_case(&fault, AliasRetirementMode::Finish, &[]);
    }

    #[test]
    fn writable_alias_three_independent_failures_keep_exact_retained_records() {
        let Some(fault) = crate::alias_failure::child_case(
            "memory::tests::writable_alias_three_independent_failures_keep_exact_retained_records",
            crate::alias_failure::Case::PersistentCleanup,
        ) else {
            return;
        };
        assert!(retained_write_aliases_for_test().is_empty());
        let mut expected = Vec::new();
        for operation in 1..=3 {
            let record =
                writable_alias_cleanup_case(&fault, AliasRetirementMode::Finish, &expected);
            assert_eq!(fault.addresses().operation, operation);
            expected.insert(0, record);
            assert_eq!(retained_write_aliases_for_test(), expected);
        }
        assert_eq!(expected.len(), 3);
        for (index, record) in expected.iter().enumerate() {
            assert!(
                expected[index + 1..]
                    .iter()
                    .all(|other| other.retention_id != record.retention_id
                        && other.address != record.address)
            );
        }
    }

    #[test]
    fn writable_alias_unexpected_address_geometry_excludes_ambiguous_and_owned_overlaps() {
        const START: usize = 100 * PAGE_SIZE;
        const LENGTH: usize = 9 * PAGE_SIZE;
        let prefix = Some((START, 3 * PAGE_SIZE));
        let suffix = Some((START + 6 * PAGE_SIZE, 3 * PAGE_SIZE));
        // These are arithmetic-only records, not mappings. The exact expected
        // outside intervals are stated independently of the production helper.
        let cases = [
            (
                "disjoint below",
                90 * PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                Some((90 * PAGE_SIZE, 3 * PAGE_SIZE)),
            ),
            (
                "overlaps lower boundary",
                START - PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                Some((START - PAGE_SIZE, PAGE_SIZE)),
            ),
            ("exact prefix", START, 3 * PAGE_SIZE, true, None),
            (
                "prefix and ambiguous",
                START + PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                None,
            ),
            (
                "inside ambiguous",
                START + 3 * PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                None,
            ),
            (
                "ambiguous and suffix",
                START + 4 * PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                None,
            ),
            (
                "exact suffix",
                START + 6 * PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                None,
            ),
            (
                "overlaps upper boundary",
                START + 8 * PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                Some((START + 9 * PAGE_SIZE, 2 * PAGE_SIZE)),
            ),
            (
                "disjoint above",
                START + 12 * PAGE_SIZE,
                3 * PAGE_SIZE,
                true,
                Some((START + 12 * PAGE_SIZE, 3 * PAGE_SIZE)),
            ),
            ("unaligned positive", START - 1, 3 * PAGE_SIZE, false, None),
            (
                "overflowing positive",
                usize::MAX - (PAGE_SIZE - 1),
                3 * PAGE_SIZE,
                false,
                None,
            ),
            (
                "oversized positive",
                START - PAGE_SIZE,
                LENGTH + PAGE_SIZE,
                false,
                None,
            ),
        ];
        for (name, address, length, bounds_valid, outside) in cases {
            // Suppress any future ownership destructor as well: these addresses
            // are synthetic and this pure geometry test must never unmap them.
            let mut record = std::mem::ManuallyDrop::new(WriteAliasMapping {
                address: START,
                length: LENGTH,
                ambiguous: None,
                mapping_errno: None,
                unexpected: None,
                unexpected_bounds_valid: false,
                owned: [None; 3],
                cleanup: [None; 3],
                _extents: Vec::new(),
                next: None,
            });
            record.lose_fixed_target(3 * PAGE_SIZE, 3 * PAGE_SIZE, None);
            record.note_unexpected_address(address, length);
            assert_eq!(
                record.unexpected.map(|range| (range.address, range.length)),
                Some((address, length)),
                "{name}"
            );
            assert_eq!(record.unexpected_bounds_valid, bounds_valid, "{name}");
            let ambiguous = record.ambiguous.unwrap();
            assert_eq!(
                (ambiguous.address, ambiguous.length),
                (START + 3 * PAGE_SIZE, 3 * PAGE_SIZE)
            );
            let owned = record
                .owned
                .map(|range| range.map(|range| (range.address, range.length)));
            assert_eq!(owned, [prefix, suffix, outside], "{name}");
            let intervals: Vec<_> = owned.into_iter().flatten().collect();
            for (index, &(start, bytes)) in intervals.iter().enumerate() {
                assert_ne!(bytes, 0, "{name}");
                assert!(
                    start + bytes <= ambiguous.address
                        || ambiguous.address + ambiguous.length <= start,
                    "{name}: touches ambiguous target"
                );
                for &(other, other_bytes) in &intervals[index + 1..] {
                    assert!(
                        start + bytes <= other || other + other_bytes <= start,
                        "{name}: overlapping cleanup intervals"
                    );
                }
            }
            assert!(record.cleanup.iter().all(Option::is_none), "{name}");
            assert!(record.next.is_none(), "{name}");
        }
    }

    #[test]
    fn writable_alias_zero_length_checks_poison_and_releases_failed_preparation() {
        let memory = GuestMemory::new(0, PAGE_SIZE).unwrap();
        let user = memory.user();
        assert!(user.writable_alias(1, usize::MAX).is_err());
        assert_eq!(memory.entry_gate().test_state().retained_operands, 0);
        assert!(memory.mapping.address_space.try_lock().is_ok());
        assert!(memory.mapping.slice.backing.host_access.try_lock().is_ok());
        let alias = user.writable_alias(u64::MAX, 0).unwrap();
        memory.entry_gate().poison(
            None,
            Error::UnexpectedVcpuExit("alias poison control".to_owned()),
        );
        assert!(alias.finish().is_err());
        assert_eq!(memory.entry_gate().test_state().retained_operands, 0);
        assert!(user.writable_alias(u64::MAX, 0).is_err());
    }

    #[test]
    fn copyout_holds_permission_lock_through_the_backing_write() {
        let memory = GuestMemory::new(0, PAGE_SIZE).unwrap();
        memory.map_user_range(0, PAGE_SIZE as u64, false).unwrap();
        memory.enable_user_access();
        let backing = memory.mapping.slice.backing.host_access.lock().unwrap();
        let worker_memory = memory.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender.send(worker_memory.copy_to_user(0, b"x")).unwrap();
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match memory.mapping.address_space.try_lock() {
                Err(std::sync::TryLockError::WouldBlock) => break,
                Err(std::sync::TryLockError::Poisoned(error)) => {
                    panic!("address-space lock poisoned: {error}")
                }
                Ok(guard) => drop(guard),
            }
            assert!(
                std::time::Instant::now() < deadline,
                "copyout released permission state before waiting on the backing"
            );
            std::thread::yield_now();
        }
        assert!(matches!(
            receiver.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        drop(backing);
        receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn prctl_copyout_keeps_privileged_write_and_scalar_contracts() {
        let mut memory = GuestMemory::new(0, PAGE_SIZE * 2).unwrap();
        memory.write_raw(0, &[0xa5; PAGE_SIZE * 2]).unwrap();
        memory.map_user_range(0, PAGE_SIZE as u64, false).unwrap();
        memory
            .map_user_permissions(PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory.enable_user_access();
        assert!(memory.put_user_i32(PAGE_SIZE as u64 - 2, 0).is_err());
        let mut expected = [0xa5; PAGE_SIZE * 2];
        let mut actual = [0; PAGE_SIZE * 2];
        memory.read_raw(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
        assert!(
            memory
                .copy_to_user(PAGE_SIZE as u64 - 8, b"ABCDEFGHIJKLMNO\0")
                .is_err()
        );
        expected[PAGE_SIZE - 8..PAGE_SIZE].copy_from_slice(b"ABCDEFGH");
        memory.read_raw(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
        assert!(memory.copy_to_user(PAGE_SIZE as u64, b"denied").is_err());
        memory.write(PAGE_SIZE as u64, b"loader").unwrap();
        expected[PAGE_SIZE..PAGE_SIZE + 6].copy_from_slice(b"loader");
        memory.write_raw(PAGE_SIZE as u64 + 8, b"raw").unwrap();
        expected[PAGE_SIZE + 8..PAGE_SIZE + 11].copy_from_slice(b"raw");
        memory.read_raw(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn prctl_copyout_permissions_survive_snapshot_fallback_and_shared_clone() {
        let memory = GuestMemory::new(0, PAGE_SIZE * 3).unwrap();
        memory.write_raw(0, &[0xa5; PAGE_SIZE * 3]).unwrap();
        memory
            .map_user_permissions(0, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, false)
            .unwrap();
        memory
            .map_user_range((PAGE_SIZE * 2) as u64, PAGE_SIZE as u64, true)
            .unwrap();
        memory.enable_user_access();
        for snapshot in [
            memory.snapshot().unwrap(),
            memory
                .snapshot_with_sparse_copy(|_, _, _| {
                    Err(io::Error::from_raw_os_error(libc::ENOSYS))
                })
                .unwrap(),
        ] {
            assert!(snapshot.put_user_i32(0, 0).is_err());
            assert!(snapshot.put_user_i32((PAGE_SIZE * 2) as u64, 0).is_err());
            snapshot.put_user_i32(PAGE_SIZE as u64, 0).unwrap();
            snapshot.map_user_range(0, PAGE_SIZE as u64, false).unwrap();
            snapshot.put_user_i32(0, 0).unwrap();
            assert!(memory.put_user_i32(0, 0).is_err());
            let mut expected = [0xa5; PAGE_SIZE * 3];
            expected[..4].fill(0);
            expected[PAGE_SIZE..PAGE_SIZE + 4].fill(0);
            let mut actual = [0; PAGE_SIZE * 3];
            snapshot.read_raw(0, &mut actual).unwrap();
            assert_eq!(actual, expected);
            memory.read_raw(0, &mut actual).unwrap();
            assert_eq!(actual, [0xa5; PAGE_SIZE * 3]);
        }
        let shared = memory.clone();
        shared.map_user_range(0, PAGE_SIZE as u64, false).unwrap();
        memory.put_user_i32(0, 0).unwrap();
        shared
            .map_user_permissions(0, PAGE_SIZE as u64, true, false)
            .unwrap();
        assert!(memory.put_user_i32(0, 0).is_err());
    }

    #[test]
    fn prctl_copyout_permissions_follow_remap_unmap_and_reset() {
        let memory = GuestMemory::new(0, PAGE_SIZE * 8).unwrap();
        memory.map_user_range(0, PAGE_SIZE as u64, false).unwrap();
        memory
            .map_user_permissions(PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory.enable_user_access();
        memory
            .remap_user_range(
                0,
                (PAGE_SIZE * 2) as u64,
                (PAGE_SIZE * 3) as u64,
                (PAGE_SIZE * 3) as u64,
            )
            .unwrap();
        assert!(memory.put_user_i32(0, 0).is_err());
        memory.put_user_i32((PAGE_SIZE * 3) as u64, 0).unwrap();
        assert!(memory.put_user_i32((PAGE_SIZE * 4) as u64, 0).is_err());
        assert!(memory.put_user_i32((PAGE_SIZE * 5) as u64, 0).is_err());
        memory
            .unmap_user_range((PAGE_SIZE * 3) as u64, PAGE_SIZE as u64)
            .unwrap();
        assert!(memory.put_user_i32((PAGE_SIZE * 3) as u64, 0).is_err());
        memory
            .map_user_range((PAGE_SIZE * 4) as u64, PAGE_SIZE as u64, false)
            .unwrap();
        memory.put_user_i32((PAGE_SIZE * 4) as u64, 0).unwrap();
        memory.clear_user_access();
        memory
            .map_user_permissions(0, PAGE_SIZE as u64, true, false)
            .unwrap();
        memory
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, false)
            .unwrap();
        memory.enable_user_access();
        assert!(memory.put_user_i32((PAGE_SIZE * 4) as u64, 0).is_err());
        assert!(memory.put_user_i32(0, 0).is_err());
        memory.put_user_i32(PAGE_SIZE as u64, 0).unwrap();
    }

    #[test]
    fn tracked_read_only_pages_reject_backend_copyout_but_remain_readable() {
        let mut memory = GuestMemory::new(0, PAGE_SIZE * 2).unwrap();
        memory
            .map_user_range(PAGE_SIZE as u64, PAGE_SIZE as u64, false)
            .unwrap();
        memory.enable_user_access();
        memory.write(PAGE_SIZE as u64, b"before").unwrap();
        memory
            .map_user_permissions(PAGE_SIZE as u64, PAGE_SIZE as u64, true, false)
            .unwrap();

        let mut bytes = [0; 6];
        memory.read(PAGE_SIZE as u64, &mut bytes).unwrap();
        assert_eq!(&bytes, b"before");
        assert_eq!(
            memory
                .user_accessible_prefix(PAGE_SIZE as u64, PAGE_SIZE)
                .unwrap(),
            PAGE_SIZE,
        );
        assert_eq!(
            memory
                .user_writable_prefix(PAGE_SIZE as u64, PAGE_SIZE)
                .unwrap(),
            0
        );
        assert!(matches!(
            memory.copy_to_user(PAGE_SIZE as u64, b"after!"),
            Err(Error::GuestMemoryAccessDenied { .. })
        ));
        assert!(matches!(
            memory.copy_to_user(PAGE_SIZE as u64, &[0]),
            Err(Error::GuestMemoryAccessDenied { .. })
        ));
        memory
            .map_user_permissions(PAGE_SIZE as u64, PAGE_SIZE as u64, true, true)
            .unwrap();
        memory.copy_to_user(PAGE_SIZE as u64, b"after!").unwrap();
    }

    #[test]
    fn finds_first_unmapped_user_range() {
        let memory = GuestMemory::new(0x1000, PAGE_SIZE * 8).unwrap();
        memory.map_user_range(0x2000, 0x2000, false).unwrap();
        memory.map_user_range(0x5000, 0x1000, true).unwrap();

        assert_eq!(
            memory.find_unmapped_user_range(0x1000, 0x9000, 0x1000),
            Some(0x1000)
        );
        assert_eq!(
            memory.find_unmapped_user_range(0x2000, 0x9000, 0x2000),
            Some(0x6000)
        );
        assert_eq!(
            memory.find_unmapped_user_range(0x2000, 0x7000, 0x2000),
            None
        );
        assert_eq!(
            memory.find_unmapped_user_range(0x1001, 0x9000, 0x1000),
            None
        );
    }
}

/// The two one-admission copies a KVM syscall exit uses: the same bytes,
/// order and errors as the separate copies they replace, one admission each,
/// and the same refusals by the entry gate.
#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests may make threads freely")]
mod one_admission_copy_tests {
    use std::time::Duration;
    use std::time::Instant;

    use super::*;

    const PAGE: usize = 4096;
    const LIMIT: u64 = (4 * PAGE) as u64;

    fn until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "condition not reached");
            std::thread::yield_now();
        }
    }

    fn fixture() -> GuestMemory {
        let memory = GuestMemory::new(0, 4 * PAGE).unwrap();
        let pattern: Vec<u8> = (0..LIMIT).map(|byte| byte as u8).collect();
        memory.write_raw(0, &pattern).unwrap();
        memory
    }

    fn bytes(memory: &GuestMemory, address: u64, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        memory.read_raw(address, &mut bytes).unwrap();
        bytes
    }

    fn admissions(memory: &GuestMemory) -> usize {
        memory.entry_gate().test_state().copy_admissions
    }

    #[test]
    fn read_then_write_raw_is_the_two_copies_under_one_admission() {
        let combined = fixture();
        let separate = fixture();
        // Overlapping ranges: the read must see the bytes from before the
        // store, as read_raw then write_raw would.
        let (read_at, write_at) = (0x1008, 0x1038);
        let source = 0x55aa_33cc_i64.to_le_bytes();

        let before = admissions(&combined);
        let mut read = [0; 80];
        combined
            .read_then_write_raw(read_at, &mut read, write_at, &source)
            .unwrap();
        assert_eq!(admissions(&combined), before + 1);

        let before = admissions(&separate);
        let mut expected = [0; 80];
        separate.read_raw(read_at, &mut expected).unwrap();
        separate.write_raw(write_at, &source).unwrap();
        assert_eq!(admissions(&separate), before + 2, "control: two copies");

        assert_eq!(read, expected);
        assert_eq!(bytes(&combined, 0, 4 * PAGE), bytes(&separate, 0, 4 * PAGE));
        assert_eq!(combined.entry_gate().test_state().copies, 0);
    }

    #[test]
    fn read_then_write_raw_stores_nothing_after_a_read_error() {
        let memory = fixture();
        let unchanged = bytes(&memory, 0x2000, 8);
        let mut read = [0xee; 16];
        // The read runs past the end of guest memory.
        assert!(
            memory
                .read_then_write_raw(LIMIT - 8, &mut read, 0x2000, &[0x77; 8])
                .is_err()
        );
        assert_eq!(bytes(&memory, 0x2000, 8), unchanged);
        // A store error after a good read is an error too, as write_raw's.
        let mut read = [0; 8];
        assert!(
            memory
                .read_then_write_raw(0x2000, &mut read, LIMIT - 4, &[0x77; 8])
                .is_err()
        );
        assert_eq!(read.as_slice(), unchanged.as_slice());
        assert_eq!(memory.entry_gate().test_state().copies, 0);
    }

    /// A failure that arrives after the read, while the combined copy is
    /// still admitted, refuses the store, as the separate `write_raw` was
    /// refused: a gate failure recorded then (a peer's entry cleanup can
    /// record one while a copy is held), and a shared-file failure deferred
    /// behind an open notification scope. The read has happened; the result
    /// word keeps its old bytes; the error is the failure itself.
    #[test]
    fn read_then_write_raw_refuses_the_store_after_a_failure_between_them() {
        for deferred in [false, true] {
            let mut memory = fixture();
            let observer = memory.clone();
            let unchanged = bytes(&memory, 0x2000, 8);
            let gate = memory.entry_gate();
            let recorded = Arc::new(std::sync::Mutex::new(None));
            let slot = recorded.clone();
            memory.test_between_read_and_write = Some(Arc::new(move || {
                let error = if deferred {
                    observer.capture_shared_file_error(Error::SharedFileCopy {
                        operation: "controlled deferred failure",
                        address: 0x2000,
                        requested: 8,
                        transferred: 0,
                        prior_transferred: 0,
                        source: std::io::Error::from_raw_os_error(libc::EIO),
                    })
                } else {
                    gate.poison(
                        None,
                        Error::UnexpectedVcpuExit("controlled failure between".to_owned()),
                    )
                    .error()
                };
                *slot.lock().unwrap() = Some(format!("{error:?}"));
            }));
            let scope = deferred.then(|| memory.defer_notifications());
            if deferred {
                assert!(memory.entry_gate().pending_failure().is_none());
            }
            let mut read = [0; 8];
            let error = memory
                .read_then_write_raw(0x1000, &mut read, 0x2000, &[0x77; 8])
                .unwrap_err();
            assert_eq!(read, [0, 1, 2, 3, 4, 5, 6, 7], "the read ran");
            assert_eq!(
                Some(format!("{error:?}")),
                *recorded.lock().unwrap(),
                "deferred={deferred}"
            );
            assert_eq!(memory.entry_gate().test_state().copies, 0);
            drop(scope);
            // The failure is terminal now; inspect the word through the
            // backing directly rather than through a refused copy.
            let offset = memory.checked_offset(0x2000, 8).unwrap();
            let chunks = memory.mapping.host_chunks(offset, 8);
            let mut word = [0; 8];
            let mut copied = 0;
            for chunk in chunks.iter() {
                // SAFETY: the chunks cover exactly the 8 validated bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        chunk.mapping.as_ptr(),
                        word[copied..].as_mut_ptr(),
                        chunk.length,
                    );
                }
                copied += chunk.length;
            }
            assert_eq!(word.as_slice(), unchanged.as_slice(), "the store ran");
        }
    }

    #[test]
    fn one_admission_copies_are_refused_by_a_failed_gate() {
        for speculative in [false, true] {
            let memory = fixture();
            let failure = memory.entry_gate().poison(
                None,
                Error::UnexpectedVcpuExit("controlled poison".to_owned()),
            );
            let before = admissions(&memory);
            let mut read = [0xee; 8];
            let error = if speculative {
                memory
                    .read_raw_and_try_read(0x1000, &mut read, 0x2000, &mut [0; 3])
                    .map(drop)
                    .unwrap_err()
            } else {
                memory
                    .read_then_write_raw(0x1000, &mut read, 0x2000, &[0x77; 8])
                    .unwrap_err()
            };
            assert!(error.retains_primary(&failure.causes()[0]), "{error:?}");
            // Refused before admission: nothing read, nothing admitted.
            assert_eq!(read, [0xee; 8]);
            assert_eq!(admissions(&memory), before);
            assert_eq!(memory.entry_gate().test_state().copies, 0);
        }
    }

    #[test]
    fn one_admission_copies_wait_for_a_closed_gate_and_see_the_reopened_image() {
        for speculative in [false, true] {
            let memory = fixture();
            let gate = memory.entry_gate();
            let closed =
                futures::executor::block_on(gate.try_close().unwrap().unwrap().finish()).unwrap();
            let before = admissions(&memory);
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    let mut read = [0; 8];
                    if speculative {
                        let mut extra = [0; 3];
                        let (generation, read_extra) = memory
                            .read_raw_and_try_read(0x1000, &mut read, 0x1100, &mut extra)
                            .unwrap();
                        assert!(read_extra);
                        assert_eq!(extra, [0x00, 0x01, 0x02]);
                        Some(generation)
                    } else {
                        memory
                            .read_then_write_raw(0x1000, &mut read, 0x2000, &[0x77; 8])
                            .unwrap();
                        assert_eq!(read, [0, 1, 2, 3, 4, 5, 6, 7]);
                        None
                    }
                });
                until(|| !gate.test_state().copy_waiters.is_empty());
                // Parked before admission: nothing admitted or written yet.
                assert_eq!(admissions(&memory), before);
                assert_eq!(gate.test_state().copies, 0);
                drop(closed);
                if let Some(generation) = worker.join().unwrap() {
                    assert_eq!(generation, gate.generation().unwrap());
                }
            });
            assert_eq!(admissions(&memory), before + 1);
            if !speculative {
                assert_eq!(bytes(&memory, 0x2000, 8), [0x77; 8]);
            }
        }
    }

    #[test]
    fn read_raw_and_try_read_keeps_the_first_read_and_drops_a_failed_attempt() {
        let memory = fixture();
        let before = admissions(&memory);
        let mut read = [0; 8];
        let mut extra = [0xee; 3];
        let (generation, read_extra) = memory
            .read_raw_and_try_read(0x1000, &mut read, LIMIT - 1, &mut extra)
            .unwrap();
        assert_eq!(admissions(&memory), before + 1);
        assert!(!read_extra, "an attempt past the end reported success");
        assert_eq!(read.as_slice(), bytes(&memory, 0x1000, 8).as_slice());
        assert_eq!(generation, memory.entry_gate().generation().unwrap());
        // The first read's error is read_raw's, attempted read or not.
        let mut past = [0; 8];
        let first = memory
            .read_raw_and_try_read(LIMIT - 4, &mut past, 0x1000, &mut [0; 3])
            .map(drop)
            .unwrap_err();
        let control = memory.read_raw(LIMIT - 4, &mut past).unwrap_err();
        assert_eq!(format!("{first:?}"), format!("{control:?}"));
        // A failed attempt leaves no failure behind for later copies.
        assert!(memory.entry_gate().pending_failure().is_none());
        memory.check_copy_failures().unwrap();
    }
}

#[cfg(test)]
mod rebind_tests {
    use super::*;
    use crate::entry::owner::DriverScope;
    use crate::failure::FailureContext;
    use crate::failure::RunFailure;

    const BASE: u64 = 0x1000;

    /// The strong and weak counts a binding holds on each part it names.
    fn counts(memory: &GuestMemory) -> (usize, usize) {
        (
            Arc::strong_count(&memory.mapping),
            Arc::weak_count(&memory.mapping),
        )
    }

    #[test]
    fn rebinding_equals_cloning_for_unchanged_and_changed_parts() {
        let global = Arc::new(());
        let run = RunFailure::new(&global);
        let driver = DriverScope::new();
        let owner = driver.owner();
        let mut source = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
        source.set_failure_context(Some(FailureContext::new(
            run.clone(),
            reverie::Pid::from_raw(5),
            reverie::Pid::from_raw(6),
        )));
        source.set_operation_origin(Some(owner.origin()));

        // Bound once by clone, then rebound to the unchanged source: every
        // part is still the source's own allocation, and no count moved.
        let mut bound = source.clone();
        let before = counts(&source);
        let run_before = Arc::strong_count(&run);
        bound.rebind_from(&source);
        assert!(bound.same_binding_as(&source));
        assert_eq!(counts(&source), before);
        assert_eq!(Arc::strong_count(&run), run_before);

        // A callback origin replaces only the origin, and leaves the same
        // counts a fresh clone would.
        let callback = owner.begin_callback(None).unwrap();
        let mut callback_memory = source.clone();
        callback_memory.set_operation_origin(Some(callback.origin()));
        bound.rebind_from(&callback_memory);
        assert!(bound.same_binding_as(&callback_memory));
        assert!(!bound.same_binding_as(&source));
        let rebound = (counts(&source), Arc::strong_count(&run));
        let mut cloned = source.clone();
        drop(std::mem::replace(&mut cloned, callback_memory.clone()));
        assert_eq!(
            (counts(&source), Arc::strong_count(&run)),
            ((rebound.0.0 + 1, rebound.0.1), rebound.1 + 1),
            "the comparison clone holds exactly one more of each"
        );
        drop(cloned);
        assert_eq!((counts(&source), Arc::strong_count(&run)), rebound);

        // Back to the ordinary origin, as after every callback.
        bound.rebind_from(&source);
        assert!(bound.same_binding_as(&source));
        drop(callback_memory);
        drop(callback);

        // Negative controls: a different task's context, no context, and a
        // different mapping are each replaced, never kept.
        let mut other_task = source.clone();
        other_task.set_failure_context(Some(FailureContext::new(
            run.clone(),
            reverie::Pid::from_raw(5),
            reverie::Pid::from_raw(7),
        )));
        bound.rebind_from(&other_task);
        assert!(bound.same_binding_as(&other_task));
        assert!(!bound.same_binding_as(&source));
        let mut no_context = source.clone();
        no_context.set_failure_context(None);
        no_context.set_operation_origin(None);
        bound.rebind_from(&no_context);
        assert!(bound.same_binding_as(&no_context));
        assert!(bound.failure_context.is_none() && bound.operation_origin.is_none());
        let other_mapping = GuestMemory::new(BASE, PAGE_SIZE).unwrap();
        bound.rebind_from(&other_mapping);
        assert!(Arc::ptr_eq(&bound.mapping, &other_mapping.mapping));
        assert!(!Arc::ptr_eq(&bound.mapping, &source.mapping));
        drop((other_task, no_context));
        assert_eq!(counts(&source), (1, 0), "the old mapping was released");
    }

    #[test]
    fn origins_from_one_driver_are_the_same_only_with_the_same_callback() {
        let driver = DriverScope::new();
        let owner = driver.owner();
        let first = owner.origin();
        assert!(first.same_as(&owner.origin()), "a re-made driver origin");
        let callback = owner.begin_callback(None).unwrap();
        assert!(!first.same_as(&callback.origin()));
        assert!(callback.origin().same_as(&callback.origin()));
        let other = DriverScope::new();
        assert!(!first.same_as(&other.owner().origin()));
    }
}

#[cfg(test)]
mod page_state_size_tests {
    /// A page's state, which the address space keeps for every mapped page,
    /// is 16 bytes with a 32-bit lineage (`DeclaredMapping::lineage`; 12
    /// with a 16-bit one), and a declared mapping 8.
    #[test]
    fn a_pages_state_is_sixteen_bytes() {
        assert_eq!(std::mem::size_of::<super::DeclaredMapping>(), 8);
        assert_eq!(std::mem::size_of::<super::UserPageState>(), 16);
    }
}
