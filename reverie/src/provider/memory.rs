/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The memory interfaces a Linux syscall provider uses: [`GuestMemoryAccess`]
//! (copies to and from guest user memory) and [`AddressSpace`] (the guest's
//! user address space).
//!
//! These are step U1 of the minimal provider seam
//! (<https://github.com/rrnewton/hermit/issues/4659>). Their contracts are
//! stated in Linux terms only, so that any implementation of Linux user-memory
//! semantics could serve them, including a foreign user-space kernel.
//! [`MappingRecords`] carries no such promise: its flags, lineages and
//! identities are the provider's own bookkeeping, and a backend stores them
//! without deciding anything from them. The KVM
//! backend's guest arena (`reverie_kvm::GuestMemory`) is today's only
//! implementation, and today's syscall executor is generic over them.
//!
//! Common rules for every method:
//!
//! - Addresses and lengths are guest user values, except the loader's
//!   `Arena`, which plans in the memory's backing offsets.
//!   Nothing here takes or returns a host address except the
//!   lent operands, which exist to hand a guest range to a host syscall.
//! - Methods are called on the issuing task's host thread while that task's
//!   syscall is in progress. Callers must not assume that no other guest
//!   thread runs at the same time: calls are serialised only under a Tool
//!   that sequentialises guest threads, and only while the issuing task holds
//!   its scheduler turn; even then, a call the Tool classifies as external
//!   blocking (a blocking read, `rt_sigsuspend`) runs in the background, off
//!   the run queue, and overlaps other tasks. A Tool that does not
//!   sequentialise lets every task call concurrently, and threads the backend
//!   runs outside the Tool access the address space at any time. Each
//!   method's stated atomicity is therefore all a caller may rely on, and
//!   state an implementation shares between tasks is protected against
//!   concurrent guest tasks, Tool-owned tasks and host-owned workers alike. A
//!   method does not wait for other guest threads, and an effect it reports
//!   is visible to every guest thread of the address space when it returns.
//! - Every method, stores and edits included, takes `&self`. Guest memory and
//!   the address space are shared with the guest's other threads, which run
//!   and store concurrently, so no caller can hold exclusive access; an
//!   implementation serializes its own edits. Effects of calls on one thread
//!   happen in call order.
//! - `Err` from a copy is a guest fault: Linux's `-EFAULT` class. An
//!   implementation may also return `Err` for a failure of its own machinery;
//!   such a failure must also be surfaced by the implementation as a run
//!   failure, and callers must never turn it into a guest-visible result.
//!   Only a classified guest fault becomes the errno Linux uses at that point.
//! - Determinism: every result is a function of the guest-visible state of the
//!   address space (its mappings, their protections and contents) and of the
//!   arguments. No method reads host time, host randomness or other
//!   host-varying state, and none chooses an address.

/// What a memory operation's failure means, without naming its owner's
/// error type. Only `GuestFault` and `InvalidAddress` are guest faults;
/// refusals and host failures must never become an errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryFailure {
    /// The guest range isn't accessible as Linux requires.
    GuestFault,
    /// The range falls outside the address space the owner can name.
    InvalidAddress,
    /// The owner couldn't establish or replace backing.
    Mapping,
    /// Shared-file backing can't carry the operation faithfully.
    SharedFileCapability,
    /// A borrowed space can't carry the operation back to its parent.
    VforkCapability,
    /// The host couldn't allocate memory for the owner's own use.
    HostAllocation,
}

impl MemoryFailure {
    /// Whether Linux would answer this failure as a fault on guest memory.
    pub fn is_guest_fault(self) -> bool {
        matches!(self, Self::GuestFault | Self::InvalidAddress)
    }
}

/// An owner's error can classify its memory failures. `None` means the
/// failure isn't a memory failure at all, so callers must propagate it.
pub trait MemoryError {
    /// This error's place in the memory vocabulary, if it has one.
    fn memory_failure(&self) -> Option<MemoryFailure>;

    /// Whether this error is a guest fault rather than a refusal.
    fn is_guest_fault(&self) -> bool {
        self.memory_failure()
            .is_some_and(MemoryFailure::is_guest_fault)
    }
}

/// The access a lent operand or an accessible-prefix query is checked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The bytes must be readable user memory.
    Read,
    /// The bytes must be writable user memory.
    Write,
}

/// A guest range lent to a host syscall that reads it in place, such as a
/// futex word.
pub trait LentOperand {
    /// The host address of the range's first byte. It is valid until the
    /// operand is dropped and only as an argument to a host syscall; the
    /// caller must not dereference it.
    fn host_address(&self) -> usize;
}

/// A guest range lent to a host syscall that writes it in place, such as an
/// `epoll_wait` event array or a `getdents64` buffer.
pub trait LentOperandMut {
    /// The host address to pass as the syscall's output buffer. Bytes the
    /// syscall writes land in the guest range exactly as a guest store would;
    /// bytes it would write to a part of the range that is not writable user
    /// memory make the host syscall fault there, as Linux's own copy would.
    /// For a zero-length operand this is a sentinel that must not be accessed.
    fn host_pointer(&self) -> *mut libc::c_void;

    /// The implementation's error type for a loan that could not be retired.
    type Error;

    /// End the loan after the host syscall returned. `Err` reports that the
    /// loan could not be retired cleanly; callers report it as a fault.
    fn finish(self) -> Result<(), Self::Error>;
}

/// What a futex command does with one of its words, measured on Linux for
/// both private flags and both kinds of mapping. The caller picks it from
/// the command; the memory only enforces it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FutexWord {
    /// The loan only needs the word readable, as a wait does. A wake with
    /// the private flag never touches its word at all, and Linux answers 0
    /// even on an unreadable page, as it does for a wake-op's first word;
    /// this loan faults there instead, which is a known difference.
    Reads,
    /// The kernel stores to the word, as a PI lock or a wake-op's second
    /// word does, so a read-only page faults before the call.
    Stores,
    /// The kernel stores only if it gets that far, as a private requeue-PI's
    /// second word does. The page is made ready and lent either way, because
    /// refusing the loan would invent a fault Linux doesn't give.
    MayStore,
}

/// Copies between the provider and guest user memory, with Linux's
/// `copy_from_user`, `copy_to_user` and `put_user` semantics.
pub trait GuestMemoryAccess {
    /// The implementation's error type: a guest fault, or a failure of the
    /// implementation's own machinery (see the module rules).
    type Error;
    /// A guest range lent read-only to a host syscall.
    type Lent: LentOperand;
    /// A guest range lent to a host syscall that writes it.
    type LentMut<'a>: LentOperandMut<Error = Self::Error>
    where
        Self: 'a;

    /// Copy `destination.len()` bytes from guest address `address`, all or
    /// nothing: `Err` when any byte is not readable user memory, in which
    /// case `destination`'s contents are unspecified and no guest state
    /// changed. Bytes are read individually; the copy is not atomic with
    /// respect to concurrent guest stores, as on Linux.
    fn read_exact(&self, address: u64, destination: &mut [u8]) -> Result<(), Self::Error>;

    /// Copy the longest readable prefix of `[address, address +
    /// destination.len())` into `destination` and return its length, which is
    /// shorter than requested only at the first byte that is not readable.
    /// The prefix decision and the copy are one observation: no mapping
    /// change can fall between them.
    fn copy_from_user_prefix(
        &self,
        address: u64,
        destination: &mut [u8],
    ) -> Result<usize, Self::Error>;

    /// Store all of `source` at guest address `address`. A fault found while
    /// validating the range (a byte that is not user memory) returns `Err`
    /// before any byte is stored. A failure of the backing itself during the
    /// store (for example a file mapping whose file was truncated under it)
    /// also returns `Err`, but bytes stored before the failing chunk stay
    /// stored, as on Linux, where such a failure is a fault at that page.
    fn write_exact(&self, address: u64, source: &[u8]) -> Result<(), Self::Error>;

    /// Linux `copy_to_user`: store the longest writable prefix of `source`,
    /// then `Err` if that prefix is shorter than `source`. Bytes before the
    /// first unwritable byte stay stored even when it returns `Err`.
    fn copy_to_user(&self, address: u64, source: &[u8]) -> Result<(), Self::Error>;

    /// Like [`Self::copy_to_user`], but return the length of the stored
    /// writable prefix instead of failing when it is short. `Err` for a fault
    /// before any byte could be considered, or for a failure of the backing
    /// itself during the store, after which the bytes already stored stay
    /// stored (as for [`Self::write_exact`]).
    fn copy_to_user_prefix(&self, address: u64, source: &[u8]) -> Result<usize, Self::Error>;

    /// Linux `put_user` of a 16-bit value: store both bytes or neither, only
    /// to writable user memory. A failure of the backing itself during the
    /// store is reported as `Err`, as for [`Self::write_exact`].
    fn put_user_i16(&self, address: u64, value: i16) -> Result<(), Self::Error>;

    /// Linux `put_user` of a 32-bit value: store all four bytes or none, only
    /// to writable user memory. A failure of the backing itself during the
    /// store is reported as `Err`, as for [`Self::write_exact`].
    fn put_user_i32(&self, address: u64, value: i32) -> Result<(), Self::Error>;

    /// Linux `put_user` of a 64-bit value, as `gettimeofday(2)` and `time(2)`
    /// use it: store all eight bytes or none, only to writable user memory. A
    /// failure of the backing itself during the store is reported as `Err`,
    /// as for [`Self::write_exact`].
    fn put_user_u64(&self, address: u64, value: u64) -> Result<(), Self::Error>;

    /// Whether a 2- or 4-byte atomic scalar store ([`Self::put_user_i16`]
    /// or [`Self::put_user_i32`], so `length` is 2 or 4) at `address` may be
    /// refused for a reason other than a guest fault, because the range's
    /// backing has no fault-contained atomic store. Wider stores aren't in
    /// question here: [`Self::put_user_u64`] is a whole copy, and it can
    /// succeed on a page whose scalar store this method reports.
    ///
    /// A syscall that would consume its own state before such a store, as a
    /// wait takes its child before it stores the status, must ask this
    /// first and preflight the range with [`Self::preflight_atomic_store`]
    /// when the answer is true; Linux has no such refusal, so the preflight
    /// is where the implementation's limit surfaces instead of an errno the
    /// guest could mistake for its own. A false answer is what lets that
    /// caller skip the preflight and consume its state, so false guarantees
    /// that the store, made to the range as this call observed it, won't be
    /// refused for a non-fault reason. The store can still fault on the
    /// guest's memory, and a concurrent mapping change can still change
    /// either answer, exactly as it can fault a store whose preflight
    /// passed. This question only observes the address space: it admits no
    /// copy and changes nothing.
    fn atomic_store_may_refuse(&self, address: u64, length: usize) -> bool;

    /// Check that a 2- or 4-byte atomic scalar store at `address` can be
    /// made, storing nothing. `Err` is a guest fault when any byte isn't
    /// writable user memory, exactly as the store would report it; it's the
    /// implementation's capability failure when the backing has no
    /// fault-contained atomic store; and it can also be the machinery's own
    /// failure, such as a deferred run failure the implementation surfaces
    /// when it admits a copy. Callers therefore match the guest faults by
    /// name rather than treating every other error as a refusal. That's the
    /// one exception to this module's rule that callers only map `Err` to a
    /// fault errno, and it exists because a refusal is terminal: the
    /// implementation records it as the run's failure, so a preflight is
    /// more than a query. Until the trait carries its own fault vocabulary,
    /// callers classify a guest fault by today's two variants, the invalid
    /// address and the denied access, so an implementation that can refuse
    /// must report its faults as one of those or an ordinary `EFAULT` will
    /// end the run.
    ///
    /// Callers preflight a call's scalar fields in the order Linux stores
    /// those scalars, so an ordinary fault on an earlier scalar wins over a
    /// later scalar's refusal. Bulk copies in the same call aren't
    /// preflighted and don't join that order, even when Linux makes one
    /// first: `waitid(2)` copies its rusage before any siginfo scalar, and
    /// a scalar refusal deliberately ends the run before any field is used,
    /// rusage included. The eventual store repeats its own check, so this
    /// doesn't promise that a concurrent mapping change can't still fault
    /// it.
    fn preflight_atomic_store(&self, address: u64, length: usize) -> Result<(), Self::Error>;

    /// The length of the longest prefix of `[address, address + length)`
    /// whose bytes are user memory with `access`, for syscalls whose Linux
    /// result depends on a partial copy. It observes the address space only;
    /// a later copy may see a different answer if a mapping changed between.
    /// `Err` when `address` itself is not a user address.
    fn accessible_prefix(
        &self,
        address: u64,
        length: usize,
        access: Access,
    ) -> Result<usize, Self::Error>;

    /// Atomically compare the aligned 32-bit guest word at `address` with
    /// `current` and, if equal, replace it with `new`; return the value the
    /// word held. The exchange is atomic with respect to every guest thread
    /// that can access the word, as Linux's `futex_atomic_cmpxchg_inatomic`
    /// is. `Err`, with no change, when `address` is not four-byte aligned or
    /// the word is not writable user memory.
    fn compare_exchange_u32(
        &self,
        address: u64,
        current: u32,
        new: u32,
    ) -> Result<u32, Self::Error>;

    /// Lend `[address, address + length)` to a host syscall that reads it in
    /// place. `Err` when any byte is not readable user memory. While the
    /// operand lives, the range keeps its current backing: a concurrent
    /// mapping change cannot redirect the host syscall to other memory.
    fn lend(&self, address: u64, length: usize) -> Result<Self::Lent, Self::Error>;

    /// Lend the four-byte futex word at `address`. Every loan of one word in
    /// one space returns the same host address, because Linux finds private
    /// waiters by address, so this can't sit on an alias that's rebuilt each
    /// time. No lock stays held while the call sleeps. `Stores` faults on a
    /// word that isn't writable user memory, in the same observation that
    /// retains it; `Reads` and `MayStore` need it readable.
    fn lend_futex_word(&self, address: u64, word: FutexWord) -> Result<Self::Lent, Self::Error>;

    /// Lend `[address, address + length)` to a host syscall that writes it in
    /// place. Pages of the range that are not writable user memory are not
    /// made accessible; the host syscall faults on them as Linux's copy-out
    /// would. While the operand lives, the range's mappings and protections
    /// cannot change.
    fn lend_mut(&self, address: u64, length: usize) -> Result<Self::LentMut<'_>, Self::Error>;

    /// The `access_ok` rule the syscall layer applies before any copy: the
    /// end of the user address space and Linux's single-vector clamp.
    fn user_address_limit(&self) -> crate::UserAddressLimit;
}

/// The mapping state of a guest user range, as [`AddressSpace::query`]
/// reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeState {
    /// The range is not one contiguous range of user addresses.
    Unaddressable,
    /// No page of the range is mapped.
    Unmapped,
    /// Some but not all pages of the range are mapped.
    Mixed,
    /// Every page of the range is mapped.
    Mapped,
}

/// The fixed shape of a guest's user address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserLayout {
    /// User addresses below this are reserved by the implementation: the
    /// guest can neither map nor unmap them.
    pub reserved_end: u64,
}

/// Why an [`AddressSpace`] operation changed nothing, or did not complete.
#[derive(Debug)]
pub enum MapError {
    /// The range is not one contiguous range of user addresses.
    Unaddressable,
    /// A page of the range is not mapped and the operation requires it.
    NotMapped,
    /// The mapping's backing does not permit the requested access, as an
    /// `mprotect(PROT_WRITE)` of a shared mapping of a file opened read-only.
    AccessDenied,
    /// The implementation does not support the operation on a mapping of
    /// this range. What came before that mapping may already have changed,
    /// as the operation's own contract says. The caller returns the errno
    /// its syscall uses for the refusal.
    Unsupported,
    /// The operation failed after it was admitted. (The implementation's
    /// cause is not carried: no caller distinguishes causes today.)
    Failed,
}

/// Why [`AddressSpace::protect`] stopped, and how much of its range it
/// had already applied: `applied` is the length of the prefix of
/// `[address, address + length)` that keeps the new protection, which
/// Linux keeps too when `mprotect(2)` fails part way. What a caller
/// records about the change, such as the charge Linux's
/// `mprotect_fixup` moves with the protection, belongs to exactly that
/// prefix.
#[derive(Debug)]
pub struct ProtectError {
    /// The applied prefix's length, in bytes.
    pub applied: u64,
    /// The first page that stopped the call, as a [`MapError`]. `Failed`
    /// is exempt from the prefix promise: the implementation failed an
    /// edit it had admitted, so `applied` names only the edits that
    /// completed before it, and nothing is owed about the edit that
    /// failed or what followed it.
    pub error: MapError,
}

/// What [`AddressSpace::discard`], [`AddressSpace::guard_install`] or
/// [`AddressSpace::guard_remove`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Discarded {
    /// Some page of the range was not mapped. Linux applies the advice to
    /// the mapped parts and then reports `ENOMEM`.
    pub had_holes: bool,
}

/// The guest's user address space: queries and the edits whose effects Linux
/// defines on existing mappings. Placement (choosing where a new mapping
/// goes) is the provider's policy and is not part of this interface; what
/// the pages record about their mappings is [`MappingRecords`].
///
/// Every edit takes effect before the guest's next instruction: when it
/// returns `Ok`, every guest thread of the address space observes the new
/// mappings and protections, and every copy through [`GuestMemoryAccess`]
/// agrees with them.
pub trait AddressSpace {
    /// The fixed shape of the user address space.
    fn layout(&self) -> UserLayout;

    /// Whether `[address, address + length)` is one contiguous range of user
    /// addresses, mapped or not.
    fn is_addressable(&self, address: u64, length: u64) -> bool;

    /// The mapping state of `[address, address + length)`.
    fn query(&self, address: u64, length: u64) -> RangeState;

    /// Change the protection of every page of `[address, address + length)`
    /// to `protection` (Linux `PROT_*` bits), as Linux's `mprotect(2)`
    /// does (`do_mprotect_pkey`): one mapping at a time, in address order,
    /// keeping what it applied where it then fails. An `Err` therefore
    /// leaves every page before the one that stopped the call with the new
    /// protection, and that page and the rest as they were. The error is
    /// the first such page's: `Unaddressable` where no region holds it,
    /// `NotMapped` at a hole, `AccessDenied` when `PROT_WRITE` is
    /// requested on a shared file mapping whose file was not opened for
    /// writing, or `Unsupported` at a mapping the implementation cannot
    /// change. Access comes before support on one page, since Linux
    /// answers EACCES there. The error carries the applied prefix
    /// ([`ProtectError`]), `Failed` exempt as it says.
    fn protect(
        &self,
        address: u64,
        length: u64,
        protection: libc::c_int,
    ) -> std::result::Result<(), ProtectError>;

    /// Remove every mapping in `[address, address + length)`. Afterwards the
    /// range is unmapped: an access faults, and nothing of the removed
    /// mappings' contents is visible through any later mapping placed there
    /// (a later mapping shows its own backing: zeros for fresh anonymous
    /// memory, file data for a file mapping).
    fn unmap(&self, address: u64, length: u64) -> std::result::Result<(), MapError>;

    /// `MADV_DONTNEED` over `[address, address + length)`, with Linux's
    /// semantics: private anonymous pages read as zeros afterwards; private
    /// file pages read the file's current contents again; shared pages
    /// (shared anonymous memory and shared file mappings) keep their
    /// contents. Unmapped pages are skipped and reported in the result. An
    /// implementation that cannot provide this for some kind of mapping
    /// returns `Unsupported` before any page changes; which kinds, if any, is
    /// documented on the implementation.
    fn discard(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError>;

    /// `MADV_GUARD_INSTALL` over `[address, address + length)`, with Linux's
    /// semantics (`madvise_guard_install`, mm/madvise.c): every mapped page
    /// of the range becomes a guard page. Its contents are discarded as
    /// [`Self::discard`] discards them; while it stays a guard page, a copy
    /// to or from it through [`GuestMemoryAccess`] fails with `EFAULT`,
    /// whatever the mapping's protection. On Linux a direct guest load or
    /// store to a guard page also faults (`SIGSEGV` with `SEGV_MAPERR`); this
    /// contract does not promise that, and an implementation documents
    /// whether it enforces it. The only implementation today,
    /// reverie-kvm-core's `ProviderMemory`, does not: its vCPU page tables
    /// leave direct accesses unenforced
    /// (<https://github.com/rrnewton/hermit/issues/5177>), so such an access
    /// completes where Linux would fault. The mapping itself is unchanged: its
    /// protection, flags and extent stay as they were. A guard page stays one
    /// through [`Self::discard`] and [`Self::protect`], and in a copy of the address
    /// space made for `fork(2)`; [`Self::unmap`], a new mapping placed over
    /// it, and [`Self::guard_remove`] end it. Installing a guard over a guard
    /// page changes nothing. Unmapped pages are skipped and reported in the
    /// result. An implementation that cannot provide this for some range
    /// returns `Unsupported` before any page changes; which ranges, if any,
    /// is documented on the implementation.
    fn guard_install(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError>;

    /// `MADV_GUARD_REMOVE` over `[address, address + length)`, with Linux's
    /// semantics (`madvise_guard_remove`, mm/madvise.c): every guard page of
    /// the range becomes an ordinary page of its mapping again, with the
    /// access its protection gives. A private anonymous page then reads as
    /// zeros; a shared page shows its object's contents. Pages that are not
    /// guard pages are unchanged. Unmapped pages are skipped and reported in
    /// the result. An implementation that cannot provide this for some range
    /// returns `Unsupported` before any page changes; which ranges, if any,
    /// is documented on the implementation.
    fn guard_remove(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError>;
}

/// The mapping a provider declared for a guest page: the protection the
/// guest asked for, flags the provider keeps on the mapping, and a lineage
/// the provider assigns. A memory stores and copies them and decides nothing
/// from them. A page keeps them while it stays mapped, through a protection
/// change, a flag or lineage change, a move and into a copy.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct DeclaredMapping {
    /// The declared protection.
    pub prot: u8,
    /// The provider's flags.
    pub flags: u16,
    /// The provider's lineage, zero for a new mapping.
    pub lineage: u32,
}

/// What a mapping maps, as its provider names it. Two identities are the same
/// one only when one is a clone of the other ([`MappingIdentity::same`]).
#[derive(Clone)]
pub struct MappingIdentity(std::sync::Arc<dyn std::any::Any + Send + Sync>);

impl MappingIdentity {
    /// An identity holding `value`.
    pub fn new<T: std::any::Any + Send + Sync>(value: T) -> Self {
        Self(std::sync::Arc::new(value))
    }
    /// The value, if it is a `T`.
    pub fn downcast_ref<T: std::any::Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
    /// Whether `self` and `other` are clones of one identity.
    pub fn same(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl std::fmt::Debug for MappingIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MappingIdentity({:p})", std::sync::Arc::as_ptr(&self.0))
    }
}

/// A run of mapped user pages, adjacent and in address order, that agree in
/// every field below, file offsets counting as agreeing when each page's
/// continues the one before it. An implementation may keep runs apart for
/// reasons of its own as well, so two neighbouring runs need not differ in a
/// field here. One split is promised rather than allowed: the heap's
/// first page never joins the image page below it, even when every field
/// agrees, since Linux lists the heap from where the break started.
#[derive(Clone, Debug)]
pub struct UserMappingRun {
    /// The run's first user address.
    pub start: u64,
    /// The user address just past the run.
    pub end: u64,
    /// The mapping declared for the pages, if one was.
    pub declared: Option<DeclaredMapping>,
    /// Whether the guest may reach the pages, for pages with no declared
    /// mapping. A guard does not count, since it splits no mapping.
    pub accessible: bool,
    /// Whether the guest may write the pages, as `accessible`.
    pub writable: bool,
    /// Whether the pages are the stack's.
    pub stack: bool,
    /// The file offset of the run's first byte, where the pages map a file.
    pub file_offset: Option<u64>,
    /// Whether the pages are shared anonymous memory.
    pub shared_anonymous: bool,
    /// Whether the pages are a shared view of an ordinary file.
    pub shared_file: bool,
    /// The identity the provider gave the mapping that placed the pages.
    pub identity: Option<MappingIdentity>,
}

/// An address space's mapped user pages.
#[derive(Clone, Debug)]
pub struct UserMappingRuns {
    /// The runs, in address order, leaving out pages the implementation
    /// reserves for itself.
    pub runs: Vec<UserMappingRun>,
}

/// The stack window's mapped pages as runs, each cut to the window.
#[derive(Clone, Debug)]
pub struct StackWindowRuns {
    /// The window's first user address.
    pub start: u64,
    /// The user address just past the window.
    pub end: u64,
    /// The runs, in address order.
    pub runs: Vec<UserMappingRun>,
    /// Whether the runs hold every mapped page of the window.
    pub holds_every_page: bool,
}

/// A mapped page of the stack window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowPage {
    /// The page's user address.
    pub user_address: u64,
    /// The mapping declared for the page, if one was.
    pub declared: Option<DeclaredMapping>,
    /// Whether the page is the stack's.
    pub stack: bool,
}

/// One consistent state of an address space's mapping runs. Every answer is
/// of that state and never part of a change.
pub trait MappingRuns {
    /// Every whole run that meets `[address, address + length)`.
    fn meeting(&self, address: u64, length: u64) -> Vec<UserMappingRun>;
    /// The last run that ends at or below `address`.
    fn before(&self, address: u64) -> Option<UserMappingRun>;
    /// The first run that starts at or above `address`.
    fn after(&self, address: u64) -> Option<UserMappingRun>;
    /// The stack window's runs, when something watches it and its record is certain.
    fn stack_window(&self) -> Option<StackWindowRuns>;
}

/// What an address space records about its mappings, and the flag edits the
/// provider makes to those records. Every address is a user address. Runs
/// leave out pages the implementation reserves for itself, which the guest
/// did not map.
pub trait MappingRecords {
    /// Runs `read` on one consistent state of the space. The closure must not
    /// use this memory otherwise, since an implementation may hold its lock.
    fn read_mapping_runs<T>(&self, read: impl FnOnce(&dyn MappingRuns) -> T) -> T;
    /// Every mapped user page, in runs.
    fn user_mapping_runs(&self) -> UserMappingRuns;
    /// The mapped pages of a range, rounded out to whole pages and cut at its ends.
    fn user_mapping_runs_in(&self, address: u64, length: u64) -> UserMappingRuns;
    /// How many pages carry the provider flags in `mask`, once per bit.
    fn flagged_pages(&self, mask: u16) -> usize;
    /// Replaces the declared mapping of each declared page that isn't the
    /// stack's, wherever it lies, keeping its guard. A non-stack page inside
    /// the stack window is edited here and by [`Self::flag_range`] both. The
    /// range rounds out to whole pages, unmapped and undeclared pages are
    /// skipped, and the edit learns whether a page is shared. It must keep
    /// the protection: the memory derives access from what it returns, with
    /// none of a protection change's checks.
    fn edit_declared(
        &self,
        address: u64,
        length: u64,
        edit: impl Fn(DeclaredMapping, bool) -> DeclaredMapping,
    );
    /// Sets and clears provider flags on every declared page geographically
    /// in the stack window, stack or not, skipping unmapped and undeclared
    /// pages. Ranges are page-aligned: this steps by pages from the start
    /// itself, so an unaligned range may never reach its last page.
    fn flag_range(&self, address: u64, length: u64, set: u16, clear: u16);
    /// The stack window's user range, if the space has one.
    fn stack_window_range(&self) -> Option<(u64, u64)>;
    /// The stack window's mapped pages, when something watches it and its record is certain.
    fn user_stack_window_pages(&self) -> Option<Vec<WindowPage>>;
    /// Gives the window's declared pages of a page-aligned range one lineage, skipping the rest.
    fn set_stack_lineage(&self, address: u64, length: u64, lineage: u32);
    /// Whether this space is still shared with the parent it came from.
    /// Whether this space is a vfork copy of its parent's.
    /// Whether this space is a vfork copy of its parent's.
    fn shares_parent_address_space(&self) -> bool;
    /// The end of the user address space.
    fn user_address_end(&self) -> u64;
    /// The program break the memory holds, once a loader set it.
    fn program_break(&self) -> Option<u64>;
}

/// A guest user address. The placement interface takes and returns only
/// these, so an implementation's own addresses can't reach a provider by
/// accident: converting one is a deliberate, visible act.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct UserAddress(u64);

impl UserAddress {
    /// The user address `value`.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }
    /// The address as a syscall would carry it.
    pub const fn get(self) -> u64 {
        self.0
    }
    /// This address moved by `length` bytes, saturating.
    pub const fn saturating_add(self, length: u64) -> Self {
        Self(self.0.saturating_add(length))
    }
}

/// Where a space's allocator stands, in user addresses throughout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursors {
    /// The program break.
    pub program_break: UserAddress,
    /// The start of the range mappings are placed in.
    pub mmap_base: UserAddress,
    /// Where the bottom-up allocator looks first.
    pub mmap_next: UserAddress,
    /// The end of the range mappings are placed in.
    pub mmap_limit: UserAddress,
}

/// Which ranges a space can back, for a provider that keeps Linux's
/// placement rules itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Placement {
    /// Whether mappings go in a window placed as Linux lays one out, rather
    /// than bottom-up above the break.
    pub window: bool,
    /// The top of the low memory a mapping may fall back to.
    pub identity_top: UserAddress,
    /// User addresses below this are the implementation's own.
    pub reserved_end: UserAddress,
}

/// Placement mechanism for new mappings. Linux's rules stay with the
/// provider: hint rounding, large-page alignment, top-down order and
/// `MAP_32BIT` are its policy, while the memory says which ranges exist and
/// finds a free gap in one.
pub trait Mappings: MappingRecords {
    /// The allocator's cursors, once a loader set them.
    fn cursors(&self) -> Option<Cursors>;
    /// Replaces the allocator's cursors.
    fn set_cursors<'a>(&'a self, edit: &Self::Edit<'a>, cursors: Cursors);
    /// Which ranges this space can back.
    fn placement(&self) -> Placement;
    /// A free range of `length` bytes inside `[start, end)`, the lowest or
    /// the highest as `top_down` says. A range the space can't back whole
    /// holds no free range.
    fn find_free(
        &self,
        start: UserAddress,
        end: UserAddress,
        length: u64,
        top_down: bool,
    ) -> Option<UserAddress>;
    /// Whether the space can back a new mapping over the whole range, within
    /// its own limits. Vacancy isn't part of the answer, since Linux checks
    /// that first for `MAP_FIXED_NOREPLACE`.
    fn can_map(&self, address: UserAddress, length: u64) -> bool;
    /// Whether anything is mapped in the range, pages the implementation
    /// reserves for itself included. Runs leave those out, so this can
    /// answer yes where no run does.
    fn maps_anything(&self, address: UserAddress, length: u64) -> bool;
    /// The file offset of the page at `address`, where it maps a file.
    fn file_offset(&self, address: UserAddress) -> Option<u64>;
    /// A mapping in progress. Dropping it restores only the reservation;
    /// bytes and records already changed stay changed. Committing publishes it. Abandoning is the provider's:
    /// it commits, zeroes and unmaps, since a failed mapping must leave the
    /// range intact or unmapped, never accessible with changed bytes.
    type Reservation;
    /// Reserves a range for a new mapping, or for the heap.
    fn begin_map(&self, address: UserAddress, length: u64, heap: bool)
    -> Option<Self::Reservation>;
    /// Reserves a remap's extension, which may grow over pages a new mapping
    /// couldn't take.
    fn begin_remap(&self, address: UserAddress, length: u64) -> Option<Self::Reservation>;
    /// Publishes a reservation.
    fn commit_reservation(&self, reservation: Self::Reservation);
    /// Zeroes a backed range, lazily where the memory can.
    fn zero_backed(&self, address: UserAddress, length: usize, lazy: bool) -> bool;
    /// Writes bytes into a backed range whatever its protection says.
    fn write_backed(&self, address: UserAddress, bytes: &[u8]) -> bool;
    /// Reads a backed range whatever its protection says.
    fn read_backed(&self, address: UserAddress, bytes: &mut [u8]) -> bool;
    /// Maps a range with a protection, declaring it.
    fn map_protection(&self, address: UserAddress, length: u64, prot: u8) -> bool;
    /// Records what a new mapping maps.
    fn record_backing(
        &self,
        address: UserAddress,
        length: u64,
        offset: Option<u64>,
        shared_anonymous: bool,
    );
    /// Describes a mapping for the list of mappings.
    fn describe_backed(
        &self,
        address: UserAddress,
        length: u64,
        prot: Option<u8>,
        flags: u16,
        identity: Option<MappingIdentity>,
    );
    /// Unmaps a backed range.
    fn unmap_backed(&self, address: UserAddress, length: u64) -> bool;
    /// Moves a mapping's records, keeping what a move keeps.
    fn remap_backed(
        &self,
        old: UserAddress,
        old_length: u64,
        new: UserAddress,
        new_length: u64,
    ) -> bool;
    /// The identities of the mappings in a range, each once.
    fn identities_in(&self, address: UserAddress, length: u64) -> Vec<MappingIdentity>;
    /// Whether a range holds a shared view only publication can retire.
    fn contains_retained_shared(&self, address: UserAddress, length: usize) -> bool;
    /// Whether every page of a range is mapped.
    fn is_mapped(&self, address: UserAddress, length: u64) -> bool;
    /// Whether the space backs the range whole, as one run of user addresses.
    fn backs(&self, address: UserAddress, length: u64) -> bool;
    /// What a publication fails with.
    type Error;
    /// One layout transaction. A publication consumes it, since an
    /// implementation may have to release it before it publishes.
    type Edit<'a>
    where
        Self: 'a;
    /// Begins a layout transaction.
    fn begin_edit(&self) -> Self::Edit<'_>;
    /// Whether any page is a shared view only a publication can retire.
    fn holds_retained_shared(&self) -> bool;
    /// Whether a range holds a shared view of an ordinary file.
    fn range_holds_shared_file(&self, address: UserAddress, length: usize) -> bool;
    /// Publishes a shared view of a file, installing the plan's cursors with
    /// it. The plan is the only way cursors move here, since the transaction
    /// is released by the time this returns.
    fn publish_shared_file<'a>(
        &'a self,
        edit: Self::Edit<'a>,
        plan: SharedFilePlan,
    ) -> Result<(), Self::Error>;
    /// Publishes private memory over a range, or retires it, with the plan's
    /// cursors installed the same way.
    fn publish_private<'a>(
        &'a self,
        edit: Self::Edit<'a>,
        plan: PrivatePlan<'_>,
    ) -> Result<(), Self::Error>;
    /// Writes a range's shared pages back, as `msync` asks.
    fn sync(&self, address: UserAddress, length: usize, flags: i32) -> Result<i64, Self::Error>;
}

/// A shared view of a file to publish.
pub struct SharedFilePlan {
    /// Where the view goes.
    pub address: UserAddress,
    /// Its length in bytes.
    pub length: usize,
    /// The file.
    pub file: std::os::fd::OwnedFd,
    /// The file offset of its first byte.
    pub offset: u64,
    /// Whether the guest may read it.
    pub readable: bool,
    /// Whether the guest may write it.
    pub writable: bool,
    /// Whether writing could ever be allowed.
    pub max_writable: bool,
    /// The cursors to install with it.
    pub cursors: Option<Cursors>,
}

/// Private memory to publish over a range, or a range to retire.
pub struct PrivatePlan<'a> {
    /// The range's start.
    pub address: UserAddress,
    /// Its length in bytes.
    pub length: usize,
    /// Its contents, zeroes where there are none.
    pub contents: Option<&'a [u8]>,
    /// Readable and writable, or nothing to retire user access without
    /// zeroing the outgoing file.
    pub permissions: Option<Permissions>,
    /// The cursors to install with it.
    pub cursors: Option<Cursors>,
    /// What a new mapping maps, recorded with the installation.
    pub provenance: Option<Provenance>,
}

/// What a new mapping lets the guest do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permissions {
    /// The guest may read it.
    pub readable: bool,
    /// The guest may write it.
    pub writable: bool,
}

/// What a new mapping maps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Provenance {
    /// The file offset of its first byte, where it maps a file.
    pub file_offset: Option<u64>,
    /// Whether it's shared anonymous memory.
    pub shared_anonymous: bool,
}

/// The ranges a memory's own boot map reserves, in backing offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootMap {
    /// One past the boot area's last byte.
    pub reserved_end: u64,
    /// Ranges inside it a tool uses as scratch.
    pub scratch: [(u64, u64); 2],
}

/// Establishing an address space's layout for a new image. Backing offsets
/// name the memory's own storage, since a loader carves windows out of it,
/// while every address a guest sees is a [`UserAddress`]. The layout a
/// provider plans in user terms sits beside this rather than inside it,
/// because windows and the identity end are the memory's.
pub trait Arena: Mappings {
    /// The backing's end offset, one past its last byte.
    fn backing_end(&self) -> u64;
    /// The backing's first offset. A loader sizes windows from the real
    /// size, the end less this, never from the end alone.
    fn backing_base(&self) -> u64;
    /// Places a run of backing at a user range of the same length.
    fn establish_window(
        &self,
        backing_start: u64,
        backing_end: u64,
        user_start: UserAddress,
        user_end: UserAddress,
    ) -> Result<(), Self::Error>;
    /// Ends the identity user addresses at a backing offset.
    fn set_identity_end(&self, backing: u64);
    /// Places the stack at the top of the user space and installs every
    /// window, returning the stack window's first user address.
    fn map_stack_window(&self, length: u64) -> Result<UserAddress, Self::Error>;
    /// Starts watching the stack window's pages.
    fn watch_stack_window(&self);
    /// Stops watching it.
    fn detach_stack_window_watch(&self);
    /// Maps backing at its identity address, accessible and writable
    /// unless `accessible` is false, which maps it with no access.
    fn map_identity(&self, start: u64, length: u64, accessible: bool) -> Result<(), Self::Error>;
    /// Maps backing as a new mapping with this protection.
    fn protect_storage(&self, start: u64, length: u64, prot: u8) -> Result<(), Self::Error>;
    /// Installs the loader's allocation cursors, which speak user
    /// addresses; a memory that stores another kind translates here.
    fn install_cursors(&self, cursors: Cursors);
    /// The boot ranges this memory reserves for itself.
    fn boot_map(&self) -> BootMap;
    /// Clears every mapping and cursor, for a new image.
    fn clear_access(&self);
    /// Clears the windows, so a new image can lay the space out again.
    fn clear_layout(&self);
    /// Reserves backing for the loader, committing at once with no rollback.
    /// Boot area, tool scratch and program
    /// headers stay out of guest mappings for good; image, stack and gap
    /// pages may still be replaced, as Linux lets a guest replace its own.
    /// A permanent kind may overwrite anything, a reservation over a
    /// permanent page is refused whole where the new kind isn't permanent.
    /// Overlapping segments are fine.
    fn reserve_backing(&self, start: u64, length: u64, what: Reserved) -> Result<(), Self::Error>;
    /// Writes backing by offset. The loader plans in offsets because a
    /// window may not exist yet for the boot area, and where one does the
    /// offset is what its layout arithmetic already holds; the memory
    /// translates user addresses everywhere else.
    fn write_storage(&self, start: u64, bytes: &[u8]) -> Result<(), Self::Error>;
    /// Zeroes backing directly.
    fn zero_storage(&self, start: u64, length: usize) -> Result<(), Self::Error>;
    /// Maps backing with these permissions. Readable means accessible, so
    /// an execute-only segment is readable here and its description carries
    /// the protection the guest sees.
    fn map_storage(
        &self,
        start: u64,
        length: u64,
        permissions: Permissions,
    ) -> Result<(), Self::Error>;
    /// Records the file pages of backing, silently doing nothing where
    /// the range doesn't check out.
    fn record_storage_file(&self, start: u64, length: u64, offset: Option<u64>);
    /// Describes backing for the list of mappings: unmapped pages are
    /// skipped, flags join what's there, the protection re-derives access,
    /// and a range that doesn't check out changes nothing. With an
    /// identity, the range must hold every page it describes.
    fn describe_storage(
        &self,
        start: u64,
        length: u64,
        prot: Option<u8>,
        flags: u16,
        identity: Option<MappingIdentity>,
    );
}

/// One address space's identity in a run. A copy or an exec gets a fresh
/// number, and numbers aren't reused, so an observer can tell whether the
/// space it recorded is still the space it read.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SpaceId(u64);

impl SpaceId {
    /// The identity a memory implementation assigned.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }
    /// Its number, for records and diagnostics.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// What a space may do while it is borrowed: `false` where the backend runs
/// the borrower on a copy that can't carry the effect back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VforkLimits {
    /// Whether the child may move the break.
    pub may_move_break: bool,
    /// Whether it may create threads.
    pub may_create_threads: bool,
}

/// The owner of an address space. Handlers borrow its view inside their
/// layout transaction; observers hold only the weak handle, which never
/// keeps the space alive.
pub trait AddressSpaceOwner: Clone + Send + Sync + 'static {
    /// This memory's vfork limits.
    const VFORK: VforkLimits;
    /// What this memory reports when it refuses or fails.
    type Error;
    /// The borrowed arena view handlers use.
    type View<'a>: Arena
        + Mappings<Error = Self::Error>
        + GuestMemoryAccess<Error = Self::Error>
        + AddressSpace
        + Clone
    where
        Self: 'a;
    /// A handle that doesn't keep the space alive.
    type Weak: Clone + Send + Sync;
    /// Borrows the arena view.
    fn view(&self) -> Self::View<'_>;
    /// This space's current identity.
    fn space_id(&self) -> SpaceId;
    /// Bytes currently mapped, for peak resident size.
    fn mapped_bytes(&self) -> u64 {
        0
    }
    /// Makes a weak observer handle.
    fn downgrade(&self) -> Self::Weak;
    /// Recovers the owner while something holds it.
    fn upgrade(weak: &Self::Weak) -> Option<Self>;
    /// Attaches this space's context to a run failure. A memory with no
    /// deferred shared-file state returns it unchanged.
    fn capture_failure(&self, error: Self::Error) -> Self::Error;
    /// One deferred-notification scope.
    type Deferred<'a>
    where
        Self: 'a;
    /// Defers memory notifications until the returned scope drops.
    fn defer_notifications(&self) -> Self::Deferred<'_>;
    /// Rebinds this handle to another owner's space.
    fn rebind_from(&mut self, other: &Self);
    /// Makes an empty space with this one's geometry. The handle it returns
    /// isn't borrowed, even from a borrowed one, and it's the only ownership
    /// call whose failure may become an errno, because it runs before an
    /// exec commits.
    fn empty_like(&self) -> Result<Self, Self::Error>;
    /// A fork child's space: private pages independent in both directions,
    /// shared mappings still the same objects, and protections, boundaries,
    /// guards and cursors copied. The handle isn't borrowed. It never waits
    /// for a loan a live thread holds, since a sleeping futex holds one and
    /// Linux doesn't wait either; a memory that can't copy while other
    /// threads run refuses by name. `Err` ends the run or refuses by name,
    /// never a fault errno.
    fn fork(&self) -> Result<Self, Self::Error>;
    /// A vfork child's handle. A memory that really shares gives it this
    /// space, so each side sees the other's stores during the window; one
    /// that runs the child on a copy keeps a baseline when
    /// `parent_has_other_threads`, so only the child's own changes can go
    /// back. Borrowing from a borrowed handle borrows from that one.
    fn vfork(&self, parent_has_other_threads: bool) -> Result<Self, Self::Error>;
    /// Points this handle at a new, empty space, or clears the arena it owns,
    /// retiring shared files first. Every clone sees the move, no other
    /// handle does, and nothing is loaded here. From `end_borrow` on an exec
    /// can't fail with an errno, so `Err` ends the run by name.
    fn replace_with_empty(&self) -> Result<(), Self::Error>;
    /// Whether a vfork borrow is open.
    fn is_borrowed(&self) -> bool;
    /// Drops a vfork copy's changes because its parent exited.
    fn abandon_vfork(&self);
    /// Ends the borrow and returns the handle to wake through, if any. That
    /// handle stays on the borrowed space when this one execs away. An error
    /// ends the run, never a fault errno.
    fn end_borrow(&self) -> Result<Option<Self>, Self::Error>;
    /// Lets a memory observe a dispatch, for its own tests.
    fn observe_dispatch(&self, _number: u64, _args: &[u64; 6]) {}
    /// A failure recorded outside the current call, if any.
    fn pending_failure(&self) -> Option<Self::Error>;
}

/// What a loader reserves backing for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reserved {
    /// The boot area.
    Bootstrap,
    /// A tool's own scratch.
    ToolScratch,
    /// An image's segments.
    Image,
    /// The copied program headers.
    ProgramHeaders,
    /// The stack.
    Stack,
    /// A gap the loader reserves; a guest may still replace it.
    Gap,
}
