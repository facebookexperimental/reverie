/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! reverie-kvm's implementation of the provider memory interfaces
//! ([`GuestMemoryAccess`] and [`AddressSpace`], defined with their contracts
//! in Reverie's core as `reverie::provider`) for the KVM guest arena
//! ([`GuestMemory`]).
//!
//! The traits are step U1 of the minimal provider seam
//! (<https://github.com/rrnewton/hermit/issues/4659>), moved to their own
//! crate in step U6a and into Reverie's core in step E1. The syscall
//! executor's handlers are generic over them with the error type fixed to
//! [`crate::Error`].

pub use reverie::provider::Access;
pub use reverie::provider::AddressSpace;
pub use reverie::provider::Discarded;
pub use reverie::provider::GuestMemoryAccess;
pub use reverie::provider::LentOperand;
pub use reverie::provider::LentOperandMut;
pub use reverie::provider::MapError;
pub use reverie::provider::ProtectError;
pub use reverie::provider::RangeState;
pub(crate) use reverie::provider::UserLayout;

use crate::GuestMemory;
use crate::Result;
use crate::memory::HostMemoryOperand;
use crate::memory::UserWriteAlias;

const PAGE_SIZE: u64 = 4096;

impl LentOperand for HostMemoryOperand {
    fn host_address(&self) -> usize {
        self.address()
    }
}

impl LentOperandMut for UserWriteAlias<'_> {
    type Error = crate::Error;

    fn host_pointer(&self) -> *mut libc::c_void {
        self.address()
    }

    fn finish(self) -> Result<()> {
        UserWriteAlias::finish(self)
    }
}

/// The crate-private view through which reverie-kvm's syscall provider uses
/// the guest arena as provider memory: the provider memory traits are
/// implemented on this view, not on the public [`GuestMemory`]. Code outside
/// reverie-kvm therefore cannot reach [`AddressSpace`]'s edits (or the lent
/// operands), which are only correct inside the executor's layout transaction
/// that dispatch holds. The view is a plain shared borrow, so handlers generic
/// over the traits still monomorphise to direct calls.
#[derive(Clone, Copy)]
pub struct ProviderMemory<'a>(pub &'a GuestMemory);

impl reverie::provider::AddressSpaceOwner for GuestMemory {
    const VFORK: reverie::provider::VforkLimits = reverie::provider::VforkLimits {
        may_move_break: false,
        may_create_threads: false,
    };
    type Error = crate::Error;
    type View<'a> = ProviderMemory<'a>;
    type Weak = crate::memory::WeakGuestMemory;
    fn view(&self) -> ProviderMemory<'_> {
        ProviderMemory(self)
    }
    fn space_id(&self) -> reverie::provider::SpaceId {
        GuestMemory::space_id(self)
    }
    fn mapped_bytes(&self) -> u64 {
        GuestMemory::mapped_bytes(self)
    }
    fn downgrade(&self) -> Self::Weak {
        GuestMemory::downgrade(self)
    }
    fn upgrade(weak: &Self::Weak) -> Option<Self> {
        weak.upgrade()
    }
    fn capture_failure(&self, error: crate::Error) -> crate::Error {
        self.capture_shared_file_error(error)
    }
    type Deferred<'a> = crate::memory::DeferredNotifications<'a>;
    fn defer_notifications(&self) -> Self::Deferred<'_> {
        GuestMemory::defer_notifications(self)
    }
    fn rebind_from(&mut self, other: &Self) {
        GuestMemory::rebind_from(self, other);
    }
    fn empty_like(&self) -> Result<Self> {
        GuestMemory::empty_like(self)
    }
    fn fork(&self) -> Result<Self> {
        self.snapshot()
    }
    fn vfork(&self, parent_has_other_threads: bool) -> Result<Self> {
        let child = self.snapshot_sharing_address_space()?;
        if parent_has_other_threads {
            // Another thread may change the parent during the window, so
            // only the child's own changes may go back. The scratch pages
            // the backend hides next sit below the user range the write-back
            // compares, so taking the baseline here sees the same user memory.
            child.keep_vfork_baseline()?;
        }
        Ok(child)
    }
    fn replace_with_empty(&self) -> Result<()> {
        // Replace file-backed pages before discarding the new private image:
        // clearing the outgoing file mapping would corrupt its file.
        self.retire_shared_files_for_exec()?;
        let user_length = usize::try_from(self.guest_end() - crate::layout::BOOT_RESERVED_END)
            .expect("guest memory length must fit usize");
        self.discard_pages(crate::layout::BOOT_RESERVED_END, user_length)
    }
    fn is_borrowed(&self) -> bool {
        self.has_vfork_parent()
    }
    fn abandon_vfork(&self) {
        self.abandon_vfork_changes();
    }
    fn end_borrow(&self) -> Result<Option<Self>> {
        let parent = GuestMemory::vfork_parent(self);
        Ok(self
            .return_vfork_changes(crate::bootstrap::BOOT_RESERVED_END)?
            .and(parent))
    }
    fn observe_dispatch(&self, number: u64, args: &[u64; 6]) {
        #[cfg(any(test, feature = "test-support"))]
        self.observe_test_syscall_dispatch(&crate::SyscallRequest::new(number, *args));
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = (number, args);
    }
    fn pending_failure(&self) -> Option<crate::Error> {
        self.entry_gate().pending_failure().map(|f| f.error())
    }
}

/// Today's implementation over the KVM guest arena. Each method delegates to
/// the existing `UserMemory` operation, which admits the copy through the
/// arena's entry gate; a gate failure poisons the gate, is returned as `Err`
/// and is raised as the run failure after dispatch, never as an errno.
///
/// Known deviations preserved from before U1:
/// - [`GuestMemoryAccess::write_exact`] checks that every byte is mapped and
///   accessible, not that it is writable, so it can store to a read-only page.
///   Handlers that need Linux's writability rule use
///   [`GuestMemoryAccess::copy_to_user`].
/// - [`GuestMemoryAccess::put_user_i16`] and [`GuestMemoryAccess::put_user_i32`]
///   refuse a destination on an ordinary shared-file page with the arena's
///   typed shared-file capability failure rather than storing.
impl GuestMemoryAccess for ProviderMemory<'_> {
    type Error = crate::Error;
    type Lent = HostMemoryOperand;
    type LentMut<'a>
        = UserWriteAlias<'a>
    where
        Self: 'a;

    fn read_exact(&self, address: u64, destination: &mut [u8]) -> Result<()> {
        self.0.user().read(address, destination)
    }

    fn copy_from_user_prefix(&self, address: u64, destination: &mut [u8]) -> Result<usize> {
        self.0.user().copy_from_user_prefix(address, destination)
    }

    fn write_exact(&self, address: u64, source: &[u8]) -> Result<()> {
        self.0.user().write(address, source)
    }

    fn copy_to_user(&self, address: u64, source: &[u8]) -> Result<()> {
        self.0.user().copy_to_user(address, source)
    }

    fn copy_to_user_prefix(&self, address: u64, source: &[u8]) -> Result<usize> {
        self.0.user().copy_to_user_prefix(address, source)
    }

    fn put_user_i16(&self, address: u64, value: i16) -> Result<()> {
        self.0.user().put_user_i16(address, value)
    }

    fn put_user_i32(&self, address: u64, value: i32) -> Result<()> {
        self.0.user().put_user_i32(address, value)
    }

    fn put_user_u64(&self, address: u64, value: u64) -> Result<()> {
        self.0.user().store_user_u64(address, value)
    }

    /// Only an ordinary shared-file page refuses an atomic scalar store here,
    /// since truncate-capable file backing has no proven fault-contained
    /// atomic store. The check reads the mapping state without entering the
    /// entry gate, as it did at the wait call sites before this trait carried
    /// it, so an ordinary wait still admits no copy before it selects.
    fn atomic_store_may_refuse(&self, address: u64, length: usize) -> bool {
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        self.0.user_range_contains_shared_file(address, length)
    }

    fn preflight_atomic_store(&self, address: u64, length: usize) -> Result<()> {
        self.0.user().preflight_atomic_store(address, length)
    }

    fn accessible_prefix(&self, address: u64, length: usize, access: Access) -> Result<usize> {
        match access {
            Access::Read => self.0.user().user_accessible_prefix(address, length),
            Access::Write => self.0.user().user_writable_prefix(address, length),
        }
    }

    /// No executor handler performs a guest compare-exchange yet; futex words
    /// still go to the host kernel.
    fn compare_exchange_u32(&self, address: u64, current: u32, new: u32) -> Result<u32> {
        self.0.user().compare_exchange_u32(address, current, new)
    }

    fn lend(&self, address: u64, length: usize) -> Result<HostMemoryOperand> {
        self.0.user().host_operand(address, length)
    }

    fn lend_futex_word(
        &self,
        address: u64,
        word: reverie::provider::FutexWord,
    ) -> Result<HostMemoryOperand> {
        self.0
            .user()
            .futex_operand(address, word == reverie::provider::FutexWord::Stores)
    }

    fn lend_mut(&self, address: u64, length: usize) -> Result<UserWriteAlias<'_>> {
        self.0.writable_alias(address, length)
    }

    /// Executor handlers still check the limit through a numeric constant;
    /// `KvmGuest` reports the same constant.
    fn user_address_limit(&self) -> reverie::UserAddressLimit {
        crate::layout::GUEST_USER_ADDRESS_LIMIT
    }
}

/// Today's implementation over the KVM guest arena. User addresses are
/// translated to arena addresses here, and the edits run inside the layout
/// transaction the executor's dispatcher holds for every layout-changing
/// syscall.
///
/// Known deviations preserved from before U1:
/// - [`AddressSpace::protect`]'s `Unsupported` (`PROT_EXEC` on an ordinary
///   shared-file mapping) is recorded as the arena's typed shared-file
///   capability failure, but [`AddressSpace::discard`]'s `Unsupported` (a
///   private file mapping) is not recorded in the arena: `madvise` returns
///   `ENOSYS` with the executor's typed refusal alone.
/// - [`AddressSpace::unmap`] zeroes the range before it removes the mappings,
///   so a failure in the second step leaves the range mapped with zeroed
///   contents.
/// - [`AddressSpace::discard`] zeroes one run of contiguous pages at a time,
///   so a failure part way leaves earlier runs discarded.
///
/// Known deviation of the guard-region edits: a guard page faults every copy
/// through [`GuestMemoryAccess`], but not a direct guest access, since the
/// vCPU's page tables enforce no protection
/// (<https://github.com/rrnewton/hermit/issues/5177>).
impl AddressSpace for ProviderMemory<'_> {
    fn layout(&self) -> UserLayout {
        UserLayout {
            reserved_end: crate::bootstrap::BOOT_RESERVED_END,
        }
    }

    fn is_addressable(&self, address: u64, length: u64) -> bool {
        self.0.user_range_is_addressable(address, length)
    }

    fn query(&self, address: u64, length: u64) -> RangeState {
        let Some(physical) = self.0.user_range_to_guest(address, length) else {
            return RangeState::Unaddressable;
        };
        if self.0.user_range_is_mapped(physical, length) {
            RangeState::Mapped
        } else if self.0.user_range_has_mapping(physical, length) {
            RangeState::Mixed
        } else {
            RangeState::Unmapped
        }
    }

    fn protect(
        &self,
        address: u64,
        length: u64,
        protection: libc::c_int,
    ) -> std::result::Result<(), ProtectError> {
        // Linux applies mprotect(2) one mapping at a time and keeps what
        // it applied when it then fails (`do_mprotect_pkey`, mm/mprotect.c:
        // ENOMEM at a hole, EACCES at a mapping it may not change, in address
        // order). A range this can change whole takes the one edit below;
        // any other range is walked a page at a time, so the part before
        // the first page that stops the call keeps the new protection, the
        // page states hold exactly what Linux did, and a stack window the
        // call crosses stays known. A page is the grain Linux's checks
        // have here: a mapping is uniform in its backing, so the first
        // page of one this may not change is where Linux stops too.
        if length == 0 {
            return Ok(());
        }
        if let Some(physical) = self.0.user_range_to_guest(address, length)
            && self.0.user_range_is_mapped(physical, length)
            && self.protect_refusal(physical, length, protection).is_none()
        {
            return self
                .apply_protection(address, physical, length, protection)
                .map_err(|error| ProtectError { applied: 0, error });
        }
        let end = address.saturating_add(length);
        let mut cursor = address & !(PAGE_SIZE - 1);
        // The physically contiguous run of pages that passed and are not
        // applied yet, with where it starts in user addresses.
        let mut pending: Option<(u64, u64, u64)> = None;
        // An edit that fails leaves the states lacking it and the rest,
        // so [user, end) is recorded, and only the edits before it count
        // as applied (`ProtectError` exempts `Failed`).
        let flush = |pending: &mut Option<(u64, u64, u64)>| match pending.take() {
            Some((user, physical, run)) => self
                .apply_protection(user, physical, run, protection)
                .map_err(|error| {
                    self.0.note_user_mapping_change(user, end - user);
                    ProtectError {
                        applied: user.saturating_sub(address),
                        error,
                    }
                }),
            None => Ok(()),
        };
        while cursor < end {
            let refusal = match self.0.user_range_to_guest(cursor, PAGE_SIZE) {
                None => Err(MapError::Unaddressable),
                Some(physical) if !self.0.user_range_is_mapped(physical, PAGE_SIZE) => {
                    Err(MapError::NotMapped)
                }
                Some(physical) => match self.protect_refusal(physical, PAGE_SIZE, protection) {
                    Some(refusal) => Err(refusal),
                    None => Ok(physical),
                },
            };
            match refusal {
                Ok(physical) => match pending {
                    Some((_, start, run)) if start + run == physical => {
                        pending = pending.map(|(user, start, run)| (user, start, run + PAGE_SIZE));
                    }
                    _ => {
                        flush(&mut pending)?;
                        pending = Some((cursor, physical, PAGE_SIZE));
                    }
                },
                Err(error) => {
                    flush(&mut pending)?;
                    if let MapError::Unsupported = error {
                        // Linux would have changed this mapping and gone on,
                        // where this refuses it by name: the page states
                        // lack the rest, so a window it crosses is no longer
                        // certain. A hole or an access refusal needs no such
                        // note, since Linux stopped there too.
                        self.0.note_user_mapping_change(cursor, end - cursor);
                        self.capture_protect_refusal(cursor);
                    }
                    return Err(ProtectError {
                        applied: cursor.saturating_sub(address).min(length),
                        error,
                    });
                }
            }
            let Some(next) = cursor.checked_add(PAGE_SIZE) else {
                break;
            };
            cursor = next;
        }
        flush(&mut pending)
    }

    fn unmap(&self, address: u64, length: u64) -> std::result::Result<(), MapError> {
        let Some(address) = self.0.user_range_to_guest(address, length) else {
            return Err(MapError::Unaddressable);
        };
        let Ok(byte_length) = usize::try_from(length) else {
            return Err(MapError::Unaddressable);
        };
        self.0
            .zero_lazily(address, byte_length)
            .map_err(|_| MapError::Failed)?;
        self.0
            .unmap_user_range(address, length)
            .map_err(|_| MapError::Failed)
    }

    /// reverie-kvm cannot yet re-read a private file mapping's pages from the
    /// file, so a range holding one is `Unsupported` (KVM answers the guest's
    /// `madvise(MADV_DONTNEED)` with ENOSYS there), before any page changes.
    fn discard(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError> {
        let plan = self.0.dontneed_plan(address, length);
        if plan.private_file {
            return Err(MapError::Unsupported);
        }
        self.zero_private_pages(plan.private_anonymous)?;
        Ok(Discarded {
            had_holes: plan.unmapped,
        })
    }

    /// `Unsupported`, before any page changes, for a range holding a private
    /// file mapping's page, as [`AddressSpace::discard`] is, and in a vfork
    /// child, which shares its parent's address space on Linux but runs on a
    /// copy here, as `protect` refuses a shared view's change there. The
    /// guard is kept in the page's state, which every copy through
    /// [`GuestMemoryAccess`] consults. The vCPU's page tables do not enforce
    /// it, as they enforce no protection: a direct guest access to a guard
    /// page does not fault (<https://github.com/rrnewton/hermit/issues/5177>).
    fn guard_install(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError> {
        self.change_guards(address, length, true)
    }

    /// `Unsupported` in a vfork child, as [`AddressSpace::guard_install`] is.
    /// A private file mapping's page is never a guard page here, so a removal
    /// over one leaves it as it is.
    fn guard_remove(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError> {
        self.change_guards(address, length, false)
    }
}

impl ProviderMemory<'_> {
    /// Why [`AddressSpace::protect`] may not change the mapped physical
    /// range `[physical, physical + length)` to `protection`, where it may
    /// not: `Unsupported` for a retained shared page in a vfork child, whose
    /// parent's view this copy cannot change, or for `PROT_EXEC` on an
    /// ordinary shared-file page, whose mount noexec policy a metadata-only
    /// upgrade cannot establish; `AccessDenied` for `PROT_WRITE` on a file
    /// page the guest may not write. Nothing is recorded here, so a whole
    /// range can be asked before its pages are walked: the caller records
    /// an `Unsupported` through [`Self::capture_protect_refusal`] only
    /// where that page is really the one that stops the call, since a hole
    /// before it is Linux's ENOMEM, not a typed refusal of this backend.
    fn protect_refusal(
        &self,
        physical: u64,
        length: u64,
        protection: libc::c_int,
    ) -> Option<MapError> {
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        // Access first: Linux checks what the mapping may become before
        // anything this backend refuses by name, so a page that is both
        // answers EACCES.
        if protection & libc::PROT_WRITE != 0 && !self.0.file_write_permitted(physical, length) {
            return Some(MapError::AccessDenied);
        }
        if self.0.shares_parent_address_space()
            && self.0.range_contains_retained_shared(physical, length)
        {
            return Some(MapError::Unsupported);
        }
        if protection & libc::PROT_EXEC != 0 && self.0.range_contains_shared_file(physical, length)
        {
            return Some(MapError::Unsupported);
        }
        None
    }

    /// Record the typed refusal of the page at user address `cursor` that
    /// stopped [`AddressSpace::protect`] ([`Self::protect_refusal`]'s
    /// `Unsupported`), in the named domain each cause already had: a vfork
    /// child's shared view, which the allocation owner publishes on unlock,
    /// or an executable ordinary shared-file mapping, as mmap names it.
    fn capture_protect_refusal(&self, cursor: u64) {
        let physical = self.0.user_range_to_guest(cursor, PAGE_SIZE);
        let vfork = self.0.shares_parent_address_space()
            && physical.is_some_and(|physical| {
                self.0
                    .range_contains_retained_shared(physical, PAGE_SIZE as usize)
            });
        if vfork {
            // On Linux a vfork child's mprotect changes its parent's view
            // too; this copy cannot, so the change is refused by name.
            let _ = self
                .0
                .capture_shared_file_error(GuestMemory::vfork_shared_view_change(
                    "mprotect in a vfork child",
                ));
        } else {
            // A metadata-only permission upgrade cannot establish the
            // file's mount noexec policy. Preserve the same named domain
            // as mmap; the allocation owner publishes this cause only after
            // it unlocks.
            let _ = self
                .0
                .capture_shared_file_error(crate::Error::SharedFileCapability {
                    operation: "mprotect",
                    reason: "executable ordinary shared-file mappings are not implemented",
                });
        }
    }

    /// Change the checked physical range `[physical, physical + length)`,
    /// which the user addresses from `user` name, to `protection`. A
    /// failure leaves the page states lacking a change Linux made, so the
    /// range is recorded as one they do not hold.
    fn apply_protection(
        &self,
        user: u64,
        physical: u64,
        length: u64,
        protection: libc::c_int,
    ) -> std::result::Result<(), MapError> {
        // The pages keep the protection as declared. The bits were
        // validated by the caller, so they fit a byte.
        self.0
            .protect_user_range(physical, length, protection as u8)
            .map_err(|_| {
                self.0.note_user_mapping_change(user, length);
                MapError::Failed
            })
    }

    /// Zero each run of physically contiguous pages of `pages` (ascending
    /// physical addresses) with zero_lazily, so a large run (node drops its
    /// whole 512 MiB V8 reservation) is discarded rather than written and
    /// made resident (<https://github.com/rrnewton/reverie/issues/1058>).
    fn zero_private_pages(&self, pages: Vec<u64>) -> std::result::Result<(), MapError> {
        let page_size = PAGE_SIZE;
        let mut run: Option<(u64, u64)> = None;
        for page in pages {
            match run {
                Some((start, length)) if start + length == page => {
                    run = Some((start, length + page_size));
                }
                _ => {
                    if let Some((start, length)) = run.replace((page, page_size)) {
                        self.0
                            .zero_lazily(start, length as usize)
                            .map_err(|_| MapError::Failed)?;
                    }
                }
            }
        }
        if let Some((start, length)) = run {
            self.0
                .zero_lazily(start, length as usize)
                .map_err(|_| MapError::Failed)?;
        }
        Ok(())
    }

    /// [`AddressSpace::guard_install`] with `guard`, otherwise
    /// [`AddressSpace::guard_remove`].
    fn change_guards(
        &self,
        address: u64,
        length: u64,
        guard: bool,
    ) -> std::result::Result<Discarded, MapError> {
        if self.0.shares_parent_address_space() {
            return Err(MapError::Unsupported);
        }
        let change = self.0.set_user_guards(address, length, guard);
        if change.private_file {
            return Err(MapError::Unsupported);
        }
        self.zero_private_pages(change.private_anonymous)?;
        Ok(Discarded {
            had_holes: change.unmapped,
        })
    }
}

impl reverie::provider::MappingRecords for ProviderMemory<'_> {
    fn read_mapping_runs<T>(
        &self,
        read: impl FnOnce(&dyn reverie::provider::MappingRuns) -> T,
    ) -> T {
        self.0.read_mapping_runs(|runs| read(runs))
    }
    fn user_mapping_runs(&self) -> reverie::provider::UserMappingRuns {
        self.0.user_mapping_runs()
    }
    fn user_mapping_runs_in(
        &self,
        address: u64,
        length: u64,
    ) -> reverie::provider::UserMappingRuns {
        self.0.user_mapping_runs_in(address, length)
    }
    fn flagged_pages(&self, mask: u16) -> usize {
        self.0.flagged_pages(mask)
    }
    fn edit_declared(
        &self,
        address: u64,
        length: u64,
        edit: impl Fn(reverie::provider::DeclaredMapping, bool) -> reverie::provider::DeclaredMapping,
    ) {
        self.0.edit_user_declared(address, length, edit)
    }
    fn flag_range(&self, address: u64, length: u64, set: u16, clear: u16) {
        self.0.flag_user_range(address, length, set, clear)
    }
    fn stack_window_range(&self) -> Option<(u64, u64)> {
        self.0
            .user_layout()
            .0
            .into_iter()
            .find(|window| window.user_end == self.0.placement().stack_top())
            .map(|window| (window.user_start, window.user_end))
    }
    fn user_stack_window_pages(&self) -> Option<Vec<reverie::provider::WindowPage>> {
        self.0.user_stack_window_pages()
    }
    fn set_stack_lineage(&self, address: u64, length: u64, lineage: u32) {
        self.0
            .set_user_stack_window_lineage(address, length, lineage)
    }
    fn shares_parent_address_space(&self) -> bool {
        self.0.shares_parent_address_space()
    }
    fn user_address_end(&self) -> u64 {
        self.0.placement().user_end()
    }
    fn program_break(&self) -> Option<u64> {
        self.0
            .allocation_cursors()
            .map(|cursors| cursors.program_break)
    }
}

impl ProviderMemory<'_> {
    /// A physical address as the user address a provider sees. An end that
    /// sits past the last page translates by that page, since the end itself
    /// belongs to no page.
    fn user(&self, physical: u64) -> reverie::provider::UserAddress {
        reverie::provider::UserAddress::new(
            self.0
                .physical_to_user(physical)
                .expect("a backed start has a user address"),
        )
    }
    /// The physical start of a user range this arena backs whole.
    fn physical(&self, address: reverie::provider::UserAddress, length: u64) -> Option<u64> {
        self.0.user_range_to_guest(address.get(), length)
    }
    fn stored_cursors(
        &self,
        cursors: reverie::provider::Cursors,
    ) -> crate::memory::AllocationCursors {
        let base = self
            .physical(cursors.mmap_base, PAGE_SIZE)
            .expect("the mapping base is backed");
        let at = |user: reverie::provider::UserAddress| {
            base.wrapping_add(user.get().wrapping_sub(cursors.mmap_base.get()))
        };
        crate::memory::AllocationCursors {
            program_break: cursors.program_break.get(),
            mmap_base: base,
            mmap_next: at(cursors.mmap_next),
            mmap_limit: at(cursors.mmap_limit),
        }
    }
}

impl reverie::provider::Mappings for ProviderMemory<'_> {
    fn cursors(&self) -> Option<reverie::provider::Cursors> {
        // The break is stored as a user address and the mapping cursors as
        // physical ones. The mapping range is one region, so its base
        // translates once and the same offset carries next and the limit,
        // whose ends may start another window entirely.
        let cursors = self.0.allocation_cursors()?;
        let base = self.user(cursors.mmap_base).get();
        let at = |physical: u64| {
            reverie::provider::UserAddress::new(
                base.wrapping_add(physical.wrapping_sub(cursors.mmap_base)),
            )
        };
        Some(reverie::provider::Cursors {
            program_break: reverie::provider::UserAddress::new(cursors.program_break),
            mmap_base: reverie::provider::UserAddress::new(base),
            mmap_next: at(cursors.mmap_next),
            mmap_limit: at(cursors.mmap_limit),
        })
    }
    fn set_cursors<'a>(&'a self, _edit: &Self::Edit<'a>, cursors: reverie::provider::Cursors) {
        self.0.set_allocation_cursors(self.stored_cursors(cursors));
    }
    fn placement(&self) -> reverie::provider::Placement {
        let window = self.0.has_mmap_window();
        let identity_top = if window {
            self.0.user_layout().1
        } else {
            self.0
                .allocation_cursors()
                .map_or(0, |cursors| cursors.mmap_base)
        };
        reverie::provider::Placement {
            window,
            identity_top: reverie::provider::UserAddress::new(if window {
                identity_top
            } else {
                self.user(identity_top).get()
            }),
            reserved_end: reverie::provider::UserAddress::new(crate::bootstrap::BOOT_RESERVED_END),
        }
    }
    fn find_free(
        &self,
        start: reverie::provider::UserAddress,
        end: reverie::provider::UserAddress,
        length: u64,
        top_down: bool,
    ) -> Option<reverie::provider::UserAddress> {
        let span = end.get().checked_sub(start.get())?;
        let physical = self.physical(start, span)?;
        let found = if top_down {
            self.0
                .find_unmapped_user_range_topdown(physical, physical + span, length)
        } else {
            self.0
                .find_unmapped_user_range(physical, physical + span, length)
        }?;
        Some(self.user(found))
    }
    fn can_map(&self, address: reverie::provider::UserAddress, length: u64) -> bool {
        let Some(physical) = self.physical(address, length) else {
            return false;
        };
        physical >= crate::bootstrap::BOOT_RESERVED_END
            && self.0.allocation_cursors().is_some_and(|cursors| {
                physical
                    .checked_add(length)
                    .is_some_and(|end| end <= cursors.mmap_limit)
            })
    }
    fn maps_anything(&self, address: reverie::provider::UserAddress, length: u64) -> bool {
        self.0.user_range_reaches_mapping(address.get(), length)
    }
    fn file_offset(&self, address: reverie::provider::UserAddress) -> Option<u64> {
        self.0.file_offset(self.physical(address, PAGE_SIZE)?)
    }

    type Reservation = crate::memory::PendingReservation;
    fn begin_map(
        &self,
        address: reverie::provider::UserAddress,
        length: u64,
        heap: bool,
    ) -> Option<Self::Reservation> {
        self.0
            .reserve_region(
                self.physical(address, length)?,
                length,
                if heap {
                    crate::memory::RegionKind::Heap
                } else {
                    crate::memory::RegionKind::Mmap
                },
            )
            .ok()
    }
    fn begin_remap(
        &self,
        address: reverie::provider::UserAddress,
        length: u64,
    ) -> Option<Self::Reservation> {
        self.0
            .reserve_remap_region(self.physical(address, length)?, length)
            .ok()
    }
    fn commit_reservation(&self, reservation: Self::Reservation) {
        reservation.commit();
    }
    fn zero_backed(
        &self,
        address: reverie::provider::UserAddress,
        length: usize,
        lazy: bool,
    ) -> bool {
        let Some(p) = self.physical(address, length as u64) else {
            return false;
        };
        if lazy {
            self.0.zero_lazily(p, length).is_ok()
        } else {
            self.0.zero_raw(p, length).is_ok()
        }
    }
    fn write_backed(&self, address: reverie::provider::UserAddress, bytes: &[u8]) -> bool {
        self.physical(address, bytes.len() as u64)
            .is_some_and(|p| self.0.write_raw(p, bytes).is_ok())
    }
    fn read_backed(&self, address: reverie::provider::UserAddress, bytes: &mut [u8]) -> bool {
        self.physical(address, bytes.len() as u64)
            .is_some_and(|p| self.0.read_raw(p, bytes).is_ok())
    }
    fn map_protection(
        &self,
        address: reverie::provider::UserAddress,
        length: u64,
        prot: u8,
    ) -> bool {
        self.physical(address, length)
            .is_some_and(|p| self.0.map_user_protection(p, length, prot).is_ok())
    }
    fn record_backing(
        &self,
        address: reverie::provider::UserAddress,
        length: u64,
        offset: Option<u64>,
        shared_anonymous: bool,
    ) {
        if let Some(p) = self.physical(address, length) {
            self.0
                .record_page_backing(p, length, offset, shared_anonymous);
        }
    }
    fn describe_backed(
        &self,
        address: reverie::provider::UserAddress,
        length: u64,
        prot: Option<u8>,
        flags: u16,
        identity: Option<reverie::provider::MappingIdentity>,
    ) {
        if let Some(p) = self.physical(address, length) {
            self.0.describe_mapping(p, length, prot, flags, identity);
        }
    }
    fn unmap_backed(&self, address: reverie::provider::UserAddress, length: u64) -> bool {
        self.physical(address, length)
            .is_some_and(|p| self.0.unmap_user_range(p, length).is_ok())
    }
    fn remap_backed(
        &self,
        old: reverie::provider::UserAddress,
        old_length: u64,
        new: reverie::provider::UserAddress,
        new_length: u64,
    ) -> bool {
        let (Some(o), Some(n)) = (
            self.physical(old, old_length),
            self.physical(new, new_length),
        ) else {
            return false;
        };
        self.0
            .remap_user_range(o, old_length, n, new_length)
            .is_ok()
    }
    fn identities_in(
        &self,
        address: reverie::provider::UserAddress,
        length: u64,
    ) -> Vec<reverie::provider::MappingIdentity> {
        self.physical(address, length)
            .map_or_else(Vec::new, |p| self.0.mapping_identities_in(p, length))
    }
    fn contains_retained_shared(
        &self,
        address: reverie::provider::UserAddress,
        length: usize,
    ) -> bool {
        self.physical(address, length as u64)
            .is_some_and(|p| self.0.range_contains_retained_shared(p, length))
    }
    fn is_mapped(&self, address: reverie::provider::UserAddress, length: u64) -> bool {
        self.physical(address, length)
            .is_some_and(|p| self.0.user_range_is_mapped(p, length))
    }
    fn backs(&self, address: reverie::provider::UserAddress, length: u64) -> bool {
        self.physical(address, length).is_some()
    }
    type Error = crate::Error;
    type Edit<'a>
        = crate::memory::AllocationGuard<'a>
    where
        Self: 'a;
    fn begin_edit(&self) -> Self::Edit<'_> {
        self.0.allocation_guard()
    }
    fn holds_retained_shared(&self) -> bool {
        self.0.contains_retained_shared()
    }
    fn range_holds_shared_file(&self, a: reverie::provider::UserAddress, l: usize) -> bool {
        self.physical(a, l as u64)
            .is_some_and(|p| self.0.range_contains_shared_file(p, l))
    }
    fn publish_shared_file<'a>(
        &'a self,
        edit: Self::Edit<'a>,
        plan: reverie::provider::SharedFilePlan,
    ) -> Result<()> {
        let address = self
            .physical(plan.address, plan.length as u64)
            .ok_or_else(|| {
                crate::Error::HostIo(std::io::Error::other(
                    "the address is not a user address of this space",
                ))
            })?;
        self.0.publish_shared_file_range(
            edit,
            crate::memory::SharedFileRangePlan {
                address,
                length: plan.length,
                file: plan.file,
                offset: plan.offset,
                readable: plan.readable,
                writable: plan.writable,
                max_writable: plan.max_writable,
                cursors: plan.cursors.map(|c| self.stored_cursors(c)),
            },
        )
    }
    fn publish_private<'a>(
        &'a self,
        edit: Self::Edit<'a>,
        plan: reverie::provider::PrivatePlan<'_>,
    ) -> Result<()> {
        let address = self
            .physical(plan.address, plan.length as u64)
            .ok_or_else(|| {
                crate::Error::HostIo(std::io::Error::other(
                    "the address is not a user address of this space",
                ))
            })?;
        self.0.publish_private_range(
            edit,
            crate::memory::PrivateRangePlan {
                address,
                length: plan.length,
                contents: plan.contents,
                permissions: plan.permissions.map(|p| (p.readable, p.writable)),
                cursors: plan.cursors.map(|c| self.stored_cursors(c)),
                provenance: plan.provenance.map(
                    |reverie::provider::Provenance {
                         file_offset,
                         shared_anonymous,
                     }| {
                        crate::memory::MappingProvenance {
                            file_offset,
                            shared_anonymous,
                        }
                    },
                ),
            },
        )
    }
    fn sync(&self, a: reverie::provider::UserAddress, l: usize, flags: i32) -> Result<i64> {
        let p = self.physical(a, l as u64).ok_or_else(|| {
            crate::Error::HostIo(std::io::Error::other(
                "the address is not a user address of this space",
            ))
        })?;
        self.0.sync_shared_file_range(p, l, flags)
    }
}

impl reverie::provider::Arena for ProviderMemory<'_> {
    fn backing_base(&self) -> u64 {
        self.0.guest_base()
    }
    fn backing_end(&self) -> u64 {
        self.0.guest_end()
    }
    fn establish_window(
        &self,
        backing_start: u64,
        backing_end: u64,
        user_start: reverie::provider::UserAddress,
        user_end: reverie::provider::UserAddress,
    ) -> Result<()> {
        self.0.establish_user_window(crate::memory::UserWindow {
            physical_start: backing_start,
            physical_end: backing_end,
            user_start: user_start.get(),
            user_end: user_end.get(),
        })
    }
    fn set_identity_end(&self, backing: u64) {
        self.0.set_user_identity_end(backing);
    }
    fn map_stack_window(&self, length: u64) -> Result<reverie::provider::UserAddress> {
        // The arena is shared, and installing windows writes through it.
        let mut memory = self.0.clone();
        crate::bootstrap::map_user_stack_window(&mut memory, length)
            .map(reverie::provider::UserAddress::new)
    }
    fn watch_stack_window(&self) {
        self.0.watch_user_stack_window();
    }
    fn detach_stack_window_watch(&self) {
        self.0.detach_user_stack_window_watch();
    }
    fn map_identity(&self, start: u64, length: u64, accessible: bool) -> Result<()> {
        self.0.map_user_range(start, length, !accessible)
    }
    fn protect_storage(&self, start: u64, length: u64, prot: u8) -> Result<()> {
        self.0.map_user_protection(start, length, prot)
    }
    fn install_cursors(&self, cursors: reverie::provider::Cursors) {
        self.0.set_allocation_cursors(self.stored_cursors(cursors));
    }
    fn boot_map(&self) -> reverie::provider::BootMap {
        reverie::provider::BootMap {
            reserved_end: crate::bootstrap::BOOT_RESERVED_END,
            scratch: [
                (
                    crate::bootstrap::TOOL_STACK_TOP - crate::bootstrap::TOOL_STACK_SIZE,
                    crate::bootstrap::TOOL_STACK_TOP,
                ),
                (
                    crate::bootstrap::THREAD_TOOL_STACK_AREA_START,
                    crate::bootstrap::BOOT_RESERVED_END,
                ),
            ],
        }
    }
    fn clear_access(&self) {
        self.0.clear_user_access();
    }
    fn clear_layout(&self) {
        self.0.clear_user_layout();
    }
    fn reserve_backing(
        &self,
        start: u64,
        length: u64,
        what: reverie::provider::Reserved,
    ) -> Result<()> {
        use reverie::provider::Reserved;
        let kind = match what {
            Reserved::Bootstrap => crate::memory::RegionKind::Bootstrap,
            Reserved::ToolScratch => crate::memory::RegionKind::ToolScratch,
            Reserved::Image => crate::memory::RegionKind::Elf,
            Reserved::ProgramHeaders => crate::memory::RegionKind::ProgramHeaders,
            Reserved::Stack => crate::memory::RegionKind::Stack,
            Reserved::Gap => crate::memory::RegionKind::Mmap,
        };
        self.0.reserve_region(start, length, kind)?.commit();
        Ok(())
    }
    fn write_storage(&self, s: u64, b: &[u8]) -> Result<()> {
        self.0.write_raw(s, b)
    }
    fn zero_storage(&self, s: u64, l: usize) -> Result<()> {
        self.0.zero_raw(s, l)
    }
    fn map_storage(&self, s: u64, l: u64, p: reverie::provider::Permissions) -> Result<()> {
        self.0.map_user_permissions(s, l, p.readable, p.writable)
    }
    fn record_storage_file(&self, s: u64, l: u64, o: Option<u64>) {
        self.0.record_file_pages(s, l, o);
    }
    fn describe_storage(
        &self,
        s: u64,
        l: u64,
        p: Option<u8>,
        f: u16,
        i: Option<reverie::provider::MappingIdentity>,
    ) {
        self.0.describe_mapping(s, l, p, f, i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = PAGE_SIZE as usize;
    /// Three pages at 0x1000: read-write, read-only, then unmapped.
    const RW: u64 = 0x1000;
    const RO: u64 = RW + PAGE_SIZE;
    const UNMAPPED: u64 = RO + PAGE_SIZE;

    fn memory() -> GuestMemory {
        let memory = GuestMemory::new(RW, 3 * PAGE).unwrap();
        memory.write_raw(RW, &vec![0xa5; 3 * PAGE]).unwrap();
        memory
            .map_user_permissions(RW, PAGE_SIZE, true, true)
            .unwrap();
        memory
            .map_user_permissions(RO, PAGE_SIZE, true, false)
            .unwrap();
        memory.enable_user_access();
        memory
    }

    fn bytes(memory: &GuestMemory, address: u64, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        memory.read_raw(address, &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn whole_copies_are_all_or_nothing() {
        let memory = memory();
        let mut buffer = [0; 8];
        GuestMemoryAccess::read_exact(&ProviderMemory(&memory), RO - 4, &mut buffer).unwrap();
        assert_eq!(buffer, [0xa5; 8]);
        assert!(
            GuestMemoryAccess::read_exact(&ProviderMemory(&memory), UNMAPPED - 4, &mut buffer)
                .is_err()
        );
        GuestMemoryAccess::write_exact(&ProviderMemory(&memory), RW, b"abcd").unwrap();
        assert_eq!(bytes(&memory, RW, 4), b"abcd");
        assert!(
            GuestMemoryAccess::write_exact(&ProviderMemory(&memory), UNMAPPED - 2, b"wxyz")
                .is_err()
        );
        assert_eq!(bytes(&memory, UNMAPPED - 2, 2), [0xa5; 2]);
    }

    #[test]
    fn copy_to_user_keeps_the_writable_prefix() {
        let memory = memory();
        assert!(
            GuestMemoryAccess::copy_to_user(&ProviderMemory(&memory), RO - 2, b"wxyz").is_err()
        );
        assert_eq!(bytes(&memory, RO - 2, 4), [b'w', b'x', 0xa5, 0xa5]);
        assert_eq!(
            GuestMemoryAccess::copy_to_user_prefix(&ProviderMemory(&memory), RO - 3, b"123456")
                .unwrap(),
            3
        );
        assert_eq!(bytes(&memory, RO - 3, 4), [b'1', b'2', b'3', 0xa5]);
        let mut buffer = [0; 6];
        assert_eq!(
            ProviderMemory(&memory)
                .copy_from_user_prefix(UNMAPPED - 2, &mut buffer)
                .unwrap(),
            2
        );
        assert_eq!(buffer[..2], [0xa5; 2]);
    }

    #[test]
    fn put_user_stores_whole_scalars_on_writable_pages_only() {
        let memory = memory();
        GuestMemoryAccess::put_user_i16(&ProviderMemory(&memory), RW, 0x0102).unwrap();
        GuestMemoryAccess::put_user_i32(&ProviderMemory(&memory), RW + 4, 0x0304_0506).unwrap();
        GuestMemoryAccess::put_user_u64(&ProviderMemory(&memory), RW + 8, 0x0708_090a_0b0c_0d0e)
            .unwrap();
        assert_eq!(bytes(&memory, RW, 2), 0x0102_i16.to_ne_bytes());
        assert_eq!(bytes(&memory, RW + 4, 4), 0x0304_0506_i32.to_ne_bytes());
        assert_eq!(
            bytes(&memory, RW + 8, 8),
            0x0708_090a_0b0c_0d0e_u64.to_ne_bytes()
        );
        assert!(GuestMemoryAccess::put_user_u64(&ProviderMemory(&memory), RO - 4, 0).is_err());
        assert_eq!(bytes(&memory, RO - 4, 8), [0xa5; 8]);
        assert!(GuestMemoryAccess::put_user_i32(&ProviderMemory(&memory), RO, 0).is_err());
        assert!(GuestMemoryAccess::put_user_i16(&ProviderMemory(&memory), RO, 0).is_err());
        assert_eq!(bytes(&memory, RO, 4), [0xa5; 4]);
    }

    /// Ordinary pages never refuse an atomic scalar store for a capability
    /// reason, so a caller that would consume state first (a wait taking its
    /// child) doesn't preflight them at all. The preflight itself agrees
    /// with `put_user_i32`: writable user memory passes, and a read-only,
    /// straddling, unmapped or unaddressable word is the guest fault, with
    /// nothing stored. A shared-file page is the one refusal, and its typed
    /// capability failure is covered with the shared-file fixtures in
    /// `memory::shared_file` and at the wait call sites.
    #[test]
    fn atomic_store_preflight_agrees_with_put_user_on_ordinary_pages() {
        let memory = memory();
        let view = ProviderMemory(&memory);
        for address in [RW, RO - 2, RO, UNMAPPED, u64::MAX - 3] {
            assert!(
                !view.atomic_store_may_refuse(address, 4),
                "no ordinary page at {address:#x} may refuse an atomic store"
            );
        }
        view.preflight_atomic_store(RW, 4)
            .expect("a writable word passes its preflight");
        // Every faulting word reports the same variant from the preflight
        // and from the store itself, which matters because the waits match
        // those variants by name to tell a fault from a refusal.
        for address in [RO - 2, RO, UNMAPPED] {
            for result in [
                view.preflight_atomic_store(address, 4),
                view.put_user_i32(address, 0),
            ] {
                assert!(
                    matches!(result, Err(crate::Error::GuestMemoryAccessDenied { .. })),
                    "the word at {address:#x} isn't writable user memory"
                );
            }
        }
        for result in [
            view.preflight_atomic_store(u64::MAX - 3, 4),
            view.put_user_i32(u64::MAX - 3, 0),
        ] {
            assert!(
                matches!(result, Err(crate::Error::InvalidGuestAddress { .. })),
                "an unaddressable word is the invalid-address fault"
            );
        }
        assert_eq!(
            bytes(&memory, RW, 3 * PAGE),
            vec![0xa5; 3 * PAGE],
            "a preflight stores nothing, passed or failed"
        );
    }

    #[test]
    fn accessible_prefix_distinguishes_read_and_write() {
        let memory = memory();
        let length = 2 * PAGE + 16;
        assert_eq!(
            GuestMemoryAccess::accessible_prefix(
                &ProviderMemory(&memory),
                RW,
                length,
                Access::Read
            )
            .unwrap(),
            2 * PAGE
        );
        assert_eq!(
            GuestMemoryAccess::accessible_prefix(
                &ProviderMemory(&memory),
                RW,
                length,
                Access::Write
            )
            .unwrap(),
            PAGE
        );
        assert_eq!(
            GuestMemoryAccess::accessible_prefix(&ProviderMemory(&memory), RW, 0, Access::Write)
                .unwrap(),
            0
        );
    }

    #[test]
    fn compare_exchange_is_conditional_and_checked() {
        let memory = memory();
        GuestMemoryAccess::put_user_i32(&ProviderMemory(&memory), RW + 8, 7).unwrap();
        assert_eq!(
            GuestMemoryAccess::compare_exchange_u32(&ProviderMemory(&memory), RW + 8, 7, 9)
                .unwrap(),
            7
        );
        assert_eq!(bytes(&memory, RW + 8, 4), 9_u32.to_ne_bytes());
        assert_eq!(
            GuestMemoryAccess::compare_exchange_u32(&ProviderMemory(&memory), RW + 8, 7, 11)
                .unwrap(),
            9
        );
        assert_eq!(bytes(&memory, RW + 8, 4), 9_u32.to_ne_bytes());
        assert!(
            GuestMemoryAccess::compare_exchange_u32(&ProviderMemory(&memory), RW + 10, 9, 1)
                .is_err()
        );
        assert!(
            GuestMemoryAccess::compare_exchange_u32(&ProviderMemory(&memory), RO, 0xa5a5_a5a5, 1)
                .is_err()
        );
        assert!(
            ProviderMemory(&memory)
                .compare_exchange_u32(UNMAPPED, 0xa5a5_a5a5, 1)
                .is_err()
        );
        assert_eq!(bytes(&memory, RO, 4), [0xa5; 4]);
    }

    #[test]
    fn lent_operands_name_the_guest_bytes() {
        let memory = memory();
        assert!(GuestMemoryAccess::lend(&ProviderMemory(&memory), UNMAPPED, 4).is_err());
        let operand = GuestMemoryAccess::lend(&ProviderMemory(&memory), RW + 16, 4).unwrap();
        assert_ne!(LentOperand::host_address(&operand), 0);
        drop(operand);

        let mut fds = [0; 2];
        // SAFETY: fds is writable for two descriptors.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: the source is three initialized bytes.
        assert_eq!(unsafe { libc::write(fds[1], b"xyz".as_ptr().cast(), 3) }, 3);
        let view = ProviderMemory(&memory);
        let operand = GuestMemoryAccess::lend_mut(&view, RW + 32, 3).unwrap();
        // SAFETY: the lent operand is a host output buffer of three bytes.
        let read = unsafe { libc::read(fds[0], LentOperandMut::host_pointer(&operand), 3) };
        assert_eq!(read, 3);
        LentOperandMut::finish(operand).unwrap();
        // SAFETY: both descriptors are owned by this test.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        assert_eq!(bytes(&memory, RW + 32, 3), b"xyz");
        assert_eq!(
            ProviderMemory(&memory).user_address_limit(),
            crate::layout::GUEST_USER_ADDRESS_LIMIT
        );
    }

    #[test]
    fn address_space_queries_and_edits() {
        let memory = memory();
        assert_eq!(
            ProviderMemory(&memory).layout().reserved_end,
            crate::bootstrap::BOOT_RESERVED_END
        );
        assert!(ProviderMemory(&memory).is_addressable(RW, 3 * PAGE_SIZE));
        assert_eq!(
            ProviderMemory(&memory).query(RW, 2 * PAGE_SIZE),
            RangeState::Mapped
        );
        assert_eq!(
            ProviderMemory(&memory).query(RO, 2 * PAGE_SIZE),
            RangeState::Mixed
        );
        assert_eq!(
            ProviderMemory(&memory).query(UNMAPPED, PAGE_SIZE),
            RangeState::Unmapped
        );
        assert_eq!(
            ProviderMemory(&memory).query(u64::MAX - PAGE_SIZE, PAGE_SIZE),
            RangeState::Unaddressable
        );
        assert!(!ProviderMemory(&memory).is_addressable(u64::MAX - PAGE_SIZE, PAGE_SIZE));

        assert!(matches!(
            ProviderMemory(&memory).protect(UNMAPPED, PAGE_SIZE, libc::PROT_READ),
            Err(ProtectError {
                error: MapError::NotMapped,
                ..
            })
        ));
        ProviderMemory(&memory)
            .protect(RO, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE)
            .unwrap();
        GuestMemoryAccess::copy_to_user(&ProviderMemory(&memory), RO, b"ok").unwrap();
        ProviderMemory(&memory)
            .protect(RW, PAGE_SIZE, libc::PROT_READ)
            .unwrap();
        assert!(GuestMemoryAccess::copy_to_user(&ProviderMemory(&memory), RW, b"no").is_err());

        let discarded = ProviderMemory(&memory).discard(RO, 2 * PAGE_SIZE).unwrap();
        assert!(discarded.had_holes);
        assert_eq!(bytes(&memory, RO, 4), [0; 4]);

        ProviderMemory(&memory).unmap(RO, PAGE_SIZE).unwrap();
        assert_eq!(
            ProviderMemory(&memory).query(RO, PAGE_SIZE),
            RangeState::Unmapped
        );
        assert!(matches!(
            ProviderMemory(&memory).unmap(u64::MAX - PAGE_SIZE, PAGE_SIZE),
            Err(MapError::Unaddressable)
        ));
    }

    /// Four declared read-write private anonymous pages from `RW`, filled
    /// with 0xa5, and nothing mapped after them.
    fn guard_memory() -> GuestMemory {
        let memory = GuestMemory::new(RW, 5 * PAGE).unwrap();
        memory.write_raw(RW, &vec![0xa5; 5 * PAGE]).unwrap();
        memory
            .map_user_protection(
                RW,
                4 * PAGE_SIZE,
                (libc::PROT_READ | libc::PROT_WRITE) as u8,
            )
            .unwrap();
        memory.enable_user_access();
        memory
    }

    fn readable(memory: &GuestMemory, address: u64) -> bool {
        let mut byte = [0];
        GuestMemoryAccess::read_exact(&ProviderMemory(memory), address, &mut byte).is_ok()
    }

    fn writable(memory: &GuestMemory, address: u64) -> bool {
        GuestMemoryAccess::accessible_prefix(&ProviderMemory(memory), address, 1, Access::Write)
            .unwrap()
            == 1
    }

    /// A guard page's contents go, every copy to or from it faults, and its
    /// mapping (protection, extent) is unchanged, as with Linux's guard
    /// markers (`madvise_guard_install`, mm/madvise.c in v6.17).
    #[test]
    fn a_guard_discards_the_page_and_faults_every_copy_but_keeps_the_mapping() {
        let memory = guard_memory();
        let declared = memory.declared_mapping(RW + PAGE_SIZE);
        let view = ProviderMemory(&memory);
        assert_eq!(
            view.guard_install(RW + PAGE_SIZE, PAGE_SIZE).unwrap(),
            Discarded { had_holes: false }
        );
        assert!(memory.is_guard_page(RW + PAGE_SIZE));
        assert_eq!(bytes(&memory, RW + PAGE_SIZE, 8), [0; 8]);
        assert!(!readable(&memory, RW + PAGE_SIZE));
        assert!(!writable(&memory, RW + PAGE_SIZE));
        assert!(GuestMemoryAccess::write_exact(&view, RW + PAGE_SIZE, b"x").is_err());
        assert!(GuestMemoryAccess::put_user_i32(&view, RW + PAGE_SIZE, 1).is_err());
        assert!(GuestMemoryAccess::lend(&view, RW + PAGE_SIZE, 4).is_err());
        // A copy that runs into the guard stops at it.
        assert_eq!(
            GuestMemoryAccess::accessible_prefix(&view, RW, 2 * PAGE, Access::Read).unwrap(),
            PAGE
        );
        // The neighbours keep their contents and access.
        assert_eq!(bytes(&memory, RW, 4), [0xa5; 4]);
        assert!(writable(&memory, RW) && writable(&memory, RW + 2 * PAGE_SIZE));
        // The mapping is the same mapping: no split, no protection change.
        assert_eq!(memory.declared_mapping(RW + PAGE_SIZE), declared);
        assert_eq!(view.query(RW, 4 * PAGE_SIZE), RangeState::Mapped);
        // A second install changes nothing.
        view.guard_install(RW + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert!(memory.is_guard_page(RW + PAGE_SIZE));
    }

    /// Install and remove apply to the mapped part of a range with holes and
    /// report the hole, as `madvise_walk_vmas` does (ENOMEM).
    #[test]
    fn a_guard_over_a_hole_applies_to_the_mapped_pages_and_reports_it() {
        let memory = guard_memory();
        let view = ProviderMemory(&memory);
        assert_eq!(
            view.guard_install(RW + 3 * PAGE_SIZE, 2 * PAGE_SIZE)
                .unwrap(),
            Discarded { had_holes: true }
        );
        assert!(memory.is_guard_page(RW + 3 * PAGE_SIZE));
        assert_eq!(
            view.guard_remove(RW + 3 * PAGE_SIZE, 2 * PAGE_SIZE)
                .unwrap(),
            Discarded { had_holes: true }
        );
        assert!(!memory.is_guard_page(RW + 3 * PAGE_SIZE));
        assert!(writable(&memory, RW + 3 * PAGE_SIZE));
    }

    /// A guard stays through `MADV_DONTNEED` and through a protection change,
    /// which sets the access the page gets back when the guard goes
    /// (`change_pte_range` in mm/mprotect.c skips guard markers; a zap without
    /// `ZAP_FLAG_DROP_MARKER` keeps them).
    #[test]
    fn a_guard_survives_discard_and_protect() {
        let memory = guard_memory();
        let view = ProviderMemory(&memory);
        view.guard_install(RW, PAGE_SIZE).unwrap();
        view.discard(RW, 2 * PAGE_SIZE).unwrap();
        assert!(memory.is_guard_page(RW));
        view.protect(RW, 2 * PAGE_SIZE, libc::PROT_READ).unwrap();
        assert!(memory.is_guard_page(RW));
        assert!(!readable(&memory, RW));
        assert_eq!(
            memory.declared_mapping(RW).map(|declared| declared.prot),
            Some(libc::PROT_READ as u8)
        );
        view.guard_remove(RW, PAGE_SIZE).unwrap();
        assert!(readable(&memory, RW));
        assert!(!writable(&memory, RW));
        view.protect(RW, PAGE_SIZE, libc::PROT_NONE).unwrap();
        view.guard_install(RW, PAGE_SIZE).unwrap();
        view.guard_remove(RW, PAGE_SIZE).unwrap();
        assert!(!readable(&memory, RW));
    }

    /// Removing a guard gives a private anonymous page back empty: no access
    /// could fill it on Linux, so whatever reached it here (a direct store,
    /// which this backend's page tables do not stop) is gone.
    #[test]
    fn a_removed_guard_leaves_a_private_page_empty() {
        let memory = guard_memory();
        let view = ProviderMemory(&memory);
        view.guard_install(RW, PAGE_SIZE).unwrap();
        memory.write_raw(RW, b"stray").unwrap();
        view.guard_remove(RW, PAGE_SIZE).unwrap();
        assert_eq!(bytes(&memory, RW, 5), [0; 5]);
        // Removing where there is no guard changes no contents.
        memory.write_raw(RW + PAGE_SIZE, b"kept").unwrap();
        view.guard_remove(RW + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(bytes(&memory, RW + PAGE_SIZE, 4), b"kept");
    }

    /// A shared page keeps its object's contents under a guard and after it,
    /// as Linux zaps only the page-table entry.
    #[test]
    fn a_guard_keeps_shared_contents() {
        let memory = guard_memory();
        memory.record_page_backing(RW, PAGE_SIZE, None, true);
        let view = ProviderMemory(&memory);
        view.guard_install(RW, PAGE_SIZE).unwrap();
        assert_eq!(bytes(&memory, RW, 4), [0xa5; 4]);
        assert!(!readable(&memory, RW));
        view.guard_remove(RW, PAGE_SIZE).unwrap();
        assert_eq!(bytes(&memory, RW, 4), [0xa5; 4]);
        assert!(writable(&memory, RW));
    }

    /// Unmapping a guard page, or mapping over it, ends the guard
    /// (`unmap_vmas` drops markers with `ZAP_FLAG_DROP_MARKER`).
    #[test]
    fn unmap_and_a_new_mapping_end_a_guard() {
        let memory = guard_memory();
        let view = ProviderMemory(&memory);
        view.guard_install(RW, 2 * PAGE_SIZE).unwrap();
        view.unmap(RW, PAGE_SIZE).unwrap();
        assert!(!memory.is_guard_page(RW));
        memory
            .map_user_protection(RW, 2 * PAGE_SIZE, libc::PROT_READ as u8)
            .unwrap();
        assert!(!memory.is_guard_page(RW + PAGE_SIZE));
        assert!(readable(&memory, RW) && readable(&memory, RW + PAGE_SIZE));
    }

    /// A move keeps the guard on the pages it moves, and the pages a grow
    /// adds are new pages without one (`move_ptes` moves markers).
    #[test]
    fn a_remap_moves_the_guard_and_grows_without_it() {
        let memory = guard_memory();
        ProviderMemory(&memory)
            .guard_install(RW + PAGE_SIZE, PAGE_SIZE)
            .unwrap();
        memory
            .remap_user_range(RW, 2 * PAGE_SIZE, RW + 2 * PAGE_SIZE, 3 * PAGE_SIZE)
            .unwrap();
        assert!(!memory.is_guard_page(RW + PAGE_SIZE));
        assert!(memory.is_guard_page(RW + 3 * PAGE_SIZE));
        assert!(!memory.is_guard_page(RW + 4 * PAGE_SIZE));
        assert!(readable(&memory, RW + 4 * PAGE_SIZE));
    }

    /// A fork's copy keeps the guards, on private and on shared pages, as
    /// Linux copies guard markers into the child (`copy_nonpresent_pte`).
    #[test]
    fn a_fork_copies_the_guards() {
        let memory = guard_memory();
        memory.record_page_backing(RW + 2 * PAGE_SIZE, PAGE_SIZE, None, true);
        let view = ProviderMemory(&memory);
        view.guard_install(RW, PAGE_SIZE).unwrap();
        view.guard_install(RW + 2 * PAGE_SIZE, PAGE_SIZE).unwrap();
        let child = memory.snapshot().unwrap();
        for copy in [&memory, &child] {
            assert!(copy.is_guard_page(RW));
            assert!(!copy.is_guard_page(RW + PAGE_SIZE));
            assert!(copy.is_guard_page(RW + 2 * PAGE_SIZE));
            assert!(!readable(copy, RW) && !readable(copy, RW + 2 * PAGE_SIZE));
        }
        ProviderMemory(&child).guard_remove(RW, PAGE_SIZE).unwrap();
        assert!(memory.is_guard_page(RW));
        assert!(!child.is_guard_page(RW));
    }

    /// A vfork child runs on a copy of an address space it shares with its
    /// parent on Linux, so its guard changes are refused before anything
    /// changes, as its changes to a shared view are.
    #[test]
    fn a_vfork_child_cannot_change_guards() {
        let memory = guard_memory();
        let child = memory.snapshot_sharing_address_space().unwrap();
        assert!(matches!(
            ProviderMemory(&child).guard_install(RW, PAGE_SIZE),
            Err(MapError::Unsupported)
        ));
        assert!(matches!(
            ProviderMemory(&child).guard_remove(RW, PAGE_SIZE),
            Err(MapError::Unsupported)
        ));
        assert!(!child.is_guard_page(RW) && !memory.is_guard_page(RW));
        assert_eq!(bytes(&child, RW, 4), [0xa5; 4]);
    }

    /// A private file page cannot be read from its file again when the guard
    /// goes, so an install over a range holding one is refused before
    /// anything changes; such a page is then never a guard page, and a
    /// removal over it leaves it alone.
    #[test]
    fn a_guard_over_a_private_file_page_is_refused_whole() {
        let memory = guard_memory();
        memory.record_file_pages(RW + PAGE_SIZE, PAGE_SIZE, Some(0));
        let view = ProviderMemory(&memory);
        assert!(matches!(
            view.guard_install(RW, 2 * PAGE_SIZE),
            Err(MapError::Unsupported)
        ));
        assert!(!memory.is_guard_page(RW));
        assert_eq!(bytes(&memory, RW, 4), [0xa5; 4]);
        view.guard_install(RW, PAGE_SIZE).unwrap();
        assert_eq!(
            view.guard_remove(RW, 2 * PAGE_SIZE).unwrap(),
            Discarded { had_holes: false }
        );
        assert!(!memory.is_guard_page(RW));
        assert!(readable(&memory, RW + PAGE_SIZE));
    }

    /// Linux applies `mprotect(2)` to the mappings before a hole and only
    /// then fails with ENOMEM (`do_mprotect_pkey`, mm/mprotect.c), so the
    /// part before the hole keeps the new protection and the part after it
    /// is untouched. A hole at the start changes nothing.
    #[test]
    fn protect_applies_before_a_hole_and_stops_there() {
        let memory = GuestMemory::new(RW, 6 * PAGE).unwrap();
        let read_write = (libc::PROT_READ | libc::PROT_WRITE) as u8;
        memory
            .map_user_protection(RW, 2 * PAGE_SIZE, read_write)
            .unwrap();
        memory
            .map_user_protection(RW + 3 * PAGE_SIZE, PAGE_SIZE, read_write)
            .unwrap();
        memory.enable_user_access();
        let view = ProviderMemory(&memory);
        assert!(matches!(
            view.protect(RW, 4 * PAGE_SIZE, libc::PROT_READ),
            Err(ProtectError { applied, error: MapError::NotMapped }) if applied == 2 * PAGE_SIZE
        ));
        for page in [RW, RW + PAGE_SIZE] {
            assert_eq!(
                memory.declared_mapping(page).map(|declared| declared.prot),
                Some(libc::PROT_READ as u8),
                "the part before the hole"
            );
            assert!(!writable(&memory, page));
        }
        assert_eq!(
            memory
                .declared_mapping(RW + 3 * PAGE_SIZE)
                .map(|declared| declared.prot),
            Some(read_write),
            "the part after the hole"
        );
        assert!(matches!(
            view.protect(RW + 2 * PAGE_SIZE, 2 * PAGE_SIZE, libc::PROT_READ),
            Err(ProtectError {
                error: MapError::NotMapped,
                ..
            })
        ));
        assert!(writable(&memory, RW + 3 * PAGE_SIZE));
    }

    /// A range that runs past the top of the user addresses keeps the part
    /// Linux applied, and a hole in the stack window no longer loses the
    /// window: the page states hold exactly what Linux did, so the window's
    /// record stays certain and its mappings stay listed.
    #[test]
    fn protect_across_a_hole_keeps_the_stack_window_known() {
        const MIB: u64 = 1024 * 1024;
        let memory = GuestMemory::new(0, (16 * MIB) as usize).unwrap();
        let window = memory.establish_user_stack_window(8 * MIB).unwrap();
        memory
            .reserve_region(8 * MIB, 8 * MIB, crate::memory::RegionKind::Stack)
            .unwrap()
            .commit();
        let read_write = (libc::PROT_READ | libc::PROT_WRITE) as u8;
        memory
            .map_user_protection(8 * MIB, 8 * MIB, read_write)
            .unwrap();
        memory.enable_user_access();
        memory.watch_user_stack_window();
        let view = ProviderMemory(&memory);
        let hole = window + 4 * PAGE_SIZE;
        view.unmap(hole, PAGE_SIZE).unwrap();
        assert!(matches!(
            view.protect(hole - 2 * PAGE_SIZE, 4 * PAGE_SIZE, libc::PROT_READ),
            Err(ProtectError {
                error: MapError::NotMapped,
                ..
            })
        ));
        let pages = memory
            .user_stack_window_pages()
            .expect("the window stays certain");
        let prot = |user: u64| {
            pages
                .iter()
                .find(|page| page.user_address == user)
                .and_then(|page| page.declared)
                .map(|declared| declared.prot)
        };
        assert_eq!(prot(hole - 2 * PAGE_SIZE), Some(libc::PROT_READ as u8));
        assert_eq!(prot(hole - PAGE_SIZE), Some(libc::PROT_READ as u8));
        assert_eq!(prot(hole), None, "the hole has no page");
        assert_eq!(prot(hole + PAGE_SIZE), Some(read_write));
        // Past the top of the user addresses, where no region holds a page.
        let top = crate::memory::USER_STACK_TOP;
        assert!(matches!(
            view.protect(
                top - PAGE_SIZE,
                2 * PAGE_SIZE,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC
            ),
            Err(ProtectError {
                error: MapError::Unaddressable,
                ..
            })
        ));
        let pages = memory
            .user_stack_window_pages()
            .expect("the window is still certain");
        assert_eq!(
            pages
                .iter()
                .find(|page| page.user_address == top - PAGE_SIZE)
                .and_then(|page| page.declared)
                .map(|declared| declared.prot),
            Some((libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u8)
        );
    }
}
