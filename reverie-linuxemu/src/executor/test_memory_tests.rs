/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// A second guest memory for tests, and the handler cases that run over it
// and KVM's arena alike.
//
// [`TestMemory`] is one memfd with a page table: no entry gate, no arena
// geometry and no shared-file refusal. Its guest base sits away from zero,
// so a guest address never equals a host address or an offset and mixing
// them up can't pass. Writable loans alias the memfd the way KVM's do, with
// only writable pages mapped, because a host syscall must fault on a
// read-only page exactly where Linux's copy would.

use std::os::fd::OwnedFd;
use std::sync::MutexGuard;

use reverie::provider::AddressSpaceOwner as _;
use reverie::provider::Arena as _;
use reverie::provider::ProtectError;
use reverie::provider::UserLayout;

/// The second memory's own error type. It wraps the run error only so a
/// captured failure can travel back, but dispatch sees a distinct type.
#[derive(Debug)]
struct TestMemoryError(crate::Error);
impl reverie::provider::MemoryError for TestMemoryError {
    fn memory_failure(&self) -> Option<reverie::provider::MemoryFailure> {
        self.0.memory_failure()
    }
}
impl From<crate::Error> for TestMemoryError {
    fn from(error: crate::Error) -> Self { Self(error) }
}
impl From<TestMemoryError> for crate::Error {
    fn from(error: TestMemoryError) -> Self { error.0 }
}
use reverie::provider::MemoryError as _;

const TEST_BASE: u64 = 0x4000_0000;
const TEST_PAGES: usize = 8;

#[derive(Clone, Copy)]
struct TestPage {
    protection: libc::c_int,
    guard: bool,
}

struct TestInner {
    pages: [Option<TestPage>; TEST_PAGES],
    cursors: Option<reverie::provider::Cursors>,
    declared: [Option<reverie::provider::DeclaredMapping>; TEST_PAGES],
    shared: [bool; TEST_PAGES],
    shared_file: [bool; TEST_PAGES],
    sources: [Option<(Arc<OwnedFd>, u64, bool)>; TEST_PAGES],
    arena: std::collections::HashMap<u64, Vec<u8>>,
    kinds: std::collections::HashMap<u64, reverie::provider::Reserved>,
    access: std::collections::HashMap<u64, reverie::provider::Permissions>,
    files: std::collections::HashMap<u64, Option<u64>>,
    windows: Vec<(u64, u64, u64, u64)>,
    watched: bool,
    described: std::collections::HashMap<
        u64,
        (Option<u8>, u16, Option<reverie::provider::MappingIdentity>),
    >,
    identity_end: u64,
    pending: Option<reverie::provider::MemoryFailure>,
    deferred: usize,
    queued_notifications: usize,
    notifications: usize,
}

/// Test-only guest memory. Every clone is the same handle, and a handle
/// points at one space at a time, so an exec moves every clone and a vfork
/// child gets a new handle on its parent's space.
#[derive(Clone)]
struct TestMemory {
    handle: Arc<Mutex<TestHandle>>,
    base: u64,
    geometry: (u64, u64),
}

struct TestHandle {
    space: Arc<TestShared>,
    borrowed: bool,
    shares_parent: bool,
}

/// A shared anonymous page in an object of its own, holding `host`'s page.
fn shared_page_object(host: usize) -> Arc<OwnedFd> {
    // SAFETY: a plain memfd with no name anyone else can reach.
    let raw = unsafe { libc::memfd_create(c"reverie-shared-page".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(raw >= 0);
    // SAFETY: the descriptor is fresh and owned here.
    let file = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: the descriptor is live, and the caller's lock holds the page.
    unsafe {
        assert_eq!(
            libc::ftruncate(file.as_raw_fd(), PAGE_SIZE as libc::off_t),
            0
        );
        assert_eq!(
            libc::pwrite(
                file.as_raw_fd(),
                host as *const libc::c_void,
                PAGE_SIZE as usize,
                0
            ),
            PAGE_SIZE as libc::ssize_t
        );
    }
    Arc::new(file)
}

struct TestShared {
    id: u64,
    file: Arc<OwnedFd>,
    host: usize,
    state: Mutex<TestInner>,
}

struct TestGuard {
    guard: MutexGuard<'static, TestInner>,
    _space: Arc<TestShared>,
}
impl std::ops::Deref for TestGuard {
    type Target = TestInner;
    fn deref(&self) -> &TestInner {
        &self.guard
    }
}
impl std::ops::DerefMut for TestGuard {
    fn deref_mut(&mut self) -> &mut TestInner {
        &mut self.guard
    }
}

// SAFETY: the host mapping is owned here and Rust copies run under the
// state lock, as a writable loan does for its whole life. A read loan holds
// no lock, and the trait allows its address only as a host syscall argument,
// never as something Rust dereferences.
unsafe impl Send for TestShared {}
// SAFETY: as above.
unsafe impl Sync for TestShared {}

impl Drop for TestShared {
    fn drop(&mut self) {
        // SAFETY: this exact mapping is solely owned here.
        unsafe {
            libc::munmap(
                self.host as *mut libc::c_void,
                TEST_PAGES * PAGE_SIZE as usize,
            )
        };
    }
}

impl TestMemory {
    fn new() -> Self {
        Self::at(TEST_BASE)
    }

    fn at(base: u64) -> Self {
        let length = TEST_PAGES * PAGE_SIZE as usize;
        // SAFETY: a plain memfd with no name anyone else can reach.
        let raw = unsafe { libc::memfd_create(c"reverie-test-memory".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(
            raw >= 0,
            "memfd_create: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: the descriptor is fresh and owned here.
        let file = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(
            // SAFETY: the descriptor is live.
            unsafe { libc::ftruncate(file.as_raw_fd(), length as libc::off_t) },
            0
        );
        // SAFETY: a shared mapping of the whole memfd. It stays read-write
        // whatever the guest protections say, since `write_exact` stores to
        // read-only pages; guest protections live in the page table, and
        // writable loans build their own protected alias.
        let host = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(host, libc::MAP_FAILED);
        Self {
            handle: Arc::new(Mutex::new(TestHandle { borrowed: false, shares_parent: false, space: Arc::new(TestShared {
                id: {
                    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                    NEXT.fetch_add(1, Ordering::Relaxed)
                },
                file: Arc::new(file),
                host: host as usize,
                state: Mutex::new(TestInner {
                    pages: [None; TEST_PAGES],
                    cursors: None,
                    declared: [None; TEST_PAGES],
                    shared: [false; TEST_PAGES],
                    shared_file: [false; TEST_PAGES],
                    sources: std::array::from_fn(|_| None),
                    arena: Default::default(),
                    kinds: Default::default(),
                    access: Default::default(),
                    files: Default::default(),
                    windows: Vec::new(),
                    watched: false,
                    described: Default::default(),
                    identity_end: 0,
                    pending: None,
                    deferred: 0,
                    queued_notifications: 0,
                    notifications: 0,
                }),
            }) })),
            base,
            geometry: (128 * 1024 * 1024, 192 * 1024 * 1024),
        }
    }
    /// Backing a whole image load can use: identity from zero, unlike the
    /// windowed default the handler cases rely on.
    fn for_loading() -> Self {
        let mut m = Self::new();
        m.geometry = (0, 64 * 1024 * 1024);
        m
    }

    fn end(&self) -> u64 {
        self.base + (TEST_PAGES as u64) * PAGE_SIZE
    }

    fn space(&self) -> Arc<TestShared> {
        self.handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .space
            .clone()
    }
    fn lock(&self) -> TestGuard {
        let space = self.space();
        let guard = space.state.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: the guard borrows the space the TestGuard keeps alive, and
        // the guard is declared first, so it drops before that Arc.
        let guard = unsafe {
            std::mem::transmute::<MutexGuard<'_, TestInner>, MutexGuard<'static, TestInner>>(guard)
        };
        TestGuard {
            guard,
            _space: space,
        }
    }
    fn handle_on(&self, space: Arc<TestShared>, borrowed: bool) -> Self {
        Self {
            handle: Arc::new(Mutex::new(TestHandle {
                space,
                borrowed,
                shares_parent: borrowed,
            })),
            base: self.base,
            geometry: self.geometry,
        }
    }

    fn invalid(&self, address: u64, length: usize) -> TestMemoryError {
        TestMemoryError(crate::Error::InvalidGuestAddress {
            address,
            length,
            guest_base: self.base,
            guest_end: self.end(),
        })
    }

    fn denied(address: u64, length: usize) -> TestMemoryError {
        TestMemoryError(crate::Error::GuestMemoryAccessDenied { address, length })
    }

    /// The offset of `address`, when `[address, address + length)` lies in
    /// this space. An empty range at the end counts, as it does on KVM.
    fn offset(&self, address: u64, length: usize) -> Result<usize, TestMemoryError> {
        let end = address
            .checked_add(length as u64)
            .filter(|end| address >= self.base && *end <= self.end())
            .filter(|_| length != 0 || address <= self.end())
            .ok_or_else(|| self.invalid(address, length))?;
        let _ = end;
        Ok((address - self.base) as usize)
    }

    fn page(&self, address: u64) -> Option<usize> {
        let offset = address.checked_sub(self.base)?;
        let page = (offset / PAGE_SIZE) as usize;
        (page < TEST_PAGES).then_some(page)
    }

    /// Map pages directly, as a loader would. Tests set their layout up
    /// through this rather than through a syscall.
    fn map(&self, address: u64, length: u64, protection: libc::c_int) {
        let mut state = self.lock();
        for page in self.pages_in(address, length) {
            state.pages[page] = Some(TestPage {
                protection,
                guard: false,
            });
        }
    }

    fn pages_in(&self, address: u64, length: u64) -> Vec<usize> {
        if length == 0 {
            return Vec::new();
        }
        // Clip to the space first: the guest chooses the length, and a walk
        // over pages that can't exist would hold the lock for as long as it
        // asked. `touched` keeps the arithmetic that decides the holes.
        let first = (address & !(PAGE_SIZE - 1)).max(self.base);
        let end = address.saturating_add(length).min(self.end());
        let mut pages = Vec::new();
        let mut cursor = first;
        while cursor < end {
            if let Some(page) = self.page(cursor) {
                pages.push(page);
            }
            let Some(next) = cursor.checked_add(PAGE_SIZE) else {
                break;
            };
            cursor = next;
        }
        pages
    }

    /// Pages a range touches, counting those outside the space. A discard
    /// reports the outside ones as holes rather than refusing, as Linux's
    /// madvise does and KVM's does.
    fn touched(&self, address: u64, length: u64) -> u64 {
        if length == 0 {
            return 0;
        }
        let first = address & !(PAGE_SIZE - 1);
        let end = address.saturating_add(length);
        end.saturating_sub(first).div_ceil(PAGE_SIZE)
    }

    /// Raw bytes, bypassing protections, so a test can see what a faulting
    /// copy left behind.
    fn bytes(&self, address: u64, length: usize) -> Vec<u8> {
        let state = self.lock();
        let offset = self.offset(address, length).unwrap();
        // SAFETY: the range lies in the owned mapping and the lock is held.
        unsafe { std::slice::from_raw_parts((state._space.host + offset) as *const u8, length) }
            .to_vec()
    }

    fn fill(&self, address: u64, byte: u8, length: usize) {
        let state = self.lock();
        let offset = self.offset(address, length).unwrap();
        // SAFETY: as above, and the mapping stays writable here.
        unsafe { std::ptr::write_bytes((state._space.host + offset) as *mut u8, byte, length) };
    }

    /// Longest prefix whose pages all allow `access`. A guard page allows
    /// nothing through a copy, whatever its protection says.
    fn prefix(&self, state: &TestInner, address: u64, length: usize, write: bool) -> usize {
        let mut done = 0;
        while done < length {
            let cursor = address + done as u64;
            let Some(page) = self.page(cursor).and_then(|page| state.pages[page]) else {
                break;
            };
            let allowed = !page.guard
                && page.protection != libc::PROT_NONE
                && (!write || page.protection & libc::PROT_WRITE != 0);
            if !allowed {
                break;
            }
            done = (done + (PAGE_SIZE - cursor % PAGE_SIZE) as usize).min(length);
        }
        done
    }

    fn copy_in(&self, state: &TestGuard, address: u64, destination: &mut [u8]) {
        let offset = (address - self.base) as usize;
        // SAFETY: the caller checked the range and holds the lock.
        destination.copy_from_slice(unsafe {
            std::slice::from_raw_parts((state._space.host + offset) as *const u8, destination.len())
        });
    }

    fn copy_out(&self, state: &TestGuard, address: u64, source: &[u8]) {
        let offset = (address - self.base) as usize;
        // SAFETY: as above.
        unsafe {
            std::ptr::copy_nonoverlapping(
                source.as_ptr(),
                (state._space.host + offset) as *mut u8,
                source.len(),
            )
        };
    }

    fn store_whole(&self, address: u64, source: &[u8]) -> Result<(), TestMemoryError> {
        let state = self.lock();
        self.offset(address, 1)?;
        if self.prefix(&state, address, source.len(), true) != source.len() {
            return Err(Self::denied(address, source.len()));
        }
        self.copy_out(&state, address, source);
        Ok(())
    }
}

struct TestLent {
    address: usize,
    _space: Arc<TestShared>,
}

impl LentOperand for TestLent {
    fn host_address(&self) -> usize {
        self.address
    }
}

struct TestLentMut<'a> {
    mapping: usize,
    mapping_length: usize,
    offset: usize,
    _guard: TestGuard,
    _life: std::marker::PhantomData<&'a ()>,
}

impl LentOperandMut for TestLentMut<'_> {
    type Error = TestMemoryError;

    fn host_pointer(&self) -> *mut libc::c_void {
        if self.mapping_length == 0 {
            // A sentinel nobody may access, as the trait allows.
            return (PAGE_SIZE as usize + self.offset) as *mut libc::c_void;
        }
        (self.mapping + self.offset) as *mut libc::c_void
    }

    fn finish(self) -> Result<(), TestMemoryError> {
        Ok(())
    }
}

impl Drop for TestLentMut<'_> {
    fn drop(&mut self) {
        if self.mapping_length != 0 {
            // SAFETY: this alias is solely owned here.
            unsafe { libc::munmap(self.mapping as *mut libc::c_void, self.mapping_length) };
        }
    }
}

impl GuestMemoryAccess for TestMemory {
    type Error = TestMemoryError;
    type Lent = TestLent;
    type LentMut<'a>
        = TestLentMut<'a>
    where
        Self: 'a;

    fn read_exact(&self, address: u64, destination: &mut [u8]) -> Result<(), TestMemoryError> {
        let state = self.lock();
        self.offset(address, destination.len())?;
        if self.prefix(&state, address, destination.len(), false) != destination.len() {
            return Err(Self::denied(address, destination.len()));
        }
        self.copy_in(&state, address, destination);
        Ok(())
    }

    fn copy_from_user_prefix(
        &self,
        address: u64,
        destination: &mut [u8],
    ) -> Result<usize, TestMemoryError> {
        if destination.is_empty() {
            return Ok(0);
        }
        let state = self.lock();
        self.offset(address, 1)?;
        if address.checked_add(destination.len() as u64).is_none() {
            return Err(Self::denied(address, destination.len()));
        }
        let length = self.prefix(&state, address, destination.len(), false);
        self.copy_in(&state, address, &mut destination[..length]);
        Ok(length)
    }

    /// KVM's documented deviation, kept here on purpose: a mapped, accessible
    /// page accepts the store even when it isn't writable.
    fn write_exact(&self, address: u64, source: &[u8]) -> Result<(), TestMemoryError> {
        let state = self.lock();
        self.offset(address, source.len())?;
        if self.prefix(&state, address, source.len(), false) != source.len() {
            return Err(Self::denied(address, source.len()));
        }
        self.copy_out(&state, address, source);
        Ok(())
    }

    fn copy_to_user(&self, address: u64, source: &[u8]) -> Result<(), TestMemoryError> {
        if self.copy_to_user_prefix(address, source)? != source.len() {
            return Err(Self::denied(address, source.len()));
        }
        Ok(())
    }

    fn copy_to_user_prefix(&self, address: u64, source: &[u8]) -> Result<usize, TestMemoryError> {
        if source.is_empty() {
            return Ok(0);
        }
        let state = self.lock();
        self.offset(address, 1)?;
        if address.checked_add(source.len() as u64).is_none() {
            return Err(Self::denied(address, source.len()));
        }
        let length = self.prefix(&state, address, source.len(), true);
        self.copy_out(&state, address, &source[..length]);
        drop(state);
        if length != 0 && self.pages_in(address, length as u64).iter().any(|&p| self.lock().shared_file[p]) {
            let mut state = self.lock();
            if state.deferred == 0 { state.notifications += 1; } else { state.queued_notifications += 1; }
        }
        Ok(length)
    }

    fn put_user_i16(&self, address: u64, value: i16) -> Result<(), TestMemoryError> {
        self.store_whole(address, &value.to_ne_bytes())
    }

    fn put_user_i32(&self, address: u64, value: i32) -> Result<(), TestMemoryError> {
        self.store_whole(address, &value.to_ne_bytes())
    }

    fn put_user_u64(&self, address: u64, value: u64) -> Result<(), TestMemoryError> {
        self.store_whole(address, &value.to_ne_bytes())
    }

    /// Nothing here refuses a scalar store for a non-fault reason, so a wait
    /// never preflights.
    fn atomic_store_may_refuse(&self, _address: u64, _length: usize) -> bool {
        false
    }

    fn preflight_atomic_store(&self, address: u64, length: usize) -> Result<(), TestMemoryError> {
        let state = self.lock();
        self.offset(address, length)?;
        if self.prefix(&state, address, length, true) != length {
            return Err(Self::denied(address, length));
        }
        Ok(())
    }

    fn accessible_prefix(
        &self,
        address: u64,
        length: usize,
        access: Access,
    ) -> Result<usize, TestMemoryError> {
        if length == 0 {
            return Ok(0);
        }
        let state = self.lock();
        self.offset(address, 1)?;
        Ok(self.prefix(&state, address, length, access == Access::Write))
    }

    fn compare_exchange_u32(
        &self,
        address: u64,
        current: u32,
        new: u32,
    ) -> Result<u32, TestMemoryError> {
        if !address.is_multiple_of(4) {
            return Err(Self::denied(address, 4));
        }
        let state = self.lock();
        self.offset(address, 4)?;
        if self.prefix(&state, address, 4, true) != 4 {
            return Err(Self::denied(address, 4));
        }
        let offset = (address - self.base) as usize;
        // SAFETY: an aligned word in the owned mapping, under the lock. The
        // guest's other threads don't exist here, so the lock is the whole
        // atomicity story; the atomic form keeps that true if they arrive.
        let word =
            unsafe { &*((state._space.host + offset) as *const std::sync::atomic::AtomicU32) };
        Ok(word
            .compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|held| held))
    }

    fn lend(&self, address: u64, length: usize) -> Result<TestLent, TestMemoryError> {
        let state = self.lock();
        self.offset(address, length)?;
        if self.prefix(&state, address, length, false) != length {
            return Err(Self::denied(address, length));
        }
        Ok(TestLent {
            address: state._space.host + (address - self.base) as usize,
            _space: state._space.clone(),
        })
    }

    fn lend_futex_word(
        &self,
        address: u64,
        word: reverie::provider::FutexWord,
    ) -> Result<TestLent, TestMemoryError> {
        // One lock for both checks, so the word can't change kind between
        // the readable probe and the writable one.
        let state = self.lock();
        self.offset(address, 4)?;
        let write = word == reverie::provider::FutexWord::Stores;
        if self.prefix(&state, address, 4, write) != 4 {
            return Err(Self::denied(address, 4));
        }
        Ok(TestLent {
            address: state._space.host + (address - self.base) as usize,
            _space: state._space.clone(),
        })
    }

    /// A protected alias of the memfd: only writable pages are mapped, so a
    /// host syscall faults where Linux's copy would. The state lock stays
    /// held, which keeps mappings still for the loan's life.
    fn lend_mut(&self, address: u64, length: usize) -> Result<TestLentMut<'_>, TestMemoryError> {
        let guard = self.lock();
        let offset = (address % PAGE_SIZE) as usize;
        if length == 0 {
            return Ok(TestLentMut {
                mapping: 0,
                mapping_length: 0,
                offset,
                _guard: guard,
                _life: std::marker::PhantomData,
            });
        }
        let mapping_length = offset
            .checked_add(length)
            .and_then(|size| size.checked_add(PAGE_SIZE as usize - 1))
            .map(|size| size & !(PAGE_SIZE as usize - 1))
            .ok_or_else(|| Self::denied(address, length))?;
        // SAFETY: a fresh inaccessible reservation owned by the loan.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapping_length,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        let loan = TestLentMut {
            mapping: mapping as usize,
            mapping_length,
            offset,
            _guard: guard,
            _life: std::marker::PhantomData,
        };
        let first = address - offset as u64;
        for alias_offset in (0..mapping_length).step_by(PAGE_SIZE as usize) {
            let Some(page_address) = first.checked_add(alias_offset as u64) else {
                break;
            };
            let Some(page) = self.page(page_address).filter(|page| {
                loan._guard.pages[*page]
                    .is_some_and(|state| !state.guard && state.protection & libc::PROT_WRITE != 0)
            }) else {
                continue;
            };
            // SAFETY: replacing one page of the loan's own reservation with
            // the matching memfd page, shared so the kernel's bytes land in
            // guest memory.
            let mapped = unsafe {
                libc::mmap(
                    (loan.mapping + alias_offset) as *mut libc::c_void,
                    PAGE_SIZE as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    loan._guard.sources[page].as_ref().map_or_else(|| loan._guard._space.file.as_raw_fd(), |(f, _, _)| f.as_raw_fd()),
                    loan._guard.sources[page].as_ref().map_or((page * PAGE_SIZE as usize) as libc::off_t, |(_, o, _)| *o as libc::off_t),
                )
            };
            assert_ne!(mapped, libc::MAP_FAILED);
        }
        Ok(loan)
    }

    fn user_address_limit(&self) -> reverie::UserAddressLimit {
        reverie::UserAddressLimit {
            max_end: X86_64_GUEST_USER_LIMIT,
            caps_single_vector: true,
        }
    }
}

impl TestMemory {
    /// A page gets its own object when it becomes shared, so a fork moves
    /// nothing a sleeping futex is keyed to. A page counts as shared from
    /// its mapping on here, so mremap of one that was never forked is refused.
    fn share_page(&self, state: &mut TestGuard, page: usize) {
        if state.sources[page].is_none() {
            let host = state._space.host + page * PAGE_SIZE as usize;
            let file = shared_page_object(host);
            // SAFETY: the object replaces this arena page, under the lock.
            let mapped = unsafe {
                libc::mmap(
                    host as *mut libc::c_void,
                    PAGE_SIZE as usize,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(mapped, libc::MAP_FAILED);
            state.sources[page] = Some((file, 0, true));
        }
        state.shared[page] = true;
    }

    /// Takes a page back: the arena returns, zeroed, and no object is left
    /// for this space to reach. Other users keep the object they had.
    fn reclaim_page(&self, state: &mut TestGuard, page: usize) {
        let host = state._space.host + page * PAGE_SIZE as usize;
        // SAFETY: fixed over this space's own page, under its lock.
        let mapped = unsafe {
            libc::mmap(
                host as *mut libc::c_void,
                PAGE_SIZE as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                state._space.file.as_raw_fd(),
                page as libc::off_t * PAGE_SIZE as libc::off_t,
            )
        };
        assert_ne!(mapped, libc::MAP_FAILED);
        // SAFETY: the arena page just mapped.
        unsafe { std::ptr::write_bytes(host as *mut u8, 0, PAGE_SIZE as usize) };
        state.shared[page] = false;
        state.shared_file[page] = false;
        state.sources[page] = None;
    }

    fn zero_pages(&self, state: &TestGuard, pages: &[usize]) {
        for page in pages.iter().filter(|page| !state.shared[**page]) {
            // SAFETY: an owned page, under the caller's lock.
            unsafe {
                std::ptr::write_bytes(
                    (state._space.host + page * PAGE_SIZE as usize) as *mut u8,
                    0,
                    PAGE_SIZE as usize,
                )
            };
        }
    }

    fn change_guards(
        &self,
        address: u64,
        length: u64,
        install: bool,
    ) -> std::result::Result<Discarded, MapError> {
        let mut state = self.lock();
        let pages = self.pages_in(address, length);
        let had_holes = (pages.len() as u64) < self.touched(address, length)
            || pages.iter().any(|page| state.pages[*page].is_none());
        let mapped: Vec<usize> = pages
            .into_iter()
            .filter(|page| state.pages[*page].is_some())
            .collect();
        if install {
            // A guard discards contents, as Linux's does.
            self.zero_pages(&state, &mapped);
        }
        for page in mapped {
            if let Some(page) = &mut state.pages[page] {
                page.guard = install;
            }
        }
        Ok(Discarded { had_holes })
    }
}

impl AddressSpace for TestMemory {
    fn layout(&self) -> UserLayout {
        UserLayout {
            reserved_end: self.base,
        }
    }

    fn is_addressable(&self, address: u64, length: u64) -> bool {
        address >= self.base
            && address
                .checked_add(length)
                .is_some_and(|end| end <= self.end())
    }

    fn query(&self, address: u64, length: u64) -> RangeState {
        if !self.is_addressable(address, length) {
            return RangeState::Unaddressable;
        }
        let state = self.lock();
        let pages = self.pages_in(address, length);
        if !pages.is_empty() && pages.iter().all(|page| state.pages[*page].is_some()) {
            RangeState::Mapped
        } else if pages.iter().any(|page| state.pages[*page].is_some()) {
            RangeState::Mixed
        } else {
            RangeState::Unmapped
        }
    }

    /// One page at a time in address order, keeping what was applied where
    /// a hole stops the call, as Linux's `mprotect` does.
    fn protect(
        &self,
        address: u64,
        length: u64,
        protection: libc::c_int,
    ) -> std::result::Result<(), ProtectError> {
        if length == 0 {
            return Ok(());
        }
        let mut state = self.lock();
        let end = address.saturating_add(length);
        let mut cursor = address & !(PAGE_SIZE - 1);
        while cursor < end {
            let Some(page) = self.page(cursor) else {
                return Err(ProtectError {
                    applied: cursor.saturating_sub(address).min(length),
                    error: MapError::Unaddressable,
                });
            };
            let Some(mapped) = &mut state.pages[page] else {
                return Err(ProtectError {
                    applied: cursor.saturating_sub(address).min(length),
                    error: MapError::NotMapped,
                });
            };
            mapped.protection = protection;
            cursor += PAGE_SIZE;
        }
        Ok(())
    }

    fn unmap(&self, address: u64, length: u64) -> std::result::Result<(), MapError> {
        if !self.is_addressable(address, length) {
            return Err(MapError::Unaddressable);
        }
        let mut state = self.lock();
        let pages = self.pages_in(address, length);
        for page in pages {
            self.reclaim_page(&mut state, page);
            state.pages[page] = None;
        }
        Ok(())
    }

    fn discard(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError> {
        let state = self.lock();
        let pages = self.pages_in(address, length);
        let had_holes = (pages.len() as u64) < self.touched(address, length)
            || pages.iter().any(|page| state.pages[*page].is_none());
        let mapped: Vec<usize> = pages
            .into_iter()
            .filter(|page| state.pages[*page].is_some())
            .collect();
        self.zero_pages(&state, &mapped);
        Ok(Discarded { had_holes })
    }

    fn guard_install(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError> {
        self.change_guards(address, length, true)
    }

    fn guard_remove(&self, address: u64, length: u64) -> std::result::Result<Discarded, MapError> {
        self.change_guards(address, length, false)
    }
}

/// Three pages at `TEST_BASE`: read-write, read-only, then unmapped, every
/// byte `0xa5`. Both memories get exactly this layout.
fn kvm_fixture() -> GuestMemory {
    let memory = GuestMemory::new(TEST_BASE, TEST_PAGES * PAGE_SIZE as usize).unwrap();
    memory
        .write_raw(TEST_BASE, &vec![0xa5; TEST_PAGES * PAGE_SIZE as usize])
        .unwrap();
    memory
        .map_user_permissions(TEST_BASE, PAGE_SIZE, true, true)
        .unwrap();
    memory
        .map_user_permissions(TEST_BASE + PAGE_SIZE, PAGE_SIZE, true, false)
        .unwrap();
    memory.enable_user_access();
    memory
}

fn test_fixture() -> TestMemory {
    let memory = TestMemory::new();
    memory.fill(TEST_BASE, 0xa5, TEST_PAGES * PAGE_SIZE as usize);
    memory.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    memory.map(TEST_BASE + PAGE_SIZE, PAGE_SIZE, libc::PROT_READ);
    memory
}

/// The copy contract, stated once. `raw` reads backing bytes without
/// granting access, so a faulting copy's leavings stay visible.
fn copy_cases<M: GuestMemoryAccess<Error: crate::RunMemoryError> + AddressSpace>(
    memory: &M,
    raw: impl Fn(u64, usize) -> Vec<u8>,
    who: &str,
) {
    let (rw, ro, hole) = (TEST_BASE, TEST_BASE + PAGE_SIZE, TEST_BASE + 2 * PAGE_SIZE);
    // A copy that faults partway keeps its prefix and nothing more.
    assert!(memory.copy_to_user(ro - 4, b"12345678").is_err(), "{who}");
    assert_eq!(
        raw(ro - 4, 8),
        [b'1', b'2', b'3', b'4', 0xa5, 0xa5, 0xa5, 0xa5],
        "{who}"
    );
    assert_eq!(
        memory.copy_to_user_prefix(ro - 2, b"abcd").unwrap(),
        2,
        "{who}"
    );
    let mut buffer = [0; 8];
    assert_eq!(
        memory.copy_from_user_prefix(hole - 3, &mut buffer).unwrap(),
        3,
        "{who}"
    );
    assert_eq!(buffer, [0xa5, 0xa5, 0xa5, 0, 0, 0, 0, 0], "{who}");
    memory.read_exact(rw + 0x80, &mut buffer).unwrap();
    assert_eq!(buffer, [0xa5; 8], "{who}");
    // Wholesale copies are all or nothing, and write_exact keeps KVM's
    // deviation: a read-only page accepts it.
    assert!(memory.read_exact(hole - 2, &mut buffer).is_err(), "{who}");
    memory.write_exact(ro, b"ro").unwrap();
    assert_eq!(raw(ro, 2), b"ro", "{who}");
    assert!(memory.write_exact(hole - 2, b"wxyz").is_err(), "{who}");
    assert_eq!(raw(hole - 2, 2), [0xa5; 2], "{who}");
    // Scalars store whole or not at all, and the preflight agrees.
    assert!(!memory.atomic_store_may_refuse(rw, 4), "{who}");
    memory.preflight_atomic_store(rw, 4).unwrap();
    for address in [ro - 2, ro, hole] {
        assert!(
            memory.preflight_atomic_store(address, 4).is_err_and(|e| e.memory_failure() == Some(reverie::provider::MemoryFailure::GuestFault)),
            "{who} {address:#x}"
        );
        assert!(memory.put_user_i32(address, 0).is_err(), "{who}");
    }
    memory.put_user_i32(rw, 0x0102_0304).unwrap();
    assert_eq!(
        memory.compare_exchange_u32(rw, 0x0102_0304, 7).unwrap(),
        0x0102_0304,
        "{who}"
    );
    assert_eq!(
        memory.compare_exchange_u32(rw, 0x0102_0304, 9).unwrap(),
        7,
        "{who}"
    );
    // Past the user limit, and empty ranges at a bad address.
    assert!(
        memory.read_exact(X86_64_GUEST_USER_LIMIT, &mut buffer[..1]).is_err_and(|e| e.memory_failure() == Some(reverie::provider::MemoryFailure::InvalidAddress)),
        "{who}"
    );
    assert_eq!(
        memory.copy_to_user_prefix(u64::MAX - 3, b"").unwrap(),
        0,
        "{who}"
    );
    assert_eq!(
        memory.copy_from_user_prefix(u64::MAX - 3, &mut []).unwrap(),
        0,
        "{who}"
    );
    assert_eq!(
        memory
            .accessible_prefix(u64::MAX - 3, 0, Access::Write)
            .unwrap(),
        0,
        "{who}"
    );
    assert_eq!(
        memory.accessible_prefix(ro - 4, 16, Access::Write).unwrap(),
        4,
        "{who}"
    );
    assert_eq!(
        memory.accessible_prefix(ro - 4, 16, Access::Read).unwrap(),
        16,
        "{who}"
    );
    // Guards fault copies whatever the protection says, then give it back.
    assert_eq!(memory.query(rw, 3 * PAGE_SIZE), RangeState::Mixed, "{who}");
    assert!(
        !memory.guard_install(rw, PAGE_SIZE).unwrap().had_holes,
        "{who}"
    );
    assert!(memory.read_exact(rw, &mut buffer).is_err(), "{who}");
    assert!(
        !memory.guard_remove(rw, PAGE_SIZE).unwrap().had_holes,
        "{who}"
    );
    memory.read_exact(rw, &mut buffer).unwrap();
    assert_eq!(
        buffer, [0; 8],
        "{who}: the guard discarded, removal gave it back"
    );
    memory.write_exact(rw + 0x20, b"discard!").unwrap();
    memory.write_exact(ro + 0x20, b"discard!").unwrap();
    assert!(
        memory.discard(rw, 3 * PAGE_SIZE).unwrap().had_holes,
        "{who}"
    );
    assert_eq!(raw(rw + 0x20, 8), [0; 8], "{who}: discard zeroed it");
    assert_eq!(raw(ro + 0x20, 8), [0; 8], "{who}");
    // A mapped PROT_NONE page is inaccessible, which isn't the same as a hole.
    memory.protect(rw, PAGE_SIZE, libc::PROT_NONE).unwrap();
    assert_eq!(memory.query(rw, PAGE_SIZE), RangeState::Mapped, "{who}");
    assert!(memory.read_exact(rw, &mut buffer).is_err(), "{who}");
    memory
        .protect(rw, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE)
        .unwrap();
    // Protect keeps its applied prefix where a hole stops it.
    let error = memory
        .protect(rw, 3 * PAGE_SIZE, libc::PROT_READ)
        .unwrap_err();
    assert_eq!(error.applied, 2 * PAGE_SIZE, "{who}");
    assert!(matches!(error.error, MapError::NotMapped), "{who}");
    assert_eq!(
        memory.accessible_prefix(rw, 16, Access::Write).unwrap(),
        0,
        "{who}: the applied prefix really lost writability"
    );
    assert!(memory.copy_to_user(rw, b"x").is_err(), "{who}");
    memory.unmap(rw, PAGE_SIZE).unwrap();
    assert_eq!(
        memory.query(rw, 0),
        RangeState::Unmapped,
        "{who}: empty query"
    );
    assert_eq!(memory.query(rw, PAGE_SIZE), RangeState::Unmapped, "{who}");
}

#[test]
fn both_memories_keep_the_copy_contract() {
    let kvm = kvm_fixture();
    copy_cases(
        &ProviderMemory(&kvm),
        |address, length| {
            let mut bytes = vec![0; length];
            kvm.read_raw(address, &mut bytes).unwrap();
            bytes
        },
        "kvm",
    );
    let test = test_fixture();
    copy_cases(&test, |address, length| test.bytes(address, length), "test");
}

/// A real handler over both memories: getcwd faulting on a read-only page
/// leaves exactly the writable prefix, whichever memory serves it.
#[test]
fn getcwd_keeps_its_prefix_on_both_memories() {
    fn case<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
        memory: &mut M,
        raw: impl Fn(u64, usize) -> Vec<u8>,
        who: &str,
    ) {
        let root = TestDir::new();
        let state = test_state(&root.0);
        let path = std::fs::canonicalize(&root.0).unwrap();
        let path = path.as_os_str().as_bytes();
        let ro = TEST_BASE + PAGE_SIZE;
        assert_eq!(
            getcwd(memory, &state, &[ro - 4, path.len() as u64 + 1, 0, 0, 0, 0]),
            negative_errno(libc::EFAULT),
            "{who}"
        );
        let mut expected = vec![0xa5; 8];
        expected[..4].copy_from_slice(&path[..4]);
        assert_eq!(raw(ro - 4, 8), expected, "{who}: only the writable prefix");
        // And a buffer that fits succeeds whole.
        assert_eq!(
            getcwd(
                memory,
                &state,
                &[TEST_BASE + 0x100, path.len() as u64 + 1, 0, 0, 0, 0]
            ),
            path.len() as i64 + 1,
            "{who}"
        );
        assert_eq!(&raw(TEST_BASE + 0x100, path.len()), path, "{who}");
    }
    let kvm = kvm_fixture();
    case(
        &mut ProviderMemory(&kvm),
        |address, length| {
            let mut bytes = vec![0; length];
            kvm.read_raw(address, &mut bytes).unwrap();
            bytes
        },
        "kvm",
    );
    let test = test_fixture();
    case(
        &mut test.clone(),
        |address, length| test.bytes(address, length),
        "test",
    );
}

/// The kernel writes through a writable loan, and a read-only page in the
/// loan isn't mapped at all, so the kernel faults there instead of storing.
#[test]
fn a_writable_loan_aliases_only_writable_pages() {
    let test = test_fixture();
    let ro = TEST_BASE + PAGE_SIZE;
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.write_all(b"12345678").unwrap();
    drop(writer);
    let alias = test.lend_mut(ro - 4, 8).unwrap();
    // SAFETY: a live descriptor and the loan's own buffer; the kernel checks
    // the protected pages itself.
    let count = unsafe { libc::read(reader.as_raw_fd(), alias.host_pointer(), 8) };
    assert_eq!(count, -1, "the kernel faults partway");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EFAULT)
    );
    alias.finish().unwrap();
    assert_eq!(
        test.bytes(ro, 4),
        [0xa5; 4],
        "nothing reached the read-only page"
    );
    assert_eq!(
        test.bytes(ro - 4, 4),
        b"1234",
        "the writable prefix landed before the fault"
    );
    // A wholly writable loan lands the kernel's bytes in guest memory.
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.write_all(b"hello").unwrap();
    drop(writer);
    let alias = test.lend_mut(TEST_BASE + 0x40, 5).unwrap();
    // SAFETY: as above.
    assert_eq!(
        unsafe { libc::read(reader.as_raw_fd(), alias.host_pointer(), 5) },
        5
    );
    alias.finish().unwrap();
    assert_eq!(test.bytes(TEST_BASE + 0x40, 5), b"hello");
    assert!(
        test.lend_mut(u64::MAX - 3, 0).is_ok(),
        "an empty loan is a sentinel"
    );
}

/// A discard or guard that runs past the end of the space still applies to
/// the mapped pages and reports a hole, which is how the madvise handler
/// reaches `ENOMEM` rather than `EFAULT`.
#[test]
fn edits_past_the_end_apply_and_report_a_hole() {
    fn case<M: GuestMemoryAccess<Error: crate::RunMemoryError> + AddressSpace>(
        memory: &M,
        raw: impl Fn(u64, usize) -> Vec<u8>,
        who: &str,
    ) {
        let (rw, ro) = (TEST_BASE, TEST_BASE + PAGE_SIZE);
        let past = TEST_BASE + (TEST_PAGES as u64) * PAGE_SIZE;
        memory.write_exact(ro + 0x10, b"discard!").unwrap();
        assert!(
            memory
                .discard(ro, past - ro + 2 * PAGE_SIZE)
                .unwrap()
                .had_holes,
            "{who}"
        );
        assert_eq!(raw(ro + 0x10, 8), [0; 8], "{who}: the mapped page changed");
        assert!(
            memory
                .guard_install(rw, past - rw + PAGE_SIZE)
                .unwrap()
                .had_holes,
            "{who}"
        );
        let mut buffer = [0; 4];
        assert!(
            memory.read_exact(rw, &mut buffer).is_err(),
            "{who}: guarded"
        );
        assert!(
            memory.guard_remove(0, past + PAGE_SIZE).unwrap().had_holes,
            "{who}: from zero, too"
        );
        memory.read_exact(rw, &mut buffer).unwrap();
        assert!(
            !memory.discard(u64::MAX - 3, 0).unwrap().had_holes,
            "{who}: empty"
        );
        // A range the guest sizes at 2^47 bytes: the walk stays inside the
        // space, and the mapped page still changes.
        memory.write_exact(rw + 0x10, b"discard!").unwrap();
        assert!(
            memory.discard(rw, 1 << 47).unwrap().had_holes,
            "{who}: huge"
        );
        assert_eq!(raw(rw + 0x10, 8), [0; 8], "{who}");
    }
    let kvm = kvm_fixture();
    case(
        &ProviderMemory(&kvm),
        |address, length| {
            let mut bytes = vec![0; length];
            kvm.read_raw(address, &mut bytes).unwrap();
            bytes
        },
        "kvm",
    );
    let test = test_fixture();
    case(&test, |address, length| test.bytes(address, length), "test");
}

/// A read loan hands the kernel the guest's own bytes, and a hole has none
/// to lend.
#[test]
fn a_read_loan_carries_the_guest_bytes() {
    let test = test_fixture();
    test.write_exact(TEST_BASE + 0x30, b"lent!").unwrap();
    let loan = test.lend(TEST_BASE + 0x30, 5).unwrap();
    let (mut reader, writer) = UnixStream::pair().unwrap();
    // SAFETY: a live descriptor and the loan's own readable buffer.
    assert_eq!(
        unsafe {
            libc::write(
                writer.as_raw_fd(),
                loan.host_address() as *const libc::c_void,
                5,
            )
        },
        5
    );
    drop(writer);
    let mut bytes = [0; 5];
    reader.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"lent!");
    assert!(test.lend(TEST_BASE + 2 * PAGE_SIZE, 4).is_err());
}

impl reverie::provider::MappingRecords for TestMemory {
    fn read_mapping_runs<T>(
        &self,
        read: impl FnOnce(&dyn reverie::provider::MappingRuns) -> T,
    ) -> T {
        struct Index(Vec<reverie::provider::UserMappingRun>);
        impl reverie::provider::MappingRuns for Index {
            fn meeting(&self, address: u64, length: u64) -> Vec<reverie::provider::UserMappingRun> {
                self.0
                    .iter()
                    .filter(|r| r.start < address + length && address < r.end)
                    .cloned()
                    .collect()
            }
            fn before(&self, address: u64) -> Option<reverie::provider::UserMappingRun> {
                self.0.iter().rev().find(|r| r.end <= address).cloned()
            }
            fn after(&self, address: u64) -> Option<reverie::provider::UserMappingRun> {
                self.0.iter().find(|r| r.start >= address).cloned()
            }
            fn stack_window(&self) -> Option<reverie::provider::StackWindowRuns> {
                None
            }
        }
        read(&Index(self.user_mapping_runs().runs))
    }
    fn user_mapping_runs(&self) -> reverie::provider::UserMappingRuns {
        self.user_mapping_runs_in(self.base, self.end() - self.base)
    }
    fn user_mapping_runs_in(
        &self,
        address: u64,
        length: u64,
    ) -> reverie::provider::UserMappingRuns {
        let state = self.lock();
        let mut runs: Vec<reverie::provider::UserMappingRun> = Vec::new();
        for page in self.pages_in(address, length) {
            let Some(mapped) = state.pages[page] else {
                continue;
            };
            let start = self.base + page as u64 * PAGE_SIZE;
            let run = reverie::provider::UserMappingRun {
                start: start.max(address),
                end: (start + PAGE_SIZE).min(address + length),
                declared: state.declared[page],
                accessible: mapped.protection != libc::PROT_NONE,
                writable: mapped.protection & libc::PROT_WRITE != 0,
                stack: false,
                file_offset: None,
                shared_anonymous: false,
                shared_file: false,
                identity: None,
            };
            match runs.last_mut() {
                Some(last)
                    if last.end == run.start
                        && last.declared == run.declared
                        && last.accessible == run.accessible
                        && last.writable == run.writable =>
                {
                    last.end = run.end
                }
                _ => runs.push(run),
            }
        }
        reverie::provider::UserMappingRuns { runs }
    }
    fn flagged_pages(&self, mask: u16) -> usize {
        self.lock()
            .declared
            .iter()
            .flatten()
            .map(|d| (d.flags & mask).count_ones() as usize)
            .sum()
    }
    fn edit_declared(
        &self,
        address: u64,
        length: u64,
        edit: impl Fn(reverie::provider::DeclaredMapping, bool) -> reverie::provider::DeclaredMapping,
    ) {
        let mut state = self.lock();
        for page in self.pages_in(address, length) {
            if let Some(declared) = state.declared[page] {
                state.declared[page] = Some(edit(declared, false));
            }
        }
    }
    fn flag_range(&self, _a: u64, _l: u64, _s: u16, _c: u16) {}
    fn stack_window_range(&self) -> Option<(u64, u64)> {
        None
    }
    fn user_stack_window_pages(&self) -> Option<Vec<reverie::provider::WindowPage>> {
        None
    }
    fn set_stack_lineage(&self, _a: u64, _l: u64, _n: u32) {}
    fn shares_parent_address_space(&self) -> bool {
        // True from the vfork until an exec replaces the space, as it is on
        // the copying memory: ending the borrow doesn't end the sharing.
        self.handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .shares_parent
    }
    fn user_address_end(&self) -> u64 {
        crate::memory::USER_ADDRESS_END
    }
    fn program_break(&self) -> Option<u64> {
        self.lock().cursors.map(|c| c.program_break.get())
    }
}

impl reverie::provider::Mappings for TestMemory {
    fn cursors(&self) -> Option<reverie::provider::Cursors> {
        self.lock().cursors
    }
    fn set_cursors(&self, _e: &(), cursors: reverie::provider::Cursors) {
        self.lock().cursors = Some(cursors);
    }
    fn placement(&self) -> reverie::provider::Placement {
        // A window whose user addresses sit far from its offsets, so a
        // physical address leaking through the trait can't look right.
        reverie::provider::Placement {
            window: true,
            identity_top: reverie::provider::UserAddress::new(self.base + 2 * PAGE_SIZE),
            reserved_end: reverie::provider::UserAddress::new(self.base),
        }
    }
    fn find_free(
        &self,
        start: reverie::provider::UserAddress,
        end: reverie::provider::UserAddress,
        length: u64,
        top_down: bool,
    ) -> Option<reverie::provider::UserAddress> {
        if start.get() < self.base
            || end.get() > self.end()
            || length == 0
            || !length.is_multiple_of(PAGE_SIZE)
            || !start.get().is_multiple_of(PAGE_SIZE)
        {
            return None;
        }
        let state = self.lock();
        let pages = (length / PAGE_SIZE) as usize;
        let first = ((start.get() - self.base) / PAGE_SIZE) as usize;
        let past = ((end.get() - self.base) / PAGE_SIZE) as usize;
        let free = |at: usize| {
            at + pages <= past && state.pages[at..at + pages].iter().all(Option::is_none)
        };
        let found = if top_down {
            (first..=past.saturating_sub(pages))
                .rev()
                .find(|&at| free(at))
        } else {
            (first..=past.saturating_sub(pages)).find(|&at| free(at))
        }?;
        Some(reverie::provider::UserAddress::new(
            self.base + found as u64 * PAGE_SIZE,
        ))
    }
    fn can_map(&self, address: reverie::provider::UserAddress, length: u64) -> bool {
        address.get() >= self.base
            && address
                .get()
                .checked_add(length)
                .is_some_and(|e| e <= self.end())
    }
    fn maps_anything(&self, address: reverie::provider::UserAddress, length: u64) -> bool {
        let state = self.lock();
        self.pages_in(address.get(), length)
            .iter()
            .any(|&p| state.pages[p].is_some())
    }
    fn file_offset(&self, _address: reverie::provider::UserAddress) -> Option<u64> {
        None
    }

    type Reservation = ();
    fn begin_map(&self, a: reverie::provider::UserAddress, l: u64, _heap: bool) -> Option<()> {
        self.backs(a, l).then_some(())
    }
    fn begin_remap(&self, a: reverie::provider::UserAddress, l: u64) -> Option<()> {
        self.backs(a, l).then_some(())
    }
    fn commit_reservation(&self, _r: ()) {}
    fn zero_backed(&self, a: reverie::provider::UserAddress, l: usize, _lazy: bool) -> bool {
        if self.offset(a.get(), l).is_err() {
            return false;
        }
        self.fill(a.get(), 0, l);
        true
    }
    fn write_backed(&self, a: reverie::provider::UserAddress, b: &[u8]) -> bool {
        if self.offset(a.get(), b.len()).is_err() {
            // Arena backing, through a window or identity.
            let windows = self.lock().windows.clone();
            let backing = windows
                .iter()
                .find(|w| a.get() >= w.2 && a.get() + b.len() as u64 <= w.3)
                .map(|w| w.0 + a.get() - w.2)
                .or_else(|| {
                    (a.get() >= self.geometry.0 && a.get() + b.len() as u64 <= self.geometry.1)
                        .then_some(a.get())
                });
            return backing
                .is_some_and(|s| reverie::provider::Arena::write_storage(self, s, b).is_ok());
        }
        let s = self.lock();
        self.copy_out(&s, a.get(), b);
        true
    }
    fn read_backed(&self, a: reverie::provider::UserAddress, b: &mut [u8]) -> bool {
        if self.offset(a.get(), b.len()).is_err() {
            return false;
        }
        let s = self.lock();
        self.copy_in(&s, a.get(), b);
        true
    }
    fn map_protection(&self, a: reverie::provider::UserAddress, l: u64, prot: u8) -> bool {
        if !self.backs(a, l) {
            return false;
        }
        let mut s = self.lock();
        for p in self.pages_in(a.get(), l) {
            s.pages[p] = Some(TestPage {
                protection: libc::c_int::from(prot),
                guard: false,
            });
            s.declared[p] = Some(reverie::provider::DeclaredMapping {
                prot,
                ..Default::default()
            });
        }
        true
    }
    fn record_backing(
        &self,
        a: reverie::provider::UserAddress,
        l: u64,
        _o: Option<u64>,
        shared_anonymous: bool,
    ) {
        if !shared_anonymous {
            return;
        }
        let mut state = self.lock();
        for page in self.pages_in(a.get(), l) {
            self.share_page(&mut state, page);
        }
    }
    fn describe_backed(
        &self,
        a: reverie::provider::UserAddress,
        l: u64,
        prot: Option<u8>,
        flags: u16,
        _i: Option<reverie::provider::MappingIdentity>,
    ) {
        let mut s = self.lock();
        for p in self.pages_in(a.get(), l) {
            if let Some(d) = &mut s.declared[p] {
                d.flags = flags;
                if let Some(prot) = prot {
                    d.prot = prot;
                }
            }
        }
    }
    fn unmap_backed(&self, a: reverie::provider::UserAddress, l: u64) -> bool {
        if !self.backs(a, l) {
            return false;
        }
        let mut s = self.lock();
        for p in self.pages_in(a.get(), l) {
            self.reclaim_page(&mut s, p);
            s.pages[p] = None;
            s.declared[p] = None;
        }
        true
    }
    fn remap_backed(
        &self,
        old: reverie::provider::UserAddress,
        ol: u64,
        new: reverie::provider::UserAddress,
        nl: u64,
    ) -> bool {
        if !self.is_mapped(old, ol) || !self.backs(new, nl) {
            return false;
        }
        let mut s = self.lock();
        let pages: Vec<_> = self
            .pages_in(old.get(), ol)
            .iter()
            .map(|&p| (s.pages[p], s.declared[p]))
            .collect();
        for p in self.pages_in(old.get(), ol) {
            s.pages[p] = None;
            s.declared[p] = None;
        }
        for (i, p) in self.pages_in(new.get(), nl).into_iter().enumerate() {
            if let Some((page, declared)) = pages.get(i).or(pages.last()) {
                s.pages[p] = *page;
                s.declared[p] = *declared;
            }
        }
        true
    }
    fn identities_in(
        &self,
        _a: reverie::provider::UserAddress,
        _l: u64,
    ) -> Vec<reverie::provider::MappingIdentity> {
        Vec::new()
    }
    fn contains_retained_shared(&self, a: reverie::provider::UserAddress, l: usize) -> bool {
        let s = self.lock();
        self.pages_in(a.get(), l as u64)
            .iter()
            .any(|&p| s.shared[p])
    }
    fn is_mapped(&self, a: reverie::provider::UserAddress, l: u64) -> bool {
        self.backs(a, l) && {
            let s = self.lock();
            self.pages_in(a.get(), l)
                .iter()
                .all(|&p| s.pages[p].is_some())
        }
    }
    fn backs(&self, a: reverie::provider::UserAddress, l: u64) -> bool {
        a.get() >= self.base && a.get().checked_add(l).is_some_and(|e| e <= self.end())
    }

    type Error = TestMemoryError;
    type Edit<'a>
        = ()
    where
        Self: 'a;
    fn begin_edit(&self) {}
    fn holds_retained_shared(&self) -> bool {
        self.lock().shared.iter().any(|&s| s)
    }
    fn range_holds_shared_file(&self, a: reverie::provider::UserAddress, l: usize) -> bool {
        let s = self.lock();
        self.pages_in(a.get(), l as u64)
            .iter()
            .any(|&p| s.shared_file[p])
    }
    fn publish_shared_file(
        &self,
        _e: (),
        plan: reverie::provider::SharedFilePlan,
    ) -> Result<(), TestMemoryError> {
        if !self.backs(plan.address, plan.length as u64) {
            return Err(self.invalid(plan.address.get(), plan.length));
        }
        // A real view: the file replaces the memfd in this range, so guest
        // writes reach the file and msync has something to sync.
        let space = self.space();
        let host = space.host + (plan.address.get() - self.base) as usize;
        // SAFETY: fixed over this memory's own range, under the caller.
        let mapped = unsafe {
            libc::mmap(
                host as *mut libc::c_void,
                plan.length,
                if plan.writable {
                    libc::PROT_READ | libc::PROT_WRITE
                } else {
                    libc::PROT_READ
                },
                libc::MAP_SHARED | libc::MAP_FIXED,
                plan.file.as_raw_fd(),
                plan.offset as libc::off_t,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(TestMemoryError(crate::Error::HostIo(std::io::Error::last_os_error())));
        }
        self.map_protection(
            plan.address,
            plan.length as u64,
            if plan.writable {
                3
            } else if plan.readable {
                1
            } else {
                0
            },
        );
        {
            let mut s = self.lock();
            let file = Arc::new(plan.file);
            for p in self.pages_in(plan.address.get(), plan.length as u64) {
                s.shared[p] = true;
                s.shared_file[p] = true;
                s.sources[p] = Some((
                    file.clone(),
                    plan.offset + (p as u64 * PAGE_SIZE + self.base - plan.address.get()),
                    plan.writable,
                ));
            }
        }
        if let Some(c) = plan.cursors {
            self.set_cursors(&(), c);
        }
        Ok(())
    }
    fn publish_private(
        &self,
        _e: (),
        plan: reverie::provider::PrivatePlan<'_>,
    ) -> Result<(), TestMemoryError> {
        if !self.backs(plan.address, plan.length as u64) {
            return Err(self.invalid(plan.address.get(), plan.length));
        }
        {
            let mut s = self.lock();
            for p in self.pages_in(plan.address.get(), plan.length as u64) {
                self.reclaim_page(&mut s, p);
            }
        }
        match plan.permissions {
            Some(reverie::provider::Permissions { readable, writable }) => {
                self.zero_backed(plan.address, plan.length, false);
                if let Some(b) = plan.contents {
                    self.write_backed(plan.address, b);
                }
                self.map_protection(
                    plan.address,
                    plan.length as u64,
                    if writable {
                        3
                    } else if readable {
                        1
                    } else {
                        0
                    },
                );
            }
            None => {
                self.unmap_backed(plan.address, plan.length as u64);
            }
        }
        if let Some(p) = &plan.provenance {
            self.record_backing(
                plan.address,
                plan.length as u64,
                p.file_offset,
                p.shared_anonymous,
            );
        }
        if let Some(c) = plan.cursors {
            self.set_cursors(&(), c);
        }
        Ok(())
    }
    fn sync(
        &self,
        a: reverie::provider::UserAddress,
        l: usize,
        f: i32,
    ) -> Result<i64, TestMemoryError> {
        if !self.backs(a, l as u64) {
            return Err(self.invalid(a.get(), l));
        }
        let space = self.space();
        let host = space.host + (a.get() - self.base) as usize;
        // SAFETY: this memory's own range.
        Ok(unsafe { libc::msync(host as *mut libc::c_void, l, f) } as i64)
    }
}

#[test]
fn placement_speaks_user_addresses_on_the_test_memory() {
    use reverie::provider::Mappings;
    use reverie::provider::UserAddress;
    // The test window: its user base is nowhere near its offsets, so a
    // physical answer would land outside the space and fail here.
    let memory = TestMemory::new();
    memory.map(TEST_BASE + 3 * PAGE_SIZE, PAGE_SIZE, libc::PROT_READ);
    let cursors = reverie::provider::Cursors {
        program_break: UserAddress::new(TEST_BASE + PAGE_SIZE),
        mmap_base: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
        mmap_next: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
        mmap_limit: UserAddress::new(memory.end()),
    };
    memory.set_cursors(&(), cursors);
    assert_eq!(memory.cursors(), Some(cursors));
    assert!(memory.placement().window);
    assert_eq!(
        memory.find_free(cursors.mmap_base, cursors.mmap_limit, PAGE_SIZE, false),
        Some(UserAddress::new(TEST_BASE + 2 * PAGE_SIZE))
    );
    assert_eq!(
        memory.find_free(cursors.mmap_base, cursors.mmap_limit, PAGE_SIZE, true),
        Some(UserAddress::new(memory.end() - PAGE_SIZE))
    );
    // Vacancy isn't can_map's answer: Linux checks it first.
    assert!(memory.can_map(UserAddress::new(TEST_BASE + 3 * PAGE_SIZE), PAGE_SIZE));
    assert!(memory.maps_anything(UserAddress::new(TEST_BASE + 3 * PAGE_SIZE), PAGE_SIZE));
    assert!(!memory.can_map(UserAddress::new(memory.end()), PAGE_SIZE));
    assert_eq!(
        memory.find_free(UserAddress::new(0), cursors.mmap_limit, PAGE_SIZE, false),
        None,
        "a range the space can't back whole holds no free range"
    );
}

/// KVM in a real windowed layout, where the identity end starts the mmap
/// window and the mapping limit may start the stack.
#[test]
fn kvm_placement_keeps_exclusive_ends_in_their_own_region() {
    use reverie::provider::Mappings;
    const MIB: u64 = 1024 * 1024;
    let memory = GuestMemory::new(0, (128 * MIB) as usize).unwrap();
    let layout = crate::elf::establish_linux_layout(
        &ProviderMemory(&memory),
        BOOT_RESERVED_END + PAGE_SIZE,
        MIB,
        None,
    )
    .unwrap()
    .unwrap();
    crate::elf::reserve_vdso_gap(&ProviderMemory(&memory), layout.mmap_end).unwrap();
    edit_cursors(&memory, |v| {
        v.mmap_base = layout.identity_end;
        v.mmap_next = layout.identity_end;
        v.mmap_limit = layout.mmap_end;
    });
    memory.enable_user_access();
    let view = ProviderMemory(&memory);
    assert_eq!(
        view.placement().identity_top.get(),
        layout.identity_end,
        "the identity end is already a user address"
    );
    let cursors = view.cursors().unwrap();
    assert_eq!(
        cursors.mmap_limit.get() - cursors.mmap_base.get(),
        layout.mmap_end - layout.identity_end
    );
    assert!(
        view.find_free(cursors.mmap_base, cursors.mmap_limit, PAGE_SIZE, true)
            .is_some()
    );
    assert!(
        view.find_free(
            view.placement().reserved_end,
            view.placement().identity_top,
            PAGE_SIZE,
            true
        )
        .is_some(),
        "identity fallback stays reachable"
    );
    view.set_cursors(&view.begin_edit(), cursors);
    assert_eq!(view.cursors(), Some(cursors));
}

impl reverie::provider::Arena for TestMemory {
    fn backing_base(&self) -> u64 {
        self.geometry.0
    }
    fn backing_end(&self) -> u64 {
        self.geometry.1
    }
    fn establish_window(
        &self,
        a: u64,
        b: u64,
        c: reverie::provider::UserAddress,
        d: reverie::provider::UserAddress,
    ) -> Result<(), TestMemoryError> {
        self.lock().windows.push((a, b, c.get(), d.get()));
        Ok(())
    }
    fn set_identity_end(&self, b: u64) {
        self.lock().identity_end = b;
    }
    fn map_stack_window(&self, l: u64) -> Result<reverie::provider::UserAddress, TestMemoryError> {
        let user = (1_u64 << 47) - l;
        self.lock()
            .windows
            .push((self.backing_end() - l, self.backing_end(), user, user + l));
        Ok(reverie::provider::UserAddress::new(user))
    }
    fn watch_stack_window(&self) {
        self.lock().watched = true;
    }
    fn detach_stack_window_watch(&self) {
        self.lock().watched = false;
    }
    fn map_identity(&self, s: u64, l: u64, a: bool) -> Result<(), TestMemoryError> {
        self.map_storage(
            s,
            l,
            reverie::provider::Permissions {
                readable: a,
                writable: a,
            },
        )
    }
    fn protect_storage(&self, s: u64, l: u64, p: u8) -> Result<(), TestMemoryError> {
        self.map_storage(
            s,
            l,
            reverie::provider::Permissions {
                readable: p & 1 != 0,
                writable: p & 2 != 0,
            },
        )
    }
    fn install_cursors(&self, c: reverie::provider::Cursors) {
        self.lock().cursors = Some(c);
    }
    fn boot_map(&self) -> reverie::provider::BootMap {
        reverie::provider::BootMap {
            reserved_end: self.backing_base() + 1024 * 1024,
            scratch: [(0, 0); 2],
        }
    }
    fn clear_access(&self) {
        let mut s = self.lock();
        s.pages = [None; TEST_PAGES];
        s.declared = [None; TEST_PAGES];
        s.cursors = None;
        s.access.clear();
        s.kinds.clear();
        s.files.clear();
        s.described.clear();
    }
    fn clear_layout(&self) {
        self.lock().windows.clear();
    }
    fn reserve_backing(
        &self,
        s: u64,
        l: u64,
        w: reverie::provider::Reserved,
    ) -> Result<(), TestMemoryError> {
        if s < self.backing_base() || s.checked_add(l).is_none_or(|e| e > self.backing_end()) {
            return Err(self.invalid(s, l as usize));
        }
        let mut st = self.lock();
        let mut p = s & !(PAGE_SIZE - 1);
        while p < s + l {
            st.kinds.insert(p, w);
            p += PAGE_SIZE;
        }
        Ok(())
    }
    fn write_storage(&self, s: u64, b: &[u8]) -> Result<(), TestMemoryError> {
        let mut st = self.lock();
        for (i, &byte) in b.iter().enumerate() {
            let a = s + i as u64;
            st.arena
                .entry(a & !(PAGE_SIZE - 1))
                .or_insert_with(|| vec![0; PAGE_SIZE as usize])[(a % PAGE_SIZE) as usize] = byte;
        }
        Ok(())
    }
    fn zero_storage(&self, s: u64, l: usize) -> Result<(), TestMemoryError> {
        self.write_storage(s, &vec![0; l])
    }
    fn map_storage(
        &self,
        s: u64,
        l: u64,
        p: reverie::provider::Permissions,
    ) -> Result<(), TestMemoryError> {
        let mut st = self.lock();
        let mut a = s & !(PAGE_SIZE - 1);
        while a < s + l {
            st.access.insert(a, p);
            a += PAGE_SIZE;
        }
        Ok(())
    }
    fn record_storage_file(&self, s: u64, l: u64, o: Option<u64>) {
        let mut st = self.lock();
        let mut a = s & !(PAGE_SIZE - 1);
        while a < s.saturating_add(l) {
            st.files.insert(a, o.map(|o| o + (a - s)));
            a += PAGE_SIZE;
        }
    }
    fn describe_storage(
        &self,
        s: u64,
        l: u64,
        p: Option<u8>,
        f: u16,
        i: Option<reverie::provider::MappingIdentity>,
    ) {
        let mut st = self.lock();
        let mut a = s & !(PAGE_SIZE - 1);
        while a < s.saturating_add(l) {
            if st.access.contains_key(&a) {
                let old = st.described.get(&a).map(|d| d.1).unwrap_or(0);
                st.described.insert(a, (p, old | f, i.clone()));
            }
            a += PAGE_SIZE;
        }
    }
}

/// The converted handler itself, not just the trait, over a memory whose
/// user addresses sit far from its offsets.
#[test]
fn brk_runs_on_the_test_memory() {
    use reverie::provider::Mappings;
    use reverie::provider::UserAddress;
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    state.mm.min_break = TEST_BASE;
    state.mm.heap_base = TEST_BASE;
    state.mm.brk_limit = TEST_BASE + 4 * PAGE_SIZE;
    let memory = TestMemory::new();
    memory.set_cursors(
        &(),
        reverie::provider::Cursors {
            program_break: UserAddress::new(TEST_BASE),
            mmap_base: UserAddress::new(TEST_BASE + 4 * PAGE_SIZE),
            mmap_next: UserAddress::new(TEST_BASE + 4 * PAGE_SIZE),
            mmap_limit: UserAddress::new(memory.end()),
        },
    );
    assert_eq!(
        super::mm::brk(&memory, &(), &mut state, 0),
        TEST_BASE as i64
    );
    assert_eq!(
        super::mm::brk(&memory, &(), &mut state, TEST_BASE + 2 * PAGE_SIZE),
        (TEST_BASE + 2 * PAGE_SIZE) as i64
    );
    assert!(memory.is_mapped(UserAddress::new(TEST_BASE), 2 * PAGE_SIZE));
    // A mapping in the way refuses growth, as on KVM.
    memory.map(TEST_BASE + 3 * PAGE_SIZE, PAGE_SIZE, libc::PROT_READ);
    assert_eq!(
        super::mm::brk(&memory, &(), &mut state, TEST_BASE + 3 * PAGE_SIZE),
        (TEST_BASE + 2 * PAGE_SIZE) as i64
    );
}

/// The converted handlers over the test memory, whose user addresses sit far
/// from its offsets.
#[test]
fn mapping_handlers_run_on_the_test_memory() {
    use reverie::provider::Mappings;
    use reverie::provider::UserAddress;
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    state.mm.min_break = TEST_BASE;
    state.mm.heap_base = TEST_BASE;
    state.mm.brk_limit = TEST_BASE + 2 * PAGE_SIZE;
    let memory = TestMemory::new();
    memory.set_cursors(
        &(),
        reverie::provider::Cursors {
            program_break: UserAddress::new(TEST_BASE),
            mmap_base: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_next: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_limit: UserAddress::new(memory.end()),
        },
    );
    let rw = (libc::PROT_READ | libc::PROT_WRITE) as u64;
    let anon = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
    let mapped = super::mm::mmap(
        &memory,
        &(),
        &mut state,
        &[0, PAGE_SIZE, rw, anon, u64::MAX, 0],
    );
    assert!(mapped > 0, "{mapped}");
    let mapped = mapped as u64;
    assert!((TEST_BASE..memory.end()).contains(&mapped));
    assert!(memory.is_mapped(UserAddress::new(mapped), PAGE_SIZE));
    let outcome = super::mm::mprotect(
        &memory,
        &[mapped, PAGE_SIZE, libc::PROT_READ as u64, 0, 0, 0],
    );
    assert_eq!(outcome.result, 0);
    let grown = super::mm::mremap(
        &memory,
        &(),
        &mut state,
        &[mapped, PAGE_SIZE, PAGE_SIZE, 0, 0, 0],
    );
    assert_eq!(grown, mapped as i64);
}

/// Placement over many layouts: the user answer always backs whole, sits in
/// the range asked for, and never overlaps what's mapped.
#[test]
fn placement_holds_over_many_layouts() {
    use reverie::provider::Mappings;
    use reverie::provider::UserAddress;
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..200 {
        let memory = TestMemory::new();
        let mut mapped = Vec::new();
        for page in 0..TEST_PAGES {
            if next() % 3 == 0 {
                let at = TEST_BASE + page as u64 * PAGE_SIZE;
                memory.map(at, PAGE_SIZE, libc::PROT_READ);
                mapped.push(at);
            }
        }
        let length = (next() % 3 + 1) * PAGE_SIZE;
        for top_down in [false, true] {
            if let Some(found) = memory.find_free(
                UserAddress::new(TEST_BASE),
                UserAddress::new(memory.end()),
                length,
                top_down,
            ) {
                assert!(memory.backs(found, length));
                assert!(!memory.maps_anything(found, length), "{found:?} {mapped:?}");
            }
        }
    }
}

/// A shared file seen both ways, then replaced, unmapped and synced, all
/// through the handlers over this memory.
#[test]
fn shared_file_handlers_run_on_the_test_memory() {
    use reverie::provider::Mappings;
    use reverie::provider::UserAddress;
    let root = TestDir::new();
    let path = root.0.join("shared.bin");
    std::fs::write(&path, vec![7u8; PAGE_SIZE as usize]).unwrap();
    let mut state = test_state(&root.0);
    state.mm.min_break = TEST_BASE;
    state.mm.heap_base = TEST_BASE;
    state.mm.brk_limit = TEST_BASE + 2 * PAGE_SIZE;
    state.files.insert(
        3,
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap(),
    );
    let memory = TestMemory::new();
    memory.set_cursors(
        &(),
        reverie::provider::Cursors {
            program_break: UserAddress::new(TEST_BASE),
            mmap_base: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_next: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_limit: UserAddress::new(memory.end()),
        },
    );
    let rw = (libc::PROT_READ | libc::PROT_WRITE) as u64;
    let shared = libc::MAP_SHARED as u64;
    let at = TEST_BASE + 4 * PAGE_SIZE;
    let args = [at, PAGE_SIZE, rw, shared | libc::MAP_FIXED as u64, 3, 0];
    assert_eq!(
        super::shared_file::mmap_with_shared_files(&memory, &mut state, &args, false, ()).unwrap(),
        at as i64
    );
    assert!(memory.holds_retained_shared());
    assert!(memory.contains_retained_shared(UserAddress::new(at), PAGE_SIZE as usize));
    assert!(memory.range_holds_shared_file(UserAddress::new(at), PAGE_SIZE as usize));
    {
        let mut b = [0];
        memory.read_exact(at, &mut b).unwrap();
        assert_eq!(b, [7]);
    }
    // A guest write reaches the file, and msync syncs the real view.
    memory.write_exact(at, &[9]).unwrap();
    assert_eq!(
        super::mm::msync(&memory, &[at, PAGE_SIZE, libc::MS_SYNC as u64, 0, 0, 0]).unwrap(),
        0
    );
    assert_eq!(std::fs::read(&path).unwrap()[0], 9);
    // A private replacement takes the shared path and clears the view.
    let private = [
        at,
        PAGE_SIZE,
        rw,
        (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED) as u64,
        u64::MAX,
        0,
    ];
    assert_eq!(
        super::shared_file::mmap_with_shared_files(&memory, &mut state, &private, false, ())
            .unwrap(),
        at as i64
    );
    assert!(!memory.holds_retained_shared());
    memory.write_exact(at, &[3]).unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap()[0],
        9,
        "the private page isn't the file"
    );
    // Shared again, then munmap through its own handler.
    assert_eq!(
        super::shared_file::mmap_with_shared_files(&memory, &mut state, &args, false, ()).unwrap(),
        at as i64
    );
    assert_eq!(
        super::mm::munmap_shared_file(&memory, at, PAGE_SIZE, ()).unwrap(),
        0
    );
    assert!(!memory.holds_retained_shared());
    assert!(!memory.is_mapped(UserAddress::new(at), PAGE_SIZE));
}

/// The layout wrapper itself over this memory: it routes a shared file to
/// its handler and an ordinary call to the rest, under one transaction.
#[test]
fn the_layout_wrapper_runs_on_the_test_memory() {
    use reverie::provider::Mappings;
    use reverie::provider::UserAddress;
    let root = TestDir::new();
    let path = root.0.join("wrapped.bin");
    std::fs::write(&path, vec![5u8; PAGE_SIZE as usize]).unwrap();
    let mut state = test_state(&root.0);
    state.mm.min_break = TEST_BASE;
    state.mm.heap_base = TEST_BASE;
    state.mm.brk_limit = TEST_BASE + 2 * PAGE_SIZE;
    state.files.insert(
        3,
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap(),
    );
    let memory = TestMemory::new();
    memory.set_cursors(
        &(),
        reverie::provider::Cursors {
            program_break: UserAddress::new(TEST_BASE),
            mmap_base: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_next: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_limit: UserAddress::new(memory.end()),
        },
    );
    let at = TEST_BASE + 4 * PAGE_SIZE;
    let args = [
        at,
        PAGE_SIZE,
        (libc::PROT_READ | libc::PROT_WRITE) as u64,
        (libc::MAP_SHARED | libc::MAP_FIXED) as u64,
        3,
        0,
    ];
    let action = super::mm::execute_layout_syscall(
        &memory,
        &mut state,
        libc::SYS_mmap as u64,
        &args,
        false,
        |_| false,
        |_, _| panic!("a shared file goes to its own handler"),
    );
    assert!(matches!(action, SyscallAction::Continue { .. }));
    assert!(memory.holds_retained_shared());
    // An ordinary layout call reaches the rest.
    let mut reached = false;
    let action = super::mm::execute_layout_syscall(
        &memory,
        &mut state,
        libc::SYS_mprotect as u64,
        &[at, PAGE_SIZE, 1, 0, 0, 0],
        false,
        |_| false,
        |_, _| {
            reached = true;
            continue_with(0)
        },
    );
    assert!(reached && matches!(action, SyscallAction::Continue { .. }));
}

/// The loader over a memory with a nonzero backing base: bytes, access and
/// kinds all read back where the loader put them.
#[test]
fn the_loader_runs_on_the_test_memory() {
    use reverie::provider::Arena;
    use reverie::provider::Reserved;
    let memory = TestMemory::new();
    assert!(memory.backing_base() > 0);
    crate::elf::begin_image(
        &memory,
        &crate::elf::BootMap {
            reserved_end: memory.backing_base() + 4 * PAGE_SIZE,
            scratch: [
                (
                    memory.backing_base() + PAGE_SIZE,
                    memory.backing_base() + 2 * PAGE_SIZE,
                ),
                (0, 0),
            ],
        },
    )
    .unwrap();
    assert_eq!(
        memory.lock().kinds[&memory.backing_base()],
        Reserved::Bootstrap
    );
    let image = crate::elf::minimal_test_elf(&[0x90, 0xf4]);
    let elf = reverie::provider::exec::plan_image(&image, reverie::provider::exec::ImageKind::Main)
        .unwrap();
    let main = reverie::provider::exec::plan_main_image(
        &image,
        &elf,
        reverie::provider::exec::MainPlacement::Identity { bias: 0 },
        0x10_0000,
    )
    .unwrap();
    assert!(main.relocated().image_end() > 0x20_0000);
    // The plan speaks user addresses; this memory's backing starts far
    // above them, so installation translates by the base.
    let base = memory.backing_base();
    crate::elf::install_segments(&memory, &image, main.relocated(), &|user| user + base, None)
        .unwrap();
    let at = base + 0x20_0000;
    {
        let s = memory.lock();
        assert_eq!(s.kinds[&at], Reserved::Image);
        assert!(s.access[&at].readable);
        assert_eq!(s.files[&at], Some(0x1000));
        assert_eq!(&s.arena[&at][..2], &[0x90, 0xf4]);
        assert!(
            s.arena[&(at + PAGE_SIZE)].iter().all(|&b| b == 0),
            "bss zeroed"
        );
    }
    assert!(memory.lock().described.contains_key(&at));
    // A 128 MiB base over 64 MiB, so a quarter of the size and a quarter of
    // the end land large pages apart; the window ends pin which one the
    // planner used.
    let layout = crate::elf::establish_linux_layout(&memory, base + 0x20_2000, 1024 * 1024, None)
        .unwrap()
        .unwrap();
    assert_eq!(
        layout.identity_end,
        memory.backing_base() + 38 * 1024 * 1024
    );
    assert_eq!(layout.mmap_end, 0xb7ff000);
    let windows = memory.lock().windows.clone();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].0, layout.mmap_start);
    assert_eq!(windows[0].1, layout.mmap_end);
    crate::elf::reserve_vdso_gap(&memory, memory.backing_end() - PAGE_SIZE).unwrap();
    let gap = memory.backing_end() - PAGE_SIZE - crate::elf::VDSO_GAP;
    {
        let s = memory.lock();
        assert_eq!(s.kinds[&gap], Reserved::Gap);
        assert!(!s.access[&gap].readable && !s.access[&gap].writable);
    }
}

#[test]
fn an_executor_can_own_the_second_memory() {
    let directory = std::env::temp_dir();
    let memory = TestMemory::new();
    let mut executor = ElfExecutor::<TestMemory>::new(test_state_for(&directory), false);
    executor.address_space = Some(memory.clone());
    assert!(executor.address_space.is_some());
    drop(executor);
    // Drop released the executor's handle, not the test's own memory.
    assert_eq!(memory.backing_base(), 128 * 1024 * 1024);
}

#[test]
fn memory_independent_facts_answer_over_the_second_memory() {
    let executor = ElfExecutor::<TestMemory>::new(test_state_for(&std::env::temp_dir()), false);
    assert!(executor.signal_sets(executor.state.tid).is_ok());
    assert!(executor.descriptor_status(-1).is_err());
    assert!(
        executor
            .link_path(executor.state.tid, reverie::PathLink::Descriptor(-1))
            .is_err()
    );
}

impl reverie::provider::AddressSpaceOwner for TestMemory {
    const VFORK: reverie::provider::VforkLimits = reverie::provider::VforkLimits {
        may_move_break: true,
        may_create_threads: true,
    };
    type Error = TestMemoryError;
    type View<'a> = Self;
    type Weak = (std::sync::Weak<TestShared>, u64, (u64, u64));
    fn view(&self) -> Self {
        self.clone()
    }
    fn space_id(&self) -> reverie::provider::SpaceId {
        reverie::provider::SpaceId::new(self.space().id)
    }
    fn downgrade(&self) -> Self::Weak {
        (Arc::downgrade(&self.space()), self.base, self.geometry)
    }
    type Deferred<'a> = TestDeferred;
    fn rebind_from(&mut self, other: &Self) {
        *self = other.clone();
    }
    fn defer_notifications(&self) -> TestDeferred {
        let mut state = self.lock();
        state.deferred += 1;
        TestDeferred(state._space.clone())
    }
    fn empty_like(&self) -> Result<Self, TestMemoryError> {
        let mut m = Self::new();
        m.base = self.base;
        m.geometry = self.geometry;
        Ok(m)
    }
    fn capture_failure(&self, error: TestMemoryError) -> TestMemoryError {
        if let Some(failure) = error.memory_failure().filter(|f| !f.is_guest_fault()) {
            self.lock().pending.get_or_insert(failure);
        }
        error
    }
    fn fork(&self) -> Result<Self, TestMemoryError> {
        let child = self.empty_like()?;
        let state = self.lock();
        let parent = state._space.clone();
        let mut copied = child.lock();
        let own = copied._space.clone();
        copied.pages = state.pages;
        copied.cursors = state.cursors;
        copied.declared = state.declared;
        copied.shared = state.shared;
        copied.shared_file = state.shared_file;
        copied.arena = state.arena.clone();
        copied.kinds = state.kinds.clone();
        copied.access = state.access.clone();
        copied.files = state.files.clone();
        copied.windows = state.windows.clone();
        copied.watched = state.watched;
        copied.described = state.described.clone();
        copied.identity_end = state.identity_end;
        for page in 0..TEST_PAGES {
            if state.shared[page] {
                copied.sources[page] = state.sources[page].clone();
            }
        }
        // Private pages copy eagerly under the parent's lock, so the fork
        // never waits for a loan: a read loan holds no lock, and a sleeping
        // futex keeps the original page at its address.
        for (page, &shared) in state.shared.iter().enumerate() {
            if shared {
                continue;
            }
            // SAFETY: both owned mappings, one page each, locks held.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (parent.host + page * PAGE_SIZE as usize) as *const u8,
                    (own.host + page * PAGE_SIZE as usize) as *mut u8,
                    PAGE_SIZE as usize,
                )
            };
        }
        for (page, source) in copied.sources.iter().enumerate() {
            let Some((file, offset, writable)) = source else {
                continue;
            };
            // The host mapping stays writable wherever the object allows it,
            // whatever the guest protection says, as it is everywhere else
            // here. Only a read-only file view stays read-only, as in the parent.
            let writable = *writable;
            // SAFETY: the same shared object, fixed over the child's own page.
            let mapped = unsafe {
                libc::mmap(
                    (own.host + page * PAGE_SIZE as usize) as *mut libc::c_void,
                    PAGE_SIZE as usize,
                    if writable {
                        libc::PROT_READ | libc::PROT_WRITE
                    } else {
                        libc::PROT_READ
                    },
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    file.as_raw_fd(),
                    *offset as libc::off_t,
                )
            };
            assert_ne!(
                mapped,
                libc::MAP_FAILED,
                "shared fork page: {}",
                std::io::Error::last_os_error()
            );
        }
        drop((copied, state));
        Ok(child)
    }
    fn vfork(&self, _parent_has_other_threads: bool) -> Result<Self, TestMemoryError> {
        // A new handle on the same space. Nothing to baseline, because
        // another thread's stores are this space's stores either way.
        Ok(self.handle_on(self.space(), true))
    }
    fn replace_with_empty(&self) -> Result<(), TestMemoryError> {
        let empty = self.empty_like()?;
        let mut handle = self.handle.lock().unwrap_or_else(|p| p.into_inner());
        handle.space = empty.space();
        handle.borrowed = false;
        handle.shares_parent = false;
        Ok(())
    }
    fn is_borrowed(&self) -> bool {
        self.handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .borrowed
    }
    fn abandon_vfork(&self) {
        self.handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .borrowed = false;
    }
    fn end_borrow(&self) -> Result<Option<Self>, TestMemoryError> {
        let mut handle = self.handle.lock().unwrap_or_else(|p| p.into_inner());
        if !handle.borrowed {
            return Ok(None);
        }
        handle.borrowed = false;
        let space = handle.space.clone();
        drop(handle);
        // A new handle on the borrowed space, so it stays there when this
        // handle execs away, and a waiter in any other user wakes through it.
        Ok(Some(self.handle_on(space, false)))
    }
    fn pending_failure(&self) -> Option<TestMemoryError> {
        self.lock().pending.map(|_| {
            TestMemoryError(crate::Error::SharedFileCapability {
                operation: "pending",
                reason: "the second memory captured a refusal",
            })
        })
    }
    fn upgrade(weak: &Self::Weak) -> Option<Self> {
        Some(Self {
            handle: Arc::new(Mutex::new(TestHandle {
                space: weak.0.upgrade()?,
                borrowed: false,
                shares_parent: false,
            })),
            base: weak.1,
            geometry: weak.2,
        })
    }
}

#[test]
fn another_processs_map_answers_over_the_second_memory() {
    let executor = ElfExecutor::<TestMemory>::new(test_state_for(&std::env::temp_dir()), false);
    let memory = TestMemory::new();
    let mut state = test_state_for(&std::env::temp_dir());
    state.pid = executor.state.pid + 40;
    state.tid = state.pid;
    state.pgid = state.pid;
    state.task_lifecycle = executor.state.task_lifecycle.clone();
    state.address_spaces = executor.state.address_spaces.clone();
    let mut other = ElfExecutor::<TestMemory>::new(state, false);
    let other_memory = TestMemory::new();
    other.address_space = Some(other_memory.clone());
    other.record_address_space();
    assert!(executor.memory_map(&memory, other.state.tid).is_ok());
    assert!(
        executor
            .memory_map_overlaps(&memory, other.state.tid, 0, 1)
            .is_ok()
    );
}

#[test]
fn a_processs_observer_leaves_when_its_last_task_goes() {
    let executor = ElfExecutor::<TestMemory>::new(test_state_for(&std::env::temp_dir()), false);
    let mut state = test_state_for(&std::env::temp_dir());
    state.pid = executor.state.pid + 40;
    state.tid = state.pid;
    state.pgid = state.pid;
    state.task_lifecycle = executor.state.task_lifecycle.clone();
    state.address_spaces = executor.state.address_spaces.clone();
    let mut other = ElfExecutor::<TestMemory>::new(state, false);
    // Held past the exit, so only the exit can take the record away.
    let memory = TestMemory::new();
    other.address_space = Some(memory.clone());
    other.record_address_space();
    let records = executor.state.address_spaces.clone();
    assert_eq!(records.lock().unwrap().0.len(), 1);
    drop(other);
    assert!(records.lock().unwrap().0.is_empty());
    drop(memory);
}

#[test]
fn binding_the_second_memory_records_its_observer() {
    let mut executor = ElfExecutor::<TestMemory>::new(test_state_for(&std::env::temp_dir()), false);
    let memory = TestMemory::new();
    executor.bind_address_space(&memory);
    assert_eq!(executor.state.address_spaces.lock().unwrap().0.len(), 1);
    assert_eq!(executor.heap_region().0, executor.state.mm.heap_base);
}

#[test]
fn forking_works_over_the_second_memory() {
    let executor = ElfExecutor::<TestMemory>::new(test_state_for(&std::env::temp_dir()), false);
    let child = executor.fork_child(2, false, false).unwrap();
    assert_eq!(child.state.pid, 2);
    assert!(child.address_space.is_none());
}

#[test]
fn a_fresh_second_memory_isnt_borrowed() {
    let memory = TestMemory::new();
    assert!(!memory.is_borrowed());
    let parent = GuestMemory::new(0, 1024 * 1024).unwrap();
    let copy = parent.snapshot_sharing_address_space().unwrap();
    assert!(reverie::provider::AddressSpaceOwner::is_borrowed(&copy));
    reverie::provider::AddressSpaceOwner::abandon_vfork(&copy);
    assert!(!reverie::provider::AddressSpaceOwner::is_borrowed(&copy));
}

#[test]
fn a_whole_image_loads_on_the_second_memory() {
    use reverie::provider::Mappings as _;
    let mut memory = TestMemory::for_loading();
    let image = crate::elf::minimal_test_elf(&[0x90, 0xf4]);
    let loaded =
        crate::elf::load_static_elf(&mut memory, &image, &["second"], &[], &std::env::temp_dir())
            .unwrap();
    assert_eq!(loaded.entry_point, 0x20_0000);
    assert!(loaded.stack_pointer > (1_u64 << 47) - crate::elf::STACK_LIMIT);
    let cursors = memory.cursors().expect("the loader installed cursors");
    assert!(cursors.mmap_base.get() < cursors.mmap_limit.get());
    assert_eq!(cursors.program_break.get(), loaded.mm.heap_base);
    let s = memory.lock();
    assert_eq!(&s.arena[&0x20_0000][..2], &[0x90, 0xf4]);
    assert!(s.watched, "the stack window is watched");
    assert!(
        s.windows.len() >= 2,
        "mapping and stack windows: {:?}",
        s.windows
    );
}

#[test]
fn dispatch_runs_on_the_loaded_second_memory() {
    let mut memory = TestMemory::for_loading();
    let image = crate::elf::minimal_test_elf(&[0x90, 0xf4]);
    let mut state =
        crate::elf::load_static_elf(&mut memory, &image, &["second"], &[], &std::env::temp_dir())
            .unwrap();
    // brk(0) is a layout call, so it runs under the transaction too.
    let request = crate::SyscallRequest::new(libc::SYS_brk as u64, [0; 6]);
    match execute_basic_syscall(&mut memory, &mut state, &request) {
        SyscallAction::Continue { result, .. } => assert_eq!(result as u64, state.mm.heap_base),
        _ => panic!("brk(0) did not continue on the second memory"),
    }
    let request = crate::SyscallRequest::new(libc::SYS_getpid as u64, [0; 6]);
    assert!(matches!(
        execute_basic_syscall(&mut memory, &mut state, &request),
        SyscallAction::Continue { .. }
    ));
}

#[test]
fn checked_dispatch_runs_on_the_loaded_second_memory() {
    let mut memory = TestMemory::for_loading();
    let image = crate::elf::minimal_test_elf(&[0x90, 0xf4]);
    let state =
        crate::elf::load_static_elf(&mut memory, &image, &["second"], &[], &std::env::temp_dir())
            .unwrap();
    let expected = state.mm.heap_base;
    let mut executor = ElfExecutor::<TestMemory>::new(state, false);
    let request = crate::SyscallRequest::new(libc::SYS_brk as u64, [0; 6]);
    assert_eq!(
        executor.execute_checked(&request, &memory).unwrap() as u64,
        expected
    );
}

struct TestDeferred(Arc<TestShared>);
impl Drop for TestDeferred {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|p| p.into_inner());
        state.deferred -= 1;
        if state.deferred == 0 {
            state.notifications += state.queued_notifications;
            state.queued_notifications = 0;
        }
    }
}

#[test]
fn the_second_memory_poisons_entry_and_defers_a_truncated_shared_copy() {
    let memory = TestMemory::new();
    let at = TEST_BASE + 4 * PAGE_SIZE;
    memory.map(at, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    memory.lock().shared_file[4] = true;
    {
        let _scope = memory.defer_notifications();
        assert_eq!(memory.copy_to_user_prefix(at + PAGE_SIZE - 2, b"wxyz").unwrap(), 2);
        assert_eq!(memory.lock().notifications, 0, "notification waits for the scope");
    }
    assert_eq!(memory.lock().notifications, 1);
    let refusal = TestMemoryError(crate::Error::SharedFileCapability { operation: "copy", reason: "test" });
    let _ = memory.capture_failure(refusal);
    let pending = memory.pending_failure().expect("entry stays poisoned");
    assert_eq!(pending.memory_failure(), Some(reverie::provider::MemoryFailure::SharedFileCapability));
    assert!(!pending.is_guest_fault());
}

#[test]
fn a_second_provider_executor_needs_no_kvm_default() {
    let memory = TestMemory::new();
    let mut executor = ElfExecutor::<TestMemory>::new(test_state_for(&std::env::temp_dir()), false);
    executor.address_space = Some(memory);
    assert!(executor.address_space.is_some());
}

#[test]
fn linuxemu_kvm_core_dependency_stays_named() {
    // Entry, failure ownership, bootstrap geometry and host limits still
    // live in KVM core, so removing the dependency would be a false claim.
    // This case fails if memory handlers regain a concrete error bound.
    let dispatch = include_str!("dispatch.rs");
    assert!(!dispatch.contains("Error = crate::Error"));
    assert!(dispatch.contains("RunMemoryError"));
}

#[test]
fn the_second_memory_suite_runs_its_named_dispatch_table() {
    let mut memory = TestMemory::for_loading();
    let image = crate::elf::minimal_test_elf(&[0x90, 0xf4]);
    let mut state =
        crate::elf::load_static_elf(&mut memory, &image, &["second"], &[], &std::env::temp_dir())
            .unwrap();
    for (name, number) in [
        ("brk", libc::SYS_brk),
        ("getpid", libc::SYS_getpid),
        ("gettid", libc::SYS_gettid),
        ("getuid", libc::SYS_getuid),
        ("getgid", libc::SYS_getgid),
    ] {
        let request = crate::SyscallRequest::new(number as u64, [0; 6]);
        assert!(
            matches!(
                execute_basic_syscall(&mut memory, &mut state, &request),
                SyscallAction::Continue { .. }
            ),
            "{name} didn't continue on the second memory"
        );
    }
}

#[test]
fn a_vfork_child_really_shares_its_parents_space() {
    let parent = TestMemory::new();
    parent.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    let child = parent.vfork(true).unwrap();
    assert!(child.is_borrowed() && !parent.is_borrowed());
    assert!(reverie::provider::MappingRecords::shares_parent_address_space(&child));
    assert_eq!(child.space_id(), parent.space_id());
    // During the window, not at its end: each side sees the other's stores,
    // and the parent sees the child's new mapping and moved break. A copy
    // that writes back fails every one of these.
    child.write_exact(TEST_BASE, b"child").unwrap();
    assert_eq!(parent.bytes(TEST_BASE, 5), b"child");
    parent.write_exact(TEST_BASE + 16, b"parent").unwrap();
    assert_eq!(child.bytes(TEST_BASE + 16, 6), b"parent");
    child.map(
        TEST_BASE + PAGE_SIZE,
        PAGE_SIZE,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    assert!(parent.lock().pages[1].is_some());
    let cursors = reverie::provider::Cursors {
        program_break: reverie::provider::UserAddress::new(TEST_BASE + PAGE_SIZE),
        mmap_base: reverie::provider::UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
        mmap_next: reverie::provider::UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
        mmap_limit: reverie::provider::UserAddress::new(parent.end()),
    };
    child.set_cursors(&(), cursors);
    assert_eq!(parent.cursors(), Some(cursors));
    const { assert!(TestMemory::VFORK.may_move_break && TestMemory::VFORK.may_create_threads) };
    // A fork or an empty space from a borrowed handle isn't borrowed.
    assert!(!child.fork().unwrap().is_borrowed());
    assert!(!child.empty_like().unwrap().is_borrowed());
    let wake = child
        .end_borrow()
        .unwrap()
        .expect("a handle to wake through");
    assert_eq!(wake.space_id(), parent.space_id());
    assert!(!child.is_borrowed());
    assert!(
        child.end_borrow().unwrap().is_none(),
        "at most once per borrow"
    );
}

#[test]
fn a_fork_isolates_private_pages_and_keeps_shared_ones() {
    let parent = TestMemory::new();
    parent.map(TEST_BASE, 3 * PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    parent.record_backing(
        reverie::provider::UserAddress::new(TEST_BASE + PAGE_SIZE),
        PAGE_SIZE,
        None,
        true,
    );
    parent.map(TEST_BASE + 3 * PAGE_SIZE, PAGE_SIZE, libc::PROT_READ);
    parent.record_backing(
        reverie::provider::UserAddress::new(TEST_BASE + 3 * PAGE_SIZE),
        PAGE_SIZE,
        None,
        true,
    );
    parent.lock().pages[2] = Some(TestPage {
        protection: libc::PROT_NONE,
        guard: true,
    });
    parent.fill(TEST_BASE, 1, 4);
    parent.fill(TEST_BASE + PAGE_SIZE, 2, 4);
    let child = parent.fork().unwrap();
    assert_ne!(child.space_id(), parent.space_id());
    assert_eq!(child.bytes(TEST_BASE, 4), [1; 4]);
    child.fill(TEST_BASE, 9, 4);
    parent.fill(TEST_BASE + 8, 8, 4);
    assert_eq!(
        parent.bytes(TEST_BASE, 4),
        [1; 4],
        "private, child to parent"
    );
    assert_eq!(
        child.bytes(TEST_BASE + 8, 4),
        [0; 4],
        "private, parent to child"
    );
    child.fill(TEST_BASE + PAGE_SIZE, 7, 4);
    assert_eq!(
        parent.bytes(TEST_BASE + PAGE_SIZE, 4),
        [7; 4],
        "shared stays the same object"
    );
    assert!(
        child.lock().pages[2].is_some_and(|p| p.guard),
        "guards survive"
    );
    // A shared page the guest can't write still sits in a writable host
    // mapping, so a host-side store in the child doesn't fault.
    child.fill(TEST_BASE + 3 * PAGE_SIZE, 5, 4);
    assert_eq!(parent.bytes(TEST_BASE + 3 * PAGE_SIZE, 4), [5; 4]);
}

#[test]
fn an_exec_moves_every_clone_and_no_other_handle() {
    let parent = TestMemory::new();
    parent.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    parent.fill(TEST_BASE, 3, 4);
    let child = parent.vfork(false).unwrap();
    let clone = child.clone();
    child.end_borrow().unwrap();
    child.replace_with_empty().unwrap();
    assert_eq!(clone.space_id(), child.space_id());
    assert_ne!(child.space_id(), parent.space_id());
    assert!(clone.lock().pages.iter().all(Option::is_none));
    assert_eq!(
        parent.bytes(TEST_BASE, 4),
        [3; 4],
        "the parent's image isn't touched"
    );
    assert!(!child.is_borrowed());
    assert!(!reverie::provider::MappingRecords::shares_parent_address_space(&child));
}

#[test]
fn a_wait_through_the_parent_wakes_through_the_child() {
    let parent = TestMemory::new();
    parent.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    let child = parent.vfork(false).unwrap();
    let waiter = parent.clone();
    let thread = std::thread::spawn(move || {
        futex(&waiter, &[TEST_BASE, libc::FUTEX_WAIT as u64, 0, 0, 0, 0])
    });
    // One address per word, so the child's wake finds the parent's waiter.
    // A copy, or an alias rebuilt per loan, never wakes it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !thread.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the waiter never woke"
        );
        futex(&child, &[TEST_BASE, libc::FUTEX_WAKE as u64, 1, 0, 0, 0]);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(thread.join().unwrap(), 0);
}

#[test]
fn a_loan_keeps_its_space_over_an_exec() {
    let memory = TestMemory::new();
    memory.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    let loan = memory.lend(TEST_BASE, 4).unwrap();
    memory.replace_with_empty().unwrap();
    let mut resident = 0_u8;
    // SAFETY: mincore only asks about the address.
    let asked = unsafe {
        libc::mincore(
            (loan.host_address() & !4095) as *mut libc::c_void,
            4096,
            &mut resident,
        )
    };
    assert_eq!(
        asked,
        0,
        "the lent page is unmapped: {}",
        std::io::Error::last_os_error()
    );
}

#[test]
fn a_wake_handle_stays_on_the_borrowed_space() {
    let parent = TestMemory::new();
    let child = parent.vfork(false).unwrap();
    let wake = child.end_borrow().unwrap().unwrap();
    child.replace_with_empty().unwrap();
    assert_eq!(wake.space_id(), parent.space_id());
}

#[test]
fn a_parent_that_reuses_a_shared_page_leaves_the_childs_alone() {
    let parent = TestMemory::new();
    parent.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    parent.record_backing(
        reverie::provider::UserAddress::new(TEST_BASE),
        PAGE_SIZE,
        None,
        true,
    );
    parent.fill(TEST_BASE, 2, 4);
    let child = parent.fork().unwrap();
    parent
        .publish_private(
            (),
            reverie::provider::PrivatePlan {
                address: reverie::provider::UserAddress::new(TEST_BASE),
                length: PAGE_SIZE as usize,
                permissions: Some(reverie::provider::Permissions {
                    readable: true,
                    writable: true,
                }),
                contents: None,
                cursors: None,
                provenance: None,
            },
        )
        .unwrap();
    parent.fill(TEST_BASE, 9, 4);
    assert_eq!(child.bytes(TEST_BASE, 4), [2; 4]);
}

#[test]
fn borrowing_from_a_borrowed_handle_borrows_from_it() {
    let parent = TestMemory::new();
    parent.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    let child = parent.vfork(false).unwrap();
    let grandchild = child.vfork(false).unwrap();
    assert!(grandchild.is_borrowed());
    assert_eq!(grandchild.space_id(), parent.space_id());
    grandchild.write_exact(TEST_BASE, b"deep").unwrap();
    assert_eq!(parent.bytes(TEST_BASE, 4), b"deep");
    let wake = grandchild.end_borrow().unwrap().unwrap();
    grandchild.replace_with_empty().unwrap();
    assert_eq!(wake.space_id(), parent.space_id());
    assert!(child.is_borrowed(), "the middle borrow is still open");
}

#[test]
fn unmapping_a_shared_page_leaves_the_childs_bytes() {
    let parent = TestMemory::new();
    parent.map(TEST_BASE, 4 * PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    parent.record_backing(
        reverie::provider::UserAddress::new(TEST_BASE),
        3 * PAGE_SIZE,
        None,
        true,
    );
    parent.fill(TEST_BASE, 7, 4);
    parent.fill(TEST_BASE + PAGE_SIZE, 8, 4);
    parent.fill(TEST_BASE + 2 * PAGE_SIZE, 9, 4);
    let child = parent.fork().unwrap();
    parent.unmap(TEST_BASE, PAGE_SIZE).unwrap();
    parent.discard(TEST_BASE + PAGE_SIZE, PAGE_SIZE).unwrap();
    parent
        .guard_install(TEST_BASE + 2 * PAGE_SIZE, PAGE_SIZE)
        .unwrap();
    assert_eq!(child.bytes(TEST_BASE, 4), [7; 4]);
    assert_eq!(child.bytes(TEST_BASE + PAGE_SIZE, 4), [8; 4]);
    assert_eq!(child.bytes(TEST_BASE + 2 * PAGE_SIZE, 4), [9; 4]);
}

#[test]
fn a_shared_futex_wait_survives_a_fork() {
    use reverie::provider::LentOperand as _;
    let parent = TestMemory::new();
    parent.map(TEST_BASE, PAGE_SIZE, libc::PROT_READ | libc::PROT_WRITE);
    parent.record_backing(
        reverie::provider::UserAddress::new(TEST_BASE),
        PAGE_SIZE,
        None,
        true,
    );
    parent.write_exact(TEST_BASE, &1_u32.to_ne_bytes()).unwrap();
    let waiter = parent.clone();
    let (done, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let word = waiter
            .lend_futex_word(TEST_BASE, reverie::provider::FutexWord::Reads)
            .unwrap();
        // SAFETY: the loan keeps the word's page mapped for the wait.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_futex,
                word.host_address() as *mut libc::c_void,
                libc::FUTEX_WAIT,
                1,
                std::ptr::null::<libc::c_void>(),
            )
        };
        let _ = done.send(());
    });
    std::thread::sleep(std::time::Duration::from_millis(200));
    let _child = parent.fork().unwrap();
    parent.write_exact(TEST_BASE, &0_u32.to_ne_bytes()).unwrap();
    let word = parent
        .lend_futex_word(TEST_BASE, reverie::provider::FutexWord::Reads)
        .unwrap();
    // SAFETY: the loan keeps the word's page mapped for the wake.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.host_address() as *mut libc::c_void,
            libc::FUTEX_WAKE,
            1,
            std::ptr::null::<libc::c_void>(),
        );
    }
    rx.recv_timeout(std::time::Duration::from_secs(60))
        .expect("the waiter never woke after the fork");
}

#[test]
fn two_shared_anonymous_mmaps_both_stay_shared_after_a_fork() {
    use reverie::provider::Mappings;
    use reverie::provider::UserAddress;
    let root = TestDir::new();
    let mut state = test_state(&root.0);
    state.mm.min_break = TEST_BASE;
    state.mm.heap_base = TEST_BASE;
    state.mm.brk_limit = TEST_BASE + 2 * PAGE_SIZE;
    let memory = TestMemory::new();
    memory.set_cursors(
        &(),
        reverie::provider::Cursors {
            program_break: UserAddress::new(TEST_BASE),
            mmap_base: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_next: UserAddress::new(TEST_BASE + 2 * PAGE_SIZE),
            mmap_limit: UserAddress::new(memory.end()),
        },
    );
    let flags = (libc::MAP_SHARED | libc::MAP_ANONYMOUS | libc::MAP_FIXED) as u64;
    let rw = (libc::PROT_READ | libc::PROT_WRITE) as u64;
    for (at, length) in [
        (TEST_BASE + 4 * PAGE_SIZE, PAGE_SIZE),
        (TEST_BASE + 4 * PAGE_SIZE, 2 * PAGE_SIZE),
    ] {
        let args = [at, length, rw, flags, u64::MAX, 0];
        let action = super::mm::execute_layout_syscall(
            &memory,
            &mut state,
            libc::SYS_mmap as u64,
            &args,
            false,
            |_| false,
            |state, edit| continue_with(super::mm::mmap(&memory, edit, state, &args)),
        );
        assert!(matches!(action, SyscallAction::Continue { result, .. } if result == at as i64));
    }
    assert_eq!(
        memory.lock().shared,
        [false, false, false, false, true, true, false, false]
    );
    let child = memory.fork().unwrap();
    memory.write_exact(TEST_BASE + 4 * PAGE_SIZE, b"one!").unwrap();
    memory.write_exact(TEST_BASE + 5 * PAGE_SIZE, b"two!").unwrap();
    assert_eq!(child.bytes(TEST_BASE + 4 * PAGE_SIZE, 4), b"one!");
    assert_eq!(child.bytes(TEST_BASE + 5 * PAGE_SIZE, 4), b"two!");
}
