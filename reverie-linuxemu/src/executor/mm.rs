/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Memory mappings: brk, mmap, munmap, mprotect, mremap, madvise, mincore (gVisor: pkg/sentry/mm, syscalls/linux/sys_mmap.go).

use super::*;

pub(super) fn brk<'a, M: Mappings, S: reverie::provider::AddressSpaceOwner>(
    memory: &'a M,
    edit: &M::Edit<'a>,
    state: &mut LoadedStaticElf<S>,
    requested: u64,
) -> i64 {
    if requested == 0 {
        return user_cursors(memory).program_break.get() as i64;
    }
    // Linux refuses a break below the image's data (end_data).
    if requested
        < memory
            .placement()
            .reserved_end
            .get()
            .max(state.mm.min_break)
        || requested >= state.mm.brk_limit
    {
        return user_cursors(memory).program_break.get() as i64;
    }
    let previous = user_cursors(memory).program_break.get();
    if requested > previous {
        // As on Linux, growth adds only the whole pages from the old break's
        // page end to the new break's; the page holding the old break stays
        // as it is, and growth within it only moves the break.
        let (Some(first), Some(end)) = (
            align_up(previous, PAGE_SIZE),
            align_up(requested, PAGE_SIZE),
        ) else {
            return user_cursors(memory).program_break.get() as i64;
        };
        if end > first {
            // Like Linux, refuse growth that reaches a mapping or the page
            // below one (brk keeps a page between the new break and the next
            // mapping), before anything changes. The check stops where the
            // identity addresses above the break end: at the window, or at
            // the end of the mapping range without one.
            let identity_top = if memory.placement().window {
                state.mm.brk_limit
            } else {
                user_cursors(memory).mmap_limit.get()
            };
            let guarded = end.saturating_add(PAGE_SIZE).min(identity_top.max(end));
            if !memory.backs(UserAddress::new(first), guarded - first)
                || memory.find_free(
                    UserAddress::new(first),
                    UserAddress::new(guarded),
                    guarded - first,
                    false,
                ) != Some(UserAddress::new(first))
            {
                return user_cursors(memory).program_break.get() as i64;
            }
            let Ok(length) = usize::try_from(end - first) else {
                return user_cursors(memory).program_break.get() as i64;
            };
            let Some(reservation) = memory.begin_map(UserAddress::new(first), end - first, true)
            else {
                return user_cursors(memory).program_break.get() as i64;
            };
            let prot = (libc::PROT_READ | libc::PROT_WRITE) as u8;
            if !memory.zero_backed(UserAddress::new(first), length, false)
                || !memory.map_protection(UserAddress::new(first), end - first, prot)
            {
                return user_cursors(memory).program_break.get() as i64;
            }
            memory.commit_reservation(reservation);
            memory.record_backing(UserAddress::new(first), end - first, None, false);
            // `do_brk_flags` charges what it maps (`VM_ACCOUNT`).
            memory.describe_backed(
                UserAddress::new(first),
                end - first,
                None,
                FLAG_ACCOUNT,
                None,
            );
        }
    } else if requested < previous {
        let Some(unmap_start) = align_up(requested, PAGE_SIZE) else {
            return user_cursors(memory).program_break.get() as i64;
        };
        let Some(unmap_end) = align_up(previous, PAGE_SIZE) else {
            return user_cursors(memory).program_break.get() as i64;
        };
        if unmap_end > unmap_start {
            if !memory.backs(UserAddress::new(unmap_start), unmap_end - unmap_start) {
                return user_cursors(memory).program_break.get() as i64;
            }
            // Linux (mm/mmap.c, brk) releases the pages only when a mapping
            // intersects them; with none (the program unmapped its heap) it
            // returns the old break unchanged.
            if !memory.maps_anything(UserAddress::new(unmap_start), unmap_end - unmap_start)
                || !memory.unmap_backed(UserAddress::new(unmap_start), unmap_end - unmap_start)
            {
                return user_cursors(memory).program_break.get() as i64;
            }
        }
    }
    edit_user_cursors(memory, edit, |values| {
        values.program_break = UserAddress::new(requested)
    });
    requested as i64
}

#[cfg(test)]
pub(crate) fn test_brk<S: reverie::provider::AddressSpaceOwner>(
    memory: &mut GuestMemory,
    state: &mut LoadedStaticElf<S>,
    requested: u64,
) -> i64 {
    let view = ProviderMemory(memory);
    brk(&view, &view.begin_edit(), state, requested)
}

// TODO-HUMAN-REVIEW(PR-235): Review deterministic hole-first mmap allocation.
/// Bottom-up placement in `[mmap_base, limit)` for a memory without an mmap
/// window: the lowest hole below the cursor, else the lowest range from the
/// cursor up, else (a hole that the cursor splits) the lowest range anywhere.
fn legacy_placement<S: reverie::provider::AddressSpaceOwner>(
    memory: &impl Mappings,
    _state: &LoadedStaticElf<S>,
    length: u64,
    limit: u64,
) -> Option<u64> {
    let values = user_cursors(memory);
    let base = values.mmap_base.get();
    let next = values.mmap_next.get().clamp(base, limit.max(base));
    let free = |start, end| {
        memory.find_free(
            UserAddress::new(start),
            UserAddress::new(end),
            length,
            false,
        )
    };
    free(base, next)
        .or_else(|| free(next, limit))
        .or_else(|| free(base, limit))
        .map(|a| a.get())
}

/// Where mremap moves the mapping at physical `old_address`: as Linux does,
/// by the mapping's kind, a regular file keeping its file offset.
fn find_mremap_destination<S: reverie::provider::AddressSpaceOwner>(
    memory: &impl Mappings,
    state: &LoadedStaticElf<S>,
    old_address: u64,
    length: u64,
) -> Option<u64> {
    // Linux asks the mapping's own file (`vma->vm_file`), which for an
    // overlayfs mapping is the underlying file (`ovl_mmap`'s `vma_set_file`);
    // the page record keeps no filesystem, so a moved file mapping keeps the
    // large-page rule it had before filesystems were told apart.
    let kind = memory.file_offset(UserAddress::new(old_address)).map_or(
        MappingKind::Anonymous,
        |offset| MappingKind::RegularFile {
            offset,
            alignment: FileAlignment::LargePage,
        },
    );
    place_mapping_user(memory, state, length, 0, kind, false)
}

/// What a mapping without MAP_FIXED maps, which decides Linux's alignment.
#[derive(Clone, Copy)]
pub(crate) enum MappingKind {
    Anonymous,
    /// A regular file at this offset, placed by its filesystem's rule.
    RegularFile {
        offset: u64,
        alignment: FileAlignment,
    },
    /// Anything else (a device, a pipe): no alignment.
    Other,
}

impl MappingKind {
    pub(crate) fn file_offset(self) -> Option<u64> {
        match self {
            Self::RegularFile { offset, .. } => Some(offset),
            _ => None,
        }
    }

    /// The kind of a mapping of the guest's descriptor `fd` (not
    /// MAP_ANONYMOUS) at file `offset`: a regular file placed by its
    /// filesystem's rule, or anything else.
    pub(crate) fn of_descriptor<S: reverie::provider::AddressSpaceOwner>(
        state: &LoadedStaticElf<S>,
        fd: libc::c_int,
        offset: u64,
    ) -> Self {
        match state.files.get(&fd) {
            Some(file) if file.metadata().is_ok_and(|metadata| metadata.is_file()) => {
                Self::RegularFile {
                    offset,
                    alignment: FileAlignment::of_file(file),
                }
            }
            _ => Self::Other,
        }
    }
}

/// Whether Linux places a regular file's mapping without a hint on a large
/// page boundary. `__get_unmapped_area` asks the file's own
/// `get_unmapped_area` when its `file_operations` has one, and the default
/// placement otherwise, which aligns nothing beyond a page. Only some
/// filesystems give their files `thp_get_unmapped_area`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileAlignment {
    /// `thp_get_unmapped_area` (`__thp_get_unmapped_area`): a range that holds
    /// a whole aligned large page of the file starts congruent to its offset
    /// modulo a large page.
    LargePage,
    /// The default placement: page alignment only.
    Page,
}

/// `statfs` filesystem magic numbers (include/uapi/linux/magic.h) whose
/// regular files Linux 6.17 places with `thp_get_unmapped_area`: ext2/3/4
/// (`ext2_file_operations`, `ext4_file_operations`), btrfs, XFS, FUSE (and
/// virtiofs, which is FUSE), EROFS and bcachefs.
const LARGE_PAGE_FILESYSTEMS: [i64; 6] = [
    0xef53,      // EXT2/3/4_SUPER_MAGIC
    0x9123_683e, // BTRFS_SUPER_MAGIC
    0x5846_5342, // XFS_SUPER_MAGIC
    0x6573_5546, // FUSE_SUPER_MAGIC
    0xe0f5_e1e2, // EROFS_SUPER_MAGIC_V1
    0xca45_1a4e, // BCACHEFS_SUPER_MAGIC
];
/// TMPFS_MAGIC: a shmem file, which Linux places with
/// `shmem_get_unmapped_area`, aligned to a large page by the mount's
/// `huge=` option. That rule is not modelled; tmpfs keeps the large-page rule
/// it had before filesystems were told apart.
const TMPFS_MAGIC: i64 = 0x0102_1994;

impl FileAlignment {
    /// The rule for a regular file on the filesystem with `statfs` magic
    /// `magic`. Every other filesystem (overlayfs, NFS, 9p, ramfs, procfs
    /// among them) has no `get_unmapped_area` for its files and takes the
    /// default placement.
    pub(crate) fn of_filesystem(magic: i64) -> Self {
        if LARGE_PAGE_FILESYSTEMS.contains(&magic) || magic == TMPFS_MAGIC {
            Self::LargePage
        } else {
            Self::Page
        }
    }

    /// The rule for the host file behind a guest descriptor, by its
    /// filesystem (`fstatfs`). A file whose filesystem cannot be read takes
    /// the default placement, as a filesystem without its own rule does.
    pub(crate) fn of_file(file: &std::fs::File) -> Self {
        use std::os::fd::AsRawFd;
        let mut fs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: fstatfs writes at most one statfs to the buffer, which is
        // read only when it succeeds.
        if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
            return Self::Page;
        }
        // SAFETY: fstatfs succeeded and initialised the buffer.
        Self::of_filesystem(unsafe { fs.assume_init() }.f_type)
    }
}

pub(super) const LARGE_PAGE: u64 = 2 * 1024 * 1024;
/// Linux's default vm.mmap_min_addr: the lowest address a hint is raised to.
pub(super) const MMAP_MIN_ADDR: u64 = 0x1_0000;
/// MAP_32BIT mappings lie below 2 GiB.
pub(super) const MAP_32BIT_END: u64 = 0x8000_0000;

/// The physical address Linux would choose for a `length`-byte mapping without
/// MAP_FIXED. In a memory with Linux's layout (see the K2 design note): a free
/// page-aligned hint is used as it is; otherwise the highest free gap below
/// mmap_base, with Linux's large-page alignment (`__thp_get_unmapped_area`)
/// for an anonymous mapping whose length is a whole number of large pages and
/// for a regular file range holding a whole aligned large page on a
/// filesystem that places its files so ([`FileAlignment`]). A MAP_32BIT
/// mapping stays below 2 GiB. A memory a loader never laid out keeps the
/// bottom-up allocator.
pub(crate) fn place_mapping_user<S: reverie::provider::AddressSpaceOwner>(
    memory: &impl Mappings,
    state: &LoadedStaticElf<S>,
    length: u64,
    hint: u64,
    kind: MappingKind,
    map_32bit: bool,
) -> Option<u64> {
    // Linux rounds a hint down to a page and raises a nonzero one to
    // mmap_min_addr (do_mmap's round_hint_to_min).
    let hint = match hint & !(PAGE_SIZE - 1) {
        0 => 0,
        hint => hint.max(MMAP_MIN_ADDR),
    };
    let free_hint = |hint: u64| {
        (memory.can_map(UserAddress::new(hint), length)
            && memory.find_free(
                UserAddress::new(hint),
                UserAddress::new(hint + length),
                length,
                false,
            ) == Some(UserAddress::new(hint)))
        .then_some(hint)
    };
    let window = memory.placement().window;
    // The top of the identity memory a mapping may fall back to: the identity
    // end (below a PIE window, if any) in a laid-out memory, the mapping
    // range's start without a window.
    let identity_top = memory.placement().identity_top.get();
    if map_32bit {
        // Linux takes a free hint that ends below 2 GiB, else the lowest free
        // range in [1 GiB, 2 GiB). KVM's guests back little or no memory
        // there. Without a window, the mapping range's part below 2 GiB comes
        // first, bottom-up as there; then, in either layout, the highest free
        // identity memory below 2 GiB and below the mapping range.
        if hint != 0
            && hint
                .checked_add(length)
                .is_some_and(|end| end <= MAP_32BIT_END)
            && let Some(address) = free_hint(hint)
        {
            return Some(address);
        }
        let low_limit = user_cursors(memory).mmap_limit.get().min(MAP_32BIT_END);
        if !window
            && user_cursors(memory).mmap_base.get() < low_limit
            && let Some(found) = legacy_placement(memory, state, length, low_limit)
        {
            return Some(found);
        }
        return memory
            .find_free(
                UserAddress::new(memory.placement().reserved_end.get()),
                UserAddress::new(identity_top.min(MAP_32BIT_END)),
                length,
                true,
            )
            .map(|a| a.get());
    }
    if !window {
        return legacy_placement(memory, state, length, user_cursors(memory).mmap_limit.get());
    }
    if hint != 0
        && let Some(address) = free_hint(hint)
    {
        return Some(address);
    }
    // Linux maps at a free hint wherever it is. A low hint KVM cannot back
    // exactly (memory exists only below the identity end and in the windows)
    // gets the highest free range of identity memory below it, so the result
    // stays low and near the hint rather than at the top of the address space.
    // A hint KVM can back but is occupied is ignored, as Linux ignores it.
    if hint != 0
        && hint < MMAP_BASE / 2
        && !memory.backs(UserAddress::new(hint), length)
        && let Some(found) = memory
            .find_free(
                UserAddress::new(memory.placement().reserved_end.get()),
                UserAddress::new(hint.min(identity_top)),
                length,
                true,
            )
            .map(|a| a.get())
    {
        return Some(found);
    }
    let top_down = |length| {
        memory
            .find_free(
                UserAddress::new(user_cursors(memory).mmap_base.get()),
                UserAddress::new(user_cursors(memory).mmap_limit.get()),
                length,
                true,
            )
            .map(|a| a.get())
    };
    let offset = match kind {
        // Linux aligns an anonymous mapping only when it has no hint.
        MappingKind::Anonymous if hint == 0 && length.is_multiple_of(LARGE_PAGE) => Some(0),
        MappingKind::RegularFile {
            offset,
            alignment: FileAlignment::LargePage,
        } if offset.checked_add(length).is_some_and(|end| {
            end / LARGE_PAGE * LARGE_PAGE > align_up(offset, LARGE_PAGE).unwrap_or(u64::MAX)
        }) =>
        {
            Some(offset)
        }
        _ => None,
    };
    if let Some(offset) = offset
        && let Some(padded) = length.checked_add(LARGE_PAGE)
        && let Some(found) = top_down(padded)
    {
        let user = found;
        let shift = offset.wrapping_sub(user) & (LARGE_PAGE - 1);
        return Some(found + if shift == 0 { LARGE_PAGE } else { shift });
    }
    // When the window is full, identity memory below it still holds mappings
    // (at addresses Linux would not choose), as all of memory did before the
    // window existed.
    top_down(length).or_else(|| {
        memory
            .find_free(
                memory.placement().reserved_end,
                UserAddress::new(identity_top),
                length,
                true,
            )
            .map(|a| a.get())
    })
}

/// Linux x86-64's TASK_SIZE with four-level paging: the end of the user
/// address space a fixed mapping must fit below.
pub(super) const TASK_SIZE: u64 = 0x7fff_ffff_f000;

/// `__get_unmapped_area`'s refusals of a fixed mapping (MAP_FIXED or
/// MAP_FIXED_NOREPLACE) of page-aligned `length` at `address`, in its order:
/// a range past TASK_SIZE (ENOMEM), then an unaligned address (EINVAL).
pub(crate) fn fixed_mapping_address_error(fixed: bool, address: u64, length: u64) -> Option<i32> {
    if !fixed {
        return None;
    }
    if length > TASK_SIZE || address > TASK_SIZE - length {
        return Some(libc::ENOMEM);
    }
    (!address.is_multiple_of(PAGE_SIZE)).then_some(libc::EINVAL)
}

/// MAP_FIXED_NOREPLACE's refusals once the range is known to be one KVM can
/// back, before the limits of KVM's own allocator: a file mapping's bad or
/// `O_PATH` descriptor (EBADF, which Linux looks up first); any page of the
/// physical range `address..end` already mapped (`find_vma_intersection`,
/// EEXIST), a stack page above the mapping range included; then
/// MAP_SHARED_VALIDATE, which refuses MAP_FIXED_NOREPLACE as a flag outside
/// `LEGACY_MAP_MASK` (EOPNOTSUPP).
pub(crate) fn noreplace_error_user<S: reverie::provider::AddressSpaceOwner>(
    memory: &impl Mappings,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
    address: u64,
    end: u64,
) -> Option<i32> {
    if args[3] & libc::MAP_ANONYMOUS as u64 == 0 {
        let Some(file) = state.files.get(&(args[4] as libc::c_int)) else {
            return Some(libc::EBADF);
        };
        if file_status_flags(file).is_ok_and(|status| status & libc::O_PATH != 0) {
            return Some(libc::EBADF);
        }
    }
    if memory.find_free(
        UserAddress::new(address),
        UserAddress::new(end),
        end - address,
        false,
    ) != Some(UserAddress::new(address))
    {
        return Some(libc::EEXIST);
    }
    (args[3] & libc::MAP_TYPE as u64 == libc::MAP_SHARED_VALIDATE as u64)
        .then_some(libc::EOPNOTSUPP)
}

pub(super) fn mmap<'a, M: Mappings, S: reverie::provider::AddressSpaceOwner>(
    memory: &'a M,
    edit: &M::Edit<'a>,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    // x86-64's sys_mmap refuses an unaligned offset before anything else,
    // for an anonymous mapping too.
    if !args[5].is_multiple_of(PAGE_SIZE) {
        return negative_errno(libc::EINVAL);
    }
    if let Some(error) = non_regular_mmap_early_refusal(state, args) {
        return error;
    }
    if args[1] == 0 {
        return negative_errno(libc::EINVAL);
    }
    let flags = args[3];
    let is_anonymous = flags & libc::MAP_ANONYMOUS as u64 != 0;
    let is_private = flags & libc::MAP_PRIVATE as u64 != 0;
    let is_shared = flags & libc::MAP_SHARED as u64 != 0;
    // mmap ignores protection bits other than these (calc_vm_prot_bits drops
    // PROT_SEM and unknown bits; only mprotect validates them).
    let prot = args[2] & MMAP_PROT_BITS;

    let Some(length) = align_up(args[1], PAGE_SIZE) else {
        return negative_errno(libc::ENOMEM);
    };
    // MAP_FIXED_NOREPLACE maps exactly at the address, as MAP_FIXED does,
    // but fails with EEXIST rather than replace anything there (do_mmap).
    let noreplace = flags & libc::MAP_FIXED_NOREPLACE as u64 != 0;
    let fixed = flags & libc::MAP_FIXED as u64 != 0 || noreplace;
    if let Some(errno) = fixed_mapping_address_error(fixed, args[0], length) {
        return negative_errno(errno);
    }
    if !is_anonymous && signalfd_mask(state, args[4] as libc::c_int).is_some() {
        // Do not expose the non-mappable eventfd carrier's ESPIPE result.
        return negative_errno(libc::ENODEV);
    }
    let kind = if is_anonymous {
        MappingKind::Anonymous
    } else {
        MappingKind::of_descriptor(state, args[4] as libc::c_int, args[5])
    };
    // A MAP_FIXED address is a user address; the bookkeeping below also speaks user addresses.
    let address = if fixed {
        if !memory.backs(UserAddress::new(args[0]), length) {
            return negative_errno(libc::ENOMEM);
        }
        args[0]
    } else {
        let map_32bit = flags & libc::MAP_32BIT as u64 != 0;
        let Some(address) = place_mapping_user(memory, state, length, args[0], kind, map_32bit)
        else {
            return negative_errno(libc::ENOMEM);
        };
        address
    };
    let Some(end) = address.checked_add(length) else {
        return negative_errno(libc::ENOMEM);
    };
    if noreplace && let Some(errno) = noreplace_error_user(memory, state, args, address, end) {
        return negative_errno(errno);
    }
    if !memory.can_map(UserAddress::new(address), length) {
        return negative_errno(libc::ENOMEM);
    }
    // do_mmap refuses an unknown mapping type only after placement. For an
    // object that is not a regular file, the object probe below answers it,
    // after the object's extent check, as do_mmap orders them.
    if !matches!(kind, MappingKind::Other) && !is_private && !is_shared {
        return negative_errno(libc::EINVAL);
    }
    let Ok(length) = usize::try_from(length) else {
        return negative_errno(libc::ENOMEM);
    };
    let file_bytes = if !is_anonymous {
        // Linux syscall argument decoding consumes only the low descriptor word.
        let fd = args[4] as libc::c_int;
        let Some(file) = state.files.get(&fd) else {
            return negative_errno(libc::EBADF);
        };
        if is_shared && prot & libc::PROT_WRITE as u64 != 0 {
            let status = match file_status_flags(file) {
                Ok(status) => status,
                Err(error) => return error,
            };
            if status & libc::O_PATH != 0 {
                return negative_errno(libc::EBADF);
            }
            if status & libc::O_ACCMODE != libc::O_RDWR {
                return negative_errno(libc::EACCES);
            }
            // The backend copies file-backed mappings into guest memory rather
            // than asking host mmap to validate the descriptor. Preserve the
            // host's write-seal rejection before creating that writable copy.
            // SAFETY: file owns a live descriptor and F_GET_SEALS has no third argument.
            let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
            if seals >= 0 && seals & (libc::F_SEAL_WRITE | libc::F_SEAL_FUTURE_WRITE) != 0 {
                return negative_errno(libc::EPERM);
            }
            if seals < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINVAL) {
                    return io_error(error);
                }
            }
        }
        if !matches!(kind, MappingKind::RegularFile { .. })
            && let Some(error) = host_mmap_probe(file.as_raw_fd(), args)
        {
            return error;
        }
        // Only the first chunk is read before the reservation. The rest is
        // streamed below, so the host never holds a copy of the whole range
        // beside the one in guest memory
        // (https://github.com/rrnewton/reverie/issues/1063).
        let mut first = vec![0; length.min(MMAP_FILE_CHUNK)];
        let read = match read_file_range(file, &mut first, args[5]) {
            Ok(read) => read,
            Err(error) => return io_error(error),
        };
        let reached_end = read < first.len();
        first.truncate(read);
        Some((file, first, reached_end))
    } else if args[4] as i32 != -1 {
        return negative_errno(libc::EINVAL);
    } else {
        None
    };

    // What the mapping maps, for the list of mappings (`mapping_list`).
    let identity = if !is_anonymous {
        state.files.get(&(args[4] as libc::c_int)).and_then(|file| {
            super::mapping_list::MappedObject::file_from(
                file,
                super::mapping_list::MapShape {
                    // The protection bits were validated above, so they fit
                    // a byte.
                    prot: prot as u8,
                    shared: is_shared,
                    offset: args[5],
                },
            )
        })
    } else if is_shared {
        super::mapping_list::MappedObject::shared_anonymous(address)
    } else {
        None
    };
    let Some(reservation) = memory.begin_map(UserAddress::new(address), length as u64, false)
    else {
        return negative_errno(libc::ENOMEM);
    };
    if !memory.zero_backed(UserAddress::new(address), length, true) {
        return negative_errno(libc::ENOMEM);
    }
    if let Some((file, first, reached_end)) = file_bytes {
        if !memory.write_backed(UserAddress::new(address), &first) {
            return abandon_mapping(
                memory,
                reservation,
                address,
                length,
                negative_errno(libc::EFAULT),
            );
        }
        // The rest of the range, one chunk at a time. Every read_at runs
        // outside admission, so the unchanged-mapping fence never waits for
        // file I/O; each chunk is then written with one short admitted copy.
        // Bytes past the end of the file stay zero.
        if !reached_end {
            let mut buffer = vec![0; MMAP_FILE_CHUNK];
            let mut done = first.len();
            while done < length {
                let want = (length - done).min(MMAP_FILE_CHUNK);
                let read = match read_file_range(
                    file,
                    &mut buffer[..want],
                    args[5].saturating_add(done as u64),
                ) {
                    Ok(read) => read,
                    Err(error) => {
                        return abandon_mapping(
                            memory,
                            reservation,
                            address,
                            length,
                            io_error(error),
                        );
                    }
                };
                if read != 0
                    && !memory
                        .write_backed(UserAddress::new(address + done as u64), &buffer[..read])
                {
                    return abandon_mapping(
                        memory,
                        reservation,
                        address,
                        length,
                        negative_errno(libc::EFAULT),
                    );
                }
                done += read;
                if read < want {
                    break;
                }
            }
        }
    }
    // The protection bits were validated above, so they fit a byte.
    if !memory.map_protection(UserAddress::new(address), length as u64, prot as u8) {
        return abandon_mapping(
            memory,
            reservation,
            address,
            length,
            negative_errno(libc::ENOMEM),
        );
    }

    memory.commit_reservation(reservation);
    memory.record_backing(
        UserAddress::new(address),
        length as u64,
        kind.file_offset(),
        is_anonymous && is_shared,
    );
    memory.describe_backed(
        UserAddress::new(address),
        length as u64,
        None,
        new_mapping_flags(flags, prot, &state.host_vm_facts),
        identity,
    );
    if !fixed {
        edit_user_cursors(memory, edit, |values| {
            values.mmap_next = values.mmap_next.max(UserAddress::new(end))
        });
    }
    address as i64
}

/// The protection bits mmap honours; it ignores every other bit (Linux's
/// calc_vm_prot_bits drops PROT_SEM and unknown bits, and only mprotect
/// validates them).
pub(crate) const MMAP_PROT_BITS: u64 =
    (libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u64;

/// `PROT_SEM` (include/uapi/asm-generic/mman-common.h), which the libc
/// crate does not export for this target. mprotect accepts it, and on
/// x86-64 it changes no mapping.
pub(crate) const PROT_SEM: u64 = 0x8;

/// Flags a host mmap probe clears from the guest's request: they choose where
/// a mapping goes, or ask for work beyond creating it (population, locking).
/// The probe maps at an address of the host's choosing and keeps nothing.
pub(super) const HOST_MMAP_PROBE_CLEARED_FLAGS: u64 = (libc::MAP_FIXED
    | libc::MAP_FIXED_NOREPLACE
    | libc::MAP_32BIT
    | libc::MAP_POPULATE
    | libc::MAP_LOCKED
    | libc::MAP_NONBLOCK) as u64;

/// The object's own answer to the guest's mmap of `fd`, for an object that is
/// not a regular file, asked of the host kernel after the guest's placement
/// has succeeded: the host maps `fd` with the guest's raw length, protection,
/// flags (less [`HOST_MMAP_PROBE_CLEARED_FLAGS`]) and offset at an address of
/// its choosing and removes the mapping at once. Returns the kernel's negative
/// errno when it refuses (the object's extent check, the mapping type and
/// MAP_SHARED_VALIDATE flag validation, the access mode, a missing mmap
/// operation), and `None` when it maps.
///
/// Every error, ENOMEM included, is the guest's answer for its original
/// request: the copy below never runs without a successful probe of that
/// exact extent. Absurd lengths do not reach the probe: the checks before
/// placement (zero, overflowing when page-aligned, overflowing the page
/// offset) and the guest's own placement refuse them first.
pub(crate) fn host_mmap_probe(fd: RawFd, args: &[u64; 6]) -> Option<i64> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(error) = HOST_MMAP_PROBE_TEST_ANSWER.with(std::cell::Cell::get) {
        return Some(error);
    }
    host_mmap_probe_with(fd, args[1], args[2], args[3], args[5])
}

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    /// A test's injected answer for every host mmap probe on this thread.
    pub(super) static HOST_MMAP_PROBE_TEST_ANSWER: std::cell::Cell<Option<i64>> =
        const { std::cell::Cell::new(None) };
}

/// Makes every host mmap probe on this thread answer `answer` until the
/// returned guard is dropped.
#[cfg(test)]
pub(super) fn inject_host_mmap_probe_answer(answer: i64) -> impl Drop {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            HOST_MMAP_PROBE_TEST_ANSWER.with(|slot| slot.set(None));
        }
    }
    HOST_MMAP_PROBE_TEST_ANSWER.with(|slot| slot.set(Some(answer)));
    Reset
}

fn host_mmap_probe_with(fd: RawFd, length: u64, prot: u64, flags: u64, offset: u64) -> Option<i64> {
    // SAFETY: without MAP_FIXED or MAP_FIXED_NOREPLACE the kernel places the
    // mapping where nothing is mapped, so no existing mapping is replaced;
    // nothing reads it, and it is unmapped below. The raw operands keep the
    // guest's bits, as its own mmap passes them.
    let mapped = unsafe {
        libc::syscall(
            libc::SYS_mmap,
            0_u64,
            length,
            prot,
            flags & !HOST_MMAP_PROBE_CLEARED_FLAGS,
            fd as libc::c_long,
            offset,
        )
    };
    if mapped == -1 {
        return Some(io_error(std::io::Error::last_os_error()));
    }
    // SAFETY: the host returned this mapping of `length` bytes just above.
    let unmapped = unsafe { libc::munmap(mapped as *mut libc::c_void, length as usize) };
    debug_assert_eq!(unmapped, 0, "the probe mapping could not be removed");
    None
}

/// The refusals Linux gives before it places a file mapping, for a mapping of
/// an object that is not a regular file; `None` for anything else. They do not
/// depend on the object, and come in the kernel's order: x86-64's sys_mmap
/// refuses an unaligned offset (EINVAL); ksys_mmap_pgoff's descriptor lookup
/// refuses O_PATH (EBADF), then MAP_HUGETLB for a file outside hugetlbfs
/// (EINVAL; such a file is always regular); do_mmap refuses a zero length
/// (EINVAL), a length that overflows when page-aligned (ENOMEM) and a file
/// offset whose page index overflows with the length (EOVERFLOW). The
/// caller's placement checks follow, and the object's answer comes last from
/// [`host_mmap_probe`], as in do_mmap. These checks choose their errno here,
/// inside the executor that provides emulated Linux to injected calls.
pub(crate) fn non_regular_mmap_early_refusal<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> Option<i64> {
    if args[3] & libc::MAP_ANONYMOUS as u64 != 0 {
        return None;
    }
    let file = state.files.get(&(args[4] as libc::c_int))?;
    match file_mode(file) {
        Ok(mode) if mode & libc::S_IFMT == libc::S_IFREG => return None,
        Ok(_) => {}
        Err(error) => return Some(error),
    }
    if !args[5].is_multiple_of(PAGE_SIZE) {
        return Some(negative_errno(libc::EINVAL));
    }
    match file_status_flags(file) {
        Ok(status) if status & libc::O_PATH != 0 => return Some(negative_errno(libc::EBADF)),
        Ok(_) => {}
        Err(error) => return Some(error),
    }
    if args[3] & libc::MAP_HUGETLB as u64 != 0 {
        return Some(negative_errno(libc::EINVAL));
    }
    if args[1] == 0 {
        return Some(negative_errno(libc::EINVAL));
    }
    let Some(length) = align_up(args[1], PAGE_SIZE) else {
        return Some(negative_errno(libc::ENOMEM));
    };
    let page_index = args[5] / PAGE_SIZE;
    if page_index.checked_add(length / PAGE_SIZE).is_none() {
        return Some(negative_errno(libc::EOVERFLOW));
    }
    None
}

/// Fails an mmap after its reservation, returning `result`.
///
/// By then the range has been zeroed and perhaps partly written from a file,
/// and for a MAP_FIXED mapping that range was the guest's old mapping.
/// Dropping the reservation would restore its ownership metadata but leave
/// the old mapping accessible with changed bytes, which Linux never produces:
/// a failed mmap leaves the old mapping intact or unmapped. So the range is
/// committed and then unmapped, as munmap leaves it
/// (https://github.com/rrnewton/reverie/pull/1066).
fn abandon_mapping<M: Mappings>(
    memory: &M,
    reservation: M::Reservation,
    address: u64,
    length: usize,
    result: i64,
) -> i64 {
    memory.commit_reservation(reservation);
    let _ = memory.zero_backed(UserAddress::new(address), length, true);
    let _ = memory.unmap_backed(UserAddress::new(address), length as u64);
    result
}

/// The host buffer a regular file's mmap is read through: the first chunk
/// before the reservation, then one chunk per admitted copy.
pub(super) const MMAP_FILE_CHUNK: usize = 64 * 1024;

/// Fills `buffer` from `file` at `offset`, stopping early only at end of file.
/// Returns the bytes read.
fn read_file_range(file: &std::fs::File, buffer: &mut [u8], offset: u64) -> std::io::Result<usize> {
    let mut count = 0;
    while count < buffer.len() {
        #[cfg(test)]
        entry_host_wait_tests::observe_mmap_file_read();
        match file.read_at(&mut buffer[count..], offset.saturating_add(count as u64)) {
            Ok(0) => break,
            Ok(read) => count += read,
            Err(error) => return Err(error),
        }
    }
    Ok(count)
}

pub(super) fn munmap<M: AddressSpace>(memory: &mut M, address: u64, length: u64) -> i64 {
    let Some(length) = align_up(length, PAGE_SIZE) else {
        return negative_errno(libc::EINVAL);
    };
    if address < memory.layout().reserved_end
        || !address.is_multiple_of(PAGE_SIZE)
        || length == 0
        || !range_is_valid(memory, address, length)
    {
        return negative_errno(libc::EINVAL);
    }
    match memory.unmap(address, length) {
        Ok(()) => 0,
        Err(_) => negative_errno(libc::EINVAL),
    }
}

// Ordinary shared views synchronize the retained host mappings. Private and
// anonymous mappings retain Linux's mapped-range and flag validation behavior.
pub(super) fn msync(
    memory: &impl Mappings<Error: crate::RunMemoryError>,
    args: &[u64; 6],
) -> crate::Result<i64> {
    let address = args[0];
    let requested_length = args[1];
    let flags = args[2] as libc::c_int;
    let allowed_flags = libc::MS_ASYNC | libc::MS_SYNC | libc::MS_INVALIDATE;
    if !address.is_multiple_of(PAGE_SIZE)
        || flags & !allowed_flags != 0
        || flags & libc::MS_ASYNC != 0 && flags & libc::MS_SYNC != 0
    {
        return Ok(negative_errno(libc::EINVAL));
    }
    if requested_length == 0 {
        return Ok(0);
    }
    // Linux mm/msync.c rounds the unsigned length with wrapping arithmetic.
    // A rounded zero is a no-op; overflowing address + rounded length is not.
    // https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/mm/msync.c#L51
    let length = requested_length.wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    if length == 0 {
        return Ok(0);
    }
    let Ok(length) = usize::try_from(length) else {
        return Ok(negative_errno(libc::ENOMEM));
    };
    if !memory.backs(UserAddress::new(address), length as u64) {
        return Ok(negative_errno(libc::ENOMEM));
    }
    memory
        .sync(UserAddress::new(address), length, flags)
        .map_err(Into::into)
}

pub(super) fn munmap_shared_file<'a, M: Mappings<Error: crate::RunMemoryError> + AddressSpace>(
    memory: &'a M,
    address: u64,
    length: u64,
    allocation: M::Edit<'a>,
) -> crate::Result<i64> {
    let Some(length) = align_up(length, PAGE_SIZE) else {
        return Ok(negative_errno(libc::EINVAL));
    };
    if address < BOOT_RESERVED_END
        || !address.is_multiple_of(PAGE_SIZE)
        || length == 0
        || !range_is_valid(memory, address, length)
    {
        return Ok(negative_errno(libc::EINVAL));
    }
    let Ok(length) = usize::try_from(length) else {
        return Ok(negative_errno(libc::EINVAL));
    };
    if !memory.backs(UserAddress::new(address), length as u64) {
        return Ok(negative_errno(libc::EINVAL));
    }
    memory
        .publish_private(
            allocation,
            reverie::provider::PrivatePlan {
                address: UserAddress::new(address),
                length,
                contents: None,
                permissions: None,
                cursors: None,
                provenance: None,
            },
        )
        .map_err(Into::into)?;
    Ok(0)
}

/// What an `mprotect(2)` or `pkey_mprotect(2)` answered, and the
/// page-aligned prefix of its range that keeps the new protection:
/// the whole aligned range on success, the part before the page that
/// stopped it on failure (`ProtectError::applied`), and nothing where
/// the call's own checks refused it first. Dispatch charges exactly
/// that prefix (`account_protection_change`).
pub(super) struct MprotectOutcome {
    pub(super) result: i64,
    pub(super) applied: u64,
}

impl MprotectOutcome {
    pub(super) fn nothing(result: i64) -> Self {
        Self { result, applied: 0 }
    }
}

// TODO-HUMAN-REVIEW(PR-132): Review KVM mprotect user-copy enforcement.
pub(super) fn mprotect<M: Mappings + AddressSpace>(memory: &M, args: &[u64; 6]) -> MprotectOutcome {
    let address = args[0];
    let requested_length = args[1];
    let grows_down = libc::PROT_GROWSDOWN as u64;
    let grows_up = libc::PROT_GROWSUP as u64;
    let grows = args[2] & (grows_down | grows_up);
    let protection = args[2] & !(grows_down | grows_up);
    // do_mprotect_pkey's checks, in its order (mm/mprotect.c): both grows
    // flags, or a start that is not page-aligned (EINVAL); a zero length
    // (0); a range that wraps, `PAGE_ALIGN(len)` and `start + len` both
    // modulo 2^64 (ENOMEM); and only then the protection bits, of which
    // arch_validate_prot accepts PROT_READ, PROT_WRITE, PROT_EXEC and
    // PROT_SEM (include/linux/mman.h).
    if grows == grows_down | grows_up || !address.is_multiple_of(PAGE_SIZE) {
        return MprotectOutcome::nothing(negative_errno(libc::EINVAL));
    }
    if requested_length == 0 {
        return MprotectOutcome::nothing(0);
    }
    let length = requested_length.wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    if address.wrapping_add(length) <= address {
        return MprotectOutcome::nothing(negative_errno(libc::ENOMEM));
    }
    if protection & !(MMAP_PROT_BITS | PROT_SEM) != 0 {
        return MprotectOutcome::nothing(negative_errno(libc::EINVAL));
    }
    if grows != 0 {
        // Linux takes the first mapping that ends above the start and begins
        // below the end (vma_find): none is ENOMEM, and so, with
        // PROT_GROWSUP, is one that begins above the start. Either flag then
        // needs a mapping that grows that way, and no mapping here does
        // (EINVAL). The range may leave the arena or a window, which `query`
        // answers as a whole, so the search does not depend on it.
        let searched = if grows == grows_down {
            length
        } else {
            PAGE_SIZE
        };
        let found = memory.maps_anything(UserAddress::new(address), searched);
        return MprotectOutcome::nothing(negative_errno(if found {
            libc::EINVAL
        } else {
            libc::ENOMEM
        }));
    }
    // PROT_SEM changes no mapping on x86-64: calc_vm_prot_bits drops it.
    let protection = protection & MMAP_PROT_BITS;
    // The protection bits were validated above, so they fit a c_int.
    match memory.protect(address, length, protection as libc::c_int) {
        Ok(()) => MprotectOutcome {
            result: 0,
            applied: length,
        },
        Err(reverie::provider::ProtectError { applied, error }) => MprotectOutcome {
            applied,
            result: match error {
                // An executable ordinary shared-file mapping: the refusal
                // is already recorded as the run's typed capability failure.
                MapError::Unsupported => negative_errno(libc::EIO),
                MapError::AccessDenied => negative_errno(libc::EACCES),
                MapError::Unaddressable | MapError::NotMapped | MapError::Failed => {
                    negative_errno(libc::ENOMEM)
                }
            },
        },
    }
}

pub(super) fn mremap<'a, M: Mappings, S: reverie::provider::AddressSpaceOwner>(
    memory: &'a M,
    edit: &M::Edit<'a>,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    // The source and a MREMAP_FIXED destination are user addresses (a window's,
    // in Linux's layout); the bookkeeping below is by physical address, and the
    // result is the user address of wherever the mapping ends up.
    let user_address = args[0];
    let Some(old_length) = align_up(args[1], PAGE_SIZE) else {
        return negative_errno(libc::EINVAL);
    };
    let Some(new_length) = align_up(args[2], PAGE_SIZE) else {
        return negative_errno(libc::ENOMEM);
    };
    let flags = args[3];
    let allowed_flags = (libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED) as u64;
    if old_length == 0
        || new_length == 0
        || !user_address.is_multiple_of(PAGE_SIZE)
        || flags & !allowed_flags != 0
        || flags & libc::MREMAP_FIXED as u64 != 0 && flags & libc::MREMAP_MAYMOVE as u64 == 0
    {
        return negative_errno(libc::EINVAL);
    }
    let old_address = user_address;
    if !memory.backs(UserAddress::new(old_address), old_length)
        || !memory.is_mapped(UserAddress::new(old_address), old_length)
    {
        return negative_errno(libc::EINVAL);
    }

    if flags & libc::MREMAP_FIXED as u64 == 0 && new_length <= old_length {
        if new_length < old_length {
            let tail = old_address + new_length;
            let Ok(length) = usize::try_from(old_length - new_length) else {
                return negative_errno(libc::ENOMEM);
            };
            if !memory.zero_backed(UserAddress::new(tail), length, false) {
                return negative_errno(libc::EFAULT);
            }
        }
        if !memory.remap_backed(
            UserAddress::new(old_address),
            old_length,
            UserAddress::new(old_address),
            new_length,
        ) {
            return negative_errno(libc::EFAULT);
        }
        return user_address as i64;
    }

    let old_end = old_address + old_length;
    if flags & libc::MREMAP_FIXED as u64 == 0 {
        let Some(new_end) = old_address.checked_add(new_length) else {
            return negative_errno(libc::ENOMEM);
        };
        let extension_length = new_length - old_length;
        // The grown range must stay one run of user addresses: growing across
        // the identity end or a window's end would reach pages with no user
        // address.
        if new_end <= user_cursors(memory).mmap_limit.get()
            && memory.backs(UserAddress::new(user_address), new_length)
            && memory.find_free(
                UserAddress::new(old_end),
                UserAddress::new(new_end),
                extension_length,
                false,
            ) == Some(UserAddress::new(old_end))
        {
            let Ok(extension) = usize::try_from(new_length - old_length) else {
                return negative_errno(libc::ENOMEM);
            };
            let Some(reservation) = memory.begin_remap(UserAddress::new(old_end), extension as u64)
            else {
                return negative_errno(libc::ENOMEM);
            };
            if !memory.zero_backed(UserAddress::new(old_end), extension, false) {
                return negative_errno(libc::ENOMEM);
            }
            if !memory.remap_backed(
                UserAddress::new(old_address),
                old_length,
                UserAddress::new(old_address),
                new_length,
            ) {
                return negative_errno(libc::ENOMEM);
            }
            memory.commit_reservation(reservation);
            edit_user_cursors(memory, edit, |values| {
                values.mmap_next = values.mmap_next.max(UserAddress::new(new_end))
            });
            return user_address as i64;
        }
    }

    if flags & libc::MREMAP_MAYMOVE as u64 == 0 {
        return negative_errno(libc::ENOMEM);
    }
    let destination = if flags & libc::MREMAP_FIXED as u64 != 0 {
        if !memory.backs(UserAddress::new(args[4]), new_length) {
            return negative_errno(libc::EINVAL);
        }
        args[4]
    } else {
        let Some(destination) = find_mremap_destination(memory, state, old_address, new_length)
        else {
            return negative_errno(libc::ENOMEM);
        };
        destination
    };
    let Some(destination_end) = destination.checked_add(new_length) else {
        return negative_errno(libc::ENOMEM);
    };
    if destination < memory.placement().reserved_end.get()
        || !destination.is_multiple_of(PAGE_SIZE)
        || destination_end > user_cursors(memory).mmap_limit.get()
        || destination < old_end && old_address < destination_end
    {
        return negative_errno(libc::EINVAL);
    }

    let copy_length = old_length.min(new_length);
    let Ok(copy_length) = usize::try_from(copy_length) else {
        return negative_errno(libc::ENOMEM);
    };
    let Ok(old_length_usize) = usize::try_from(old_length) else {
        return negative_errno(libc::ENOMEM);
    };
    let Ok(new_length_usize) = usize::try_from(new_length) else {
        return negative_errno(libc::ENOMEM);
    };
    // Refuse a destination the remap below would refuse, before any byte is
    // copied or zeroed.
    if memory.contains_retained_shared(UserAddress::new(destination), new_length_usize) {
        return negative_errno(libc::EFAULT);
    }
    let Some(reservation) = memory.begin_map(UserAddress::new(destination), new_length, false)
    else {
        return negative_errno(libc::EFAULT);
    };
    // A shared anonymous mapping that moves keeps its offsets in its object
    // on Linux; the list of mappings reckons them from where it was made, so
    // it no longer knows them (`mapping_list::MappedObject::SharedAnonymous`).
    for identity in memory.identities_in(UserAddress::new(old_address), old_length) {
        super::mapping_list::MappedObject::note_moved(&identity);
    }
    let mut bytes = vec![0; copy_length];
    if !memory.read_backed(UserAddress::new(old_address), &mut bytes)
        || !memory.zero_backed(UserAddress::new(destination), new_length_usize, false)
        || !memory.write_backed(UserAddress::new(destination), &bytes)
        || !memory.zero_backed(UserAddress::new(old_address), old_length_usize, false)
        || !memory.remap_backed(
            UserAddress::new(old_address),
            old_length,
            UserAddress::new(destination),
            new_length,
        )
    {
        return negative_errno(libc::EFAULT);
    }
    memory.commit_reservation(reservation);
    if flags & libc::MREMAP_FIXED as u64 == 0 {
        edit_user_cursors(memory, edit, |values| {
            values.mmap_next = values.mmap_next.max(UserAddress::new(destination_end))
        });
    }
    destination as i64
}

/// `MADV_GUARD_INSTALL` (Linux 6.13, include/uapi/asm-generic/mman-common.h),
/// which the libc crate does not export for this target.
pub(super) const MADV_GUARD_INSTALL: libc::c_int = 102;
/// `MADV_GUARD_REMOVE` (Linux 6.13).
pub(super) const MADV_GUARD_REMOVE: libc::c_int = 103;

/// Advice whose effect, or whose possible failure, a program can observe and
/// this backend does not implement: what a fork copies or wipes, what a core
/// dump holds, locked-page discards, hole punching, page population and
/// collapse, and injected memory failures. madvise(2) answers it with ENOSYS.
pub(super) const MADVISE_UNIMPLEMENTED: [libc::c_int; 13] = [
    libc::MADV_DONTFORK,
    libc::MADV_DOFORK,
    libc::MADV_DONTDUMP,
    libc::MADV_DODUMP,
    libc::MADV_WIPEONFORK,
    libc::MADV_KEEPONFORK,
    libc::MADV_DONTNEED_LOCKED,
    libc::MADV_REMOVE,
    libc::MADV_POPULATE_READ,
    libc::MADV_POPULATE_WRITE,
    25, // MADV_COLLAPSE
    libc::MADV_HWPOISON,
    libc::MADV_SOFT_OFFLINE,
];

/// Every advice Linux accepts (`madvise_behavior_valid`, mm/madvise.c, v6.9,
/// with every optional advice configured), and the guard-region advice Linux
/// 6.13 added. madvise(2) answers any other value with EINVAL.
pub(super) const MADVISE_KNOWN: [libc::c_int; 27] = [
    libc::MADV_NORMAL,
    libc::MADV_RANDOM,
    libc::MADV_SEQUENTIAL,
    libc::MADV_WILLNEED,
    libc::MADV_DONTNEED,
    libc::MADV_FREE,
    libc::MADV_REMOVE,
    libc::MADV_DONTFORK,
    libc::MADV_DOFORK,
    libc::MADV_MERGEABLE,
    libc::MADV_UNMERGEABLE,
    libc::MADV_HUGEPAGE,
    libc::MADV_NOHUGEPAGE,
    libc::MADV_DONTDUMP,
    libc::MADV_DODUMP,
    libc::MADV_WIPEONFORK,
    libc::MADV_KEEPONFORK,
    libc::MADV_COLD,
    libc::MADV_PAGEOUT,
    libc::MADV_POPULATE_READ,
    libc::MADV_POPULATE_WRITE,
    libc::MADV_DONTNEED_LOCKED,
    25, // MADV_COLLAPSE
    libc::MADV_HWPOISON,
    libc::MADV_SOFT_OFFLINE,
    MADV_GUARD_INSTALL,
    MADV_GUARD_REMOVE,
];

/// Linux's argument checks for madvise(2) (mm/madvise.c): an advice outside
/// [`MADVISE_KNOWN`] is EINVAL, the start must be page aligned, the length is
/// rounded up to whole pages, and a length that rounds to zero or a range
/// that wraps is EINVAL. `Err` holds the refusal, `Ok(None)` stands for a zero
/// length, which succeeds, and otherwise the advice and the rounded range.
fn madvise_arguments(args: &[u64; 6]) -> Result<Option<(libc::c_int, u64, u64)>, i64> {
    let advice = args[2] as libc::c_int;
    if !MADVISE_KNOWN.contains(&advice) {
        return Err(negative_errno(libc::EINVAL));
    }
    let start = args[0];
    if !start.is_multiple_of(PAGE_SIZE) {
        return Err(negative_errno(libc::EINVAL));
    }
    let length = args[1].wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    if args[1] != 0 && length == 0 {
        return Err(negative_errno(libc::EINVAL));
    }
    if start.checked_add(length).is_none() {
        return Err(negative_errno(libc::EINVAL));
    }
    if length == 0 {
        return Ok(None);
    }
    Ok(Some((advice, start, length)))
}

// The mapping flags this backend keeps on the pages
// (`DeclaredMapping::flags`), each for one of Linux's `vm_flags`
// (`include/linux/mm.h`), which the list of mappings reports
// (`vm_flags::line_vm_flags`). Linux merges no two mappings whose flags
// differ, but for the flags that stick to a merged mapping, so the list keeps
// apart lines whose flags differ but for those
// (`mapping_list::STICKY_FLAGS`). First the hints this backend accepts:
// Linux's VM_RAND_READ, VM_SEQ_READ, VM_HUGEPAGE, VM_NOHUGEPAGE (which
// `MAP_STACK` sets too) and VM_MERGEABLE.
pub(crate) const FLAG_RANDOM: u16 = 1;
pub(crate) const FLAG_SEQUENTIAL: u16 = 2;
pub(crate) const FLAG_HUGEPAGE: u16 = 4;
pub(crate) const FLAG_NOHUGEPAGE: u16 = 8;
pub(crate) const FLAG_MERGEABLE: u16 = 16;
/// Linux's `VM_ACCOUNT`: a private mapping charged to the commit limit since
/// it was made writable (`accountable_mapping` in `mm/vma.c`, `mprotect_fixup`
/// in `mm/mprotect.c`). Linux merges no two mappings whose flags differ, so
/// it keeps such a mapping apart from one never writable, as the list of
/// mappings must (`mapping_list`).
pub(crate) const FLAG_ACCOUNT: u16 = 32;
/// Linux's `VM_NORESERVE`: a mapping made with `MAP_NORESERVE`, which is never
/// charged, where Linux honours it (`vm.overcommit_memory` is not 2).
pub(crate) const FLAG_NORESERVE: u16 = 64;
/// `VM_ACCOUNT` may be gone: a private page charged (with `FLAG_ACCOUNT`)
/// that `mprotect(2)` made not writable. Linux takes the charge back then
/// from an anonymous mapping with no `anon_vma` (`mprotect_fixup`), which
/// depends on whether and where the mapping was written, merged and split,
/// none of which the pages hold. The page keeps `FLAG_ACCOUNT`, so the list's
/// lines stay as they were, and a private anonymous line any of whose pages
/// carries this has no flags reported. Making the page writable again
/// charges it, and clears this. Never set on a guarded page (an install
/// prepares the mapping's `anon_vma`) nor in the stack window.
pub(crate) const FLAG_ACCOUNT_UNKNOWN: u16 = 0x80;
/// Linux's `VM_GROWSDOWN`, from `MAP_GROWSDOWN` (`calc_vm_flag_bits`).
pub(crate) const FLAG_GROWSDOWN: u16 = 0x100;
/// Linux's `VM_LOCKED`, from `MAP_LOCKED` (`calc_vm_flag_bits`); a forked
/// child's copy loses it (`dup_mmap` clears `VM_LOCKED_MASK`), and
/// `munlock(2)` and `munlockall(2)` take it from the mappings they unlock
/// (`apply_vma_lock_flags`, `apply_mlockall_flags`). `mlock(2)` and the like
/// are refused, so nothing else sets it.
pub(crate) const FLAG_LOCKED: u16 = 0x200;
/// Linux's `VM_SYNC`, from `MAP_SYNC` (`calc_vm_flag_bits`): every mmap that
/// succeeds with it has the flag.
pub(crate) const FLAG_SYNC: u16 = 0x400;
/// `MAP_HUGETLB`: Linux maps huge pages, with `VM_HUGETLB`, which this
/// backend's pages are not, so no line that carries it has flags reported.
pub(crate) const FLAG_HUGETLB: u16 = 0x800;
/// Linux's `VM_MAYBE_GUARD` (`gu`): a guard was installed in the mapping
/// (`madvise_guard_install` sets it on the whole mapping). It sticks: a
/// split and a fork copy it, and a merged mapping has it if any part had it
/// (`VMA_STICKY_FLAGS`). An install sets it on every page of each line it
/// touches, and before a call can split a line the list's line that has it
/// on some pages gets it on all (`mapping_list::spread_guard_marks`).
pub(crate) const FLAG_MAYBE_GUARD: u16 = 0x1000;

/// The flags Linux gives a new mapping made with `mmap(2)` flags `flags` and
/// protection `prot` (`do_mmap`, `calc_vm_flag_bits` and
/// `accountable_mapping`): `VM_NORESERVE` for `MAP_NORESERVE` unless the
/// host's overcommit mode, as the run captured it (`host`), is 2
/// (`OVERCOMMIT_NEVER`), which ignores it; where the mode is not known, the
/// flag is kept and the line has no flags reported;
/// `VM_ACCOUNT` for a private writable mapping without `VM_NORESERVE`;
/// `VM_GROWSDOWN`, `VM_LOCKED`, `VM_SYNC` and `VM_NOHUGEPAGE` for
/// `MAP_GROWSDOWN`, `MAP_LOCKED`, `MAP_SYNC` and `MAP_STACK` (Linux is
/// built with transparent huge pages: this backend accepts their advice);
/// and [`FLAG_HUGETLB`] for `MAP_HUGETLB`.
pub(crate) fn new_mapping_flags(flags: u64, prot: u64, host: &super::vm_flags::HostVmFacts) -> u16 {
    let noreserve = flags & libc::MAP_NORESERVE as u64 != 0
        && host.overcommit_memory != Some(super::vm_flags::OVERCOMMIT_NEVER);
    let shared = flags & libc::MAP_SHARED as u64 != 0;
    let charge = if noreserve {
        FLAG_NORESERVE
    } else if !shared && prot & libc::PROT_WRITE as u64 != 0 {
        FLAG_ACCOUNT
    } else {
        0
    };
    [
        (libc::MAP_GROWSDOWN, FLAG_GROWSDOWN),
        (libc::MAP_LOCKED, FLAG_LOCKED),
        (libc::MAP_SYNC, FLAG_SYNC),
        (libc::MAP_STACK, FLAG_NOHUGEPAGE),
        (libc::MAP_HUGETLB, FLAG_HUGETLB),
    ]
    .into_iter()
    .filter(|(map, _)| flags & *map as u64 != 0)
    .fold(charge, |bits, (_, flag)| bits | flag)
}

/// The flags a madvise(2) call that this backend accepts as a hint sets and
/// clears on the mappings it covers, as `(start, length, set, clear)` with
/// the range rounded as Linux rounds it (`madvise_vma_behavior`, with
/// `hugepage_madvise` and `ksm_madvise`, Linux 7.1.3). Linux applies it to
/// the mapped part of the range even when it reports a hole. `None` for any
/// other call: advice that acts on the pages without changing the mapping's
/// flags (`MADV_WILLNEED`, `MADV_DONTNEED`, `MADV_FREE`, `MADV_COLD` and
/// `MADV_PAGEOUT`, which Linux applies without `madvise_update_vma`, so
/// they never split a mapping), advice this backend refuses, and arguments
/// Linux refuses.
pub(super) fn madvise_flag_change(args: &[u64; 6]) -> Option<(u64, u64, u16, u16)> {
    let (advice, start, length) = madvise_arguments(args).ok().flatten()?;
    let (set, clear) = match advice {
        libc::MADV_NORMAL => (0, FLAG_RANDOM | FLAG_SEQUENTIAL),
        libc::MADV_RANDOM => (FLAG_RANDOM, FLAG_SEQUENTIAL),
        libc::MADV_SEQUENTIAL => (FLAG_SEQUENTIAL, FLAG_RANDOM),
        libc::MADV_HUGEPAGE => (FLAG_HUGEPAGE, FLAG_NOHUGEPAGE),
        libc::MADV_NOHUGEPAGE => (FLAG_NOHUGEPAGE, FLAG_HUGEPAGE),
        libc::MADV_MERGEABLE => (FLAG_MERGEABLE, 0),
        libc::MADV_UNMERGEABLE => (0, FLAG_MERGEABLE),
        _ => return None,
    };
    Some((start, length, set, clear))
}

/// madvise(2). `MADV_DONTNEED` drops the range's private anonymous pages,
/// which then read as zeros, and leaves shared pages (shared anonymous memory
/// and shared file views) as they are, as Linux keeps their contents. A private
/// copy of a regular file would have to read the file again, which this backend
/// cannot do, so a range holding one is refused with ENOSYS before any page
/// changes. `MADV_GUARD_INSTALL` makes the mapped pages of the range guard
/// pages, whose contents go and which no copy may then access (EFAULT), and
/// `MADV_GUARD_REMOVE` makes them ordinary pages again
/// ([`AddressSpace::guard_install`], [`AddressSpace::guard_remove`]); both
/// apply to the mapped parts of a range with holes and then report ENOMEM, as
/// Linux does. Both are refused with ENOSYS, before any page changes, in a vfork
/// child, and an install also over a private file mapping. Linux also refuses a guard over
/// a locked, huge-page or special mapping (EINVAL, `is_valid_guard_vma`); no
/// mapping here is huge-page or special, and this backend keeps no locked
/// state, so a `MAP_LOCKED` mapping takes a guard where Linux would refuse it
/// (minibeads dh-te1lj). Advice in [`MADVISE_UNIMPLEMENTED`] is refused with
/// ENOSYS. Other
/// advice (the access-pattern hints, `MADV_FREE`, `MADV_COLD`, `MADV_PAGEOUT`,
/// the KSM and huge-page advice) is answered as a hint, which this backend does
/// not act on: success for a mapped range and ENOMEM for one with holes,
/// Linux's answer for advice it applies. Linux may instead refuse some of it
/// for a mapping of the wrong kind (for example `MADV_FREE` on a shared
/// mapping, EINVAL), which this backend does not model. Every advice first gets
/// Linux's argument checks (mm/madvise.c):
/// an advice outside [`MADVISE_KNOWN`] is EINVAL, the start must be page
/// aligned, the length is rounded up to whole pages, and a zero length
/// succeeds.
pub(super) fn madvise<M: AddressSpace>(memory: &M, args: &[u64; 6]) -> i64 {
    let (advice, start, length) = match madvise_arguments(args) {
        Ok(Some(call)) => call,
        Ok(None) => return 0,
        Err(error) => return error,
    };
    if MADVISE_UNIMPLEMENTED.contains(&advice) {
        return negative_errno(libc::ENOSYS);
    }
    if advice == MADV_GUARD_INSTALL || advice == MADV_GUARD_REMOVE {
        let result = if advice == MADV_GUARD_INSTALL {
            memory.guard_install(start, length)
        } else {
            memory.guard_remove(start, length)
        };
        return match result {
            Ok(Discarded { had_holes: true }) => negative_errno(libc::ENOMEM),
            Ok(Discarded { had_holes: false }) => 0,
            // A vfork child, or an install over a private file mapping:
            // refused by name.
            Err(MapError::Unsupported) => negative_errno(libc::ENOSYS),
            Err(_) => negative_errno(libc::EFAULT),
        };
    }
    if advice != libc::MADV_DONTNEED {
        // A hint: Linux applies it to the mapped parts and reports a hole.
        return match memory.query(start, length) {
            RangeState::Mapped => 0,
            _ => negative_errno(libc::ENOMEM),
        };
    }
    // Linux drops private anonymous pages, which then read as zeros.
    match memory.discard(start, length) {
        Ok(Discarded { had_holes: true }) => negative_errno(libc::ENOMEM),
        Ok(Discarded { had_holes: false }) => 0,
        // A private copy of a regular file would have to be read again.
        Err(MapError::Unsupported) => negative_errno(libc::ENOSYS),
        Err(_) => negative_errno(libc::EFAULT),
    }
}

// TODO-HUMAN-REVIEW(PR-145): Review flat guest-memory munlock validation semantics.
pub(super) fn munlock_guest_range<M: AddressSpace>(memory: &M, address: u64, length: u64) -> i64 {
    let Some((page_start, page_length)) = munlock_range(address, length) else {
        return negative_errno(libc::EINVAL);
    };
    if page_length != 0 && !range_is_valid(memory, page_start, page_length) {
        return negative_errno(libc::ENOMEM);
    }
    0
}

/// The whole pages munlock(2) of `[address, address + length)` covers, as
/// Linux rounds them (the start down, the end up), or `None` when they wrap.
pub(super) fn munlock_range(address: u64, length: u64) -> Option<(u64, u64)> {
    let page_start = address & !(PAGE_SIZE - 1);
    let page_offset = address - page_start;
    let page_length =
        length.wrapping_add(page_offset).wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    (page_start.wrapping_add(page_length) >= page_start).then_some((page_start, page_length))
}

/// `mincore(2)` range validation only. Residency is the Tool's decision,
/// because host page residency is nondeterministic: a Tool that answers
/// mincore writes the residency bytes after this call. LinuxEmu keeps
/// Linux's pointer and mapping validation (EINVAL for a bad address or
/// length, ENOMEM for an unmapped range, EFAULT for a vector it cannot
/// write) and leaves the residency bytes untouched, so the Tool's answer
/// is the only one the guest sees. A run with no Tool that answers
/// residency therefore gets no residency bytes from LinuxEmu; that is
/// the named cost of keeping the policy in one place.
pub(super) fn mincore<M: GuestMemoryAccess<Error: crate::RunMemoryError> + AddressSpace>(
    memory: &mut M,
    args: &[u64; 6],
) -> i64 {
    let address = args[0];
    let length = args[1];
    if length == 0 || !address.is_multiple_of(PAGE_SIZE) || !range_is_valid(memory, address, length)
    {
        return negative_errno(libc::EINVAL);
    }
    match memory.query(address, length) {
        RangeState::Mapped => {}
        RangeState::Unaddressable => return negative_errno(libc::EINVAL),
        RangeState::Unmapped | RangeState::Mixed => return negative_errno(libc::ENOMEM),
    }
    // Linux faults a residency vector it cannot write (EFAULT), including
    // one on a PROT_NONE or read-only page, without deciding any residency
    // byte. Probe the whole vector's writability and write nothing.
    let Some(page_count) = length.checked_add(PAGE_SIZE - 1).map(|n| n / PAGE_SIZE) else {
        return negative_errno(libc::ENOMEM);
    };
    let Ok(page_count) = usize::try_from(page_count) else {
        return negative_errno(libc::ENOMEM);
    };
    match memory.accessible_prefix(args[2], page_count, Access::Write) {
        Ok(writable) if writable == page_count => 0,
        _ => negative_errno(libc::EFAULT),
    }
}

/// Dispatches a layout syscall under the memory's allocation transaction,
/// refusing the shared views it may not touch and sending shared files to
/// their own handlers. `rest` runs the ordinary handlers under that
/// transaction.
pub(super) fn execute_layout_syscall<
    'a,
    M: Mappings<Error: crate::RunMemoryError> + AddressSpace,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &'a M,
    state: &mut LoadedStaticElf<S>,
    number: u64,
    args: &[u64; 6],
    capture_output: bool,
    vfork_moves_break: impl FnOnce(&LoadedStaticElf<S>) -> bool,
    rest: impl FnOnce(&mut LoadedStaticElf<S>, &M::Edit<'a>) -> SyscallAction,
) -> SyscallAction {
    // Lock order: allocation transaction -> address-space state -> backing.
    // Individual copy/policy methods take state themselves, so holding state
    // here would recursively lock it. General I/O and futex waits do not hold
    // it; mmap file population retains the existing serialized allocation scope.
    let transaction = memory.begin_edit();
    install_fixture_cursors(memory, &transaction);
    // The memory owns the cursors, so handlers read and write them there
    // under this transaction rather than through a copy in the task.
    // Before any path below can split a line, under the allocation
    // transaction, which every change to the layout holds.
    super::mapping_list::spread_guard_marks(
        memory,
        &super::mapping_list::ImageMapFacts::of(state),
        &super::dispatch::layout_edit_boundaries(
            number,
            args,
            if number == libc::SYS_brk as u64 {
                memory.program_break().unwrap_or(BOOT_RESERVED_END)
            } else {
                0
            },
        )
        .unwrap_or_default(),
    );
    if vfork_moves_break(state) {
        drop(transaction);
        return SyscallAction::Failure(crate::Error::VforkChildCapability {
            operation: "brk in a vfork child",
            reason: super::dispatch::VFORK_CHILD_BREAK_REASON,
        });
    }
    let new_shared_file = number == libc::SYS_mmap as u64
        && args[3] & libc::MAP_ANONYMOUS as u64 == 0
        && args[3] & libc::MAP_SHARED as u64 != 0;
    if number == libc::SYS_mmap as u64 && (new_shared_file || memory.holds_retained_shared()) {
        return match mmap_with_shared_files(memory, state, args, capture_output, transaction) {
            Ok(result) => continue_with(result),
            Err(error) => SyscallAction::Failure(error),
        };
    }
    if number == libc::SYS_munmap as u64
        && memory.contains_retained_shared(
            UserAddress::new(args[0]),
            args[1].try_into().unwrap_or(usize::MAX),
        )
    {
        return match munmap_shared_file(memory, args[0], args[1], transaction) {
            Ok(result) => continue_with(result),
            Err(error) => SyscallAction::Failure(error),
        };
    }
    // Each check runs once for any retained shared view and once for an
    // ordinary file alone, which names the refusal.
    let touches_remap = |contains: fn(&M, u64, usize) -> bool| {
        number == libc::SYS_mremap as u64
            && super::shared_file::remap_requires_shared_capability(memory, state, args, contains)
    };
    // Growth needs no check here: brk refuses growth that reaches any
    // mapping, a shared file view included, before it changes anything, and
    // returns the old break as Linux does.
    let touches_brk = |contains: fn(&M, u64, usize) -> bool| {
        number == libc::SYS_brk as u64
            && args[0] >= BOOT_RESERVED_END.max(state.mm.min_break)
            && args[0] < user_cursors(memory).program_break.get()
            && {
                // Shrinking retires mappings. Check the exact page-rounded
                // interval used by brk, before its legacy errno adapter could
                // hide a shared-file capability refusal as the old break value.
                match (
                    align_up(args[0], PAGE_SIZE),
                    align_up(user_cursors(memory).program_break.get(), PAGE_SIZE),
                ) {
                    (Some(start), Some(end)) if end > start => {
                        memory.backs(UserAddress::new(start), end - start)
                            && contains(
                                memory,
                                start,
                                (end - start).try_into().unwrap_or(usize::MAX),
                            )
                    }
                    _ => false,
                }
            }
    };
    let touches_file_remap =
        touches_remap(|m, a, l| m.contains_retained_shared(UserAddress::new(a), l));
    let touches_file_brk =
        touches_brk(|m, a, l| m.contains_retained_shared(UserAddress::new(a), l));
    if touches_file_remap || touches_file_brk {
        let ordinary_file =
            touches_remap(|m, a, l| m.range_holds_shared_file(UserAddress::new(a), l))
                || touches_brk(|m, a, l| m.range_holds_shared_file(UserAddress::new(a), l));
        drop(transaction);
        return SyscallAction::Failure(crate::Error::SharedFileCapability {
            operation: if touches_file_remap { "mremap" } else { "brk" },
            reason: if ordinary_file {
                "this layout operation intersects an ordinary shared-file view"
            } else {
                "this layout operation intersects a fork-shared anonymous view"
            },
        });
    }
    let action = rest(state, &transaction);
    drop(transaction);
    action
}
