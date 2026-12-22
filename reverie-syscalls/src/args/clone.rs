/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use core::fmt;

use serde::Deserialize;
use serde::Serialize;

use crate::AddrMut;
use crate::Displayable;
use crate::Errno;
use crate::FromToRaw;
use crate::MemoryAccess;

/// Widens a `c_int` clone flag value to the `u64` of `CloneFlags` through `u32`. A
/// value with bit 31 set (libc's and nix's `CLONE_IO`, `0x80000000`) is negative as
/// a `c_int`, and a plain `as u64` would sign-extend it over bits 31-63. Every libc
/// constant below and the conversion from nix's flags go through it, so no flag can
/// be sign-extended; zero extension matches the kernel's `lower_32_bits` of a
/// legacy `clone` flags word.
const fn clone_bits(bits: libc::c_int) -> u64 {
    bits as u32 as u64
}

bitflags::bitflags! {
    /// Flags used with the `clone`, `clone3`, or `unshare` syscalls.
    #[derive(Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Clone, Copy)]
    pub struct CloneFlags: u64 {
        /// set if VM shared between processes
        const CLONE_VM = clone_bits(libc::CLONE_VM);
        /// set if fs info shared between processes
        const CLONE_FS = clone_bits(libc::CLONE_FS);
        /// set if open files shared between processes
        const CLONE_FILES = clone_bits(libc::CLONE_FILES);
        /// set if signal handlers and blocked signals shared
        const CLONE_SIGHAND = clone_bits(libc::CLONE_SIGHAND);
        /// set if we want to let tracing continue on the child too
        const CLONE_PTRACE = clone_bits(libc::CLONE_PTRACE);
        /// set if the parent wants the child to wake it up on mm_release
        const CLONE_VFORK = clone_bits(libc::CLONE_VFORK);
        /// set if we want to have the same parent as the cloner
        const CLONE_PARENT = clone_bits(libc::CLONE_PARENT);
        /// Same thread group?
        const CLONE_THREAD = clone_bits(libc::CLONE_THREAD);
        /// New mount namespace group
        const CLONE_NEWNS = clone_bits(libc::CLONE_NEWNS);
        /// share system V SEM_UNDO semantics
        const CLONE_SYSVSEM = clone_bits(libc::CLONE_SYSVSEM);
        /// create a new TLS for the child
        const CLONE_SETTLS = clone_bits(libc::CLONE_SETTLS);
        /// set the TID in the parent
        const CLONE_PARENT_SETTID = clone_bits(libc::CLONE_PARENT_SETTID);
        /// clear the TID in the child
        const CLONE_CHILD_CLEARTID = clone_bits(libc::CLONE_CHILD_CLEARTID);
        /// Unused, ignored
        const CLONE_DETACHED = clone_bits(libc::CLONE_DETACHED);
        /// set if the tracing process can't force CLONE_PTRACE on this clone
        const CLONE_UNTRACED = clone_bits(libc::CLONE_UNTRACED);
        /// set the TID in the child
        const CLONE_CHILD_SETTID = clone_bits(libc::CLONE_CHILD_SETTID);
        /// New cgroup namespace
        const CLONE_NEWCGROUP = clone_bits(libc::CLONE_NEWCGROUP);
        /// New utsname namnespace
        const CLONE_NEWUTS = clone_bits(libc::CLONE_NEWUTS);
        /// New ipc namespace
        const CLONE_NEWIPC = clone_bits(libc::CLONE_NEWIPC);
        /// New user namespace
        const CLONE_NEWUSER = clone_bits(libc::CLONE_NEWUSER);
        /// New pid namespace
        const CLONE_NEWPID = clone_bits(libc::CLONE_NEWPID);
        /// New network namespace
        const CLONE_NEWNET = clone_bits(libc::CLONE_NEWNET);
        /// Clone io context. libc's value is a negative `c_int` (0x80000000), so
        /// it is widened by `clone_bits`.
        const CLONE_IO = clone_bits(libc::CLONE_IO);
        /// Set if a pidfd should be placed in parent.
        const CLONE_PIDFD = 0x00001000;
        /// Clear any signal handler and reset to SIG_DFL. Only used with clone3.
        const CLONE_CLEAR_SIGHAND = 0x100000000;
        /// Clone into a specific cgroup given the right permissions. Only used with clone3.
        const CLONE_INTO_CGROUP = 0x200000000;
        /// New time namespace
        const CLONE_NEWTIME	= 0x00000080;
        /// Get signaled when the child exits.
        const SIGCHLD = clone_bits(libc::SIGCHLD);
    }
}

impl Displayable for CloneFlags {
    fn fmt<M: MemoryAccess>(
        &self,
        _memory: &M,
        _outputs: bool,
        f: &mut fmt::Formatter,
    ) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl FromToRaw for CloneFlags {
    fn from_raw(raw: usize) -> Self {
        Self::from_bits_retain(raw as u64)
    }

    fn into_raw(self) -> usize {
        self.bits() as usize
    }
}

impl From<nix::sched::CloneFlags> for CloneFlags {
    fn from(flags: nix::sched::CloneFlags) -> Self {
        CloneFlags::from_bits_retain(clone_bits(flags.bits()))
    }
}

/// libc does not contain the definition of `clone_args`.
///
/// See `linux/include/uapi/linux/sched.h`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(C, align(8))]
pub struct CloneArgs {
    /// Flags for the new process as listed above. All flags are valid except
    /// for CSIGNAL and CLONE_DETACHED.
    pub flags: CloneFlags,
    /// If CLONE_PIDFD is set, a pidfd will be returned in this argument.
    pub pidfd: u64,
    /// If CLONE_CHILD_SETTID is set, the TID of the child process will be
    /// returned in the child's memory.
    pub child_tid: u64,
    /// If CLONE_PARENT_SETTID is set, the TID of the child process will be
    /// returned in the parent's memory.
    pub parent_tid: u64,
    /// The exit_signal the parent process will be sent when the child exits.
    pub exit_signal: u64,
    /// Specify the location of the stack for the child process. Note, @stack is
    /// expected to point to the lowest address. The stack direction will be
    /// determined by the kernel and set up appropriately based on @stack_size.
    pub stack: u64,
    /// The size of the stack for the child process.
    pub stack_size: u64,
    /// If CLONE_SETTLS is set, the tls descriptor is set to tls.
    pub tls: u64,
    /// Pointer to an array of type *pid_t. The size of the array is defined
    /// using @set_tid_size. This array is used to select PIDs/TIDs for newly
    /// created processes. The first element in this defines the PID in the most
    /// nested PID namespace. Each additional element in the array defines the
    /// PID in the parent PID namespace of the original PID namespace. If the
    /// array has less entries than the number of currently nested PID
    /// namespaces only the PIDs in the corresponding namespaces are set.
    pub set_tid: u64,
    /// This defines the size of the array referenced in @set_tid. This cannot
    /// be larger than the kernel's limit of nested PID namespaces.
    pub set_tid_size: u64,
    /// If CLONE_INTO_CGROUP is specified set this to a file descriptor for the
    /// cgroup.
    pub cgroup: u64,
    // This struct is versioned by size and may grow in the future.
}

// These pin `CloneArgs` as eleven `u64`s with no padding (`CloneFlags` is one
// `u64` wide), which the unchecked read of `CloneArgs` in reverie-ptrace's
// tests/syscall_run_as_another.rs relies on. They also make the `[u64; 11]`
// read in `CloneArgs::read_from` cover the same bytes as a `CloneArgs` read.
const _: () = assert!(core::mem::size_of::<CloneFlags>() == 8);
const _: () = assert!(core::mem::size_of::<CloneArgs>() == 11 * 8);

impl CloneArgs {
    /// Reads a `CloneArgs` from guest memory without an unchecked read: the
    /// same 88 bytes are read as `[u64; 11]` (asserted above to be the
    /// struct's size), and the struct is rebuilt field by field. `flags` keeps
    /// unknown bits, as the kernel's `u64` does.
    pub(crate) fn read_from<M: MemoryAccess>(
        memory: &M,
        addr: AddrMut<'_, CloneArgs>,
    ) -> Result<Self, Errno> {
        let [
            flags,
            pidfd,
            child_tid,
            parent_tid,
            exit_signal,
            stack,
            stack_size,
            tls,
            set_tid,
            set_tid_size,
            cgroup,
        ] = memory.read_value(addr.cast::<[u64; 11]>())?;
        Ok(Self {
            flags: CloneFlags::from_bits_retain(flags),
            pidfd,
            child_tid,
            parent_tid,
            exit_signal,
            stack,
            stack_size,
            tls,
            set_tid,
            set_tid_size,
            cgroup,
        })
    }
}

impl Displayable for CloneArgs {
    fn fmt<M: MemoryAccess>(
        &self,
        _memory: &M,
        _outputs: bool,
        f: &mut fmt::Formatter,
    ) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CLONE_IO` is bit 31 alone, so a clone3 flags word with only bit 31
    /// set contains it.
    #[test]
    fn clone_io_is_bit_31_alone() {
        assert_eq!(CloneFlags::CLONE_IO.bits(), 1 << 31);
        let word: u64 = 1 << 31;
        assert!(CloneFlags::from_bits_retain(word).contains(CloneFlags::CLONE_IO));
        assert_eq!(CloneFlags::from_bits(word), Some(CloneFlags::CLONE_IO));
    }

    /// No flag is named at or above bit 34, so each such bit stays unknown:
    /// `from_bits` refuses it and `from_bits_truncate` drops it.
    #[test]
    fn bits_above_the_clone3_flags_are_unknown() {
        assert_eq!(CloneFlags::all().bits() >> 34, 0);
        for bit in 34..64 {
            let word: u64 = 1 << bit;
            assert_eq!(CloneFlags::from_bits(word), None, "bit {bit}");
            assert!(CloneFlags::from_bits_truncate(word).is_empty(), "bit {bit}");
        }
    }

    /// The clone3-only flags at bits 32 and 33 stay named.
    #[test]
    fn the_clone3_high_flags_stay_named() {
        assert_eq!(CloneFlags::CLONE_CLEAR_SIGHAND.bits(), 1 << 32);
        assert_eq!(CloneFlags::CLONE_INTO_CGROUP.bits(), 1 << 33);
        assert_eq!(
            CloneFlags::from_bits(1 << 32),
            Some(CloneFlags::CLONE_CLEAR_SIGHAND)
        );
        assert_eq!(
            CloneFlags::from_bits(1 << 33),
            Some(CloneFlags::CLONE_INTO_CGROUP)
        );
    }

    /// nix's `CLONE_IO`, a negative `c_int`, converts to bit 31 alone: a legacy
    /// clone with `CLONE_IO` must not read as the clone3-only high flags.
    #[test]
    fn nix_clone_io_converts_to_bit_31_alone() {
        let flags = CloneFlags::from(nix::sched::CloneFlags::CLONE_IO);
        assert_eq!(flags.bits(), 1 << 31);
        assert_eq!(flags, CloneFlags::CLONE_IO);
        assert!(!flags.contains(CloneFlags::CLONE_CLEAR_SIGHAND));
    }

    #[test]
    fn check_size() {
        // Make sure our struct is packed and aligned correctly.
        // size_of = #fields * alignment
        assert_eq!(core::mem::size_of::<CloneArgs>(), 11 * 8);
        assert_eq!(core::mem::align_of::<CloneArgs>(), 8);
    }

    /// `read_from` rebuilds every field from the bytes in memory and keeps a
    /// flag bit that `CloneFlags` does not name. Each field holds a distinct
    /// value, so a swapped or dropped field fails.
    #[test]
    fn read_from_rebuilds_every_field_and_keeps_unknown_flags() {
        let unknown_flag: u64 = 1 << 40;
        let flags = unknown_flag | libc::CLONE_VM as u64;
        let raw: [u64; 11] = [flags, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let addr = AddrMut::from_ptr(raw.as_ptr().cast::<CloneArgs>())
            .expect("a stack array's address is not null");

        let args = CloneArgs::read_from(&crate::LocalMemory::new(), addr)
            .expect("reading this process's own stack succeeds");

        assert_eq!(
            args,
            CloneArgs {
                flags: CloneFlags::from_bits_retain(flags),
                pidfd: 2,
                child_tid: 3,
                parent_tid: 4,
                exit_signal: 5,
                stack: 6,
                stack_size: 7,
                tls: 8,
                set_tid: 9,
                set_tid_size: 10,
                cgroup: 11,
            }
        );
        assert_eq!(
            args.flags.bits() & unknown_flag,
            unknown_flag,
            "an unnamed flag bit should survive the read"
        );
    }
}
