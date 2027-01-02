/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The machine a standalone guest is told it runs on.
//!
//! It lives in the core because more than one extension reads it:
//! procfs renders its tables, affinity reports its CPUs and sysinfo
//! will report its memory. A guest that counts `/proc/stat`'s CPU
//! lines and then asks its mask has to get one answer.

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW: Review the configured CPU count and affinity.

/// The machine a guest is told it runs on, as plain caller-rendered
/// values. Every time-derived or host-derived string (the kernel
/// banner, version, command line, boot ID) arrives already rendered by
/// the caller; this crate reads no clock and no host state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixedMachine {
    /// `/proc/version` without its newline, e.g.
    /// `Linux version 5.2.0 #1 SMP ...`.
    pub banner: String,
    /// `/proc/cmdline` without its newline.
    pub command_line: String,
    /// The kernel release (`uname` release, `kernel/osrelease`).
    pub release: String,
    /// The kernel name (`uname` sysname, `kernel/ostype`).
    pub sysname: String,
    /// The kernel version string (`uname` version, `kernel/version`),
    /// without its newline.
    pub version: String,
    /// `kernel/random/boot_id`, without its newline.
    pub boot_id: String,
    /// `kernel/random/entropy_avail`.
    pub entropy_avail: u32,
    /// `kernel/overflowuid`.
    pub overflow_uid: u32,
    /// `kernel/overflowgid`.
    pub overflow_gid: u32,
    /// `kernel/pid_max`.
    pub pid_max: u32,
    /// `kernel/cap_last_cap`.
    pub cap_last_cap: u32,
    /// `vm/overcommit_memory`.
    pub overcommit_memory: u32,
    /// `vm/max_map_count`.
    pub max_map_count: u32,
    /// `vm/mmap_min_addr`.
    pub mmap_min_addr: u64,
    /// `fs/file-max` (and `fs/file-nr`'s third field).
    pub file_max: u64,
    /// `fs/aio-max-nr`.
    pub aio_max_nr: u64,
    /// `fs/pipe-max-size`, and the capacity every standalone pipe
    /// starts with. Two pages is what a tool-hosted run pins, so a
    /// program sees the same blocking behaviour in both.
    pub pipe_max_size: u32,
    /// The number of CPUs the per-CPU tables render.
    pub cpus: u32,
    /// The memory size in bytes `/proc/meminfo` reports.
    pub memory: u64,
}

impl Default for FixedMachine {
    fn default() -> Self {
        Self::standalone()
    }
}

impl FixedMachine {
    /// The machine a standalone run gets when its caller configures
    /// none: one CPU and the memory the loader maps. The count is
    /// fixed rather than the launcher's, which would invite a build
    /// to start as many jobs as the host has CPUs.
    pub fn standalone() -> Self {
        Self {
            banner: "Linux version 6.0.0 #1 SMP".to_string(),
            command_line: String::new(),
            release: "6.0.0".to_string(),
            sysname: "Linux".to_string(),
            version: "#1 SMP".to_string(),
            boot_id: "00000000-0000-4000-8000-000000000000".to_string(),
            entropy_avail: 256,
            overflow_uid: 65534,
            overflow_gid: 65534,
            pid_max: 4194304,
            cap_last_cap: 40,
            overcommit_memory: 0,
            max_map_count: 65530,
            mmap_min_addr: 65536,
            file_max: 1 << 20,
            aio_max_nr: 65536,
            pipe_max_size: 8192,
            cpus: 1,
            memory: 2 * 1024 * 1024 * 1024,
        }
    }
}
