//! Sealed inherited bootstrap shared by preload launchers and guest constructors.
//!
//! This module has no dependency on the optional host launcher. The legacy
//! protocol bytes and environment names are retained for existing consumers.

use std::ffi::OsString;
#[cfg(feature = "launcher")]
use std::fs::File;
use std::io;
#[cfg(feature = "launcher")]
use std::io::Write;
use std::mem::MaybeUninit;
#[cfg(feature = "launcher")]
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
#[cfg(feature = "launcher")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::ffi::OsStringExt;
#[cfg(feature = "launcher")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;

/// Environment variable naming the tool-specific preload DSO for a backend run.
pub const TOOL_PRELOAD_ENV: &str = "REVERIE_LITEINST_TOOL_PRELOAD";
/// Environment variable passed to legacy tool preloads with the coordinator path.
///
/// The tool-data launcher uses a sealed inherited bootstrap instead.
pub const COORDINATOR_ENV: &str = "REVERIE_LITEINST_COORDINATOR";
/// Environment variable naming the optional, stats-only coordinator socket.
pub const STATS_COORDINATOR_ENV: &str = "REVERIE_LITEINST_STATS_COORDINATOR";
/// Environment variable selecting whether an in-guest Tool patches syscall
/// sites (reverie-liteinst's `SITE_PATCHING_ENV`). A launcher that sends tool
/// data moves it from the command into the bootstrap (version 3), so the
/// runtime honors it and the guest does not see it.
pub const SITE_PATCHING_ENV: &str = "REVERIE_LITEINST_SITE_PATCHING";

const PRELOAD_BOOTSTRAP_MAGIC: &[u8; 16] = b"REVERIE-LI-V1\0\0\0";
const PRELOAD_BOOTSTRAP_HEADER_BYTES: usize = PRELOAD_BOOTSTRAP_MAGIC.len() + 4;
/// Version 2 adds the statistics coordinator's path after the Tool
/// coordinator's, so it need not travel in the guest's environment, where the
/// kernel copies it onto the initial stack and into `/proc/self/environ`.
const PRELOAD_BOOTSTRAP_MAGIC_V2: &[u8; 16] = b"REVERIE-LI-V2\0\0\0";
const PRELOAD_BOOTSTRAP_HEADER_BYTES_V2: usize = PRELOAD_BOOTSTRAP_MAGIC_V2.len() + 6;
/// Version 3 adds the site-patching selection, as one byte after the three
/// lengths: 0 unset, 1 on, 2 off. Its statistics path may be empty (none).
const PRELOAD_BOOTSTRAP_MAGIC_V3: &[u8; 16] = b"REVERIE-LI-V3\0\0\0";
const PRELOAD_BOOTSTRAP_HEADER_BYTES_V3: usize = PRELOAD_BOOTSTRAP_MAGIC_V3.len() + 7;
/// Version 4 adds nine lifecycle bytes after the site-patching byte:
/// presence (0 absent, 1 root, 2 child), then table and pipe descriptors.
const PRELOAD_BOOTSTRAP_MAGIC_V4: &[u8; 16] = b"REVERIE-LI-V4\0\0\0";
const PRELOAD_BOOTSTRAP_HEADER_BYTES_V4: usize = PRELOAD_BOOTSTRAP_HEADER_BYTES_V3 + 9;
const PRELOAD_BOOTSTRAP_MAX_BYTES: usize = 4096;
/// Version 5 is the bootstrap a process that executes a new image hands to
/// that image's runtime ([`SuccessorRecord`]). Its memfd starts with two
/// pages, so a launcher can map both into the new image from this descriptor
/// in one mapping: page 0, [`SUCCESSOR_GATE_PAGE_BYTES`] long, holds the
/// runtime's gate page; page 1, [`SUCCESSOR_ANSWER_PAGE_BYTES`] long, holds the
/// exec window's answer page ([`SuccessorRecord::answer_page`]), which the
/// window reads at the address after the gate page. The record follows at
/// [`SUCCESSOR_RECORD_OFFSET`]: the version 4 fields, then the successor's.
const PRELOAD_BOOTSTRAP_MAGIC_V5: &[u8; 16] = b"REVERIE-LI-V5\0\0\0";
/// The magic; the coordinator, statistics and tool-data lengths (u16 each);
/// the site-patching byte; version 4's nine lifecycle bytes; the exec
/// socket, runtime and selector lengths (u16 each); the handoff length
/// (u32); the inherited filter count (u32); the guest-filter byte; the
/// Tool-output descriptor (i32, -1 for none).
const PRELOAD_BOOTSTRAP_HEADER_BYTES_V5: usize = PRELOAD_BOOTSTRAP_MAGIC_V5.len() + 35;
/// Page 0 of a version 5 memfd, which holds the gate page.
pub const SUCCESSOR_GATE_PAGE_BYTES: usize = 4096;
/// Page 1 of a version 5 memfd, which holds the exec window's answer page.
pub const SUCCESSOR_ANSWER_PAGE_BYTES: usize = 4096;
/// Where a version 5 record starts in its memfd: after pages 0 and 1.
pub const SUCCESSOR_RECORD_OFFSET: usize = SUCCESSOR_GATE_PAGE_BYTES + SUCCESSOR_ANSWER_PAGE_BYTES;
/// The largest opaque Tool handoff a version 5 record carries.
pub const SUCCESSOR_HANDOFF_MAX_BYTES: usize = 2 * 1024 * 1024;
const PRELOAD_BOOTSTRAP_V5_MAX_BYTES: usize = SUCCESSOR_RECORD_OFFSET
    + PRELOAD_BOOTSTRAP_HEADER_BYTES_V5
    + 6 * u16::MAX as usize
    + SUCCESSOR_HANDOFF_MAX_BYTES;
const _: () = assert!(
    PRELOAD_BOOTSTRAP_MAX_BYTES < SUCCESSOR_RECORD_OFFSET + PRELOAD_BOOTSTRAP_HEADER_BYTES_V5
);

// The answer page's format (page 1 of a version 5 memfd). The exec window
// reads it for a seccomp filter install (`trap/fixed_gates.rs`); the next unit's adoption
// refuses a page outside it ([`answer_page_format_error`]). Every byte not
// named here is zero, bytes 0 to 63 included.

/// The mode byte: [`ANSWER_MODE_UNDECLARED`] or [`ANSWER_MODE_DECLARED`].
pub const ANSWER_MODE_OFFSET: usize = 64;
/// Mode 0, `reverie::FilterInstallAnswer::Undeclared`: the window forwards a
/// filter install, so Linux answers it. Every byte outside the pass action is zero.
pub const ANSWER_MODE_UNDECLARED: u8 = 0;
/// Mode 1, `reverie::FilterInstallAnswer::Declared`: the window answers a
/// filter install Linux would accept with the errnos below.
pub const ANSWER_MODE_DECLARED: u8 = 1;
/// The seccomp filter flags a declared answer admits (u32, little-endian).
pub const ANSWER_FLAGS_ADMITTED_OFFSET: usize = 68;
/// The declared errno for flags outside the admitted ones (u16, little-endian).
pub const ANSWER_FLAGS_ERRNO_OFFSET: usize = 72;
/// The declared errno for a NULL program pointer (u16, little-endian).
pub const ANSWER_NULL_ERRNO_OFFSET: usize = 74;
/// The declared errno for any other seccomp install (u16, little-endian).
pub const ANSWER_SECCOMP_ERRNO_OFFSET: usize = 76;
/// The declared errno for a prctl install (u16, little-endian).
pub const ANSWER_PRCTL_ERRNO_OFFSET: usize = 78;
/// The largest declared errno: Linux returns errnos 1 to 4095. A declared
/// errno is never 0.
pub const ANSWER_ERRNO_MAX: u16 = 4095;
/// The exec window's pass `struct sigaction` (32 bytes), which the writer
/// stamps here: the answer page is where a launcher can name it in the new
/// image, since the checked gate page holds code only.
pub const ANSWER_PASS_ACTION_OFFSET: usize = 128;

/// The pass action's bytes, in kernel `struct sigaction` order.
fn answer_pass_action_bytes() -> [u8; 32] {
    let action = crate::trap::window_pass_sigaction();
    let mut bytes = [0_u8; 32];
    for (index, word) in [action.handler, action.flags, action.restorer, action.mask]
        .iter()
        .enumerate()
    {
        bytes[index * 8..index * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Stamp the window's pass action into an answer page. The writer owns
/// these bytes; a caller's page content there doesn't survive.
pub fn stamp_answer_pass_action(page: &mut [u8; SUCCESSOR_ANSWER_PAGE_BYTES]) {
    page[ANSWER_PASS_ACTION_OFFSET..ANSWER_PASS_ACTION_OFFSET + 32]
        .copy_from_slice(&answer_pass_action_bytes());
}

/// Lifecycle recording the launcher prepared for this guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleBootstrap {
    /// Shared table descriptor, mapped by the guest and kept by the launcher.
    pub table_fd: i32,
    /// Pipe descriptor the guest records through.
    pub pipe_fd: i32,
    /// Whether this guest claims task 0.
    pub root: bool,
}

impl LifecycleBootstrap {
    fn validate(self) -> io::Result<Self> {
        if self.table_fd <= 2 || self.pipe_fd <= 2 || self.table_fd == self.pipe_fd {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lifecycle bootstrap descriptors",
            ));
        }
        Ok(self)
    }
}

/// The statistics coordinator named by the bootstrap this process image took.
static BOOTSTRAP_STATS_COORDINATOR: OnceLock<PathBuf> = OnceLock::new();

/// The site-patching selection of the bootstrap this process image took.
static BOOTSTRAP_SITE_PATCHING: OnceLock<bool> = OnceLock::new();

/// Whether the bootstrap this process image took with
/// [`take_preload_bootstrap`] selected syscall-site patching on (`true`) or
/// off (`false`); `None` when it said nothing. The Tool host prefers it to
/// [`SITE_PATCHING_ENV`].
pub fn bootstrap_site_patching() -> Option<bool> {
    BOOTSTRAP_SITE_PATCHING.get().copied()
}

/// The statistics coordinator's path from the bootstrap this process image
/// took with [`take_preload_bootstrap`], if the launcher sent one. The Tool
/// host prefers it to [`STATS_COORDINATOR_ENV`].
pub fn bootstrap_stats_coordinator() -> Option<&'static std::path::Path> {
    BOOTSTRAP_STATS_COORDINATOR.get().map(PathBuf::as_path)
}

/// The coordinator and tool data of the bootstrap this process image took,
/// which the bootstrap it hands to an image it executes repeats.
static BOOTSTRAP_LAUNCH: OnceLock<(PathBuf, Vec<u8>)> = OnceLock::new();

/// The successor record of the bootstrap this process image took, when the
/// image was executed by a process of the run (version 5).
static BOOTSTRAP_SUCCESSOR: OnceLock<SuccessorRecord> = OnceLock::new();

/// The coordinator path and tool data of the bootstrap this process image
/// took with [`take_preload_bootstrap`], if it took one.
pub fn bootstrap_launch() -> Option<(&'static std::path::Path, &'static [u8])> {
    BOOTSTRAP_LAUNCH
        .get()
        .map(|(coordinator, tool_data)| (coordinator.as_path(), tool_data.as_slice()))
}

/// What the process that executed this image handed to its runtime, if this
/// image's bootstrap was a successor's (version 5): the image is then that
/// process's continuation, not a new process.
pub fn bootstrap_successor() -> Option<&'static SuccessorRecord> {
    BOOTSTRAP_SUCCESSOR.get()
}

// TODO-HUMAN-REVIEW(PR-139): Review the public inherited preload bootstrap contract.
/// Coordinator path and tool-specific bytes consumed by a preload constructor.
pub struct PreloadBootstrap {
    /// Unix-domain socket path for the generic tool coordinator.
    pub coordinator: PathBuf,
    /// Opaque bytes supplied by the tool-specific coordinator launcher.
    pub tool_data: Vec<u8>,
    /// Unix-domain socket path for the statistics coordinator, when the run
    /// collects statistics.
    pub stats_coordinator: Option<PathBuf>,
    /// The launcher's site-patching selection, when it made one.
    pub site_patching: Option<bool>,
    /// Lifecycle recording, when the launcher prepared it.
    pub lifecycle: Option<LifecycleBootstrap>,
    /// What the process that executed this image handed to its runtime
    /// (version 5), or `None` for an image a launcher started.
    pub successor: Option<SuccessorRecord>,
}

/// What a process's runtime hands, across an exec, to the runtime of the image
/// the exec starts (bootstrap version 5), beyond the launcher's own fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessorRecord {
    /// The launcher's exec socket, which the new image's own execs use.
    pub exec_socket: PathBuf,
    /// The runtime library the new image's own execs put in `LD_PRELOAD`.
    pub runtime: PathBuf,
    /// `Seccomp_filters` of the executing process: the filters the new image
    /// inherits, the runtime's own included.
    pub seccomp_filters: u32,
    /// Whether one of those filters is the guest's own (one the runtime admitted).
    pub guest_filter: bool,
    /// The descriptor of the reserved Tool-output socket in the new image, when
    /// the embedder reserved one.
    pub tool_output_fd: Option<i32>,
    /// The executing runtime's snapshot of its settings, in the backend's own
    /// encoding, so the new image does not read them from its environment.
    pub selectors: Vec<u8>,
    /// The Tool's opaque handoff for the new image (`Guest::set_exec_handoff`),
    /// at most [`SUCCESSOR_HANDOFF_MAX_BYTES`]; empty when the Tool set none.
    pub handoff: Vec<u8>,
    /// Page 1 of the memfd, the exec window's answer page for the new image
    /// (`Guest::set_exec_filter_install_answer`): the bytes written, and the
    /// bytes read back. Neither writing nor reading checks its format;
    /// the next unit's adoption does ([`answer_page_format_error`]).
    pub answer_page: Box<[u8; SUCCESSOR_ANSWER_PAGE_BYTES]>,
}

/// Why `page`, an answer page (page 1 of a version 5 bootstrap), is not in
/// its format, or `None` when it is: the pass action at
/// [`ANSWER_PASS_ACTION_OFFSET`] is exactly the window's, and either the
/// mode byte is 0 with every other byte zero, or the mode byte is 1, each
/// of the four errnos is 1 to [`ANSWER_ERRNO_MAX`], and every byte outside
/// the mode byte, the admitted flags and the errnos is zero.
pub fn answer_page_format_error(page: &[u8; SUCCESSOR_ANSWER_PAGE_BYTES]) -> Option<&'static str> {
    if page[ANSWER_PASS_ACTION_OFFSET..ANSWER_PASS_ACTION_OFFSET + 32] != answer_pass_action_bytes()
    {
        return Some("the pass action at offset 128 is not the window's");
    }
    let pass_action =
        |index: usize| (ANSWER_PASS_ACTION_OFFSET..ANSWER_PASS_ACTION_OFFSET + 32).contains(&index);
    let declared_field = |index: usize| {
        index == ANSWER_MODE_OFFSET
            || (ANSWER_FLAGS_ADMITTED_OFFSET..ANSWER_PRCTL_ERRNO_OFFSET + 2).contains(&index)
            || pass_action(index)
    };
    match page[ANSWER_MODE_OFFSET] {
        ANSWER_MODE_UNDECLARED => page
            .iter()
            .enumerate()
            .any(|(index, byte)| *byte != 0 && !pass_action(index))
            .then_some("its mode is undeclared, but a byte outside the pass action is not zero"),
        ANSWER_MODE_DECLARED => {
            let errno_out_of_range = [
                ANSWER_FLAGS_ERRNO_OFFSET,
                ANSWER_NULL_ERRNO_OFFSET,
                ANSWER_SECCOMP_ERRNO_OFFSET,
                ANSWER_PRCTL_ERRNO_OFFSET,
            ]
            .iter()
            .any(|&offset| {
                let errno = u16::from_le_bytes([page[offset], page[offset + 1]]);
                !(1..=ANSWER_ERRNO_MAX).contains(&errno)
            });
            if errno_out_of_range {
                Some("its mode is declared, but an errno is outside 1 to 4095")
            } else if page
                .iter()
                .enumerate()
                .any(|(index, byte)| *byte != 0 && !declared_field(index))
            {
                Some("its mode is declared, but a byte outside the declared fields is not zero")
            } else {
                None
            }
        }
        _ => Some("its mode byte is neither 0 (undeclared) nor 1 (declared)"),
    }
}

// TODO-HUMAN-REVIEW(PR-139): Review the public inherited preload bootstrap consumer.
/// Consumes the inherited generic-tool bootstrap, if one is present.
///
/// # Safety
///
/// Call only from a preload constructor launched by the shared preload launcher; this scans
/// inherited descriptors and consumes only a sealed, protocol-matching memfd.
pub unsafe fn take_preload_bootstrap() -> io::Result<Option<PreloadBootstrap>> {
    let mut found = Vec::new();
    // Listed with raw syscalls: read_dir's opendir would allocate through the
    // guest's malloc.
    for fd in crate::guest::support::open_descriptors()? {
        if fd <= libc::STDERR_FILENO {
            continue;
        }
        match read_preload_bootstrap(fd) {
            Ok(Some(bootstrap)) => {
                found.push((unsafe { OwnedFd::from_raw_fd(fd) }, bootstrap));
            }
            Ok(None) => {}
            Err(error) => {
                let _matching_fd = unsafe { OwnedFd::from_raw_fd(fd) };
                return Err(error);
            }
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => {
            let (_fd, bootstrap) = found.pop().unwrap();
            if let Some(stats) = &bootstrap.stats_coordinator {
                let _ = BOOTSTRAP_STATS_COORDINATOR.set(stats.clone());
            }
            if let Some(site_patching) = bootstrap.site_patching {
                let _ = BOOTSTRAP_SITE_PATCHING.set(site_patching);
            }
            let _ =
                BOOTSTRAP_LAUNCH.set((bootstrap.coordinator.clone(), bootstrap.tool_data.clone()));
            if let Some(successor) = &bootstrap.successor {
                let _ = BOOTSTRAP_SUCCESSOR.set(successor.clone());
            }
            #[cfg(feature = "coordinator-rpc")]
            if let Some(life) = bootstrap.lifecycle {
                let table = crate::r#unsafe::map_lifecycle_table(life.table_fd)?;
                crate::fork::lifecycle_table::install(table, life.pipe_fd)?;
                // The launcher reserves and claims task 0, so the guest
                // doesn't claim it again. An exec ends recording for now:
                // the next image needs a packet carrying its handover.
                if life.root {
                    crate::fork::lifecycle_table::adopt_root();
                }
            }
            #[cfg(not(feature = "coordinator-rpc"))]
            if bootstrap.lifecycle.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "lifecycle table needs coordinator-rpc",
                ));
            }
            Ok(Some(bootstrap))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multiple LiteInst preload bootstraps",
        )),
    }
}

pub(crate) fn read_preload_bootstrap(fd: libc::c_int) -> io::Result<Option<PreloadBootstrap>> {
    let required_seals =
        libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // This runs inside the guest: raw syscalls, not libc's interposable
    // wrappers.
    use crate::trap::raw_syscall6;
    let seals = unsafe {
        raw_syscall6(
            libc::SYS_fcntl,
            [fd as u64, libc::F_GET_SEALS as u64, 0, 0, 0, 0],
        )
    } as libc::c_int;
    if seals < 0 || seals & required_seals != required_seals {
        return Ok(None);
    }

    let mut stat = MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        raw_syscall6(
            libc::SYS_fstat,
            [fd as u64, stat.as_mut_ptr() as u64, 0, 0, 0, 0],
        )
    } != 0
    {
        return Ok(None);
    }
    let size = match usize::try_from(unsafe { stat.assume_init() }.st_size) {
        Ok(size)
            if (PRELOAD_BOOTSTRAP_HEADER_BYTES..=PRELOAD_BOOTSTRAP_MAX_BYTES).contains(&size)
                || (SUCCESSOR_RECORD_OFFSET + PRELOAD_BOOTSTRAP_HEADER_BYTES_V5
                    ..=PRELOAD_BOOTSTRAP_V5_MAX_BYTES)
                    .contains(&size) =>
        {
            size
        }
        _ => return Ok(None),
    };
    let mut packet = vec![0_u8; size];
    let mut done = 0_usize;
    while done < size {
        let read = unsafe {
            raw_syscall6(
                libc::SYS_pread64,
                [
                    fd as u64,
                    packet[done..].as_mut_ptr() as u64,
                    (size - done) as u64,
                    done as u64,
                    0,
                    0,
                ],
            )
        };
        if read <= 0 {
            return Ok(None);
        }
        done += read as usize;
    }
    if size > PRELOAD_BOOTSTRAP_MAX_BYTES {
        return parse_successor_packet(&packet);
    }
    let magic = packet.get(..PRELOAD_BOOTSTRAP_MAGIC.len());
    let (header, version) = if magic == Some(PRELOAD_BOOTSTRAP_MAGIC) {
        (PRELOAD_BOOTSTRAP_HEADER_BYTES, 1)
    } else if magic == Some(PRELOAD_BOOTSTRAP_MAGIC_V2) && size >= PRELOAD_BOOTSTRAP_HEADER_BYTES_V2
    {
        (PRELOAD_BOOTSTRAP_HEADER_BYTES_V2, 2)
    } else if magic == Some(PRELOAD_BOOTSTRAP_MAGIC_V3) && size >= PRELOAD_BOOTSTRAP_HEADER_BYTES_V3
    {
        (PRELOAD_BOOTSTRAP_HEADER_BYTES_V3, 3)
    } else if magic == Some(PRELOAD_BOOTSTRAP_MAGIC_V4) && size >= PRELOAD_BOOTSTRAP_HEADER_BYTES_V4
    {
        (PRELOAD_BOOTSTRAP_HEADER_BYTES_V4, 4)
    } else {
        return Ok(None);
    };

    let lengths = &packet[PRELOAD_BOOTSTRAP_MAGIC.len()..header];
    let length =
        |index: usize| u16::from_le_bytes([lengths[2 * index], lengths[2 * index + 1]]) as usize;
    let path_len = length(0);
    let (stats_len, data_len) = if version == 1 {
        (0, length(1))
    } else {
        (length(1), length(2))
    };
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid LiteInst preload bootstrap lengths",
        )
    };
    let site_patching = match (version, lengths.get(6)) {
        (3 | 4, Some(0)) | (1 | 2, None) => None,
        (3 | 4, Some(1)) => Some(true),
        (3 | 4, Some(2)) => Some(false),
        _ => return Err(invalid()),
    };
    if packet.len() != header + path_len + stats_len + data_len
        || path_len == 0
        || (version == 2 && stats_len == 0)
    {
        return Err(invalid());
    }
    let lifecycle = match (version, lengths.get(7)) {
        (1..=3, None) => None,
        (4, Some(presence @ (1 | 2))) => Some(
            LifecycleBootstrap {
                table_fd: i32::from_le_bytes(lengths[8..12].try_into().unwrap()),
                pipe_fd: i32::from_le_bytes(lengths[12..16].try_into().unwrap()),
                root: *presence == 1,
            }
            .validate()?,
        ),
        _ => return Err(invalid()),
    };
    if let Some(lifecycle) = lifecycle {
        if lifecycle.table_fd == fd || lifecycle.pipe_fd == fd {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "lifecycle bootstrap names the packet descriptor itself",
            ));
        }
        for fd in [lifecycle.table_fd, lifecycle.pipe_fd] {
            if !crate::r#unsafe::descriptor_is_open(fd) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "lifecycle bootstrap names a descriptor that isn't open",
                ));
            }
        }
    }
    let path_end = header + path_len;
    let stats_end = path_end + stats_len;
    Ok(Some(PreloadBootstrap {
        coordinator: PathBuf::from(OsString::from_vec(packet[header..path_end].to_vec())),
        tool_data: packet[stats_end..].to_vec(),
        stats_coordinator: (stats_len > 0)
            .then(|| PathBuf::from(OsString::from_vec(packet[path_end..stats_end].to_vec()))),
        site_patching,
        lifecycle,
        successor: None,
    }))
}

/// Decode a version 5 packet: the gate page, the answer page, then the record.
/// `Ok(None)` when the record does not carry the version 5 magic;
/// `InvalidData` when it does but its fields are inconsistent. The answer
/// page is taken as it is; the next unit's adoption checks it.
fn parse_successor_packet(packet: &[u8]) -> io::Result<Option<PreloadBootstrap>> {
    let Some(record) = packet.get(SUCCESSOR_RECORD_OFFSET..) else {
        return Ok(None);
    };
    let Ok(answer_page) = <[u8; SUCCESSOR_ANSWER_PAGE_BYTES]>::try_from(
        &packet[SUCCESSOR_GATE_PAGE_BYTES..SUCCESSOR_RECORD_OFFSET],
    ) else {
        return Ok(None);
    };
    if record.get(..PRELOAD_BOOTSTRAP_MAGIC_V5.len()) != Some(PRELOAD_BOOTSTRAP_MAGIC_V5)
        || record.len() < PRELOAD_BOOTSTRAP_HEADER_BYTES_V5
    {
        return Ok(None);
    }
    let invalid = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid LiteInst successor bootstrap: {what}"),
        )
    };
    let fields = &record[PRELOAD_BOOTSTRAP_MAGIC_V5.len()..PRELOAD_BOOTSTRAP_HEADER_BYTES_V5];
    let u16_at = |offset: usize| u16::from_le_bytes([fields[offset], fields[offset + 1]]) as usize;
    let u32_at = |offset: usize| {
        u32::from_le_bytes([
            fields[offset],
            fields[offset + 1],
            fields[offset + 2],
            fields[offset + 3],
        ])
    };
    let path_len = u16_at(0);
    let stats_len = u16_at(2);
    let data_len = u16_at(4);
    let site_patching = match fields[6] {
        0 => None,
        1 => Some(true),
        2 => Some(false),
        _ => return Err(invalid("site-patching byte")),
    };
    // Version 4's lifecycle bytes ride here so a guest recorder won't need
    // a new version, but no guest recorder exists yet, so a successor that
    // names one is refused by name rather than half-honoured.
    if fields[7] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "successor lifecycle bootstrap has no guest install yet",
        ));
    }
    if fields[8..16].iter().any(|byte| *byte != 0) {
        return Err(invalid("lifecycle descriptors without a lifecycle"));
    }
    let exec_len = u16_at(16);
    let runtime_len = u16_at(18);
    let selectors_len = u16_at(20);
    let handoff_len = u32_at(22) as usize;
    let seccomp_filters = u32_at(26);
    let guest_filter = match fields[30] {
        0 => false,
        1 => true,
        _ => return Err(invalid("guest-filter byte")),
    };
    let tool_output_fd = match u32_at(31) as i32 {
        -1 => None,
        fd if fd >= 0 => Some(fd),
        _ => return Err(invalid("Tool-output descriptor")),
    };
    if path_len == 0 || exec_len == 0 || runtime_len == 0 {
        return Err(invalid("empty path"));
    }
    if handoff_len > SUCCESSOR_HANDOFF_MAX_BYTES {
        return Err(invalid("handoff length"));
    }
    let lengths = [
        path_len,
        stats_len,
        data_len,
        exec_len,
        runtime_len,
        selectors_len,
        handoff_len,
    ];
    if record.len() != PRELOAD_BOOTSTRAP_HEADER_BYTES_V5 + lengths.iter().sum::<usize>() {
        return Err(invalid("lengths"));
    }
    let mut parts = Vec::with_capacity(lengths.len());
    let mut start = PRELOAD_BOOTSTRAP_HEADER_BYTES_V5;
    for length in lengths {
        parts.push(&record[start..start + length]);
        start += length;
    }
    let path = |bytes: &[u8]| PathBuf::from(OsString::from_vec(bytes.to_vec()));
    Ok(Some(PreloadBootstrap {
        coordinator: path(parts[0]),
        stats_coordinator: (stats_len > 0).then(|| path(parts[1])),
        tool_data: parts[2].to_vec(),
        site_patching,
        lifecycle: None,
        successor: Some(SuccessorRecord {
            exec_socket: path(parts[3]),
            runtime: path(parts[4]),
            seccomp_filters,
            guest_filter,
            tool_output_fd,
            selectors: parts[5].to_vec(),
            handoff: parts[6].to_vec(),
            answer_page: Box::new(answer_page),
        }),
    }))
}

/// Build the sealed version 5 bootstrap that a process executing a new image
/// hands to that image's runtime: `gate_page` (exactly
/// [`SUCCESSOR_GATE_PAGE_BYTES`], the runtime's gate page) at offset 0,
/// `successor.answer_page` (page 1, with the window's pass action stamped
/// at [`ANSWER_PASS_ACTION_OFFSET`]) after it, then, at
/// [`SUCCESSOR_RECORD_OFFSET`], the launcher's fields this image took and
/// `successor`.
///
/// The memfd is executable (`MFD_EXEC`), so a launcher can map its first two
/// pages with `PROT_EXEC`, sealed against writes and resizing, and not
/// close-on-exec, so the new image inherits it; the caller places the
/// descriptor. Raw syscalls only: this runs inside the guest.
pub fn create_successor_bootstrap(
    coordinator: &std::path::Path,
    stats: Option<&std::path::Path>,
    site_patching: Option<bool>,
    lifecycle: Option<LifecycleBootstrap>,
    tool_data: &[u8],
    successor: &SuccessorRecord,
    gate_page: &[u8],
) -> io::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt as _;

    if lifecycle.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "successor lifecycle bootstrap has no guest install yet",
        ));
    }
    if successor.tool_output_fd.is_some_and(|fd| fd < 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the Tool-output descriptor is negative",
        ));
    }
    let too_long = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("LiteInst successor bootstrap: {what} exceeds its limit"),
        )
    };
    if gate_page.len() != SUCCESSOR_GATE_PAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LiteInst successor bootstrap: the gate page is not one page",
        ));
    }
    let path = coordinator.as_os_str().as_bytes();
    let stats = stats.map_or(&[][..], |stats| stats.as_os_str().as_bytes());
    let exec_socket = successor.exec_socket.as_os_str().as_bytes();
    let runtime = successor.runtime.as_os_str().as_bytes();
    if path.is_empty() || exec_socket.is_empty() || runtime.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LiteInst successor bootstrap: a path is empty",
        ));
    }
    let short = |bytes: &[u8], what: &str| {
        u16::try_from(bytes.len())
            .map(u16::to_le_bytes)
            .map_err(|_| too_long(what))
    };
    if successor.handoff.len() > SUCCESSOR_HANDOFF_MAX_BYTES {
        return Err(too_long("the Tool handoff"));
    }
    let mut record = Vec::with_capacity(
        PRELOAD_BOOTSTRAP_HEADER_BYTES_V5
            + path.len()
            + stats.len()
            + tool_data.len()
            + exec_socket.len()
            + runtime.len()
            + successor.selectors.len()
            + successor.handoff.len(),
    );
    record.extend_from_slice(PRELOAD_BOOTSTRAP_MAGIC_V5);
    record.extend_from_slice(&short(path, "the coordinator path")?);
    record.extend_from_slice(&short(stats, "the statistics path")?);
    record.extend_from_slice(&short(tool_data, "the tool data")?);
    record.push(match site_patching {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    });
    // Version 4's nine lifecycle bytes, absent: the refusal above is why.
    record.extend_from_slice(&[0; 9]);
    record.extend_from_slice(&short(exec_socket, "the exec socket path")?);
    record.extend_from_slice(&short(runtime, "the runtime path")?);
    record.extend_from_slice(&short(&successor.selectors, "the selectors")?);
    record.extend_from_slice(&(successor.handoff.len() as u32).to_le_bytes());
    record.extend_from_slice(&successor.seccomp_filters.to_le_bytes());
    record.push(u8::from(successor.guest_filter));
    record.extend_from_slice(&successor.tool_output_fd.unwrap_or(-1).to_le_bytes());
    for part in [
        path,
        stats,
        tool_data,
        exec_socket,
        runtime,
        &successor.selectors[..],
        &successor.handoff[..],
    ] {
        record.extend_from_slice(part);
    }
    let mut answer_page = *successor.answer_page;
    stamp_answer_pass_action(&mut answer_page);
    crate::r#unsafe::sealed_memfd(&[
        (0, gate_page),
        (SUCCESSOR_GATE_PAGE_BYTES, &answer_page[..]),
        (SUCCESSOR_RECORD_OFFSET, &record[..]),
    ])
}

/// The sealed bootstrap naming the Tool coordinator, and the statistics
/// coordinator too (version 2) when `stats` is given, and the site-patching
/// selection (version 3) when `site_patching` is given.
#[cfg(feature = "launcher")]
pub(crate) fn create_preload_bootstrap(
    coordinator: &Path,
    stats: Option<&Path>,
    site_patching: Option<bool>,
    lifecycle: Option<LifecycleBootstrap>,
    tool_data: &[u8],
) -> io::Result<OwnedFd> {
    let path = coordinator.as_os_str().as_bytes();
    let path_len = u16::try_from(path.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "LiteInst coordinator path exceeds the bootstrap limit",
        )
    })?;
    let data_len = u16::try_from(tool_data.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "LiteInst tool bootstrap data exceeds the bootstrap limit",
        )
    })?;
    let stats = stats.map(|stats| stats.as_os_str().as_bytes());
    let mut packet = Vec::with_capacity(
        PRELOAD_BOOTSTRAP_HEADER_BYTES_V3
            + path.len()
            + stats.map_or(0, <[u8]>::len)
            + tool_data.len(),
    );
    if let Some(lifecycle) = lifecycle {
        lifecycle.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid lifecycle bootstrap descriptors",
            )
        })?;
        for fd in [lifecycle.table_fd, lifecycle.pipe_fd] {
            if !crate::r#unsafe::descriptor_is_open(fd) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "lifecycle bootstrap names a descriptor that isn't open",
                ));
            }
        }
    }
    match (stats, site_patching, lifecycle) {
        (stats, site_patching, Some(lifecycle)) => {
            let stats = stats.unwrap_or_default();
            let stats_len = u16::try_from(stats.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "LiteInst statistics coordinator path exceeds the bootstrap limit",
                )
            })?;
            packet.extend_from_slice(PRELOAD_BOOTSTRAP_MAGIC_V4);
            packet.extend_from_slice(&path_len.to_le_bytes());
            packet.extend_from_slice(&stats_len.to_le_bytes());
            packet.extend_from_slice(&data_len.to_le_bytes());
            packet.push(match site_patching {
                None => 0,
                Some(true) => 1,
                Some(false) => 2,
            });
            packet.push(if lifecycle.root { 1 } else { 2 });
            packet.extend_from_slice(&lifecycle.table_fd.to_le_bytes());
            packet.extend_from_slice(&lifecycle.pipe_fd.to_le_bytes());
            packet.extend_from_slice(path);
            packet.extend_from_slice(stats);
        }
        (stats, Some(site_patching), None) => {
            let stats = stats.unwrap_or_default();
            let stats_len = u16::try_from(stats.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "LiteInst statistics coordinator path exceeds the bootstrap limit",
                )
            })?;
            packet.extend_from_slice(PRELOAD_BOOTSTRAP_MAGIC_V3);
            packet.extend_from_slice(&path_len.to_le_bytes());
            packet.extend_from_slice(&stats_len.to_le_bytes());
            packet.extend_from_slice(&data_len.to_le_bytes());
            packet.push(if site_patching { 1 } else { 2 });
            packet.extend_from_slice(path);
            packet.extend_from_slice(stats);
        }
        (Some(stats), None, None) => {
            let stats_len = u16::try_from(stats.len())
                .ok()
                .filter(|length| *length > 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "LiteInst statistics coordinator path is empty or exceeds the bootstrap limit",
                    )
                })?;
            packet.extend_from_slice(PRELOAD_BOOTSTRAP_MAGIC_V2);
            packet.extend_from_slice(&path_len.to_le_bytes());
            packet.extend_from_slice(&stats_len.to_le_bytes());
            packet.extend_from_slice(&data_len.to_le_bytes());
            packet.extend_from_slice(path);
            packet.extend_from_slice(stats);
        }
        (None, None, None) => {
            packet.extend_from_slice(PRELOAD_BOOTSTRAP_MAGIC);
            packet.extend_from_slice(&path_len.to_le_bytes());
            packet.extend_from_slice(&data_len.to_le_bytes());
            packet.extend_from_slice(path);
        }
    }
    packet.extend_from_slice(tool_data);
    if packet.len() > PRELOAD_BOOTSTRAP_MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LiteInst preload bootstrap exceeds its size limit",
        ));
    }

    let fd = unsafe {
        libc::memfd_create(
            c"reverie-liteinst-bootstrap".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&packet)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

#[cfg(test)]
mod tests {
    // The module imports it at the top only with the launcher feature.
    #[cfg(not(feature = "launcher"))]
    use std::os::fd::AsRawFd as _;
    use std::path::Path;

    use super::*;

    const SEALS: libc::c_int =
        libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;

    fn successor(handoff: Vec<u8>) -> SuccessorRecord {
        SuccessorRecord {
            exec_socket: PathBuf::from("/launch/exec.sock"),
            runtime: PathBuf::from("/runtime/libtool.so"),
            seccomp_filters: 2,
            guest_filter: true,
            tool_output_fd: Some(1027),
            selectors: vec![1, 0, 1, 0, 1],
            handoff,
            answer_page: Box::new(answer_page()),
        }
    }

    fn gate_page() -> Vec<u8> {
        (0..SUCCESSOR_GATE_PAGE_BYTES)
            .map(|index| (index % 251) as u8)
            .collect()
    }

    /// Page 1's bytes, distinct from the gate page's. Neither writing nor
    /// reading the bootstrap checks their format.
    fn answer_page() -> [u8; SUCCESSOR_ANSWER_PAGE_BYTES] {
        let mut page: [u8; SUCCESSOR_ANSWER_PAGE_BYTES] =
            core::array::from_fn(|index| (index % 239) as u8);
        stamp_answer_pass_action(&mut page);
        page
    }

    fn contents(fd: &OwnedFd) -> Vec<u8> {
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) }, 0);
        let mut bytes = vec![0_u8; unsafe { stat.assume_init() }.st_size as usize];
        let read =
            unsafe { libc::pread(fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        assert_eq!(read, bytes.len() as isize);
        bytes
    }

    fn sealed_memfd(bytes: &[u8]) -> OwnedFd {
        let raw = unsafe {
            libc::memfd_create(
                c"successor-test".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let wrote = unsafe { libc::pwrite(raw, bytes.as_ptr().cast(), bytes.len(), 0) };
        assert_eq!(wrote, bytes.len() as isize);
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, SEALS) }, 0);
        fd
    }

    /// Every field survives the round trip, page 0 holds the gate page and
    /// page 1 the answer page byte for byte, and the descriptor is sealed,
    /// inherited across exec and mappable with PROT_EXEC, as a launcher maps
    /// pages 0 and 1 from it.
    #[test]
    fn successor_bootstrap_round_trips_and_keeps_the_gate_page() {
        let record = successor((0..100_000_u32).map(|index| index as u8).collect());
        let fd = create_successor_bootstrap(
            Path::new("/launch/coordinator.sock"),
            Some(Path::new("/launch/stats.sock")),
            Some(false),
            None,
            b"tool data",
            &record,
            &gate_page(),
        )
        .unwrap();
        let decoded = read_preload_bootstrap(fd.as_raw_fd()).unwrap().unwrap();
        assert_eq!(
            decoded.coordinator,
            PathBuf::from("/launch/coordinator.sock")
        );
        assert_eq!(
            decoded.stats_coordinator,
            Some(PathBuf::from("/launch/stats.sock"))
        );
        assert_eq!(decoded.site_patching, Some(false));
        assert_eq!(decoded.tool_data, b"tool data");
        assert_eq!(decoded.successor, Some(record));
        assert_eq!(
            &contents(&fd)[..SUCCESSOR_GATE_PAGE_BYTES],
            &gate_page()[..]
        );
        assert_eq!(
            &contents(&fd)[SUCCESSOR_GATE_PAGE_BYTES..SUCCESSOR_RECORD_OFFSET],
            &answer_page()[..]
        );
        let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
        assert_eq!(seals & SEALS, SEALS);
        assert_eq!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                SUCCESSOR_RECORD_OFFSET,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                fd.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapped, libc::MAP_FAILED);
        assert_eq!(unsafe { libc::munmap(mapped, SUCCESSOR_RECORD_OFFSET) }, 0);
    }

    /// No statistics path, no site-patching selection, no tool data, no
    /// Tool-output socket, no selectors and no handoff.
    #[test]
    fn successor_bootstrap_without_optional_fields() {
        let mut record = successor(Vec::new());
        record.tool_output_fd = None;
        record.guest_filter = false;
        record.selectors.clear();
        let fd = create_successor_bootstrap(
            Path::new("/c.sock"),
            None,
            None,
            None,
            b"",
            &record,
            &gate_page(),
        )
        .unwrap();
        let decoded = read_preload_bootstrap(fd.as_raw_fd()).unwrap().unwrap();
        assert_eq!(decoded.stats_coordinator, None);
        assert_eq!(decoded.site_patching, None);
        assert!(decoded.tool_data.is_empty());
        assert_eq!(decoded.successor, Some(record));
    }

    #[test]
    fn successor_bootstrap_refuses_an_oversize_handoff_and_a_partial_page() {
        let error = create_successor_bootstrap(
            Path::new("/c.sock"),
            None,
            None,
            None,
            b"",
            &successor(vec![0; SUCCESSOR_HANDOFF_MAX_BYTES + 1]),
            &gate_page(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("the Tool handoff"), "{error}");
        let error = create_successor_bootstrap(
            Path::new("/c.sock"),
            None,
            None,
            None,
            b"",
            &successor(Vec::new()),
            &gate_page()[..100],
        )
        .unwrap_err();
        assert!(error.to_string().contains("the gate page"), "{error}");
    }

    /// A sealed memfd carrying the version 5 magic whose record claims a
    /// handoff it does not hold is refused as invalid data, not ignored.
    #[test]
    fn successor_bootstrap_with_inconsistent_lengths_is_invalid() {
        let fd = create_successor_bootstrap(
            Path::new("/c.sock"),
            None,
            None,
            None,
            b"",
            &successor(Vec::new()),
            &gate_page(),
        )
        .unwrap();
        let mut bytes = contents(&fd);
        // The handoff length's low byte (record offset: magic + 22).
        bytes[SUCCESSOR_RECORD_OFFSET + PRELOAD_BOOTSTRAP_MAGIC_V5.len() + 22] = 5;
        let bad = sealed_memfd(&bytes);
        let Err(error) = read_preload_bootstrap(bad.as_raw_fd()) else {
            panic!("an inconsistent version 5 record was accepted or ignored");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("lengths"), "{error}");
    }

    /// Lifecycle recording refuses by name in both directions, while the
    /// nine bytes ride in version 5 for the recorder that doesn't exist yet.
    #[test]
    fn successor_lifecycle_refuses_by_name() {
        let lifecycle = LifecycleBootstrap {
            table_fd: 9,
            pipe_fd: 10,
            root: true,
        };
        let error = create_successor_bootstrap(
            Path::new("/c.sock"),
            None,
            None,
            Some(lifecycle),
            b"",
            &successor(Vec::new()),
            &gate_page(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("no guest install"), "{error}");
        let fd = create_successor_bootstrap(
            Path::new("/c.sock"),
            None,
            None,
            None,
            b"",
            &successor(Vec::new()),
            &gate_page(),
        )
        .unwrap();
        let mut bytes = contents(&fd);
        bytes[SUCCESSOR_RECORD_OFFSET + PRELOAD_BOOTSTRAP_MAGIC_V5.len() + 7] = 1;
        let bad = sealed_memfd(&bytes);
        let Err(error) = read_preload_bootstrap(bad.as_raw_fd()) else {
            panic!("a successor lifecycle field was accepted or ignored");
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("no guest install"), "{error}");
    }

    #[test]
    fn the_writer_refuses_a_negative_tool_output_descriptor() {
        for fd in [-1, -5] {
            let mut record = successor(Vec::new());
            record.tool_output_fd = Some(fd);
            let error = create_successor_bootstrap(
                Path::new("/c.sock"),
                None,
                None,
                None,
                b"",
                &record,
                &gate_page(),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }
}
