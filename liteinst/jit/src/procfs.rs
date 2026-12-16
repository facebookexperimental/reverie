/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Host `/proc` reads and their line parsers (mechanism only).
//!
//! These are admission checks the tracer makes on the host's own
//! `/proc`, about a thread group it traces: the `maps` lines (the
//! arena check, and later the admission of a thread group), and the
//! per-task `stat` and `status` lines (the later sibling scan).
//! Nothing here emulates `/proc` for a guest.
//!
//! Every read goes through [`ProcReader`], so a check can be run
//! over faked text. [`HostProc`] is the real reader. Every parser
//! refuses a malformed line by name and never guesses.

use crate::refuse::Refuse;
use crate::tracee::Errno;

/// One parsed `/proc/<pid>/maps` line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapsLine<'a> {
    pub start: u64,
    pub end: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    /// `p` (private) rather than `s` (shared).
    pub private: bool,
    pub offset: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode: u64,
    /// The text after the inode, without the kernel's padding; empty
    /// for an anonymous mapping.
    pub path: &'a str,
}

/// One parsed `/proc/<pid>/task/<tid>/stat` line: the fields the
/// sibling scan reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskStat<'a> {
    pub tid: i32,
    /// The command name, between the first ` (` and the LAST `)`: it
    /// may itself contain spaces and `)`.
    pub comm: &'a str,
    pub state: char,
}

/// The `/proc` reads a check makes. The real reader is [`HostProc`];
/// tests implement it over fixed text.
pub trait ProcReader {
    /// The text of `/proc/<pid>/maps`.
    fn maps(&self, pid: i32) -> Result<String, Errno>;
    /// The thread ids listed in `/proc/<pid>/task`, ascending.
    fn tasks(&self, pid: i32) -> Result<Vec<i32>, Errno>;
    /// The text of `/proc/<pid>/task/<tid>/stat`.
    fn task_stat(&self, pid: i32, tid: i32) -> Result<String, Errno>;
    /// The text of `/proc/<pid>/task/<tid>/status`.
    fn task_status(&self, pid: i32, tid: i32) -> Result<String, Errno>;
}

/// The host's own `/proc`. Text that is not UTF-8 (a command name or
/// a mapped file's name) is read lossily, so the line structure the
/// parsers check is kept.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostProc;

fn os_errno(e: std::io::Error) -> Errno {
    Errno(e.raw_os_error().unwrap_or(0))
}

fn read_text(file: &str) -> Result<String, Errno> {
    std::fs::read(file)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .map_err(os_errno)
}

impl ProcReader for HostProc {
    fn maps(&self, pid: i32) -> Result<String, Errno> {
        read_text(&format!("/proc/{pid}/maps"))
    }

    fn tasks(&self, pid: i32) -> Result<Vec<i32>, Errno> {
        let mut tids = Vec::new();
        for entry in std::fs::read_dir(format!("/proc/{pid}/task")).map_err(os_errno)? {
            let name = entry.map_err(os_errno)?.file_name();
            let tid = name.to_str().and_then(dec_i32).ok_or(Errno(libc::EINVAL))?;
            tids.push(tid);
        }
        tids.sort_unstable();
        Ok(tids)
    }

    fn task_stat(&self, pid: i32, tid: i32) -> Result<String, Errno> {
        read_text(&format!("/proc/{pid}/task/{tid}/stat"))
    }

    fn task_status(&self, pid: i32, tid: i32) -> Result<String, Errno> {
        read_text(&format!("/proc/{pid}/task/{tid}/status"))
    }
}

fn refuse(operation: &'static str) -> Refuse {
    Refuse::RemoteSubstrate {
        operation,
        errno: 0,
    }
}

/// The next field of `text`, after any leading spaces, and the rest
/// after it (which starts with a space, or is empty).
fn next_field(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start_matches(' ');
    if text.is_empty() {
        return None;
    }
    let end = text.find(' ').unwrap_or(text.len());
    Some(text.split_at(end))
}

fn hex_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn hex_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

fn dec_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn dec_i32(s: &str) -> Option<i32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parse one `/proc/<pid>/maps` line: `start-end perms offset
/// major:minor inode [path]`, the first five fields hex, hex, hex,
/// hex:hex and decimal.
///
/// # Errors
///
/// `Refuse::RemoteSubstrate` with `errno` 0 and one of these names:
/// "procfs maps: short line" (fewer than five fields), "procfs maps:
/// bad range" (not two hex numbers, or start not below end), "procfs
/// maps: bad perms" (not exactly `[r-][w-][x-][ps]`), "procfs maps:
/// bad offset", "procfs maps: bad device" and "procfs maps:
/// non-numeric inode".
pub fn parse_maps_line(line: &str) -> Result<MapsLine<'_>, Refuse> {
    let short = || refuse("procfs maps: short line");
    let (range, rest) = next_field(line).ok_or_else(short)?;
    let (perms, rest) = next_field(rest).ok_or_else(short)?;
    let (offset, rest) = next_field(rest).ok_or_else(short)?;
    let (dev, rest) = next_field(rest).ok_or_else(short)?;
    let (inode, rest) = next_field(rest).ok_or_else(short)?;
    let (start, end) = range
        .split_once('-')
        .and_then(|(s, e)| Some((hex_u64(s)?, hex_u64(e)?)))
        .filter(|(s, e)| s < e)
        .ok_or_else(|| refuse("procfs maps: bad range"))?;
    let p = perms.as_bytes();
    let perms_ok = p.len() == 4
        && matches!(p[0], b'r' | b'-')
        && matches!(p[1], b'w' | b'-')
        && matches!(p[2], b'x' | b'-')
        && matches!(p[3], b'p' | b's');
    if !perms_ok {
        return Err(refuse("procfs maps: bad perms"));
    }
    let offset = hex_u64(offset).ok_or_else(|| refuse("procfs maps: bad offset"))?;
    let (dev_major, dev_minor) = dev
        .split_once(':')
        .and_then(|(major, minor)| Some((hex_u32(major)?, hex_u32(minor)?)))
        .ok_or_else(|| refuse("procfs maps: bad device"))?;
    let inode = dec_u64(inode).ok_or_else(|| refuse("procfs maps: non-numeric inode"))?;
    Ok(MapsLine {
        start,
        end,
        read: p[0] == b'r',
        write: p[1] == b'w',
        exec: p[2] == b'x',
        private: p[3] == b'p',
        offset,
        dev_major,
        dev_minor,
        inode,
        path: rest.trim_start_matches(' '),
    })
}

/// Parse a `/proc/<pid>/task/<tid>/stat` line: `tid (comm) state
/// ...`. The command name ends at the LAST `)`, so a name that holds
/// `) (` still parses.
///
/// # Errors
///
/// `Refuse::RemoteSubstrate` with `errno` 0 and one of these names:
/// "procfs stat: short line" (no ` (`, no `)`, or no state after it),
/// "procfs stat: bad tid" and "procfs stat: bad state" (not one ASCII
/// letter).
pub fn parse_stat_line(line: &str) -> Result<TaskStat<'_>, Refuse> {
    let short = || refuse("procfs stat: short line");
    let line = line.trim_end();
    let (head, tail) = line.split_once(" (").ok_or_else(short)?;
    let close = tail.rfind(')').ok_or_else(short)?;
    let tid = dec_i32(head).ok_or_else(|| refuse("procfs stat: bad tid"))?;
    let comm = &tail[..close];
    let after = tail[close + 1..].strip_prefix(' ').ok_or_else(short)?;
    let (state, _) = next_field(after).ok_or_else(short)?;
    let mut chars = state.chars();
    let state = match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => c,
        _ => return Err(refuse("procfs stat: bad state")),
    };
    Ok(TaskStat { tid, comm, state })
}

/// The `TracerPid` of a `/proc/<pid>/task/<tid>/status` text: exactly
/// one `TracerPid:` line, with a decimal value (0 when untraced).
///
/// # Errors
///
/// `Refuse::RemoteSubstrate` with `errno` 0 and one of these names:
/// "procfs status: TracerPid line absent", "procfs status: TracerPid
/// line repeated", "procfs status: short TracerPid line" (no value)
/// and "procfs status: TracerPid is not a number".
pub fn parse_tracer_pid(status: &str) -> Result<i32, Refuse> {
    let mut found = None;
    for line in status.lines() {
        let Some(value) = line.strip_prefix("TracerPid:") else {
            continue;
        };
        if found.is_some() {
            return Err(refuse("procfs status: TracerPid line repeated"));
        }
        let value = value.trim();
        if value.is_empty() {
            return Err(refuse("procfs status: short TracerPid line"));
        }
        found =
            Some(dec_i32(value).ok_or_else(|| refuse("procfs status: TracerPid is not a number"))?);
    }
    found.ok_or_else(|| refuse("procfs status: TracerPid line absent"))
}

#[cfg(test)]
mod tests {
    //! #6: the three line parsers refuse malformed input by name and
    //! parse well-formed lines exactly. Nothing reads `/proc`.

    use super::*;

    fn refused(operation: &'static str) -> Refuse {
        Refuse::RemoteSubstrate {
            operation,
            errno: 0,
        }
    }

    /// #6: maps, stat and status lines that are short, carry a bad
    /// range, carry bad perms or a non-numeric inode refuse by name; a
    /// command name containing `) (` still parses.
    #[test]
    fn parsers_refuse_malformed_lines() {
        // Well-formed maps lines: an anonymous one (the kernel ends it
        // with a space) and a file-backed one, padded, with a space in
        // its name.
        assert_eq!(
            parse_maps_line("7f0000000000-7f0000040000 r-xp 00000000 00:00 0 "),
            Ok(MapsLine {
                start: 0x7f00_0000_0000,
                end: 0x7f00_0004_0000,
                read: true,
                write: false,
                exec: true,
                private: true,
                offset: 0,
                dev_major: 0,
                dev_minor: 0,
                inode: 0,
                path: "",
            }),
            "ASSERT[#6:maps-anon] an anonymous maps line must parse exactly"
        );
        assert_eq!(
            parse_maps_line(
                "00400000-00401000 rw-s 00001000 fd:01 100481                     /tmp/a b"
            ),
            Ok(MapsLine {
                start: 0x40_0000,
                end: 0x40_1000,
                read: true,
                write: true,
                exec: false,
                private: false,
                offset: 0x1000,
                dev_major: 0xfd,
                dev_minor: 1,
                inode: 100_481,
                path: "/tmp/a b",
            }),
            "ASSERT[#6:maps-file] a file-backed maps line must parse exactly"
        );
        for (line, name) in [
            ("", "procfs maps: short line"),
            (
                "00400000-00401000 r-xp 00000000 00:20",
                "procfs maps: short line",
            ),
            (
                "00400000 r-xp 00000000 00:20 100481 /x",
                "procfs maps: bad range",
            ),
            (
                "00401000-00400000 r-xp 00000000 00:20 100481 /x",
                "procfs maps: bad range",
            ),
            (
                "0040zz00-00401000 r-xp 00000000 00:20 100481 /x",
                "procfs maps: bad range",
            ),
            (
                "00400000-00401000 rwxq 00000000 00:20 100481 /x",
                "procfs maps: bad perms",
            ),
            (
                "00400000-00401000 r-x 00000000 00:20 100481 /x",
                "procfs maps: bad perms",
            ),
            (
                "00400000-00401000 r-xp 0000zz00 00:20 100481 /x",
                "procfs maps: bad offset",
            ),
            (
                "00400000-00401000 r-xp 00000000 0020 100481 /x",
                "procfs maps: bad device",
            ),
            (
                "00400000-00401000 r-xp 00000000 00:20 1004a1 /x",
                "procfs maps: non-numeric inode",
            ),
        ] {
            assert_eq!(
                parse_maps_line(line),
                Err(refused(name)),
                "ASSERT[#6:maps] the maps line {line:?} must refuse by name"
            );
        }

        // stat: the command name ends at the LAST `)`.
        assert_eq!(
            parse_stat_line("42 (a) (b) t 1 42 42 0\n"),
            Ok(TaskStat {
                tid: 42,
                comm: "a) (b",
                state: 't',
            }),
            "ASSERT[#6:stat-comm] a command name holding `) (` must still parse"
        );
        for (line, name) in [
            ("42 comm S 1", "procfs stat: short line"),
            ("42 (comm S 1", "procfs stat: short line"),
            ("42 (comm)", "procfs stat: short line"),
            ("42 (comm) ", "procfs stat: short line"),
            ("x2 (comm) S 1", "procfs stat: bad tid"),
            ("42 (comm) tt 1", "procfs stat: bad state"),
        ] {
            assert_eq!(
                parse_stat_line(line),
                Err(refused(name)),
                "ASSERT[#6:stat] the stat line {line:?} must refuse by name"
            );
        }

        // status: exactly one TracerPid line with a decimal value.
        assert_eq!(
            parse_tracer_pid("Name:\tx\nState:\tt (tracing stop)\nTracerPid:\t4242\n"),
            Ok(4242),
            "ASSERT[#6:status-value] a TracerPid line must parse exactly"
        );
        for (text, name) in [
            ("Name:\tx\n", "procfs status: TracerPid line absent"),
            (
                "TracerPid:\t1\nTracerPid:\t1\n",
                "procfs status: TracerPid line repeated",
            ),
            ("TracerPid:\t\n", "procfs status: short TracerPid line"),
            (
                "TracerPid:\t12x\n",
                "procfs status: TracerPid is not a number",
            ),
        ] {
            assert_eq!(
                parse_tracer_pid(text),
                Err(refused(name)),
                "ASSERT[#6:status] the status text {text:?} must refuse by name"
            );
        }
    }
}
