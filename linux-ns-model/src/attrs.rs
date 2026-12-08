/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Per-mount flags: the `MOUNT_ATTR_*` encoding the model stores,
//! the `mountinfo` option string the kernel renders from them
//! (`fs/proc_namespace.c` `show_mnt_opts`), and the flags a
//! `mount(2)` call sets (`fs/namespace.c` `path_mount`).

use alloc::vec::Vec;

use crate::request::MOUNT_ATTR__ATIME;
use crate::request::MOUNT_ATTR_NOATIME;
use crate::request::MOUNT_ATTR_NODEV;
use crate::request::MOUNT_ATTR_NODIRATIME;
use crate::request::MOUNT_ATTR_NOEXEC;
use crate::request::MOUNT_ATTR_NOSUID;
use crate::request::MOUNT_ATTR_NOSYMFOLLOW;
use crate::request::MOUNT_ATTR_RDONLY;
use crate::request::MOUNT_ATTR_RELATIME;
use crate::request::MOUNT_ATTR_STRICTATIME;
use crate::request::MS_NOATIME;
use crate::request::MS_NODEV;
use crate::request::MS_NODIRATIME;
use crate::request::MS_NOEXEC;
use crate::request::MS_NOSUID;
use crate::request::MS_NOSYMFOLLOW;
use crate::request::MS_RDONLY;
use crate::request::MS_RELATIME;
use crate::request::MS_STRICTATIME;

/// Render per-mount flags as `mountinfo` field 6: `ro`/`rw`, then
/// `nosuid`, `nodev`, `noexec`, `noatime`, `nodiratime`,
/// `relatime`, `nosymfollow` in the kernel's order (strict atime
/// prints no token).
pub(crate) fn render_mount_options(attrs: u64) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(if attrs & MOUNT_ATTR_RDONLY != 0 {
        b"ro"
    } else {
        b"rw"
    });
    let atime = attrs & MOUNT_ATTR__ATIME;
    let tokens: [(bool, &[u8]); 7] = [
        (attrs & MOUNT_ATTR_NOSUID != 0, b",nosuid"),
        (attrs & MOUNT_ATTR_NODEV != 0, b",nodev"),
        (attrs & MOUNT_ATTR_NOEXEC != 0, b",noexec"),
        (atime == MOUNT_ATTR_NOATIME, b",noatime"),
        (attrs & MOUNT_ATTR_NODIRATIME != 0, b",nodiratime"),
        (atime == MOUNT_ATTR_RELATIME, b",relatime"),
        (attrs & MOUNT_ATTR_NOSYMFOLLOW != 0, b",nosymfollow"),
    ];
    for (on, token) in tokens {
        if on {
            out.extend_from_slice(token);
        }
    }
    out
}

/// Parse a `mountinfo` per-mount option string back into flags
/// (the inverse of [`render_mount_options`]; no atime token means
/// strict atime).
pub(crate) fn parse_mount_options(options: &[u8]) -> u64 {
    let mut attrs = 0u64;
    let mut atime = MOUNT_ATTR_STRICTATIME;
    for token in options.split(|b| *b == b',') {
        match token {
            b"ro" => attrs |= MOUNT_ATTR_RDONLY,
            b"nosuid" => attrs |= MOUNT_ATTR_NOSUID,
            b"nodev" => attrs |= MOUNT_ATTR_NODEV,
            b"noexec" => attrs |= MOUNT_ATTR_NOEXEC,
            b"noatime" => atime = MOUNT_ATTR_NOATIME,
            b"relatime" => atime = MOUNT_ATTR_RELATIME,
            b"nodiratime" => attrs |= MOUNT_ATTR_NODIRATIME,
            b"nosymfollow" => attrs |= MOUNT_ATTR_NOSYMFOLLOW,
            _ => {}
        }
    }
    attrs | atime
}

/// The per-mount flags a `mount(2)` call requests
/// (`path_mount`): relatime unless `MS_NOATIME`, strict atime with
/// `MS_STRICTATIME`, and the `ro`/`nosuid`/`nodev`/`noexec`/
/// `nodiratime`/`nosymfollow` bits. For a remount that names no
/// atime flag, the current atime mode (and `nodiratime`) is kept.
pub(crate) fn requested_attrs(flags: u64, remount_of: Option<u64>) -> u64 {
    let mut attrs = 0u64;
    if flags & MS_RDONLY != 0 {
        attrs |= MOUNT_ATTR_RDONLY;
    }
    if flags & MS_NOSUID != 0 {
        attrs |= MOUNT_ATTR_NOSUID;
    }
    if flags & MS_NODEV != 0 {
        attrs |= MOUNT_ATTR_NODEV;
    }
    if flags & MS_NOEXEC != 0 {
        attrs |= MOUNT_ATTR_NOEXEC;
    }
    if flags & MS_NODIRATIME != 0 {
        attrs |= MOUNT_ATTR_NODIRATIME;
    }
    if flags & MS_NOSYMFOLLOW != 0 {
        attrs |= MOUNT_ATTR_NOSYMFOLLOW;
    }
    attrs |= if flags & MS_STRICTATIME != 0 {
        MOUNT_ATTR_STRICTATIME
    } else if flags & MS_NOATIME != 0 {
        MOUNT_ATTR_NOATIME
    } else {
        MOUNT_ATTR_RELATIME
    };
    if let Some(current) = remount_of
        && flags & (MS_NOATIME | MS_NODIRATIME | MS_RELATIME | MS_STRICTATIME) == 0
    {
        attrs &= !(MOUNT_ATTR__ATIME | MOUNT_ATTR_NODIRATIME);
        attrs |= current & (MOUNT_ATTR__ATIME | MOUNT_ATTR_NODIRATIME);
    }
    attrs
}
