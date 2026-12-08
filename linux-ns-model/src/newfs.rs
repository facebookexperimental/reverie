/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Filesystem-creating mounts: `mount(2)` without `MS_BIND`,
//! `MS_MOVE`, `MS_REMOUNT` or a propagation flag (the kernel's
//! `do_new_mount`).
//!
//! After the target lookup and the capability check: a NULL
//! *filesystemtype* is `EINVAL`; a dotted name on a modeled type is
//! `ENODEV` (see [`classify`]); every other type the model does not
//! create, or one the consumer does not present, is refused by name
//! (`EPERM`). Modeled:
//! `tmpfs`, `proc`, `sysfs`, `devpts`, `mqueue`, `cgroup2`,
//! `overlay`. For tmpfs the *data* options are parsed as the kernel
//! parses them (`mm/shmem.c` `shmem_parse_one`: `EINVAL` for a bad
//! value), and the limits Linux would derive from the machine are
//! made explicit from [`crate::Presentation::memory_size`]: an
//! omitted `size=` becomes half of memory, a percentage becomes the
//! page count it denotes, and an omitted `nr_inodes=` becomes half
//! the page count (`shmem_default_max_blocks`,
//! `shmem_default_max_inodes`; no highmem on 64-bit). The performer
//! passes those effective options, so the kernel enforces exactly
//! what the guest is shown.
//!
//! The new mount gets a new superblock (except where the kernel
//! keys one per namespace — `sysfs`, `mqueue`, `cgroup2` — and the
//! observation shows an existing one reused), its per-mount flags
//! from the call, and, under a shared parent, a new peer group with
//! copies at the parent's receivers.

use alloc::format;
use alloc::vec::Vec;

use crate::errno;
use crate::injected::FsFacts;
use crate::injected::Presentation;
use crate::request::MS_RDONLY;
use crate::request::Refusal;
use crate::request::RefuseReason;
use crate::types::MountId;

/// Filesystem types the model creates.
const MODELED: &[&str] = &[
    "tmpfs", "proc", "sysfs", "devpts", "mqueue", "cgroup2", "overlay",
];

/// Types whose superblock the kernel may share between mounts of
/// one namespace (keyed `get_tree` variants).
pub(crate) const KEYED: &[&[u8]] = &[b"sysfs", b"mqueue", b"cgroup2"];

/// Filesystem types Linux defines that the model does not create,
/// each with its refusal name.
const KNOWN_UNMODELED: &[(&str, &str)] = &[
    ("ext2", "new-filesystem:ext2"),
    ("ext3", "new-filesystem:ext3"),
    ("ext4", "new-filesystem:ext4"),
    ("xfs", "new-filesystem:xfs"),
    ("btrfs", "new-filesystem:btrfs"),
    ("vfat", "new-filesystem:vfat"),
    ("msdos", "new-filesystem:msdos"),
    ("exfat", "new-filesystem:exfat"),
    ("ntfs3", "new-filesystem:ntfs3"),
    ("iso9660", "new-filesystem:iso9660"),
    ("udf", "new-filesystem:udf"),
    ("squashfs", "new-filesystem:squashfs"),
    ("erofs", "new-filesystem:erofs"),
    ("nfs", "new-filesystem:nfs"),
    ("nfs4", "new-filesystem:nfs4"),
    ("cifs", "new-filesystem:cifs"),
    ("smb3", "new-filesystem:smb3"),
    ("9p", "new-filesystem:9p"),
    ("virtiofs", "new-filesystem:virtiofs"),
    ("fuse", "new-filesystem:fuse"),
    ("fuseblk", "new-filesystem:fuseblk"),
    ("fusectl", "new-filesystem:fusectl"),
    ("ramfs", "new-filesystem:ramfs"),
    ("cgroup", "new-filesystem:cgroup"),
    ("binfmt_misc", "new-filesystem:binfmt_misc"),
    ("autofs", "new-filesystem:autofs"),
    ("debugfs", "new-filesystem:debugfs"),
    ("tracefs", "new-filesystem:tracefs"),
    ("securityfs", "new-filesystem:securityfs"),
    ("configfs", "new-filesystem:configfs"),
    ("hugetlbfs", "new-filesystem:hugetlbfs"),
    ("bpf", "new-filesystem:bpf"),
    ("pstore", "new-filesystem:pstore"),
    ("efivarfs", "new-filesystem:efivarfs"),
    ("devtmpfs", "new-filesystem:devtmpfs"),
    ("rpc_pipefs", "new-filesystem:rpc_pipefs"),
    ("nfsd", "new-filesystem:nfsd"),
    ("nsfs", "new-filesystem:nsfs"),
    ("pipefs", "new-filesystem:pipefs"),
    ("sockfs", "new-filesystem:sockfs"),
    ("anon_inodefs", "new-filesystem:anon_inodefs"),
    ("selinuxfs", "new-filesystem:selinuxfs"),
    ("zonefs", "new-filesystem:zonefs"),
    ("f2fs", "new-filesystem:f2fs"),
    ("jfs", "new-filesystem:jfs"),
    ("reiserfs", "new-filesystem:reiserfs"),
    ("ocfs2", "new-filesystem:ocfs2"),
    ("gfs2", "new-filesystem:gfs2"),
    ("ceph", "new-filesystem:ceph"),
    ("hfsplus", "new-filesystem:hfsplus"),
];

/// The planned new filesystem.
pub(crate) struct NewFsPlan {
    pub(crate) parent: MountId,
    pub(crate) rel: Vec<u8>,
    pub(crate) target_visible: Vec<u8>,
    pub(crate) fs_type: Vec<u8>,
    pub(crate) facts: FsFacts,
    pub(crate) attrs: u64,
    pub(crate) requested: Option<Vec<u8>>,
    pub(crate) effective: Option<Vec<u8>>,
    pub(crate) copies: Vec<crate::bind::CopySpec>,
    pub(crate) parent_shared: bool,
}

const PAGE: u64 = 4096;

/// `memparse`: a number (decimal, `0x` hex or leading-`0` octal)
/// with an optional K/M/G/T/P/E suffix; returns the value and the
/// unparsed rest, or `None` when no digit was read.
fn memparse(s: &[u8]) -> Option<(u64, &[u8])> {
    let (radix, digits) = if s.len() > 2 && (s.starts_with(b"0x") || s.starts_with(b"0X")) {
        (16, &s[2..])
    } else if s.len() > 1 && s[0] == b'0' {
        (8, &s[1..])
    } else {
        (10, s)
    };
    let mut v: u64 = 0;
    let mut n = 0;
    for b in digits {
        let d = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => break,
        };
        if d >= radix {
            break;
        }
        v = v.checked_mul(radix)?.checked_add(d)?;
        n += 1;
    }
    if n == 0 && radix != 8 {
        return None;
    }
    let mut rest = &digits[n..];
    let shift = match rest.first() {
        Some(b'k' | b'K') => 10,
        Some(b'm' | b'M') => 20,
        Some(b'g' | b'G') => 30,
        Some(b't' | b'T') => 40,
        Some(b'p' | b'P') => 50,
        Some(b'e' | b'E') => 60,
        _ => 0,
    };
    if shift != 0 {
        rest = &rest[1..];
        v = v.checked_shl(shift)?;
    }
    Some((v, rest))
}

/// Keys tmpfs accepts (`shmem_fs_parameters`), plus the generic
/// superblock-flag keys the VFS takes before the filesystem.
const TMPFS_KEYS: &[&[u8]] = &[
    b"size",
    b"nr_blocks",
    b"nr_inodes",
    b"mode",
    b"uid",
    b"gid",
    b"huge",
    b"mpol",
    b"inode32",
    b"inode64",
    b"noswap",
    b"quota",
    b"usrquota",
    b"grpquota",
    b"usrquota_block_hardlimit",
    b"usrquota_inode_hardlimit",
    b"grpquota_block_hardlimit",
    b"grpquota_inode_hardlimit",
    b"ro",
    b"rw",
    b"sync",
    b"dirsync",
    b"lazytime",
    b"mand",
    b"silent",
    b"source",
];

/// The effective tmpfs options: the guest's, with a percentage
/// `size=` rewritten to its page count and the omitted limits made
/// explicit. `Err` is the kernel's `EINVAL` for a bad value, or a
/// refusal by name for a key the model does not know.
pub(crate) fn tmpfs_effective(data: Option<&[u8]>, memory: u64) -> Result<Vec<u8>, Refusal> {
    let bad = Refusal {
        errno: errno::EINVAL,
        reason: RefuseReason::BadMountData,
    };
    let total_pages = memory / PAGE;
    let mut out: Vec<Vec<u8>> = Vec::new();
    let (mut seen_blocks, mut seen_inodes) = (false, false);
    for opt in data.unwrap_or_default().split(|b| *b == b',') {
        if opt.is_empty() {
            continue;
        }
        let (key, value) = match opt.iter().position(|b| *b == b'=') {
            Some(i) => (&opt[..i], Some(&opt[i + 1..])),
            None => (opt, None),
        };
        if !TMPFS_KEYS.contains(&key) {
            return Err(Refusal {
                errno: errno::EPERM,
                reason: RefuseReason::Unsupported("tmpfs-option"),
            });
        }
        match key {
            b"size" => {
                let (v, rest) = memparse(value.ok_or(bad)?).ok_or(bad)?;
                let bytes = if rest == b"%" {
                    ((u128::from(v) << 12) * u128::from(total_pages) / 100) as u64
                } else if rest.is_empty() {
                    v
                } else {
                    return Err(bad);
                };
                let blocks = bytes.div_ceil(PAGE);
                seen_blocks = true;
                out.push(format!("size={}k", blocks * 4).into_bytes());
            }
            b"nr_blocks" => {
                let (v, rest) = memparse(value.ok_or(bad)?).ok_or(bad)?;
                if !rest.is_empty() || v > i64::MAX as u64 {
                    return Err(bad);
                }
                seen_blocks = true;
                out.push(opt.to_vec());
            }
            b"nr_inodes" => {
                let (v, rest) = memparse(value.ok_or(bad)?).ok_or(bad)?;
                if !rest.is_empty() || v > u64::MAX / 1024 {
                    return Err(bad);
                }
                seen_inodes = true;
                out.push(opt.to_vec());
            }
            _ => out.push(opt.to_vec()),
        }
    }
    if !seen_blocks {
        out.push(format!("size={}k", total_pages / 2 * 4).into_bytes());
    }
    if !seen_inodes {
        out.push(format!("nr_inodes={}", total_pages / 2).into_bytes());
    }
    Ok(out.join(&b","[..]))
}

/// Types that take a subtype after a dot (`FS_HAS_SUBTYPE`; in Linux
/// 7.1 only these two, `fs/fuse/inode.c`): `fuse.sshfs` resolves to
/// `fuse`.
const HAS_SUBTYPE: &[&str] = &["fuse", "fuseblk"];

/// The refusal name for a type outside the model's two lists.
const UNMODELED: &str = "new-filesystem:unmodeled";

/// Classify a filesystem type: `Ok(())` when the model creates it;
/// the refusal otherwise.
///
/// Linux resolves the type in `do_new_mount` with `get_fs_type`
/// (`fs/filesystems.c`): it looks up the name up to its first `.`
/// among the registered types, loading `fs-<name>` with
/// `request_module` if none is registered, and rejects a dotted
/// name unless the type it found has `FS_HAS_SUBTYPE`; no type is
/// `ENODEV`. Which types a kernel registers, or can load, depends on
/// its configuration and its module tree (`cpuset` needs
/// `CONFIG_CPUSETS_V1`, `binder` `CONFIG_ANDROID_BINDERFS`, `bcachefs`
/// an out-of-tree module since Linux 6.18), so `ENODEV` for a name
/// is a host fact the model cannot predict, except where it holds
/// whether or not the type is registered: a dotted name whose base
/// is a modeled type, none of which has `FS_HAS_SUBTYPE`
/// (`get_fs_type` returns NULL either way). Every other type outside
/// the modeled set is refused by name: a known type with its own
/// name (`fuse.<subtype>` as `fuse`), anything else as
/// `new-filesystem:unmodeled`.
pub(crate) fn classify(fs_type: Option<&[u8]>) -> Result<(), Refusal> {
    let Some(t) = fs_type else {
        return Err(Refusal {
            errno: errno::EINVAL,
            reason: RefuseReason::MissingFsType,
        });
    };
    let (base, dotted) = match t.iter().position(|b| *b == b'.') {
        Some(dot) => (&t[..dot], true),
        None => (t, false),
    };
    let modeled = MODELED.iter().any(|m| m.as_bytes() == base);
    if modeled && !dotted {
        return Ok(());
    }
    if modeled {
        return Err(Refusal {
            errno: errno::ENODEV,
            reason: RefuseReason::UnknownFsType,
        });
    }
    let named = KNOWN_UNMODELED
        .iter()
        .find(|(k, _)| k.as_bytes() == base)
        .filter(|(k, _)| !dotted || HAS_SUBTYPE.contains(k))
        .map(|(_, name)| *name);
    Err(Refusal {
        errno: errno::EPERM,
        reason: RefuseReason::Unsupported(named.unwrap_or(UNMODELED)),
    })
}

/// The presented facts and effective data of the new filesystem.
pub(crate) fn facts(
    fs_type: &[u8],
    source: &[u8],
    data: Option<&[u8]>,
    flags: u64,
    presentation: &dyn Presentation,
) -> Result<(FsFacts, Option<Vec<u8>>), Refusal> {
    let effective = if fs_type == b"tmpfs" {
        Some(tmpfs_effective(data, presentation.memory_size())?)
    } else {
        None
    };
    let passed = effective.as_deref().or(data);
    let Some(mut facts) = presentation.new_filesystem_facts(fs_type, source, passed) else {
        return Err(Refusal {
            errno: errno::EPERM,
            reason: RefuseReason::Unsupported("new-filesystem-not-presented"),
        });
    };
    // The superblock is created read-only with MS_RDONLY; the
    // leading ro/rw token of the presented options follows it.
    let ro = flags & MS_RDONLY != 0;
    let opts = &facts.super_options;
    let rest: Vec<u8> = match opts.iter().position(|b| *b == b',') {
        Some(i) if matches!(&opts[..i], b"ro" | b"rw") => opts[i..].to_vec(),
        None if matches!(&opts[..], b"ro" | b"rw") => Vec::new(),
        _ if opts.is_empty() => Vec::new(),
        _ => {
            let mut r = alloc::vec![b','];
            r.extend_from_slice(opts);
            r
        }
    };
    let mut so: Vec<u8> = if ro { b"ro".to_vec() } else { b"rw".to_vec() };
    so.extend_from_slice(&rest);
    facts.super_options = so;
    Ok((facts, effective))
}
