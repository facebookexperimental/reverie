/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Rendering: the guest-visible views of the mount table, as
//! exact bytes. Formats follow `proc(5)` (`/proc/<pid>/mountinfo`
//! and `/proc/<pid>/mounts`, as printed by the kernel's
//! `show_mountinfo`/`show_vfsmnt`). Paths carry the kernel's octal
//! escapes for space, tab, newline, and backslash, so no field
//! ever contains a literal space; every other byte, including
//! non-ASCII and non-UTF-8 path bytes, is emitted raw as the
//! kernel emits it. Only model values are printed — host paths,
//! host IDs, and host options never reach a rendering.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::model::Model;
use crate::mount::Mount;
use crate::mount::MountState;
use crate::mount::Propagation;
use crate::request::PathInNs;
use crate::types::MountId;
use crate::types::NsId;

fn escape(out: &mut Vec<u8>, bytes: &[u8]) {
    for b in bytes {
        match b {
            b' ' => out.extend_from_slice(b"\\040"),
            b'\t' => out.extend_from_slice(b"\\011"),
            b'\n' => out.extend_from_slice(b"\\012"),
            b'\\' => out.extend_from_slice(b"\\134"),
            _ => out.push(*b),
        }
    }
}

/// `path` below `dir` (both below one mount's root, without a leading
/// slash, empty for the root itself): the rest without its leading
/// slash, empty when they are equal, `None` when `path` is not `dir` or
/// below it.
fn below_dir<'p>(dir: &[u8], path: &'p [u8]) -> Option<&'p [u8]> {
    if dir.is_empty() {
        return Some(path);
    }
    let rest = path.strip_prefix(dir)?;
    if rest.is_empty() {
        return Some(rest);
    }
    rest.strip_prefix(b"/")
}

/// The comma-separated tokens of an options field.
fn option_tokens(field: &[u8]) -> Vec<&[u8]> {
    field
        .split(|b| *b == b',')
        .filter(|t| !t.is_empty())
        .collect()
}

/// One mount as a viewer sees it: the mount, its shown root field,
/// and its shown mount point (relative to the viewer's root).
struct ViewRow<'a> {
    mount: &'a Mount,
    root_field: Vec<u8>,
    mount_point: Vec<u8>,
}

impl Model {
    /// The mount point a reader rooted at `viewer_root` is shown for
    /// `mount`, as `seq_path_root` writes it (fs/seq_file.c) from
    /// `__prepend_path` (fs/d_path.c): walk up from the mount's root
    /// through each mount point to the parent mount, and within the
    /// parent through each directory up to its root, until the walk
    /// meets the reader's root (the path below it is the mount point)
    /// or the namespace's root mount (`None`: the mount is outside the
    /// reader's root and `show_mountinfo` skips it, `SEQ_SKIP`).
    /// Covering does not matter: a mount another one hides is shown as
    /// long as its walk passes the reader's root. A reader rooted below
    /// the root of its root's mount (a `chroot` to a plain directory) is
    /// not shown that mount, and a mount stacked at its root is shown as
    /// `/`.
    pub(crate) fn shown_mount_point(
        &self,
        mount: MountId,
        viewer_root: &PathInNs,
    ) -> Option<Vec<u8>> {
        let mut cur = self.mounts.get(&mount)?;
        if cur.state != MountState::Visible {
            return None;
        }
        if cur.id == viewer_root.mount && viewer_root.below_root.is_empty() {
            return Some(b"/".to_vec());
        }
        // Mount points crossed so far, lowest first.
        let mut crossed: Vec<&[u8]> = Vec::new();
        for _ in 0..=self.mounts.len() {
            if cur.parent == cur.id {
                return None;
            }
            let parent = self.mounts.get(&cur.parent)?;
            if parent.state != MountState::Visible {
                return None;
            }
            let at = cur.mountpoint_in_parent.as_slice();
            if parent.id == viewer_root.mount
                && let Some(rest) = below_dir(&viewer_root.below_root, at)
            {
                let mut out: Vec<u8> = Vec::new();
                for segment in core::iter::once(rest).chain(crossed.iter().rev().copied()) {
                    if !segment.is_empty() {
                        out.push(b'/');
                        out.extend_from_slice(segment);
                    }
                }
                if out.is_empty() {
                    out.push(b'/');
                }
                return Some(out);
            }
            crossed.push(at);
            cur = parent;
        }
        None
    }

    fn view_rows(&self, ns: NsId, viewer_root: &PathInNs) -> Vec<ViewRow<'_>> {
        let mut rows: Vec<ViewRow<'_>> = Vec::new();
        for mount in self.mounts_in(ns) {
            let Some(mount_point) = self.shown_mount_point(mount.id, viewer_root) else {
                continue;
            };
            rows.push(ViewRow {
                mount,
                // `show_path` of the mount's root within its filesystem,
                // whoever reads.
                root_field: mount.root.clone(),
                mount_point,
            });
        }
        rows
    }

    /// The master chain's first peer group with a member visible
    /// from the viewer (`get_dominating_id`): Linux prints it as
    /// `propagate_from:` when it is not the immediate master.
    fn dominating_group(&self, ns: NsId, viewer_root: &PathInNs, master: u64) -> Option<u64> {
        let mut group = Some(master);
        for _ in 0..=self.mounts.len() {
            let g = group?;
            let members: Vec<&Mount> = self
                .mounts
                .values()
                .filter(|m| m.state == MountState::Visible && m.propagation.peer_group() == Some(g))
                .collect();
            if members
                .iter()
                .any(|m| m.ns == ns && self.shown_mount_point(m.id, viewer_root).is_some())
            {
                return Some(g);
            }
            group = members.first().and_then(|m| m.propagation.master());
        }
        None
    }

    fn optional_fields(&self, ns: NsId, viewer_root: &PathInNs, mount: &Mount) -> String {
        let mut out = String::new();
        // `proc(5)`: `master:X` for every slave; `propagate_from:Y`
        // as well when the closest dominant peer group visible from
        // the viewer's root is not the immediate master.
        let master_field = |out: &mut String, g: u64| {
            let _ = write!(out, " master:{g}");
            if let Some(dom) = self.dominating_group(ns, viewer_root, g)
                && dom != g
            {
                let _ = write!(out, " propagate_from:{dom}");
            }
        };
        match mount.propagation {
            Propagation::Private => {}
            Propagation::Unbindable => out.push_str(" unbindable"),
            Propagation::Shared(g) => {
                let _ = write!(out, " shared:{g}");
            }
            Propagation::Slave(master) => {
                if let Some(g) = master {
                    master_field(&mut out, g);
                }
            }
            Propagation::SharedSlave { peer, master } => {
                let _ = write!(out, " shared:{peer}");
                if let Some(g) = master {
                    master_field(&mut out, g);
                }
            }
        }
        out
    }

    /// Render `/proc/<pid>/mountinfo` for a viewer in `ns` rooted
    /// at `viewer_root`, in `proc(5)` format: one line per
    /// visible mount, parents before children. A namespace with
    /// no visible mounts renders empty, as on Linux.
    pub fn render_mountinfo(&self, ns: NsId, viewer_root: &PathInNs) -> Vec<u8> {
        let mut out = Vec::new();
        for row in self.view_rows(ns, viewer_root) {
            let m = row.mount;
            let sb = &self.superblocks[&m.sb];
            // Field 2 is the parent mount's ID as-is (the mount
            // itself only for the namespace root); a viewer rooted
            // below it still sees the real parent ID (proc(5)).
            out.extend_from_slice(
                alloc::format!(
                    "{} {} {}:{} ",
                    m.id.0,
                    m.parent.0,
                    sb.dev_major,
                    sb.dev_minor
                )
                .as_bytes(),
            );
            escape(&mut out, &row.root_field);
            out.push(b' ');
            escape(&mut out, &row.mount_point);
            out.push(b' ');
            out.extend_from_slice(&m.mount_options);
            out.extend_from_slice(self.optional_fields(ns, viewer_root, m).as_bytes());
            out.extend_from_slice(b" - ");
            escape(&mut out, &sb.facts.fs_type);
            out.push(b' ');
            escape(&mut out, m.source.as_deref().unwrap_or(&sb.facts.source));
            out.push(b' ');
            out.extend_from_slice(&sb.facts.super_options);
            out.push(b'\n');
        }
        out
    }

    /// Render `/proc/<pid>/mounts` for the same viewer, in
    /// `proc(5)` format (`source target fstype options 0 0`). The
    /// options field is built as the kernel's `show_vfsmnt`
    /// (fs/proc_namespace.c) builds it: `ro` when the mount or its
    /// superblock is read-only (`__mnt_is_readonly`), else `rw`; the
    /// superblock flags (`show_sb_opts`: sync, dirsync, mand,
    /// lazytime); the per-mount flags (`show_vfsmnt_opts`); then the
    /// filesystem's own options (`show_options`). Neither the mount's
    /// nor the superblock's own `ro`/`rw` token appears again.
    pub fn render_mounts(&self, ns: NsId, viewer_root: &PathInNs) -> Vec<u8> {
        const SB_FLAGS: [&[u8]; 4] = [b"sync", b"dirsync", b"mand", b"lazytime"];
        let mut out = Vec::new();
        for row in self.view_rows(ns, viewer_root) {
            let m = row.mount;
            let sb = &self.superblocks[&m.sb];
            escape(&mut out, m.source.as_deref().unwrap_or(&sb.facts.source));
            out.push(b' ');
            escape(&mut out, &row.mount_point);
            out.push(b' ');
            escape(&mut out, &sb.facts.fs_type);
            let mount_tokens = option_tokens(&m.mount_options);
            let sb_tokens = option_tokens(&sb.facts.super_options);
            let is_mode = |t: &&[u8]| matches!(*t, b"ro" | b"rw");
            let readonly =
                mount_tokens.first() == Some(&&b"ro"[..]) || sb_tokens.first() == Some(&&b"ro"[..]);
            let mut opts: Vec<&[u8]> = alloc::vec![if readonly { b"ro" } else { b"rw" }];
            opts.extend(sb_tokens.iter().filter(|t| SB_FLAGS.contains(t)));
            opts.extend(mount_tokens.iter().filter(|t| !is_mode(t)));
            opts.extend(
                sb_tokens
                    .iter()
                    .skip(usize::from(sb_tokens.first().is_some_and(is_mode)))
                    .filter(|t| !SB_FLAGS.contains(t)),
            );
            out.push(b' ');
            for (i, tok) in opts.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(tok);
            }
            out.extend_from_slice(b" 0 0\n");
        }
        out
    }
}
