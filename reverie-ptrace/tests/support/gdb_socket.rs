/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The Unix socket that a GDB server test listens on.

use std::fs::File;
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;

/// A GDB server socket for one test, whose address does not depend on how
/// long the temporary folder's path is. A Unix socket address holds at most
/// 108 bytes, so the socket lives in a folder of its own under `base`, held
/// open by a descriptor, and is reached through `/proc/self/fd/N/gdb.sock`,
/// at most 33 bytes; the folder's own path need only stay under PATH_MAX.
/// The server binds and the client connects in this process, which holds the
/// descriptor; it is close-on-exec, so no guest inherits it.
pub struct GdbSocket {
    folder: PathBuf,
    _dir: File,
    path: PathBuf,
}

impl GdbSocket {
    /// The socket for `tag` under the temporary folder.
    pub fn new(tag: &str) -> Self {
        Self::new_in(&std::env::temp_dir(), tag)
    }

    /// The socket for `tag` under `base`. It fails closed and by name: the
    /// folder is made here, or is one a killed run left behind; it is opened
    /// without following a symlink and only as a directory; the opened folder
    /// must belong to this user; and `/proc/self/fd/N` must resolve to it.
    pub fn new_in(base: &Path, tag: &str) -> Self {
        let folder = base.join(format!("reverie-gdbstub-{tag}-{}", std::process::id()));
        let reused = match std::fs::create_dir(&folder) {
            Ok(()) => false,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => true,
            Err(error) => panic!(
                "create the GDB socket's folder {}: {error}",
                folder.display()
            ),
        };
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&folder)
            .unwrap_or_else(|error| {
                panic!("open the GDB socket's folder {}: {error}", folder.display())
            });
        let opened = dir.metadata().expect("stat the GDB socket's folder");
        assert!(
            opened.file_type().is_dir() && opened.uid() == unsafe { libc::geteuid() },
            "the GDB socket's folder {} is not a folder of this user",
            folder.display()
        );
        if reused {
            // A killed run can leave its socket behind.
            let _ = std::fs::remove_file(folder.join("gdb.sock"));
        }
        let fd = format!("/proc/self/fd/{}", dir.as_raw_fd());
        match std::fs::metadata(&fd) {
            Ok(seen) if seen.dev() == opened.dev() && seen.ino() == opened.ino() => {}
            other => panic!(
                "procfs: {fd} does not resolve to the GDB socket's folder {} ({other:?}); \
                 the socket's address needs /proc/self/fd",
                folder.display()
            ),
        }
        let path = PathBuf::from(format!("{fd}/gdb.sock"));
        GdbSocket {
            folder,
            _dir: dir,
            path,
        }
    }

    /// The address that the server binds and the client connects to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for GdbSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.folder.join("gdb.sock"));
        let _ = std::fs::remove_dir(&self.folder);
    }
}
