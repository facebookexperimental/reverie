/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The links that Linux keeps for every process in `/proc`: to its program,
//! its working directory and its open files.
//!
//! LinuxEmu doesn't answer a `readlink` of them, because a tool may show its
//! guests other names. It only states what Linux's answer is
//! (`ElfExecutor::link_path`). No tool runs here, so that is what a guest
//! reads. A program whose libraries lie beside it can't start without: its
//! loader asks `/proc/self/exe` where it is.

use std::ffi::c_int;

use reverie::FactError;
use reverie::PathLink;
use reverie::syscalls::Errno;
use reverie_linuxemu::SyscallRequest;

use crate::process::Process;

/// More than the longest name such a link has.
const NAME_BYTES: usize = 64;

impl Process {
    /// Answers a `readlink` of one of these links. Any other call is
    /// LinuxEmu's.
    pub(crate) fn read_link(&self, request: &SyscallRequest) -> Option<i64> {
        let arguments = request.args();
        // The names are absolute, so `readlinkat` doesn't need its directory.
        let [name, output, size] = match request.number() as i64 {
            libc::SYS_readlink => [arguments[0], arguments[1], arguments[2]],
            libc::SYS_readlinkat => [arguments[1], arguments[2], arguments[3]],
            _ => return None,
        };
        let size = usize::try_from(size as c_int)
            .ok()
            .filter(|&size| size != 0)?;
        let user = self.memory.user();
        let mut bytes = [0; NAME_BYTES];
        let read = user.copy_from_user_prefix(name, &mut bytes).ok()?;
        let end = bytes[..read].iter().position(|&byte| byte == 0)?;
        let (task, link) = named(&bytes[..end])?;
        let task = match task {
            Some(task) => task,
            None => self.executor.signal_task_identity()?.tid.as_raw(),
        };
        let target = match self.executor.link_path(task, link) {
            Ok(target) => target,
            // No such process, or no such descriptor in it: no such link.
            Err(FactError::Errno(Errno::ESRCH | Errno::EBADF)) => {
                return Some(-i64::from(libc::ENOENT));
            }
            Err(FactError::Errno(errno)) => return Some(-i64::from(errno.into_raw())),
            // LinuxEmu doesn't know, and refuses the call.
            Err(_) => return None,
        };
        let target = target.as_bytes();
        let target = &target[..target.len().min(size)];
        Some(match user.copy_to_user(output, target) {
            Ok(()) => target.len() as i64,
            Err(_) => -i64::from(libc::EFAULT),
        })
    }
}

/// The link that `path` names and the task it belongs to, or no task for the
/// caller's own.
fn named(path: &[u8]) -> Option<(Option<i32>, PathLink)> {
    let parts = path.strip_prefix(b"/")?.split(|&byte| byte == b'/');
    // A path that goes on after the link names what the link points to.
    if matches!(parts.clone().next_back()?, b"" | b".") {
        return None;
    }
    let parts: Vec<_> = parts.filter(|part| !matches!(*part, b"" | b".")).collect();
    let (task, link): (&[u8], _) = match parts[..] {
        [b"proc", task, b"exe"] => (task, PathLink::Executable),
        [b"proc", task, b"cwd"] => (task, PathLink::WorkingDirectory),
        [b"proc", task, b"fd", file] => (task, PathLink::Descriptor(number(file)?)),
        [b"dev", b"fd", file] => (b"self", PathLink::Descriptor(number(file)?)),
        _ => return None,
    };
    Some(match task {
        b"self" | b"thread-self" => (None, link),
        task => (Some(number(task)?), link),
    })
}

/// A number as `/proc` writes it: no sign, and no zero in front.
fn number(name: &[u8]) -> Option<i32> {
    let number: i32 = std::str::from_utf8(name).ok()?.parse().ok()?;
    (number >= 0 && number.to_string().as_bytes() == name).then_some(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_has_many_names_and_what_is_behind_it_has_others() {
        let exe = PathLink::Executable;
        for (path, link) in [
            ("/proc/self/exe", Some((None, exe))),
            ("//proc/.//thread-self/./exe", Some((None, exe))),
            ("/proc/71/exe", Some((Some(71), exe))),
            ("/proc/self/cwd", Some((None, PathLink::WorkingDirectory))),
            ("/proc/71/fd/0", Some((Some(71), PathLink::Descriptor(0)))),
            ("/dev/fd/12", Some((None, PathLink::Descriptor(12)))),
            ("/proc/self/exe/", None),
            ("/proc/self/cwd/.", None),
            ("/proc/self/cwd/exe", None),
            ("proc/self/exe", None),
            ("/proc/071/exe", None),
            ("/proc/-1/exe", None),
            ("/proc/self/fd/+1", None),
            ("/proc/self/fd/2147483648", None),
            ("/proc/self/fd/", None),
            ("/proc/self", None),
            ("/", None),
            ("", None),
        ] {
            assert_eq!(named(path.as_bytes()), link, "{path}");
        }
    }
}
