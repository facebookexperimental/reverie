/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Provides helpers for printing formatted messages to stdout/stderr without
//! relying on std.

#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

#[expect(
    unsafe_code,
    reason = "the crate's one unsafe operation lives only in this module, behind a safe API whose soundness the module argues"
)]
mod r#unsafe;

use core::fmt;
use core::fmt::Write;

use syscalls::Errno;

use crate::r#unsafe::sys_write;

/// A standard stream: the only file descriptors this crate writes to. std
/// treats descriptors 1 and 2 as the process's own for its whole life, so a
/// write needs no ownership proof for them, as it would for an arbitrary
/// descriptor number.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StdStream {
    /// File descriptor 1.
    Stdout,
    /// File descriptor 2.
    Stderr,
}

impl StdStream {
    pub(crate) fn fd(self) -> i32 {
        match self {
            Self::Stdout => 1,
            Self::Stderr => 2,
        }
    }
}

fn sys_write_all(stream: StdStream, mut buf: &[u8]) -> Result<(), Errno> {
    while !buf.is_empty() {
        match sys_write(stream, buf) {
            Ok(n) => buf = &buf[n..],
            Err(Errno::EINTR) => continue,
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

struct Stdio<const N: usize = 4096> {
    stream: StdStream,
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Stdio<N> {
    pub fn new(stream: StdStream) -> Self {
        Self {
            stream,
            buf: [0; N],
            len: 0,
        }
    }

    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<(), Errno> {
        while !buf.is_empty() {
            if self.buf[self.len..].is_empty() {
                self.flush()?;
            }
            let remaining = &mut self.buf[self.len..];
            let count = remaining.len().min(buf.len());
            remaining[0..count].copy_from_slice(&buf[0..count]);
            self.len += count;
            buf = &buf[count..];
        }

        Ok(())
    }

    /// Flushes the buffered writes to the file descriptor.
    pub fn flush(&mut self) -> Result<(), Errno> {
        sys_write_all(self.stream, &self.buf[0..self.len])?;
        self.len = 0;
        Ok(())
    }
}

impl<const N: usize> Drop for Stdio<N> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl fmt::Write for Stdio {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_all(s.as_bytes()).map_err(|_| fmt::Error)
    }
}

fn _inner_print(stream: StdStream, args: fmt::Arguments<'_>, newline: bool) -> fmt::Result {
    let mut f = Stdio::new(stream);
    f.write_fmt(args)?;

    if newline {
        f.write_str("\n")?;
    }

    Ok(())
}

#[doc(hidden)]
pub fn _print(stream: StdStream, args: fmt::Arguments<'_>, newline: bool) {
    // Ignore the error.
    let _ = _inner_print(stream, args, newline);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ($crate::_print($crate::StdStream::Stdout, ::core::format_args!($($arg)*), false));
}

#[macro_export]
macro_rules! eprint {
    ($($arg:tt)*) => ($crate::_print($crate::StdStream::Stderr, ::core::format_args!($($arg)*), false));
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ({
        // Purposefully avoiding format_args_nl because it requires a nightly
        // feature.
        $crate::_print($crate::StdStream::Stdout, ::core::format_args!($($arg)*), true);
    })
}

#[macro_export]
macro_rules! eprintln {
    () => ($crate::eprint!("\n"));
    ($($arg:tt)*) => ({
        // Purposefully avoiding format_args_nl because it requires a nightly
        // feature.
        $crate::_print($crate::StdStream::Stderr, ::core::format_args!($($arg)*), true);
    })
}
