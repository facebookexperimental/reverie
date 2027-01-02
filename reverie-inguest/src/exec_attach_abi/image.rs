/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Which images an exec can start under the runtime.
//!
//! Both halves of the exec route ask. The runtime asks before the exec, of the
//! file the exec names, so that the caller gets a named refusal and runs on.
//! The launcher asks again of the image Linux started, and its answer decides,
//! because the file can change in between.

use std::collections::TryReserveError;
use std::io;

use reverie::provider::exec::ExecImageError;
use reverie::provider::exec::ImageHeader;
use reverie::provider::exec::ImageKind;

/// Why an image can't run under the runtime.
pub(crate) enum ImageRefusal {
    /// Linux starts the image, and it would run outside the runtime.
    Unserved(&'static str),
    /// The image could not be checked, or is one that Linux may itself refuse.
    Unchecked(String),
}

impl core::fmt::Display for ImageRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unserved(reason) => f.write_str(reason),
            Self::Unchecked(reason) => f.write_str(reason),
        }
    }
}

/// The new image must be a 64-bit x86-64 ELF with a program interpreter, so
/// that a loader runs and loads the runtime through LD_PRELOAD, and must not
/// name an audit library, whose code its loader would run before that. Which
/// interpreter it names isn't checked: one that loads no runtime ends the run
/// when its image does (`death_before_adoption`).
///
/// `read_exact_at` fills a buffer from an offset in the image.
pub(crate) fn check_image(
    read_exact_at: impl Fn(&mut [u8], u64) -> io::Result<()>,
) -> Result<(), ImageRefusal> {
    let read = |bytes: &mut [u8], offset: u64| {
        read_exact_at(bytes, offset).map_err(|error| ImageRefusal::Unchecked(error.to_string()))
    };
    let unchecked = |reason: &str| Err(ImageRefusal::Unchecked(reason.to_owned()));
    let mut head = [0_u8; ImageHeader::BYTES];
    read(&mut head, 0)?;
    if &head[..4] != b"\x7fELF" {
        return unchecked("the new image is not an ELF file");
    }
    // Named before the shared check, which would refuse a 32-bit image, an
    // ordinary one for Linux, for the size of its program headers.
    if head[4] != 2 || u16::from_le_bytes([head[18], head[19]]) != 62 {
        return unchecked(
            "the new image is not 64-bit x86-64: the inherited filter's architecture check \
             would end it at its first syscall",
        );
    }
    // Linux doesn't read this byte, so such an image can start.
    if head[5] != 1 {
        return unchecked("the new image does not say that it is little-endian");
    }
    let unsupported = |error: ExecImageError| {
        ImageRefusal::Unchecked(format!("the new image can't be checked: {error}"))
    };
    let header = ImageHeader::parse(&head).map_err(unsupported)?;
    let (offset, length) = header.program_header_table();
    let mut table = Vec::new();
    reserve(&mut table, length)
        .map_err(|_| ImageRefusal::Unchecked("no memory is left to check the new image".into()))?;
    table.resize(length, 0);
    read(&mut table, offset)?;
    let plan = header.plan(&table, ImageKind::Main).map_err(unsupported)?;
    let segment = |kind: u32| {
        plan.program_headers()
            .iter()
            .find(|header| header.p_type == kind)
    };
    if segment(libc::PT_INTERP).is_none() {
        // A static or static-pie image (or the loader run directly, which
        // this check cannot tell apart) runs no loader that reads LD_PRELOAD.
        return Err(ImageRefusal::Unserved(
            "the new image has no program interpreter (PT_INTERP): no loader loads the \
             runtime, so the image would run outside it",
        ));
    }
    if let Some(dynamic) = segment(libc::PT_DYNAMIC) {
        if dynamic.p_filesz > MAX_DYNAMIC_BYTES {
            return Err(ImageRefusal::Unserved(
                "the new image's dynamic section is too large to check",
            ));
        }
        // In blocks: the section can be large, and in the guest this runs in
        // the runtime's fixed memory.
        let mut block = [0_u8; 1024];
        let mut at = 0;
        while at < dynamic.p_filesz {
            let length = (dynamic.p_filesz - at).min(block.len() as u64);
            let entries = &mut block[..length as usize];
            read(entries, dynamic.p_offset.wrapping_add(at))?;
            match names_audit_library(entries) {
                Some(true) => return Err(ImageRefusal::Unserved(AUDIT_REFUSED)),
                Some(false) => break,
                None => at += length,
            }
        }
    }
    Ok(())
}

/// Far past any program's dynamic section.
pub(crate) const MAX_DYNAMIC_BYTES: u64 = 1 << 20;
pub(crate) const AUDIT_REFUSED: &str = "the new image asks its loader for an audit library (LD_AUDIT, or its own DT_AUDIT or \
     DT_DEPAUDIT), whose code would run before the runtime";

/// Whether the loader finds an audit library (DT_AUDIT or DT_DEPAUDIT, elf.h)
/// in these entries of a dynamic section, or `None` where the section goes on
/// after them.
pub(crate) fn names_audit_library(dynamic: &[u8]) -> Option<bool> {
    const DT_AUDIT: u64 = 0x6fff_fefc;
    const DT_DEPAUDIT: u64 = 0x6fff_fefb;
    dynamic
        .as_chunks::<16>()
        .0
        .iter()
        .map(|entry| u64::from_le_bytes(entry[..8].try_into().expect("8 bytes")))
        .find_map(|tag| match tag {
            0 => Some(false),
            DT_AUDIT | DT_DEPAUDIT => Some(true),
            _ => None,
        })
}

/// Makes room for exactly `more` items, or fails where there is none left. In
/// the guest all memory comes from a fixed arena, and an allocation that can't
/// fail ends the guest's process where the arena is full. So what an exec
/// allocates at a size that the guest chooses goes through here.
pub(crate) fn reserve<T>(items: &mut Vec<T>, more: usize) -> Result<(), TryReserveError> {
    #[cfg(test)]
    let more = if full_memory::refuses() {
        usize::MAX
    } else {
        more
    };
    items.try_reserve_exact(more)
}

/// Lets a test fail one of its thread's reservations.
#[cfg(test)]
pub(crate) mod full_memory {
    use std::cell::Cell;

    thread_local! {
        static UNTIL: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Runs `body` with its reservation number `failing`, counted from 0,
    /// failing. Returns whether it came to that one.
    pub(crate) fn at<T>(failing: usize, body: impl FnOnce() -> T) -> (T, bool) {
        UNTIL.set(Some(failing));
        let result = body();
        (result, UNTIL.take().is_none())
    }

    pub(super) fn refuses() -> bool {
        let until = UNTIL.get();
        UNTIL.set(until.and_then(|until| until.checked_sub(1)));
        until == Some(0)
    }
}

/// For tests: the start of an ELF file for `machine`, its program headers at 128 and
/// its dynamic section at 512, with the given segments and dynamic tags.
#[cfg(test)]
pub(crate) fn elf(machine: u16, segments: &[u32], tags: &[u64]) -> Vec<u8> {
    let mut image = vec![0_u8; 512];
    let mut put = |at: usize, bytes: &[u8]| image[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"\x7fELF\x02\x01\x01");
    put(16, &3_u16.to_le_bytes()); // ET_DYN
    put(18, &machine.to_le_bytes());
    put(32, &128_u64.to_le_bytes()); // e_phoff
    put(54, &56_u16.to_le_bytes()); // e_phentsize
    put(56, &(segments.len() as u16).to_le_bytes());
    for (index, kind) in segments.iter().enumerate() {
        let at = 128 + index * 56;
        put(at, &kind.to_le_bytes());
        put(at + 8, &512_u64.to_le_bytes()); // p_offset
        put(at + 32, &(tags.len() as u64 * 16).to_le_bytes()); // p_filesz
    }
    for tag in tags {
        image.extend_from_slice(&tag.to_le_bytes());
        image.extend_from_slice(&[0; 8]);
    }
    image
}
