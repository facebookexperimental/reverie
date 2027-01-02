/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The launcher's check of an executed image, on images built here.

use super::*;

/// The start of an ELF file for `machine`, its program headers at 128 and
/// its dynamic section at 512, with the given segments and dynamic tags.
fn elf(machine: u16, segments: &[u32], tags: &[u64]) -> Vec<u8> {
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

#[test]
fn only_an_image_whose_loader_loads_the_runtime_is_admitted() {
    use libc::PT_DYNAMIC;
    use libc::PT_INTERP;
    use libc::PT_LOAD;
    const AMD64: u16 = 62;
    const PLAIN: &[u64] = &[1, 0];
    const AUDIT: &[u64] = &[1, 0x6fff_fefc, 0];
    let long = vec![1; (MAX_DYNAMIC_BYTES / 16) as usize + 1];
    let dynamic = [PT_LOAD, PT_INTERP, PT_DYNAMIC];
    let mut entry_size = elf(AMD64, &dynamic, PLAIN);
    entry_size[54] = 64;
    let mut class_32 = elf(AMD64, &dynamic, PLAIN);
    class_32[4] = 1;
    for (image, refused) in [
        (elf(AMD64, &dynamic, PLAIN), None),
        (elf(AMD64, &[PT_INTERP, PT_LOAD], PLAIN), None),
        (elf(AMD64, &[PT_LOAD, PT_DYNAMIC], PLAIN), Some("PT_INTERP")),
        (elf(AMD64, &[PT_LOAD], PLAIN), Some("PT_INTERP")),
        (elf(AMD64, &dynamic, AUDIT), Some("audit library")),
        (elf(AMD64, &dynamic, &long), Some("too large to check")),
        (elf(3, &dynamic, PLAIN), Some("not 64-bit x86-64")),
        (class_32, Some("not 64-bit x86-64")),
        (elf(AMD64, &[], PLAIN), Some("0 entries of 56 bytes")),
        (entry_size, Some("3 entries of 64 bytes")),
        (b"#!/bin/sh\n".repeat(7), Some("not an ELF file")),
    ] {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&image).unwrap();
        let answer = check_image(&file);
        match refused {
            None => assert_eq!(answer, Ok(())),
            Some(why) => {
                let reason = answer.expect_err(why);
                assert!(reason.contains(why), "{why}: {reason}");
            }
        }
    }
}
