/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The launcher's check of an executed image, on images built here.

use super::*;
use crate::exec_attach_abi::image::MAX_DYNAMIC_BYTES;
use crate::exec_attach_abi::image::elf;

#[test]
fn only_an_image_whose_loader_loads_the_runtime_is_admitted() {
    use libc::PT_DYNAMIC;
    use libc::PT_INTERP;
    use libc::PT_LOAD;
    const AMD64: u16 = 62;
    const PLAIN: &[u64] = &[1, 0];
    const AUDIT: &[u64] = &[1, 0x6fff_fefc, 0];
    let long = vec![1; (MAX_DYNAMIC_BYTES / 16) as usize + 1];
    // The last two entries of the longest section that is checked, with an
    // audit library before its end, and after it.
    let mut late_audit = vec![1; (MAX_DYNAMIC_BYTES / 16) as usize - 2];
    let mut no_audit = late_audit.clone();
    late_audit.extend([0x6fff_fefb, 0]);
    no_audit.extend([0, 0x6fff_fefb]);
    let dynamic = [PT_LOAD, PT_INTERP, PT_DYNAMIC];
    let mut entry_size = elf(AMD64, &dynamic, PLAIN);
    entry_size[54] = 64;
    let mut big_endian = elf(AMD64, &dynamic, PLAIN);
    big_endian[5] = 2;
    let mut class_32 = elf(AMD64, &dynamic, PLAIN);
    class_32[4] = 1;
    for (image, refused) in [
        (elf(AMD64, &dynamic, PLAIN), None),
        (elf(AMD64, &[PT_INTERP, PT_LOAD], PLAIN), None),
        (elf(AMD64, &[PT_LOAD, PT_DYNAMIC], PLAIN), Some("PT_INTERP")),
        (elf(AMD64, &[PT_LOAD], PLAIN), Some("PT_INTERP")),
        (elf(AMD64, &dynamic, AUDIT), Some("audit library")),
        (elf(AMD64, &dynamic, &late_audit), Some("audit library")),
        (elf(AMD64, &dynamic, &no_audit), None),
        (elf(AMD64, &dynamic, &long), Some("too large to check")),
        (elf(3, &dynamic, PLAIN), Some("not 64-bit x86-64")),
        (class_32, Some("not 64-bit x86-64")),
        (big_endian, Some("does not say that it is little-endian")),
        (
            elf(AMD64, &[PT_INTERP, PT_DYNAMIC], PLAIN),
            Some("no PT_LOAD"),
        ),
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

/// In the guest, a full memory leaves the image to the launcher's check.
#[test]
fn an_image_that_no_memory_is_left_for_counts_as_unchecked() {
    let image = elf(62, &[libc::PT_LOAD, libc::PT_INTERP], &[]);
    let check = || {
        image::check_image(|bytes, offset| {
            bytes.copy_from_slice(&image[offset as usize..][..bytes.len()]);
            Ok(())
        })
    };
    let (answer, failed) = image::full_memory::at(0, check);
    assert!(failed);
    assert!(
        matches!(answer, Err(image::ImageRefusal::Unchecked(why)) if why.contains("no memory"))
    );
    let (answer, failed) = image::full_memory::at(1, check);
    assert!(answer.is_ok() && !failed);
}
