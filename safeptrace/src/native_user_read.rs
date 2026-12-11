/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */
//! Native x86 data-read permission, distinct from remote GUP permission.
//!
//! Linux v7.1 arch/x86/mm/fault.c:1049-1112 checks current PKRU and any
//! VM_READ|VM_WRITE|VM_EXEC. mm/gup.c:1242-1257 instead requires VM_READ
//! without FOLL_FORCE and ignores foreign PKRU. Neither remote-copy success
//! nor failure decides the native answer. Unknown faults remain unproved.

use std::io::Read;
use std::os::unix::fs::FileExt;

use reverie_memory::NativeUserReadError;
use reverie_memory::NativeUserReadError::Fault;
use reverie_memory::NativeUserReadError::Unproven;

use crate::Stopped;

type Result<T> = std::result::Result<T, NativeUserReadError>;

#[derive(Debug)]
struct Mapping {
    start: usize,
    end: usize,
    access: bool,
    key: Option<u32>,
    flags: Option<Vec<String>>,
}

fn mapping_at(text: &str, address: usize) -> Result<Option<Mapping>> {
    // smaps is freshly read for every import. Only the selected VMA's fields
    // affect this read; memory-accounting counters never supply authority.
    // Keep the next VMA when the address is in a hole, to detect grow-down.
    let mut selected: Option<Mapping> = None;
    let mut last_end = 0;
    let mut saw_header = false;
    for line in text.lines() {
        // show_map_vma() writes a lowercase hexadecimal start at column zero.
        // Counter names start uppercase. Do not tokenize those ignored lines.
        let is_header = matches!(line.as_bytes().first(), Some(b'0'..=b'9' | b'a'..=b'f'));
        if is_header {
            if selected.is_some() {
                return Ok(selected);
            }
            let (range, rest) = line.split_once(' ').ok_or(Unproven("mapping-header"))?;
            let (start, end) = range.split_once('-').ok_or(Unproven("mapping-header"))?;
            let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            ) else {
                return Err(Unproven("mapping-header"));
            };
            let perms = rest
                .split_ascii_whitespace()
                .next()
                .ok_or(Unproven("mapping-permissions"))?
                .as_bytes();
            if start >= end
                || start < last_end
                || perms.len() != 4
                || !matches!(perms[0], b'r' | b'-')
                || !matches!(perms[1], b'w' | b'-')
                || !matches!(perms[2], b'x' | b'-')
            {
                return Err(Unproven("mapping-order-or-permissions"));
            }
            saw_header = true;
            last_end = end;
            if end > address {
                selected = Some(Mapping {
                    start,
                    end,
                    access: perms[..3].iter().any(|p| *p != b'-'),
                    key: None,
                    flags: None,
                });
            }
        } else if let Some(map) = selected.as_mut() {
            if let Some(value) = line.strip_prefix("ProtectionKey:") {
                if map.key.is_some() {
                    return Err(Unproven("mapping-key-duplicate"));
                }
                let key: u32 = value
                    .split_ascii_whitespace()
                    .next()
                    .ok_or(Unproven("mapping-key"))?
                    .parse()
                    .map_err(|_| Unproven("mapping-key"))?;
                if key >= 16 {
                    return Err(Unproven("mapping-key-range"));
                }
                map.key = Some(key);
            } else if let Some(value) = line.strip_prefix("VmFlags:") {
                if map.flags.is_some() {
                    return Err(Unproven("mapping-flags-duplicate"));
                }
                map.flags = Some(value.split_ascii_whitespace().map(str::to_owned).collect());
            }
        }
    }
    if !saw_header {
        return Err(Unproven("mapping-list-empty"));
    }
    Ok(selected)
}

fn readable(maps: &[Mapping], address: usize, length: usize, pkru: Option<u32>) -> Result<()> {
    // x86 user pointers, including LAM-tagged ones, have bit 63 clear.
    // Linux USER_PTR_MAX is at most (1ul << 63) - PAGE_SIZE; its masked
    // user-copy path sends larger pointers to the unmapped guard address.
    // Decide this before end arithmetic, including address == usize::MAX.
    if address & (1usize << 63) != 0 {
        return Err(Fault);
    }
    let end = address
        .checked_add(length)
        .ok_or(Unproven("address-overflow"))?;
    // LAM and five-level high addresses need their own native address-mode
    // evidence. Do not manufacture EFAULT for a pointer Linux might untag.
    if end > (1usize << 47) {
        return Err(Unproven("address-mode"));
    }
    let Some(map) = maps.iter().find(|m| m.end > address) else {
        return Err(Fault);
    };
    let flags = map
        .flags
        .as_ref()
        .ok_or(Unproven("mapping-flags-missing"))?;
    if address < map.start {
        return if flags.iter().any(|f| f == "gd") {
            Err(Unproven("possible-stack-growth"))
        } else {
            Err(Fault)
        };
    }
    if end > map.end {
        return Err(Unproven("range-crosses-mapping"));
    }
    if !map.access {
        return Err(Fault);
    }
    if flags
        .iter()
        .any(|f| matches!(f.as_str(), "io" | "pf" | "mm" | "um" | "uw"))
    {
        return Err(Unproven("special-mapping"));
    }
    match pkru {
        Some(pkru) => {
            let key = map.key.ok_or(Unproven("mapping-key-missing"))?;
            if pkru & (1u32 << (2 * key)) != 0 {
                return Err(Fault);
            }
        }
        None if map.key.is_some_and(|key| key != 0) => return Err(Unproven("key-without-ospke")),
        None => {}
    }
    Ok(())
}

impl Stopped {
    /// The caller retains the stopped task and excludes concurrent MM changes.
    pub(crate) fn native_user_read(&self, address: usize, output: &mut [u8]) -> Result<()> {
        if output.is_empty() {
            return Ok(());
        }
        if address / 4096
            != address
                .checked_add(output.len() - 1)
                .ok_or(Unproven("address-overflow"))?
                / 4096
        {
            return Err(Unproven("range-crosses-page"));
        }
        // Open both proc handles under the generation guard. Later TID reuse
        // cannot retarget these handles to another task or address space.
        let handles = self
            .1
            .on_held_tid(|| {
                let root = format!("/proc/{}", self.0.as_raw());
                Ok((
                    std::fs::File::open(format!("{root}/smaps")),
                    std::fs::File::open(format!("{root}/mem")),
                ))
            })
            .map_err(|_| Unproven("task-custody"))?;
        let (mut smaps, mem) = (
            handles.0.map_err(|_| Unproven("mapping-open"))?,
            handles.1.map_err(|_| Unproven("memory-open"))?,
        );
        let mut text = String::new();
        smaps
            .read_to_string(&mut text)
            .map_err(|_| Unproven("mapping-read"))?;
        let mapping = mapping_at(&text, address)?;
        static OSPKE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let ospke =
            *OSPKE.get_or_init(|| core::arch::x86_64::__cpuid_count(7, 0).ecx & (1 << 4) != 0);
        let pkru = if ospke {
            let state = self.getxstate().map_err(|_| Unproven("xstate-capture"))?;
            Some(
                state
                    .native_linux_pkru()
                    .map_err(|_| Unproven("xstate-layout"))?,
            )
        } else {
            None
        };
        readable(mapping.as_slice(), address, output.len(), pkru)?;
        // FOLL_FORCE is transport only, AFTER native accessibility proof.
        // A failed copy remains unproved (special backing, EOF, lifetime,
        // or host failure), never an invented guest EFAULT.
        mem.read_exact_at(output, address as u64)
            .map_err(|_| Unproven("observer-copy"))?;
        self.1
            .on_held_tid(|| Ok(()))
            .map_err(|_| Unproven("task-custody"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn map(perms: &str, key: u32, flags: &str) -> Vec<Mapping> {
        mapping_at(
            &format!("1000-2000 {perms} 0000 00:00 0\nProtectionKey: {key}\nVmFlags: {flags}\n"),
            4096,
        )
        .unwrap()
        .into_iter()
        .collect()
    }
    fn selected_text(perms: &str, key: u32, counters: &str) -> String {
        format!(
            "1000-2000 r--p 0 00:00 0\nProtectionKey: 0\nVmFlags: rd mr\n{counters}\n3000-4000 {perms} 0 00:00 0\nProtectionKey: {key}\nVmFlags: mr mw\n{counters}\n5000-6000 ---p 0 00:00 0\nProtectionKey: 0\nVmFlags: mr\n"
        )
    }
    fn observed_text(text: &str, address: usize, pkru: u32) -> Result<()> {
        let selected = mapping_at(text, address)?;
        readable(selected.as_slice(), address, 8, Some(pkru))
    }
    #[test]
    fn scanner_tracks_permissions_despite_counter_changes() {
        assert_eq!(
            observed_text(&selected_text("-w-p", 0, "Rss: 0 kB"), 0x3000, 0),
            Ok(())
        );
        assert_eq!(
            observed_text(
                &selected_text("-w-p", 0, "Rss: 4096 kB\nReferenced: 4096 kB"),
                0x3000,
                0
            ),
            Ok(())
        );
        assert_eq!(
            observed_text(&selected_text("---p", 0, "Rss: 4096 kB"), 0x3000, 0),
            Err(Fault),
            "scanner must use fresh target permissions"
        );
    }
    #[test]
    fn scanner_tracks_selected_key_changes() {
        assert_eq!(
            observed_text(&selected_text("rw-p", 0, "Pss: 4 kB"), 0x3000, 4),
            Ok(())
        );
        assert_eq!(
            observed_text(&selected_text("rw-p", 1, "Pss: 4 kB"), 0x3000, 4),
            Err(Fault),
            "scanner must use fresh target protection key"
        );
    }
    #[test]
    fn scanner_selects_target_and_keeps_hole_and_boundary_checks() {
        let text = selected_text("rw-p", 0, "Anonymous: 0 kB");
        assert_eq!(
            observed_text(&text, 0x3000, 0),
            Ok(()),
            "scanner must select the addressed VMA"
        );
        assert_eq!(observed_text(&text, 0x2000, 0), Err(Fault));
        assert_eq!(
            observed_text(&text, 0x3fff, 0),
            Err(Unproven("range-crosses-mapping"))
        );
        assert_eq!(observed_text(&text, 0x6000, 0), Err(Fault));
    }
    #[test]
    fn kernel_half_addresses_are_native_faults_before_range_arithmetic() {
        for address in [1usize << 63, usize::MAX] {
            assert_eq!(
                readable(&[], address, 1, None),
                Err(Fault),
                "kernel-half pathname must be a native fault: address={address:#x}"
            );
        }
    }

    #[test]
    fn write_only_is_native_readable_but_none_is_not() {
        assert_eq!(
            readable(&map("-w-p", 0, "wr mr mw"), 4096, 4096, Some(0)),
            Ok(())
        );
        assert_eq!(
            readable(&map("---p", 0, "mr mw"), 4096, 4096, Some(0)),
            Err(Fault)
        );
    }
    #[test]
    fn keys_include_execute_only_and_key_zero_but_write_disable_does_not_deny_reads() {
        assert_eq!(
            readable(&map("--xp", 1, "ex mr"), 4096, 8, Some(4)),
            Err(Fault)
        );
        assert_eq!(
            readable(&map("rw-p", 0, "rd wr mr mw"), 4096, 8, Some(1)),
            Err(Fault)
        );
        assert_eq!(readable(&map("--xp", 1, "ex mr"), 4096, 8, Some(8)), Ok(()));
    }
    #[test]
    fn missing_key_and_growdown_hole_are_unproved_not_faults() {
        let mut maps = map("rw-p", 0, "rd wr mr mw");
        maps[0].key = None;
        assert_eq!(
            readable(&maps, 4096, 8, Some(0)),
            Err(Unproven("mapping-key-missing"))
        );
        assert_eq!(
            readable(&map("rw-p", 0, "rd wr gd"), 4095, 1, Some(0)),
            Err(Unproven("possible-stack-growth"))
        );
        assert_eq!(
            readable(&map("rw-p", 0, "rd wr"), 4095, 1, Some(0)),
            Err(Fault)
        );
    }
    #[test]
    fn special_and_tagged_addresses_are_unproved() {
        assert_eq!(
            readable(&map("rw-p", 0, "rd wr um"), 4096, 8, Some(0)),
            Err(Unproven("special-mapping"))
        );
        assert_eq!(
            readable(&map("rw-p", 0, "rd wr"), 1usize << 48, 8, Some(0)),
            Err(Unproven("address-mode"))
        );
    }
}
