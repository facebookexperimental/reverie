/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

use std::fs::File;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use reverie::MappingBacking;
use reverie::NativeImageMapping;
use reverie::NativeMappedObject;
use reverie::NativeProcessCreation;
use reverie::NativeProcessIdentity;
use reverie::PostExecMappingReceipt;
use reverie::ProcessLifecycleEvidence;
use reverie::ProcessLifecycleSnapshot;

use super::*;

/// Opt-in state only. Native identities are opaque and never execution order.
pub(super) struct ProcessLifecycle {
    next_owner: Arc<AtomicU64>,
    snapshot: ProcessLifecycleSnapshot,
    next_creation: u64,
    pub(super) in_post_exec: bool,
    refusal: Option<String>,
}

impl ProcessLifecycle {
    pub(super) fn root(tid: Pid) -> Self {
        Self {
            next_owner: Arc::new(AtomicU64::new(2)),
            snapshot: ProcessLifecycleSnapshot {
                owner: NativeProcessIdentity {
                    owner: 1,
                    tid,
                    exec_epoch: 0,
                },
                birth: None,
                last_creation: None,
                vfork_done: None,
            },
            next_creation: 1,
            in_post_exec: false,
            refusal: None,
        }
    }

    pub(super) fn child(&self, tid: Pid) -> Self {
        let owner = self
            .next_owner
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            });
        Self {
            next_owner: self.next_owner.clone(),
            snapshot: ProcessLifecycleSnapshot {
                owner: NativeProcessIdentity {
                    owner: owner.unwrap_or(0),
                    tid,
                    exec_epoch: 0,
                },
                birth: None,
                last_creation: None,
                vfork_done: None,
            },
            next_creation: 1,
            in_post_exec: false,
            refusal: self.refusal.clone().or_else(|| {
                owner
                    .err()
                    .map(|_| "native-process-owner-exhausted".to_owned())
            }),
        }
    }

    pub(super) fn creation(
        &mut self,
        child: &mut Self,
        parent: &Stopped,
        input: Option<&NativeInputCall>,
    ) {
        let captured = (|| -> Result<NativeProcessCreation, String> {
            let regs = parent
                .getregs()
                .map_err(|e| format!("native-process-registers: {e}"))?;
            let syscall = regs.orig_syscall() as i64;
            let flags = match Sysno::new(syscall as usize) {
                Some(Sysno::clone) => regs.args().0,
                Some(Sysno::clone3) => {
                    // A post-kernel guest-memory read is not the kernel's
                    // argument copy. Only this exact native attempt's verified
                    // private input image can supply a creation receipt. Raw
                    // clone3 is still executed normally, but has no such receipt.
                    let actual = regs.args();
                    let (address, size, _, _, _, _) = actual;
                    if size < 64 {
                        return Err("native-process-clone3-size".into());
                    }
                    let input = input.ok_or("native-process-clone3-immutable-input-unavailable")?;
                    let control = input.control();
                    let description = control
                        .backend_description(input.id())
                        .ok_or("native-process-clone3-immutable-input-unavailable")?;
                    if description.number != syscall as u64
                        || description.args
                            != [actual.0, actual.1, actual.2, actual.3, actual.4, actual.5]
                    {
                        return Err("native-process-clone3-input-mismatch".into());
                    }
                    let image = control
                        .injection_observation(input.id())
                        .and_then(|observation| observation.verified_image)
                        .ok_or("native-process-clone3-immutable-input-unavailable")?;
                    let mut args = [0u8; 40];
                    if !image.read(address, &mut args) {
                        return Err("native-process-clone3-input-outside-image".into());
                    }
                    let flags = u64::from_ne_bytes(args[0..8].try_into().unwrap());
                    let signal = u64::from_ne_bytes(args[32..40].try_into().unwrap());
                    if flags & 0xff != 0 || signal > 0xff {
                        return Err("native-process-clone3-flags".into());
                    }
                    flags | signal
                }
                #[cfg(target_arch = "x86_64")]
                Some(Sysno::fork) => libc::SIGCHLD as u64,
                #[cfg(target_arch = "x86_64")]
                Some(Sysno::vfork) => (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64,
                _ => return Err("native-process-creation-shape-unavailable".into()),
            };
            if self.snapshot.owner.tid != parent.pid() {
                return Err("native-process-creator-changed".into());
            }
            let sequence = self.next_creation;
            self.next_creation = sequence
                .checked_add(1)
                .ok_or("native-process-sequence-exhausted")?;
            Ok(NativeProcessCreation {
                parent: self.snapshot.owner,
                child: child.snapshot.owner,
                sequence,
                flags,
                syscall,
            })
        })();
        match captured {
            Ok(event) => {
                self.snapshot.vfork_done = None;
                child.snapshot.birth = Some(event.clone());
                self.snapshot.last_creation = Some(event);
            }
            Err(reason) => {
                self.refusal = Some(reason.clone());
                child.refusal = Some(reason);
            }
        }
    }

    pub(super) fn exec(&mut self, tid: Pid) {
        if let Some(epoch) = self.snapshot.owner.exec_epoch.checked_add(1) {
            self.snapshot.owner.tid = tid;
            self.snapshot.owner.exec_epoch = epoch;
            self.in_post_exec = true;
        } else {
            self.refusal = Some("native-process-exec-epoch-exhausted".into());
        }
    }

    pub(super) fn vfork_done(&mut self, task: &Stopped) {
        match &self.snapshot.last_creation {
            Some(event)
                if event.parent == self.snapshot.owner
                    && event.parent.tid == task.pid()
                    && event.flags & libc::CLONE_VFORK as u64 != 0 =>
            {
                self.snapshot.vfork_done = Some(event.sequence);
            }
            _ => self.refusal = Some("native-process-vfork-done-without-creation".into()),
        }
    }

    fn current(&self, stopped: &Stopped) -> Result<(), String> {
        if let Some(reason) = &self.refusal {
            return Err(reason.clone());
        }
        if self.snapshot.owner.tid != stopped.pid() {
            return Err("native-process-owner-changed".into());
        }
        let sample = stopped.observation().sample(false);
        if sample.refusal().is_some() || sample.pidfd_live() != Some(Ok(true)) {
            return Err("native-process-stopped-owner-unproven".into());
        }
        let info = stopped
            .getsiginfo()
            .map_err(|e| format!("native-process-stop-unavailable: {e}"))?;
        if info.si_signo == libc::SIGTRAP && info.si_code >> 8 == libc::PTRACE_EVENT_EXIT {
            return Err("native-process-terminal-stop".into());
        }
        Ok(())
    }
}

fn object(file: &File) -> Result<NativeMappedObject, String> {
    let metadata = file
        .metadata()
        .map_err(|e| format!("native-mapped-object-stat: {e}"))?;
    if !metadata.is_file() {
        return Err("native-mapped-object-not-regular".into());
    }
    Ok(NativeMappedObject {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn pin(path: &std::path::Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("native-mapped-object-unavailable: {e}"))
}

/// Linux include/uapi/linux/fs.h, PROCMAP_QUERY. The ioctl returns facts
/// about one actual VMA, with mmap_lock held while they are collected.
#[repr(C)]
#[derive(Default)]
struct MapQuery {
    size: u64,
    query_flags: u64,
    query_addr: u64,
    vma_start: u64,
    vma_end: u64,
    vma_flags: u64,
    vma_page_size: u64,
    vma_offset: u64,
    inode: u64,
    dev_major: u32,
    dev_minor: u32,
    vma_name_size: u32,
    build_id_size: u32,
    vma_name_addr: u64,
    build_id_addr: u64,
}

fn query_mapping(maps: &File, address: u64) -> Result<NativeImageMapping, String> {
    // Fail closed on a longer pathname or note, rather than truncate it.
    let mut name = vec![0u8; 4096];
    let mut note = [0u8; 64];
    let mut query = MapQuery {
        size: std::mem::size_of::<MapQuery>() as u64,
        query_addr: address,
        query_flags: 0x20, // PROCMAP_QUERY_FILE_BACKED_VMA
        vma_name_size: name.len() as u32,
        build_id_size: note.len() as u32,
        vma_name_addr: name.as_mut_ptr() as u64,
        build_id_addr: note.as_mut_ptr() as u64,
        ..Default::default()
    };
    // _IOWR('f', 17, struct procmap_query), Linux x86-64/aarch64 encoding.
    let request = (3u64 << 30) | (query.size << 16) | (u64::from(b'f') << 8) | 17;
    let result = unsafe { libc::ioctl(maps.as_raw_fd(), request as libc::c_ulong, &mut query) };
    if result != 0 {
        return Err(format!(
            "native-image-map-query: {}",
            std::io::Error::last_os_error()
        ));
    }
    let size = query.vma_name_size as usize;
    if size == 0
        || size > name.len()
        || name[size - 1] != 0
        || query.build_id_size as usize > note.len()
        || query.vma_start != address
        || query.vma_end <= address
        || query.vma_flags & !0xf != 0
        || query.inode == 0
    {
        return Err("native-image-map-query-incomplete".into());
    }
    name.truncate(size - 1);
    Ok(NativeImageMapping {
        start: query.vma_start,
        end: query.vma_end,
        offset: query.vma_offset,
        permissions: (query.vma_flags & 7) as u8,
        superblock_device: libc::makedev(query.dev_major, query.dev_minor),
        inode: query.inode,
        path: name,
        build_id: note[..query.build_id_size as usize].to_vec(),
    })
}

impl<L: Tool + 'static> TracedTask<L> {
    pub(super) fn native_process_snapshot(
        &self,
    ) -> ProcessLifecycleEvidence<ProcessLifecycleSnapshot> {
        let Some(state) = &self.process_lifecycle else {
            return ProcessLifecycleEvidence::Unavailable(
                "native-process-observation-not-enabled".into(),
            );
        };
        let stopped = self.assume_stopped();
        match state.current(&stopped) {
            Ok(()) => ProcessLifecycleEvidence::Observed(state.snapshot.clone()),
            Err(reason) => ProcessLifecycleEvidence::Unavailable(reason),
        }
    }

    pub(super) fn native_exec_mapping_receipt(
        &self,
    ) -> ProcessLifecycleEvidence<PostExecMappingReceipt> {
        let capture = || -> Result<PostExecMappingReceipt, String> {
            let state = self
                .process_lifecycle
                .as_ref()
                .ok_or("native-process-observation-not-enabled")?;
            if !state.in_post_exec {
                return Err("native-process-not-at-post-exec".into());
            }
            let stopped = self.assume_stopped();
            state.current(&stopped)?;
            let root = std::path::PathBuf::from(format!("/proc/{}", stopped.pid()));
            // Both identity domains come from opened objects. Never compare
            // procfs maps device numbers with an fstat device number.
            let executable = pin(&root.join("exe"))?;
            let executable_identity = object(&executable)?;
            let raw = std::fs::read(root.join("maps"))
                .map_err(|e| format!("native-image-maps: {e:?}"))?;
            let map = reverie::MemoryMap::from_maps(&raw)
                .map_err(|e| format!("native-image-maps: {e:?}"))?;
            if !map.complete {
                return Err("native-image-map-incomplete".into());
            }
            let maps = File::open(root.join("maps"))
                .map_err(|e| format!("native-image-maps-open: {e}"))?;
            let mut mappings = Vec::new();
            for mapping in map.mappings {
                if let MappingBacking::File {
                    raw_device,
                    raw_inode,
                    ..
                } = &mapping.backing
                {
                    let observed = query_mapping(&maps, mapping.start)?;
                    if observed.start != mapping.start
                        || observed.end != mapping.end
                        || observed.offset != mapping.offset
                        || observed.permissions != mapping.prot as u8
                        || observed.superblock_device != *raw_device
                        || observed.inode != *raw_inode
                    {
                        return Err("native-image-map-changed-during-capture".into());
                    }
                    mappings.push(observed);
                }
            }
            if mappings.is_empty() {
                return Err("native-image-file-mappings-missing".into());
            }
            let aux =
                std::fs::read(root.join("auxv")).map_err(|e| format!("native-image-auxv: {e}"))?;
            if aux.len() % 16 != 0 {
                return Err("native-image-auxv-shape".into());
            }
            let auxiliary_vector = aux
                .chunks_exact(16)
                .map(|pair| {
                    (
                        u64::from_ne_bytes(pair[..8].try_into().unwrap()),
                        u64::from_ne_bytes(pair[8..].try_into().unwrap()),
                    )
                })
                .collect();
            let regs = stopped
                .getregs()
                .map_err(|e| format!("native-image-entry-registers: {e}"))?;
            state.current(&stopped)?;
            let result = PostExecMappingReceipt {
                owner: state.snapshot.owner,
                executable: executable_identity,
                instruction_pointer: regs.ip() as u64,
                stack_pointer: regs.stack_ptr() as u64,
                auxiliary_vector,
                mappings,
            };
            drop(executable);
            Ok(result)
        };
        match capture() {
            Ok(receipt) => ProcessLifecycleEvidence::Observed(receipt),
            Err(reason) => ProcessLifecycleEvidence::Unavailable(reason),
        }
    }
}
