/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Native process-lifecycle observations for instrumentation tools.
//!
//! These describe actual tasks and stopped images, not execution permissions.
//! A consumer retains callback custody while binding them to its own policy.

use serde::Deserialize;
use serde::Serialize;

use crate::Pid;

/// A backend-owned task incarnation and replacement-image epoch.
/// The owner is opaque run-local identity, not a guest PID or ordering key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeProcessIdentity {
    /// Backend incarnation, never inferred from a numeric PID.
    pub owner: u64,
    /// Native task named by this incarnation.
    pub tid: Pid,
    /// Changes on every successful native exec, including the launch exec.
    pub exec_epoch: u64,
}

/// A creation event read at the actual native parent/child stop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeProcessCreation {
    /// Creator before its native call.
    pub parent: NativeProcessIdentity,
    /// Newly owned child, before its first guest instruction.
    pub child: NativeProcessIdentity,
    /// Per-parent native creation-event sequence, starting at one.
    pub sequence: u64,
    /// Actual flags; fork/vfork are expanded to their kernel meaning.
    pub flags: u64,
    /// Native syscall number read at the creation stop.
    pub syscall: i64,
}

/// Identity from fstat on an opened native object.
/// This is deliberately not the device encoding in a procfs maps line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeMappedObject {
    /// st_dev from the opened object.
    pub device: u64,
    /// st_ino from the same object.
    pub inode: u64,
}

/// One file-backed load mapping in a stopped replacement image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeImageMapping {
    /// Inclusive virtual address.
    pub start: u64,
    /// Exclusive virtual address.
    pub end: u64,
    /// Offset in the mapped object.
    pub offset: u64,
    /// Linux r/w/x permissions, bits 0/1/2.
    pub permissions: u8,
    /// Kernel superblock device from this actual VMA. This is NOT st_dev
    /// on filesystems with per-subvolume device identities.
    pub superblock_device: u64,
    /// Kernel inode from the same actual VMA.
    pub inode: u64,
    /// Kernel path bytes from PROCMAP_QUERY (not a re-resolved pathname).
    pub path: Vec<u8>,
    /// Embedded ELF build-ID note. This is NOT a verified content digest.
    pub build_id: Vec<u8>,
}

/// Actual image facts, available only in the post-exec callback.
///
/// The provider observes restored entry state before image instructions.
/// Unknown or unreadable backing yields Unavailable, never an empty success.
/// The consumer must still check its expected ELF segments and retained input
/// objects. Backend pre-initialization mappings confer no image-input rights.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostExecMappingReceipt {
    /// Current native owner and exec epoch.
    pub owner: NativeProcessIdentity,
    /// Opened /proc/exe object, in the fstat identity domain.
    pub executable: NativeMappedObject,
    /// Restored initial instruction pointer.
    pub instruction_pointer: u64,
    /// Initial stack pointer.
    pub stack_pointer: u64,
    /// Kernel auxiliary-vector pairs (type, value).
    pub auxiliary_vector: Vec<(u64, u64)>,
    /// Actual file-backed mapping observations.
    ///
    /// Device/inode/path/build-ID agreement is not same-object proof on
    /// filesystems whose inode namespace includes a subvolume. A copied note
    /// is not content authentication. Consumers must state that residual.
    pub mappings: Vec<NativeImageMapping>,
}

/// Current lifecycle facts; snapshots grant no execution authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLifecycleSnapshot {
    /// Current stopped native task.
    pub owner: NativeProcessIdentity,
    /// Creation of this task, absent for the session root.
    pub birth: Option<NativeProcessCreation>,
    /// Most recent real creation by this task.
    pub last_creation: Option<NativeProcessCreation>,
    /// Sequence whose native VFORK_DONE stop was actually observed.
    /// A child exec callback alone never manufactures this fact.
    pub vfork_done: Option<u64>,
}

/// Complete native observation or named absence of evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProcessLifecycleEvidence<T> {
    /// Actual observation under the documented callback ownership.
    Observed(T),
    /// Unqualified provider, wrong callback, lost owner or unknown mapping.
    /// A consumer cannot substitute its own assertion for this case.
    Unavailable(String),
}
