/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The attach-around-exec protocol between a guest runtime that is about to
//! execute a new image and its launcher's exec service.
//!
//! A launcher arms the route by binding [`EXEC_ATTACH_SOCKET`] beside its
//! coordinator socket. Before an exec, the runtime connects, sends one
//! [`ExecAttachRequest`] and waits for one reply byte. The launcher seizes the
//! calling thread, writes [`REPLY_ATTACHED`] only once that thread is held,
//! steps the runtime's own few syscalls up to the exec, prepares the new image
//! before its first instruction and detaches. Any other reply byte is a
//! refusal, and the runtime does not execute.

/// The exec service's socket name, in the coordinator socket's directory.
pub const EXEC_ATTACH_SOCKET: &str = "exec.sock";

const REQUEST_MAGIC: u32 = 0x3141_5852;
const REQUEST_VERSION: u32 = 1;
/// The encoded request's size in bytes.
pub const REQUEST_BYTES: usize = 32;

/// The caller runs with TSC faulting on (`PR_TSC_SIGSEGV`), which survives
/// exec, so the launcher enables TSC reads in the new image before its loader
/// runs; the new image's runtime turns faulting on again.
pub const FLAG_TSC_FAULTING: u32 = 1;

/// The launcher holds the caller: execute now.
pub const REPLY_ATTACHED: u8 = 0;
/// The launcher could not seize the caller.
pub const REPLY_SEIZE_REFUSED: u8 = 1;
/// The request was malformed or of another version.
pub const REPLY_BAD_REQUEST: u8 = 2;

/// What the runtime tells the launcher before it executes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecAttachRequest {
    /// `FLAG_*` bits.
    pub flags: u32,
    /// The guest's own signal mask, which the new image starts with.
    pub mask: u64,
    /// The successor bootstrap's descriptor (version 4), inherited across the
    /// exec; its first page is the gate page the launcher maps.
    pub bootstrap_fd: i32,
    /// The calling thread's ID in its own PID namespace (`gettid`). The
    /// socket names only the caller's process; the launcher finds the thread
    /// by this ID among that process's threads.
    pub tid: i32,
}

impl ExecAttachRequest {
    /// The request's fixed little-endian encoding.
    pub fn encode(&self) -> [u8; REQUEST_BYTES] {
        let mut bytes = [0_u8; REQUEST_BYTES];
        bytes[0..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.flags.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.bootstrap_fd.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.mask.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.tid.to_le_bytes());
        bytes
    }

    /// Decode a request; `None` for another magic, version or reserved
    /// bytes, or a negative descriptor or thread ID.
    pub fn decode(bytes: &[u8; REQUEST_BYTES]) -> Option<Self> {
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        if word(0) != REQUEST_MAGIC
            || word(4) != REQUEST_VERSION
            || bytes[28..].iter().any(|b| *b != 0)
        {
            return None;
        }
        let bootstrap_fd = word(12) as i32;
        let tid = word(24) as i32;
        if bootstrap_fd < 0 || tid <= 0 {
            return None;
        }
        let mut mask = [0_u8; 8];
        mask.copy_from_slice(&bytes[16..24]);
        Some(Self {
            flags: word(8),
            mask: u64::from_le_bytes(mask),
            bootstrap_fd,
            tid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_and_refuses_other_bytes() {
        let request = ExecAttachRequest {
            flags: FLAG_TSC_FAULTING,
            mask: 0x8000_0000_0000_0101,
            bootstrap_fd: 1031,
            tid: 4242,
        };
        let bytes = request.encode();
        assert_eq!(ExecAttachRequest::decode(&bytes), Some(request));
        let mut other = bytes;
        other[0] ^= 1;
        assert_eq!(ExecAttachRequest::decode(&other), None);
        let mut reserved = bytes;
        reserved[31] = 1;
        assert_eq!(ExecAttachRequest::decode(&reserved), None);
        let no_thread = ExecAttachRequest { tid: 0, ..request }.encode();
        assert_eq!(ExecAttachRequest::decode(&no_thread), None);
    }
}
