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
//!
//! The new image's runtime then says how it got on, each time on a connection
//! of its own ([`ExecAttachNotice`]): that it started, and then either that it
//! adopted the image or that it could not, with its reason. No reply comes
//! back. The launcher reads every notice a process sent before it judges that
//! process's death, so an image that dies without the last one never installed
//! its runtime.

#[cfg(feature = "coordinator-rpc")]
pub(crate) mod image;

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
/// The bootstrap the request names is not one a runtime wrote: another thread
/// closed or replaced its descriptor.
pub const REPLY_BOOTSTRAP_REFUSED: u8 = 3;

/// The longest reason a [`ExecAttachNotice::InstallFailed`] carries; a longer
/// one is cut there.
pub const NOTICE_REASON_MAX_BYTES: usize = 512;

const KIND_ATTACH: u32 = 0;
const KIND_STARTED: u32 = 1;
const KIND_ADOPTED: u32 = 2;
const KIND_INSTALL_FAILED: u32 = 3;

/// What a prepared image's runtime tells the launcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecAttachNotice {
    /// The runtime started installing. A death from here to `Adopted` is a
    /// failed installation, never the guest's own.
    Started,
    /// The runtime installed: the image runs under it.
    Adopted,
    /// The runtime refused the image or failed to install. This many bytes of
    /// its reason follow, at most [`NOTICE_REASON_MAX_BYTES`].
    InstallFailed {
        /// The reason's length in bytes.
        reason_bytes: u32,
    },
}

impl ExecAttachNotice {
    /// The notice's encoding, a frame of the request's size.
    pub fn encode(&self) -> [u8; REQUEST_BYTES] {
        let (kind, reason_bytes) = match *self {
            Self::Started => (KIND_STARTED, 0),
            Self::Adopted => (KIND_ADOPTED, 0),
            Self::InstallFailed { reason_bytes } => (KIND_INSTALL_FAILED, reason_bytes),
        };
        let mut bytes = [0_u8; REQUEST_BYTES];
        bytes[0..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
        bytes[4..8].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
        bytes[8..12].copy_from_slice(&reason_bytes.to_le_bytes());
        bytes[28..32].copy_from_slice(&kind.to_le_bytes());
        bytes
    }
}

/// One frame of the exec socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecAttachMessage {
    /// A runtime asks to be held for an exec.
    Attach(ExecAttachRequest),
    /// A prepared image's runtime says how it got on.
    Notice(ExecAttachNotice),
}

impl ExecAttachMessage {
    /// Decode a frame; `None` for another magic, version or kind, for a
    /// request [`ExecAttachRequest::decode`] refuses, and for a notice with a
    /// byte set outside its fields or a reason past the bound.
    pub fn decode(bytes: &[u8; REQUEST_BYTES]) -> Option<Self> {
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let kind = word(28);
        if kind == KIND_ATTACH {
            return ExecAttachRequest::decode(bytes).map(Self::Attach);
        }
        if word(0) != REQUEST_MAGIC
            || word(4) != REQUEST_VERSION
            || bytes[12..28].iter().any(|b| *b != 0)
        {
            return None;
        }
        let reason_bytes = word(8);
        match kind {
            KIND_STARTED if reason_bytes == 0 => Some(ExecAttachNotice::Started),
            KIND_ADOPTED if reason_bytes == 0 => Some(ExecAttachNotice::Adopted),
            KIND_INSTALL_FAILED if reason_bytes as usize <= NOTICE_REASON_MAX_BYTES => {
                Some(ExecAttachNotice::InstallFailed { reason_bytes })
            }
            _ => None,
        }
        .map(Self::Notice)
    }
}

/// What the runtime tells the launcher before it executes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecAttachRequest {
    /// `FLAG_*` bits.
    pub flags: u32,
    /// The guest's own signal mask, which the new image starts with.
    pub mask: u64,
    /// The successor bootstrap's descriptor (version 5), inherited across the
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
    /// bytes, an unknown flag, or a negative descriptor or thread ID.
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
        let flags = word(8);
        let bootstrap_fd = word(12) as i32;
        let tid = word(24) as i32;
        if flags & !FLAG_TSC_FAULTING != 0 || bootstrap_fd < 0 || tid <= 0 {
            return None;
        }
        let mut mask = [0_u8; 8];
        mask.copy_from_slice(&bytes[16..24]);
        Some(Self {
            flags,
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
        let unknown_flag = ExecAttachRequest {
            flags: FLAG_TSC_FAULTING | 2,
            ..request
        };
        assert_eq!(ExecAttachRequest::decode(&unknown_flag.encode()), None);
        let no_thread = ExecAttachRequest { tid: 0, ..request }.encode();
        assert_eq!(ExecAttachRequest::decode(&no_thread), None);
        assert_eq!(
            ExecAttachMessage::decode(&bytes),
            Some(ExecAttachMessage::Attach(request))
        );
    }

    #[test]
    fn notices_round_trip_and_refuse_other_bytes() {
        let most = NOTICE_REASON_MAX_BYTES as u32;
        for notice in [
            ExecAttachNotice::Started,
            ExecAttachNotice::Adopted,
            ExecAttachNotice::InstallFailed { reason_bytes: 0 },
            ExecAttachNotice::InstallFailed { reason_bytes: most },
        ] {
            let bytes = notice.encode();
            assert_eq!(
                ExecAttachMessage::decode(&bytes),
                Some(ExecAttachMessage::Notice(notice))
            );
            assert_eq!(ExecAttachRequest::decode(&bytes), None, "{notice:?}");
            for at in [0, 4, 12, 16, 24, 31] {
                let mut other = bytes;
                other[at] ^= 0x40;
                assert_eq!(ExecAttachMessage::decode(&other), None, "{notice:?} {at}");
            }
        }
        let long = ExecAttachNotice::InstallFailed {
            reason_bytes: most + 1,
        };
        assert_eq!(ExecAttachMessage::decode(&long.encode()), None);
        let mut reasoned = ExecAttachNotice::Adopted.encode();
        reasoned[8] = 1;
        assert_eq!(ExecAttachMessage::decode(&reasoned), None);
    }
}
