/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Serialization support for timespec structs.

use serde::Deserialize;
use serde::Serialize;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

/// A serializable version of `libc::timespec`.
#[derive(Serialize, Deserialize, Copy, Clone, Eq, PartialEq, Debug, Hash)]
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct Timespec {
    /// Seconds; `i64` because libc deprecates `time_t` on musl (time64).
    pub tv_sec: i64,
    /// Nanoseconds
    pub tv_nsec: libc::c_long,
}

impl From<Timespec> for libc::timespec {
    fn from(ts: Timespec) -> libc::timespec {
        libc::timespec {
            tv_sec: ts.tv_sec,
            tv_nsec: ts.tv_nsec,
        }
    }
}

impl From<libc::timespec> for Timespec {
    fn from(ts: libc::timespec) -> Self {
        Self {
            tv_sec: ts.tv_sec,
            tv_nsec: ts.tv_nsec,
        }
    }
}

impl From<crate::linux_abi::StatxTimestamp> for Timespec {
    fn from(tp: crate::linux_abi::StatxTimestamp) -> Self {
        Timespec {
            tv_sec: tp.tv_sec as _,
            tv_nsec: tp.tv_nsec as _,
        }
    }
}

impl From<libc::timeval> for Timespec {
    fn from(tv: libc::timeval) -> Self {
        Timespec {
            tv_sec: tv.tv_sec as _,
            tv_nsec: (1000 * tv.tv_usec) as _,
        }
    }
}

impl From<Timespec> for libc::timeval {
    fn from(ts: Timespec) -> Self {
        libc::timeval {
            tv_sec: ts.tv_sec as _,
            tv_usec: (ts.tv_nsec / 1000) as _,
        }
    }
}

impl std::fmt::Display for Timespec {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{{ tv_sec: {}, tv_nsec: {} }}",
            self.tv_sec, self.tv_nsec
        )
    }
}

/// A serializable version of `libc::timeval`.
#[derive(Serialize, Deserialize)]
#[derive(Default, Copy, Clone, Eq, PartialEq, Debug, Hash)]
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
#[allow(missing_docs)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

impl std::fmt::Display for Timeval {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{{ tv_sec: {}, tv_usec: {} }}",
            self.tv_sec, self.tv_usec
        )
    }
}

/// A serializable version of `libc::timezone`.
#[derive(Serialize, Deserialize)]
#[derive(Default, Copy, Clone, Eq, PartialEq, Debug, Hash)]
#[repr(C)]
#[allow(missing_docs)]
pub struct Timezone {
    tz_minuteswest: libc::c_int,
    tz_dsttime: libc::c_int,
}

crate::impl_displayable!(Display Timeval);
crate::impl_displayable!(Display Timespec);

crate::displayable_ptr!(TimevalMutPtr, AddrMut<Timeval>);
crate::displayable_ptr!(TimespecMutPtr, AddrMut<Timespec>);
