/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Physical placement for the opt-in compute-region protocol. A process keeps
//! one CPU for its whole lifetime; threads inherit it and forked processes get
//! the next allowed CPU. The physical CPU identity is not reported to the Tool.

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use nix::errno::Errno;
use nix::unistd::Pid;

pub(super) struct ComputeAffinity {
    cpus: Result<Vec<usize>, Errno>,
    next: AtomicUsize,
}

fn allowed_cpus(tid: Pid) -> Result<Vec<usize>, Errno> {
    // A kernel mask wider than cpu_set_t fails with EINVAL rather than being
    // truncated. There is no fallback to an unpinned process.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    Errno::result(unsafe {
        libc::sched_getaffinity(tid.as_raw(), std::mem::size_of_val(&set), &mut set)
    })?;
    let cpus: Vec<_> = (0..libc::CPU_SETSIZE as usize)
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .collect();
    if cpus.is_empty() {
        Err(Errno::ENODEV)
    } else {
        Ok(cpus)
    }
}

impl ComputeAffinity {
    pub(super) fn capture() -> Self {
        Self {
            // Capture the tracer's full allowed set once, before any child is
            // pinned. A fork's inherited single-CPU mask is not the pool.
            cpus: allowed_cpus(Pid::from_raw(0)),
            next: AtomicUsize::new(0),
        }
    }

    pub(super) fn allocate(&self) -> Result<usize, Errno> {
        let cpus = self.cpus.as_ref().map_err(|error| *error)?;
        let ordinal = self.next.fetch_add(1, Ordering::Relaxed);
        Ok(cpus[ordinal % cpus.len()])
    }
}

pub(super) fn pin(tid: Pid, cpu: usize) -> Result<(), Errno> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_SET(cpu, &mut set) };
    Errno::result(unsafe {
        libc::sched_setaffinity(tid.as_raw(), std::mem::size_of_val(&set), &set)
    })?;
    if allowed_cpus(tid)? != [cpu] {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_placement_cycles_only_through_the_captured_set() {
        let pool = ComputeAffinity {
            cpus: Ok(vec![7, 11, 19]),
            next: AtomicUsize::new(0),
        };
        assert_eq!(
            (0..5).map(|_| pool.allocate().unwrap()).collect::<Vec<_>>(),
            [7, 11, 19, 7, 11]
        );
        let failed = ComputeAffinity {
            cpus: Err(Errno::EINVAL),
            next: AtomicUsize::new(0),
        };
        assert_eq!(failed.allocate(), Err(Errno::EINVAL));
    }

    #[test]
    fn placement_sets_and_reads_back_a_real_threads_single_cpu_mask() {
        // Only this short-lived host thread changes affinity. The test runner
        // and other tests keep their original masks.
        std::thread::spawn(|| {
            let pool = ComputeAffinity::capture();
            let cpu = pool.allocate().unwrap();
            let tid = Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
            pin(tid, cpu).unwrap();
            assert_eq!(allowed_cpus(tid).unwrap(), [cpu]);
        })
        .join()
        .unwrap();
    }
}
