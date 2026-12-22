/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

// The root lives outside the indexed range and is never returned to it.
use super::GuestMemory;
use crate::Error;
use crate::Result;
use crate::bootstrap::thread_tool_stack_top;
use crate::entry::EntryOrigin;
use crate::layout::MAX_GUEST_THREADS;
use crate::layout::PAGE_SIZE;
use crate::layout::THREAD_SYSCALL_AREA_START;
use crate::layout::THREAD_SYSCALL_AREA_STRIDE;

#[derive(Clone, Debug, Default)]
pub(super) struct Slot {
    generation: u64,
    owner: Option<i32>,
}

/// An indexed transport pins exactly the mapping that issued it. The
/// vCPU uses this handle as its own mapping owner through retirement.
pub struct ThreadTransport {
    memory: GuestMemory,
    index: usize,
    generation: u64,
    tid: i32,
}

impl GuestMemory {
    /// Both physical frame bytes and slot ownership follow the Mapping.
    /// A snapshot copies the bytes into a new Mapping with an empty pool.
    pub fn reserve_transport_slot(&self, tid: i32) -> Result<ThreadTransport> {
        let memory = self.clone();
        let mut slots = self
            .mapping
            .transport_slots
            .lock()
            .expect("KVM transport-slot lock poisoned");
        if slots.is_empty() {
            slots.resize(MAX_GUEST_THREADS as usize, Slot::default());
        }
        let (index, slot) = slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.owner.is_none())
            .ok_or(Error::GuestThreadLimitExceeded(tid))?;
        // A generation must never wrap and validate an obsolete release.
        slot.generation = slot
            .generation
            .checked_add(1)
            .ok_or(Error::GuestThreadLimitExceeded(tid))?;
        slot.owner = Some(tid);
        Ok(ThreadTransport {
            memory,
            index,
            generation: slot.generation,
            tid,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_transport_slots(&self) -> Vec<bool> {
        self.mapping
            .transport_slots
            .lock()
            .unwrap()
            .iter()
            .map(|slot| slot.owner.is_some())
            .collect()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_transport_unlocked(&self) -> bool {
        self.mapping.transport_slots.try_lock().is_ok()
    }
}

impl ThreadTransport {
    pub fn memory(&self) -> &GuestMemory {
        &self.memory
    }

    pub fn take_entry_origin(&mut self) -> EntryOrigin {
        self.memory.take_entry_origin()
    }

    pub fn index(&self) -> usize {
        self.index
    }

    pub fn trampoline(&self) -> u64 {
        THREAD_SYSCALL_AREA_START + self.index as u64 * THREAD_SYSCALL_AREA_STRIDE
    }

    pub fn frame(&self) -> u64 {
        self.trampoline() + PAGE_SIZE
    }

    pub fn tool_stack_top(&self) -> u64 {
        thread_tool_stack_top(self.index)
    }

    fn release(memory: &GuestMemory, index: usize, generation: u64, tid: i32) {
        let mut slots = memory
            .mapping
            .transport_slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = &mut slots[index];
        if slot.generation == generation && slot.owner == Some(tid) {
            slot.owner = None;
        }
    }

    /// Exercise a delayed cleanup with the same TID and slot after reuse.
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_stale_release(self) -> impl FnOnce() {
        let memory = self.memory.clone();
        let (index, generation, tid) = (self.index, self.generation, self.tid);
        drop(self);
        move || Self::release(&memory, index, generation, tid)
    }
}

impl Drop for ThreadTransport {
    fn drop(&mut self) {
        Self::release(&self.memory, self.index, self.generation, self.tid);
    }
}
