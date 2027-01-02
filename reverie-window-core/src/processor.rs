/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Processors for reverie-kvm's run loops, whose guests run in this process.
//!
//! A run loop keeps a guest thread's state in a processor that it calls
//! through KVM's interface ([`reverie_kvm_core::hosted`]), and that processor
//! gets one part from elsewhere: what runs the guest's own code. Here the
//! window runs it. Each entry takes the calling host thread into the guest,
//! until the guest makes a system call or faults, or the host wants the thread
//! back.

use std::cell::OnceCell;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;

use kvm_bindings::kvm_xsave;
use reverie_kvm_core::GuestMemory;
use reverie_kvm_core::hosted::Stop;
use reverie_kvm_core::hosted::Traps;
use reverie_kvm_core::hosted::UserCpu;
use reverie_kvm_core::hosted::UserCpus;
use reverie_kvm_core::hosted::UserState;
use reverie_signal::frame::KernelSigset;
use reverie_signal::frame::Sigcontext;

use crate::Error;
use crate::Result;
use crate::cpu::Cpu;
use crate::cpu::ExtendedState;
use crate::push;
use crate::trap;
use crate::trap::Fault;
use crate::trap::InterruptibleThread;
use crate::trap::Trap;
use crate::window::Overlap;
use crate::window::Window;
use crate::window::WindowGuest;

/// The vector of a page fault.
const PAGE_FAULT: u64 = 14;

/// Whether this host can make a guest's CPUID instruction stop it, so that a
/// Tool can answer it. Only a guest whose CPUID nobody intercepts runs on a host
/// that can't.
pub fn traps_cpuid() -> bool {
    trap::traps_cpuid()
}

thread_local! {
    /// This host thread's half of running guests, from its first one on.
    static THREAD: OnceCell<InterruptibleThread> = const { OnceCell::new() };
}

/// Does `work` with this host thread's half of running guests.
fn on_this_thread<T>(work: impl FnOnce(&InterruptibleThread) -> Result<T>) -> Result<T> {
    THREAD.with(|thread| {
        if thread.get().is_none() {
            let new = InterruptibleThread::new()?;
            assert!(thread.set(new).is_ok(), "nothing else sets it");
        }
        work(thread.get().expect("it was set just now"))
    })
}

/// Makes the processors of a run's guests, which all share this process's
/// window.
pub struct Processors {
    machine: Arc<Machine>,
    overlap: Overlap,
}

struct Machine {
    window: Window,
    /// The extended state that a program starts with.
    initial: Box<ExtendedState>,
    traps_cpuid: bool,
    /// The memories that guests run in, and how many processors each has.
    memories: Mutex<Vec<(GuestMemory, usize)>>,
}

impl Processors {
    /// Reserves this process's window for them ([`Window::reserve`]), which
    /// the process can do once.
    pub fn new() -> Result<Self> {
        let window = Window::reserve()?;
        let initial = on_this_thread(|thread| window.fresh_cpu(thread))?.extended;
        reverie_kvm_core::host_signal::set_front(trap::install_interrupt).map_err(|error| {
            Error::Host {
                operation: "putting the way out of a guest before its thread's signals",
                error,
            }
        })?;
        Ok(Self {
            machine: Arc::new(Machine {
                window,
                initial,
                traps_cpuid: traps_cpuid(),
                memories: Mutex::default(),
            }),
            overlap: Overlap::Waits,
        })
    }

    /// The same processors for a caller that decides itself which guest runs
    /// next, and lets only one run at a time. Here guests take turns and make
    /// room for each other. There, a guest that comes while another one runs
    /// fails ([`Overlap::Fails`]). After that, every guest of such a caller
    /// fails for as long as this process lives, so a process gets one run like
    /// that.
    pub fn one_at_a_time(&self) -> Self {
        Self {
            machine: self.machine.clone(),
            overlap: Overlap::Fails,
        }
    }
}

impl Machine {
    fn memories(&self) -> MutexGuard<'_, Vec<(GuestMemory, usize)>> {
        // A panic leaves no change of it half done.
        self.memories.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl UserCpus for Processors {
    fn user_cpu(
        &self,
        memory: &GuestMemory,
        interrupt: Arc<AtomicU8>,
    ) -> reverie_kvm_core::Result<Box<dyn UserCpu>> {
        let mut memories = self.machine.memories();
        match memories
            .iter_mut()
            .find(|(known, _)| known.same_address_space(memory))
        {
            Some((_, processors)) => *processors += 1,
            None => memories.push((memory.clone(), 1)),
        }
        drop(memories);
        let mut cpu = Cpu::at_entry(0, 0);
        cpu.extended.clone_from(&self.machine.initial);
        Ok(Box::new(Processor {
            machine: self.machine.clone(),
            overlap: self.overlap,
            memory: memory.clone(),
            guest: Arc::new(Guest {
                interrupt,
                thread: AtomicI32::new(0),
            }),
            cpu,
            clock: None,
        }))
    }

    fn traps_cpuid(&self) -> bool {
        self.machine.traps_cpuid
    }
}

/// One guest thread, as the other guests that want the window know it.
struct Guest {
    /// Nonzero once the run loop wants the guest's thread back.
    interrupt: Arc<AtomicU8>,
    /// The host thread that runs the guest, or last did.
    thread: AtomicI32,
}

impl WindowGuest for Guest {
    fn id(&self) -> i32 {
        self.thread.load(Ordering::Relaxed)
    }

    fn pushed(&self) -> bool {
        self.interrupt.load(Ordering::Acquire) != 0
    }

    /// Ends this guest's turn, and nothing more: its run loop finds no reason
    /// to stop, and the guest waits for the window again.
    fn push(&self) {
        push::push(self.thread.load(Ordering::Relaxed));
    }
}

/// One guest thread's processor.
struct Processor {
    machine: Arc<Machine>,
    overlap: Overlap,
    memory: GuestMemory,
    guest: Arc<Guest>,
    /// The state the guest stopped with. Between entries the run loop has the
    /// registers, and this has the extended state.
    cpu: Cpu,
    clock: Option<crate::clock::BranchClock>,
}

impl UserCpu for Processor {
    fn run(&mut self, state: &mut UserState, traps: Traps) -> reverie_kvm_core::Result<Stop> {
        let Self {
            machine,
            overlap,
            memory,
            guest,
            cpu,
            clock,
        } = self;
        guest.thread.store(push::host_tid(), Ordering::Relaxed);
        let guest: Arc<dyn WindowGuest> = guest.clone();
        cpu.registers = Sigcontext::from_kvm(state.registers, 0, KernelSigset::default());
        cpu.fs_base = state.fs_base;
        cpu.gs_base = state.gs_base;
        let perf_fd = match clock {
            Some(clock) => i64::from(clock.before_entry()?),
            None => -1,
        };
        let (trap, entered) = on_this_thread(|thread| {
            machine
                .window
                .run_interruptibly(&guest, thread, cpu, memory, traps, perf_fd, *overlap)
        })?;
        if entered && let Some(clock) = clock {
            clock.after_entry()?;
        }
        cpu.registers.restore_kvm(&mut state.registers);
        // A signal frame gives back only some of the flags. This is the
        // processor itself, and it has them all.
        state.registers.rflags = cpu.registers.rflags;
        state.fs_base = cpu.fs_base;
        state.gs_base = cpu.gs_base;
        Ok(match trap {
            Trap::Pushed => Stop::Interrupted,
            Trap::Call(_) => Stop::Syscall,
            Trap::Fault(fault) if fault.ends(traps.reach) => Stop::Reached,
            Trap::Fault(fault) => exception(&cpu.registers, fault)?,
        })
    }

    fn extended_state(&self) -> reverie_kvm_core::Result<kvm_xsave> {
        Ok(self.cpu.extended.to_kvm()?)
    }

    fn set_extended_state(&mut self, state: &kvm_xsave) -> reverie_kvm_core::Result<()> {
        Ok(self.cpu.extended.set_kvm(state, &self.machine.initial)?)
    }

    fn track_branches(&mut self) -> reverie_kvm_core::Result<()> {
        if self.clock.is_none() {
            self.clock = Some(crate::clock::BranchClock::new()?);
        }
        Ok(())
    }

    fn branches(&self) -> Option<u64> {
        self.clock.as_ref().map(|clock| clock.branches())
    }

    fn reset_extended_state(&mut self) {
        self.cpu.extended.clone_from(&self.machine.initial);
    }
}

impl Drop for Processor {
    fn drop(&mut self) {
        let mut memories = self.machine.memories();
        let index = memories
            .iter()
            .position(|(known, _)| known.same_address_space(&self.memory))
            .expect("the memory of a processor");
        memories[index].1 -= 1;
        if memories[index].1 > 0 {
            return;
        }
        memories.swap_remove(index);
        drop(memories);
        // After a panic the window may show this memory for good: no other
        // guest runs in it.
        if !std::thread::panicking() {
            // The same goes for a change that fails, and the next guest is
            // told.
            let _ = self.machine.window.forget(&self.memory);
        }
    }
}

/// The processor's exception behind `fault`, as the kernel noted it in the
/// guest's state.
fn exception(registers: &Sigcontext, fault: Fault) -> Result<Stop> {
    const BUS_ADRERR: i32 = 2;
    // Only BUS_ADRERR is the guest's own: its page has nothing behind it.
    // Broken host memory still ends the run as an error.
    if fault.signal == libc::SIGBUS && registers.trapno == PAGE_FAULT {
        if fault.code == BUS_ADRERR {
            return Ok(Stop::NothingBehind {
                error_code: registers.err,
                address: fault.address,
            });
        }
        return Err(Error::Unsupported(format!(
            "a memory error of this host at {:#x}, where a guest read or wrote",
            fault.address
        )));
    }
    Ok(Stop::Exception {
        vector: registers.trapno as u8,
        error_code: registers.err,
        address: if registers.trapno == PAGE_FAULT {
            registers.cr2
        } else {
            0
        },
    })
}
