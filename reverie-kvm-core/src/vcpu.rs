/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A guest thread's processor, as reverie-kvm's run loops know it.
//!
//! [`Vcpu`] is KVM's vCPU, or a [`HostedVcpu`] whose guest code runs in the
//! calling process. Both are used through the calls of KVM's interface, with
//! KVM's own types and errors, so a run loop doesn't know which one it has.

use std::os::fd::AsRawFd;
use std::os::fd::RawFd;
use std::ptr::NonNull;

use kvm_bindings::Msrs;
use kvm_bindings::kvm_fpu;
use kvm_bindings::kvm_guest_debug;
use kvm_bindings::kvm_msr_entry;
use kvm_bindings::kvm_regs;
use kvm_bindings::kvm_sregs;
use kvm_bindings::kvm_vcpu_events;
use kvm_bindings::kvm_xcrs;
use kvm_bindings::kvm_xsave;
use kvm_ioctls::Kvm;
use kvm_ioctls::VcpuFd;

use crate::Error;
use crate::Result;
use crate::hosted::HostedVcpu;

/// What a call of KVM's interface answers: its errno on a failure.
type KvmResult<T> = std::result::Result<T, kvm_ioctls::Error>;

/// One guest thread's processor.
pub enum Vcpu {
    /// KVM's. Another crate makes it with [`Self::from_kvm`].
    #[non_exhaustive]
    Kvm(VcpuFd),
    /// One without a virtual machine.
    Hosted(Box<HostedVcpu>),
}

impl Vcpu {
    /// KVM's descriptor, for what only KVM's interface offers. A hosted
    /// processor has none.
    pub fn kvm(&self) -> Option<&VcpuFd> {
        match self {
            Self::Kvm(fd) => Some(fd),
            Self::Hosted(_) => None,
        }
    }

    /// [`Self::kvm`], for a caller that can change the descriptor's shared page.
    pub fn kvm_mut(&mut self) -> Option<&mut VcpuFd> {
        match self {
            Self::Kvm(fd) => Some(fd),
            Self::Hosted(_) => None,
        }
    }

    pub fn track_branches(&self) -> crate::Result<()> {
        match self {
            Self::Hosted(v) => v.track_branches(),
            Self::Kvm(_) => Ok(()),
        }
    }
    pub fn branches_handle(
        &self,
    ) -> Option<(
        std::sync::Arc<std::sync::atomic::AtomicU64>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    )> {
        match self {
            Self::Hosted(v) => Some(v.branches_handle()),
            Self::Kvm(_) => None,
        }
    }
    pub fn branches(&self) -> Option<u64> {
        match self {
            Self::Hosted(v) => v.branches(),
            Self::Kvm(_) => None,
        }
    }
    /// The number of KVM's descriptor.
    pub fn raw_fd(&self) -> Option<RawFd> {
        self.kvm().map(AsRawFd::as_raw_fd)
    }

    /// The address with nothing behind it that stopped a hosted guest.
    pub fn nothing_behind(&self) -> Option<u64> {
        match self {
            Self::Kvm(_) => None,
            Self::Hosted(vcpu) => vcpu.nothing_behind(),
        }
    }

    /// `KVM_GET_REGS`.
    pub fn get_regs(&self) -> KvmResult<kvm_regs> {
        match self {
            Self::Kvm(fd) => fd.get_regs(),
            Self::Hosted(vcpu) => Ok(vcpu.registers()),
        }
    }

    /// `KVM_SET_REGS`.
    pub fn set_regs(&self, registers: &kvm_regs) -> KvmResult<()> {
        match self {
            Self::Kvm(fd) => fd.set_regs(registers),
            Self::Hosted(vcpu) => {
                vcpu.set_registers(registers);
                Ok(())
            }
        }
    }

    /// `KVM_GET_SREGS`.
    pub fn get_sregs(&self) -> KvmResult<kvm_sregs> {
        match self {
            Self::Kvm(fd) => fd.get_sregs(),
            Self::Hosted(vcpu) => Ok(vcpu.special_registers()),
        }
    }

    /// `KVM_SET_SREGS`.
    pub fn set_sregs(&self, special: &kvm_sregs) -> KvmResult<()> {
        match self {
            Self::Kvm(fd) => fd.set_sregs(special),
            Self::Hosted(vcpu) => {
                vcpu.set_special_registers(special);
                Ok(())
            }
        }
    }

    /// `KVM_GET_XCRS`.
    pub fn get_xcrs(&self) -> KvmResult<kvm_xcrs> {
        match self {
            Self::Kvm(fd) => fd.get_xcrs(),
            Self::Hosted(vcpu) => Ok(vcpu.extended_controls()),
        }
    }

    /// `KVM_SET_XCRS`.
    pub fn set_xcrs(&self, xcrs: &kvm_xcrs) -> KvmResult<()> {
        match self {
            Self::Kvm(fd) => fd.set_xcrs(xcrs),
            Self::Hosted(vcpu) => vcpu.set_extended_controls(xcrs),
        }
    }

    /// `KVM_SET_FPU`.
    pub fn set_fpu(&self, fpu: &kvm_fpu) -> KvmResult<()> {
        match self {
            Self::Kvm(fd) => fd.set_fpu(fpu),
            Self::Hosted(vcpu) => vcpu.set_fpu(fpu),
        }
    }

    /// `KVM_GET_XSAVE`.
    pub fn get_xsave(&self) -> Result<kvm_xsave> {
        match self {
            Self::Kvm(fd) => Ok(fd.get_xsave()?),
            Self::Hosted(vcpu) => vcpu.extended_state(),
        }
    }

    /// `KVM_SET_XSAVE`.
    pub fn set_xsave(&self, state: &kvm_xsave) -> Result<()> {
        match self {
            Self::Kvm(fd) => Ok(crate::r#unsafe::set_xsave(fd, state)?),
            Self::Hosted(vcpu) => vcpu.set_extended_state(state),
        }
    }

    /// `KVM_GET_MSRS`.
    pub fn get_msrs(&self, msrs: &mut Msrs) -> KvmResult<usize> {
        match self {
            Self::Kvm(fd) => fd.get_msrs(msrs),
            Self::Hosted(vcpu) => Ok(vcpu.read_msrs(msrs)),
        }
    }

    /// `KVM_SET_MSRS`.
    pub fn set_msrs(&self, msrs: &Msrs) -> KvmResult<usize> {
        match self {
            Self::Kvm(fd) => fd.set_msrs(msrs),
            Self::Hosted(vcpu) => Ok(vcpu.write_msrs(msrs)),
        }
    }

    /// What the processor offers as the feature MSR `index`, or `None` where
    /// it has no such feature MSR (`KVM_GET_MSRS` of the `/dev/kvm`
    /// descriptor).
    pub fn feature_msr(&self, index: u32) -> Result<Option<u64>> {
        match self {
            Self::Kvm(_) => {
                let kvm = Kvm::new()?;
                if !kvm
                    .get_msr_feature_index_list()?
                    .as_slice()
                    .contains(&index)
                {
                    return Ok(None);
                }
                let mut feature = Msrs::from_entries(&[kvm_msr_entry {
                    index,
                    ..Default::default()
                }])
                .expect("one feature MSR fits");
                let read = kvm.get_msrs(&mut feature)?;
                if read != 1 {
                    return Err(Error::UnexpectedVcpuExit(format!(
                        "CPUID interception feature read: transferred {read} of 1 MSRs"
                    )));
                }
                Ok(Some(feature.as_slice()[0].data))
            }
            Self::Hosted(vcpu) => Ok(vcpu.feature_msr(index)),
        }
    }

    /// `KVM_GET_VCPU_EVENTS`.
    pub fn get_vcpu_events(&self) -> KvmResult<kvm_vcpu_events> {
        match self {
            Self::Kvm(fd) => fd.get_vcpu_events(),
            // An exception is taken whole before a hosted processor stops.
            Self::Hosted(_) => Ok(kvm_vcpu_events::default()),
        }
    }

    /// `KVM_SET_GUEST_DEBUG`.
    pub fn set_guest_debug(&self, debug: &kvm_guest_debug) -> KvmResult<()> {
        match self {
            Self::Kvm(fd) => fd.set_guest_debug(debug),
            Self::Hosted(_) => Err(kvm_ioctls::Error::new(libc::EOPNOTSUPP)),
        }
    }

    /// The byte that keeps the next entry out of the guest, or ends it, once
    /// a signal handler has set it.
    pub(crate) fn immediate_exit(&mut self) -> NonNull<u8> {
        match self {
            Self::Kvm(fd) => NonNull::from(&mut fd.get_kvm_run().immediate_exit),
            Self::Hosted(vcpu) => vcpu.immediate_exit(),
        }
    }
}
