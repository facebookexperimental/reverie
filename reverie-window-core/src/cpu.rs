/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! A guest's processor state while host code runs.
//!
//! The kernel saves a guest's whole user state in the frame of the signal
//! that stops it: every general register, and every extended state component
//! the processor has, in the processor's own `XSAVE` layout. [`Cpu`] keeps a
//! copy, and gives it back to the kernel's `rt_sigreturn` to enter the guest
//! again. So no component is ever named here, and AVX-512 state or protection
//! key rights survive a trap like any other.

use std::arch::x86_64::__cpuid_count;

use kvm_bindings::kvm_xsave;
use reverie_signal::altstack::GuestStack;
use reverie_signal::frame::FIXED_XFEATURES;
use reverie_signal::frame::KernelSigset;
use reverie_signal::frame::LEGACY_FPSTATE_SIZE;
use reverie_signal::frame::Sigcontext;
use reverie_signal::frame::UCONTEXT_SIZE;
use reverie_signal::frame::Ucontext;

use crate::Error;
use crate::Result;

/// The code segment of every 64-bit Linux process.
pub const CODE_SELECTOR: u16 = 0x33;
/// The stack segment of every 64-bit Linux process.
pub const STACK_SELECTOR: u16 = 0x2b;
/// The flags a program starts with: interrupts on, and the bit that always
/// reads as one.
const INITIAL_FLAGS: u64 = 0x202;

/// `uc_flags`: the frame restores the stack segment it names.
const STRICT_STACK_SEGMENT: u64 = 0x6;
/// `uc_flags`: the frame has extended state past the 512 legacy bytes.
const HAS_EXTENDED_STATE: u64 = 0x1;

/// What the kernel writes at the front of extended state it saved
/// (`FP_XSTATE_MAGIC1`), followed by the image's whole size.
const MAGIC_START: u32 = 0x4650_5853;
/// What the kernel writes in the image's last four bytes (`FP_XSTATE_MAGIC2`).
const MAGIC_END: u32 = 0x4650_5845;
/// The offset of [`MAGIC_START`] in the image.
const MAGIC_OFFSET: usize = 464;
/// The offset of the 64-byte header that says which components are in use.
const HEADER: std::ops::Range<usize> = LEGACY_FPSTATE_SIZE..LEGACY_FPSTATE_SIZE + 64;
/// The bits of `MXCSR` a program may set.
const MXCSR_BITS: u32 = 0xffff;
/// The component that holds the rights of the protection keys (`PKRU`).
const PROTECTION_KEYS: u64 = 1 << 9;
/// The rights Linux gives a program and each of its signal handlers at their
/// start: no access with any key but the first, which all pages have
/// (`init_pkru`). The processor's own initial state would allow every key.
const INITIAL_KEY_RIGHTS: u32 = 0x5555_5554;
/// Where the image has the upper halves of the sixteen YMM registers, on every
/// processor that has them.
const YMM: std::ops::Range<usize> = HEADER.end..HEADER.end + 256;
/// The component of the YMM registers' upper halves.
const YMM_COMPONENT: u64 = 1 << 2;

/// Room for the image of any x86-64 processor today. AMX tiles, the largest
/// component there is, end at 11,008 bytes.
const IMAGE_ROOM: usize = 12 * 1024;

/// The processor's extended state as the kernel saves it in a signal frame.
#[derive(Clone)]
#[repr(C, align(64))]
pub struct ExtendedState {
    bytes: [u8; IMAGE_ROOM],
    /// The image's size, or zero for the state a program starts with.
    length: usize,
}

impl ExtendedState {
    fn word(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("four bytes"))
    }

    /// The size of the image that starts with `legacy`: all of it where the
    /// kernel marked one, or else only these legacy bytes.
    pub(crate) fn image_size(legacy: &[u8; LEGACY_FPSTATE_SIZE]) -> usize {
        if Self::word(legacy, MAGIC_OFFSET) == MAGIC_START {
            Self::word(legacy, MAGIC_OFFSET + 4) as usize
        } else {
            LEGACY_FPSTATE_SIZE
        }
    }

    /// The image, as the kernel wrote it.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    /// Takes the image the kernel wrote when it stopped the guest.
    pub(crate) fn save(&mut self, image: &[u8]) -> Result<()> {
        let length = image.len();
        if length > IMAGE_ROOM {
            return Err(Error::Unsupported(format!(
                "a processor with {length} bytes of extended state"
            )));
        }
        self.bytes[..length].copy_from_slice(image);
        self.length = length;
        Ok(())
    }

    /// Gives every component the state Linux starts a program and each of its
    /// signal handlers with. The image keeps its size, so it can be saved in a
    /// frame.
    pub fn clear(&mut self) {
        self.reset();
        if self.length < HEADER.end || self.supported() & PROTECTION_KEYS == 0 {
            return;
        }
        let place = __cpuid_count(0xd, PROTECTION_KEYS.trailing_zeros()).ebx as usize;
        self.bytes[place..place + 4].copy_from_slice(&INITIAL_KEY_RIGHTS.to_le_bytes());
        self.bytes[HEADER.start..HEADER.start + 8].copy_from_slice(&PROTECTION_KEYS.to_le_bytes());
    }

    /// The components that the kernel, which wrote this image, can restore.
    fn supported(&self) -> u64 {
        let at = MAGIC_OFFSET + 8;
        u64::from_le_bytes(self.bytes[at..at + 8].try_into().expect("eight bytes"))
    }

    /// Gives every component the initial state the processor has for it.
    fn reset(&mut self) {
        if self.length == 0 {
            return;
        }
        // The kernel's own words at the end of the legacy part stay.
        self.bytes[..MAGIC_OFFSET].fill(0);
        self.bytes[..2].copy_from_slice(&0x37f_u16.to_le_bytes());
        self.bytes[24..28].copy_from_slice(&0x1f80_u32.to_le_bytes());
        self.bytes[28..32].copy_from_slice(&MXCSR_BITS.to_le_bytes());
        if self.length >= HEADER.end {
            self.bytes[HEADER].fill(0);
        }
    }

    /// Which components hold anything but their initial state.
    fn components(&self) -> u64 {
        if self.length < HEADER.end {
            return 0;
        }
        let start = HEADER.start;
        u64::from_le_bytes(
            self.bytes[start..start + 8]
                .try_into()
                .expect("eight bytes"),
        )
    }

    /// The x87, SSE and YMM state as KVM gives it for a virtual processor
    /// (`KVM_GET_XSAVE`). A guest that uses more than that can't be described
    /// this way, apart from its protection key rights, which stay out.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "this is for processors of reverie-kvm's run loops, which this crate doesn't have"
        )
    )]
    pub(crate) fn to_kvm(&self) -> Result<kvm_xsave> {
        let components = self.components();
        let more = components & !(FIXED_XFEATURES | PROTECTION_KEYS);
        if more != 0 {
            return Err(Error::Unsupported(format!(
                "a guest with processor state that KVM's guests don't have (components {more:#x})"
            )));
        }
        let mut state = kvm_xsave::default();
        let mut copy = |range: std::ops::Range<usize>| {
            for (word, bytes) in state.region[range.start / 4..range.end / 4]
                .iter_mut()
                .zip(self.bytes[range].as_chunks::<4>().0)
            {
                *word = u32::from_le_bytes(*bytes);
            }
        };
        // The kernel's own words at the end of the legacy part are no state.
        copy(0..MAGIC_OFFSET);
        if components & YMM_COMPONENT != 0 {
            copy(YMM);
        }
        state.region[HEADER.start / 4] = (components & FIXED_XFEATURES) as u32;
        Ok(state)
    }

    /// Takes the x87, SSE and YMM state from `state`, which has the form of
    /// `KVM_SET_XSAVE`, and the rest from `initial`, which the kernel wrote.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "this is for processors of reverie-kvm's run loops, which this crate doesn't have"
        )
    )]
    pub(crate) fn set_kvm(&mut self, state: &kvm_xsave, initial: &Self) -> Result<()> {
        let components = u64::from(state.region[HEADER.start / 4]) & FIXED_XFEATURES;
        if initial.length < YMM.end {
            return Err(Error::Unsupported(
                "a processor without YMM registers".to_owned(),
            ));
        }
        self.clone_from(initial);
        let mut copy = |range: std::ops::Range<usize>| {
            for (bytes, word) in self.bytes[range.clone()]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(&state.region[range.start / 4..])
            {
                *bytes = word.to_le_bytes();
            }
        };
        copy(0..MAGIC_OFFSET);
        copy(YMM);
        let components = components | self.components() & !FIXED_XFEATURES;
        self.bytes[HEADER.start..HEADER.start + 8].copy_from_slice(&components.to_le_bytes());
        Ok(())
    }

    /// Takes an image a guest's signal frame holds, as `rt_sigreturn` does.
    /// `read` reads the frame's bytes from an offset on. Returns whether the
    /// processor can hold that state. Otherwise nothing has changed.
    pub fn restore(&mut self, read: impl Fn(u64, &mut [u8]) -> bool) -> bool {
        let mut legacy = [0; LEGACY_FPSTATE_SIZE];
        if !read(0, &mut legacy) || Self::word(&legacy, 24) & !MXCSR_BITS != 0 {
            return false;
        }
        let length = Self::image_size(&legacy);
        let mut room = [0; IMAGE_ROOM];
        room[..LEGACY_FPSTATE_SIZE].copy_from_slice(&legacy);
        // An image the kernel can't have written restores its legacy part
        // only, as in Linux's check_xstate_in_sigframe. The length is the
        // guest's word until it is known to be this processor's.
        let image = if length == self.length && length > HEADER.end {
            let image = &mut room[..length];
            (read(
                LEGACY_FPSTATE_SIZE as u64,
                &mut image[LEGACY_FPSTATE_SIZE..],
            ) && Self::word(image, length - 4) == MAGIC_END)
                .then_some(image)
        } else {
            None
        };
        if let Some(image) = image {
            // The processor faults on a component it lacks and on any
            // reserved header bit. What it has is the kernel's word, whatever
            // the frame says.
            let (used, reserved) = image[HEADER].split_at(8);
            let used = u64::from_le_bytes(used.try_into().expect("eight bytes"));
            if used & !self.supported() != 0 || reserved.iter().any(|&byte| byte != 0) {
                return false;
            }
            // The kernel's own words at the end of the legacy part stay.
            self.bytes[..MAGIC_OFFSET].copy_from_slice(&image[..MAGIC_OFFSET]);
            self.bytes[HEADER.start..length].copy_from_slice(&image[HEADER.start..]);
        } else {
            self.reset();
            self.bytes[..MAGIC_OFFSET].copy_from_slice(&legacy[..MAGIC_OFFSET]);
            if self.length >= HEADER.end {
                // x87 and SSE are the legacy part.
                self.bytes[HEADER.start] = 3;
            }
        }
        true
    }
}

/// A guest's whole processor state.
#[derive(Clone)]
pub struct Cpu {
    /// The general registers, flags and segment selectors.
    pub registers: Sigcontext,
    /// The FS base: the guest's thread pointer.
    pub fs_base: u64,
    /// The GS base.
    pub gs_base: u64,
    /// Every other register the processor has.
    pub extended: Box<ExtendedState>,
}

impl Cpu {
    /// The state Linux starts a program with.
    pub fn at_entry(entry_point: u64, stack_pointer: u64) -> Self {
        Self {
            registers: Sigcontext {
                rip: entry_point,
                rsp: stack_pointer,
                rflags: INITIAL_FLAGS,
                ..Sigcontext::default()
            },
            fs_base: 0,
            gs_base: 0,
            extended: Box::new(ExtendedState {
                bytes: [0; IMAGE_ROOM],
                length: 0,
            }),
        }
    }

    /// The frame that makes the kernel's `rt_sigreturn` enter the guest with
    /// this state, on a thread with the alternate stack `stack` and with the
    /// signal mask `mask`. It points into `self`.
    pub(crate) fn frame(&self, stack: GuestStack, mask: KernelSigset) -> [u8; UCONTEXT_SIZE] {
        let fresh = self.extended.length == 0;
        Ucontext {
            flags: if fresh {
                STRICT_STACK_SEGMENT
            } else {
                STRICT_STACK_SEGMENT | HAS_EXTENDED_STATE
            },
            link: 0,
            stack,
            mcontext: Sigcontext {
                cs: CODE_SELECTOR,
                ss: STACK_SELECTOR,
                // With no image the kernel loads the initial state.
                fpstate: if fresh {
                    0
                } else {
                    std::ptr::from_ref(&self.extended.bytes).addr() as u64
                },
                ..self.registers
            },
            sigmask: mask,
        }
        .encode()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The images here are of a processor with x87, SSE and AVX state: the
    /// legacy bytes, the header, 256 bytes of AVX state and the end mark.
    const LENGTH: usize = HEADER.end + 256 + 4;
    const COMPONENTS: u64 = 0b111;

    /// An offset in an image, and the bytes to put there.
    type Change<'a> = (usize, &'a [u8]);

    fn put(image: &mut [u8], offset: usize, bytes: &[u8]) {
        image[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// An image as the kernel writes one, with `fill` in every register.
    fn image(fill: u8) -> Vec<u8> {
        image_of(LENGTH, fill)
    }

    /// The same of a processor whose images are `length` bytes long.
    fn image_of(length: usize, fill: u8) -> Vec<u8> {
        let mut image = vec![fill; length];
        put(&mut image, 24, &0x1f80_u32.to_le_bytes());
        put(&mut image, MAGIC_OFFSET, &MAGIC_START.to_le_bytes());
        put(&mut image, MAGIC_OFFSET + 4, &(length as u32).to_le_bytes());
        put(&mut image, MAGIC_OFFSET + 8, &COMPONENTS.to_le_bytes());
        image[HEADER].fill(0);
        put(&mut image, HEADER.start, &COMPONENTS.to_le_bytes());
        put(&mut image, length - 4, &MAGIC_END.to_le_bytes());
        image
    }

    /// A guest's state after a trap, with 1 in every register.
    fn running() -> ExtendedState {
        let mut state = ExtendedState {
            bytes: [0; IMAGE_ROOM],
            length: 0,
        };
        state.save(&image(1)).expect("an image that fits");
        state
    }

    /// Restores from a frame that holds `frame`, and no more bytes than that.
    fn restore(state: &mut ExtendedState, frame: &[u8]) -> bool {
        state.restore(|offset, destination| {
            let source = frame
                .get(offset as usize..)
                .and_then(|rest| rest.get(..destination.len()));
            source
                .map(|source| destination.copy_from_slice(source))
                .is_some()
        })
    }

    /// A guest's state after a trap, with other bytes in every register, where
    /// these components are in use.
    fn using(components: u64) -> ExtendedState {
        let mut state = running();
        for (index, byte) in state.bytes[..MAGIC_OFFSET].iter_mut().enumerate() {
            *byte = (index % 251) as u8 + 1;
        }
        for (index, byte) in state.bytes[YMM].iter_mut().enumerate() {
            *byte = (index % 241) as u8 + 3;
        }
        state.bytes[HEADER.start..HEADER.start + 8].copy_from_slice(&components.to_le_bytes());
        state
    }

    /// The registers that KVM's guests have come back from KVM's form byte for
    /// byte. Around them the image is the one it was put into.
    #[test]
    fn kvms_form_gives_back_the_registers_it_holds() {
        let initial = running();
        let state = using(COMPONENTS);
        let held = state.to_kvm().expect("x87, SSE and YMM registers only");
        let mut back = using(0);
        back.set_kvm(&held, &initial)
            .expect("an image with YMM registers");
        assert_eq!(back.bytes[..MAGIC_OFFSET], state.bytes[..MAGIC_OFFSET]);
        assert_eq!(back.bytes[YMM], state.bytes[YMM]);
        assert_eq!(back.components(), COMPONENTS);
        for range in [
            MAGIC_OFFSET..HEADER.start,
            HEADER.start + 8..HEADER.end,
            YMM.end..LENGTH,
        ] {
            assert_eq!(back.bytes[range.clone()], initial.bytes[range]);
        }
        // Registers in their initial state have no bytes of their own, and
        // what the image has in their place is left over.
        let held = using(0b011).to_kvm().expect("x87 and SSE registers only");
        assert_eq!(held.region[HEADER.start / 4], 0b011);
        assert!(
            held.region[YMM.start / 4..YMM.end / 4]
                .iter()
                .all(|&word| word == 0)
        );
    }

    /// KVM's guests have neither AVX-512 nor AMX. A guest here that uses them
    /// isn't described without them. Its protection key rights stay out, since
    /// every guest has those.
    #[test]
    fn registers_that_kvms_form_has_no_room_for_are_refused_by_name() {
        for (more, name) in [
            (0b1110_0000, "0xe0"),
            (1 << 6, "0x40"),
            (1 << 18, "0x40000"),
        ] {
            let refused = using(COMPONENTS | PROTECTION_KEYS | more).to_kvm();
            assert!(
                matches!(&refused, Err(Error::Unsupported(what)) if what.contains(&format!("components {name})"))),
                "{name}"
            );
        }
        let held = using(COMPONENTS | PROTECTION_KEYS)
            .to_kvm()
            .expect("the key rights stay out");
        assert_eq!(held.region[HEADER.start / 4], COMPONENTS as u32);
        // A processor without YMM registers can't take KVM's form.
        let mut legacy = running();
        legacy.length = HEADER.end;
        let refused = using(0).set_kvm(&held, &legacy);
        assert!(
            matches!(&refused, Err(Error::Unsupported(what)) if what.contains("without YMM")),
            "{refused:?}"
        );
    }

    /// Only the words that describe the image stay the kernel's.
    #[test]
    fn a_frame_gives_back_the_state_it_holds() {
        let mut state = running();
        assert!(restore(&mut state, &image(2)));
        let mut expected = image(2);
        expected[MAGIC_OFFSET..HEADER.start].copy_from_slice(&image(1)[MAGIC_OFFSET..HEADER.start]);
        assert_eq!(state.bytes(), expected);
    }

    /// The processor would fault on any of these, so Linux ends the process
    /// that returns to one.
    #[test]
    fn a_frame_the_processor_cannot_load_changes_nothing() {
        let more = (COMPONENTS | PROTECTION_KEYS).to_le_bytes();
        let broken: [(&str, &[Change<'_>]); 5] = [
            ("a reserved MXCSR bit", &[(24, &0x1_1f80_u32.to_le_bytes())]),
            ("a component the processor lacks", &[(HEADER.start, &more)]),
            (
                "a component only the frame says it has",
                &[(HEADER.start, &more), (MAGIC_OFFSET + 8, &more)],
            ),
            ("the compacted format", &[(HEADER.start + 8, &[1])]),
            ("a reserved header byte", &[(HEADER.end - 1, &[1])]),
        ];
        for (what, changes) in broken {
            let (mut state, mut frame) = (running(), image(2));
            for (offset, bytes) in changes {
                put(&mut frame, *offset, bytes);
            }
            assert!(!restore(&mut state, &frame), "{what}");
            assert_eq!(state.bytes(), image(1), "{what}");
        }
        let mut state = running();
        assert!(!restore(&mut state, &image(2)[..LEGACY_FPSTATE_SIZE - 1]));
        assert_eq!(state.bytes(), image(1), "a frame that can't be read");
    }

    /// An image that isn't marked as the kernel marks its own gives only the
    /// legacy registers, and every other component its initial state.
    #[test]
    fn a_frame_the_kernel_did_not_write_gives_the_legacy_registers() {
        let changed = |offset: usize, bytes: &[u8]| {
            let mut frame = image(2);
            put(&mut frame, offset, bytes);
            frame
        };
        let frames = [
            ("no start mark", changed(MAGIC_OFFSET, &[0; 4])),
            ("no end mark", changed(LENGTH - 4, &[0; 4])),
            ("another processor's", image_of(LENGTH - 64, 2)),
            (
                "the largest size",
                changed(MAGIC_OFFSET + 4, &u32::MAX.to_le_bytes()),
            ),
            ("no size", changed(MAGIC_OFFSET + 4, &[0; 4])),
            (
                "unreadable past the legacy part",
                image(2)[..LENGTH - 1].to_vec(),
            ),
        ];
        for (what, frame) in frames {
            let mut state = running();
            assert!(restore(&mut state, &frame), "{what}");
            assert_eq!(
                state.bytes()[..MAGIC_OFFSET],
                image(2)[..MAGIC_OFFSET],
                "{what}"
            );
            // The kernel's own words stay, so the next frame is whole again.
            assert_eq!(
                state.bytes()[MAGIC_OFFSET..HEADER.start],
                image(1)[MAGIC_OFFSET..HEADER.start],
                "{what}"
            );
            let mut header = [0; 64];
            header[0] = 0b011;
            assert_eq!(state.bytes()[HEADER], header, "{what}");
        }
    }
}
