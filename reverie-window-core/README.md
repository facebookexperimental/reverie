# reverie-window-core

Runs a guest's instructions in the calling process, at the guest's own
addresses, and comes back when the guest makes a system call or faults. It
doesn't say what a system call does: `reverie-window` builds a runner on it,
with LinuxEmu (`reverie-linuxemu`) for the answers.

- **`window`** keeps the addresses from 0x10000 to 0x7d0000000000 free and maps
  one guest's memory there at a time.
- **`trap`** is the way in and out: `rt_sigreturn` into the guest, and the
  signal of a seccomp filter or of a fault back out.
- **`cpu`** is the guest's processor state in between.

The program that uses it has to be linked above 0x7d0000000000. Guests aren't
confined: they run with that program's own rights to its memory. The README of
`reverie-window` says what the processor and the kernel need to offer.
