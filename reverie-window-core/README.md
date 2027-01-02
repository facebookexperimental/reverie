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
- **`processor`** makes the three into processors for `reverie-kvm`'s run loop
  (`KvmBackend::new_hosted`). Its guests then run under a Tool as KVM's guests
  do, without a virtual machine. `tests/run_loop.rs` runs the same guests on
  both and compares every event. `tests/exec_rules.rs` compares what a program
  keeps and loses over an exec with Linux's own answers.

The program that uses it has to be linked above 0x7d0000000000. The README of
`reverie-window` says what the processor and the kernel need to offer.

## Limits

- Guests aren't confined. They run with the program's own rights to its memory,
  so a guest that uses a wrong address above 0x7d0000000000 may read or change
  that memory, where Linux would end it with `SIGSEGV`. What it reads there
  differs from run to run.
- Some instructions show a guest the host's processor, and nothing can make them
  stop it. RDPID, and LSL of the segment that the kernel keeps for this, give
  the number of the host's processor that the guest runs on just then. A Tool
  that answers CPUID can hide RDPID from programs that ask first. XGETBV,
  RDPKRU, SGDT, SIDT, STR, SMSW and reads of the segment registers give other
  answers than a KVM guest gets.
- A guest that goes to 32-bit code gets there, and its run ends with an error
  the next time it stops.
- On `reverie-kvm`'s run loop, a guest that uses registers KVM's guests don't
  have, like those of AVX-512, can't fork or take a signal. A Tool that answers
  CPUID can hide them.
- After every change of a guest's mappings, the window goes through all of them
  at the next entry. A program that keeps changing one of very many is slow.
- Nothing counts a guest's branches or ends its time slice. Only a signal, or
  another guest that wants the window, takes it back from a guest that computes.
