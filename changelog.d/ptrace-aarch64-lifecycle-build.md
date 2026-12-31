- reverie-ptrace: the library builds for aarch64 again. The lifecycle
  ledger named the `fork` and `vfork` syscall numbers unconditionally,
  and aarch64 has neither syscall, so the aarch64 check failed to
  compile. Those two arms are now x86-64 only, which changes nothing a
  Tool sees on either architecture: on aarch64 a fork or vfork arrives
  as a `clone`, and the clone arm already records it by its flags.
