- reverie-inguest: a Tool that sets `Tool::exact_guest_clock` gets a guest branch counter that pauses while runtime code
  runs and resumes just before guest code does, on x86-64 routes without
  site patching or the signal-delivery gate. A Tool therefore reads clock
  deltas that equal the guest's own branches exactly, across syscalls, fork,
  CPUID callbacks and guest signal handlers, instead of a sampled clock that
  subtracts each callback's branches.
  - The fixed gate page gains a paused restorer at +0x320, so the exact
    clock also runs where fixed gates are published; a Tool that asks on another in-guest route is refused by name, and a counter the PMU couldn't schedule still fails the
    clock rather than reporting missing branches.
