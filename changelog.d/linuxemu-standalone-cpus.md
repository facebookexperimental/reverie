- reverie-linuxemu: `FixedMachine` moves into the core and a builder can
  configure it with `with_machine`, so every extension reads one
  description. A standalone guest answers `sched_getaffinity` and
  `getcpu` from that description rather than the launcher's mask, and
  every traced tool-decided call now answers in one guest.
  `sched_setaffinity` stays refused by name.
