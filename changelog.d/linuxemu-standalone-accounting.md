- reverie-linuxemu: a standalone guest answers `getrusage`, `times` and
  `sysinfo` from its own counter, clock and machine description.
  Exited threads keep their totals in the lifecycle table, a child's
  total moves into its parent exactly once at the reap, and the
  resident peak comes from the guest's own mappings. Faults, swaps,
  context switches and children's peak stay zero rather than plausible.
