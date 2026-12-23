- reverie-ptrace: a sibling's callback can no longer spend a child SIGTRAP
  notice another thread is holding. A reconciliation accounts for the notices
  in the shared queue and in delivery stops, and it expires nothing while a
  receiver thread isn't known to be stopped, since that thread may hold one
  Linux dequeued for it; an exact copy queued in that interval can still be
  admitted, as under a filtered tracer. Children are also recorded at their
  creation event, so a parent that reaps one immediately can't take its
  account id with it. One bound stays: a notice arriving while an injected
  syscall is being stepped is still discarded by that path, which this change
  doesn't fix. A registered breakpoint site just before a stop also no longer
  claims that stop on its own, since both the notice classifier and the
  rewind now require the kernel's `int3` report.
