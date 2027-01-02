- reverie-linuxemu: a standalone run reads its own logical clock instead of
  the host's, for `clock_gettime`, `gettimeofday`, `time` and both sleeps.
  Dispatch charges every call it serves to the caller's CPU totals and to
  the run's clock together, so the CPU clocks exclude sleeps and other
  processes without outrunning monotonic time. A sleep moves the clock by
  its request, saturating, and a pending unblocked signal interrupts a
  relative or absolute one first. File times still come from the host, so
  `stat` and the guest's clock disagree until that slice lands. A
  tool-hosted run keeps today's host forwards exactly.
