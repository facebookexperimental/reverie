- The LiteInst runtime tests are back in the regular validation run.
  `test.liteinst_b` now sources the producer's `fixture.env`, as
  `test.liteinst_a` already did, and the named skips that kept those
  cases out of both paths are gone. The one case that stays skipped is
  the brk mapping test, because the diagnostic preload tools still
  answer libc's trapped `brk` with `EOPNOTSUPP`. A source test now
  requires a bead and a date on every named skip and pins the names,
  so the list can't grow without a reviewer seeing it.
  The check compares the exact names in both skip lists, validate.sh and
  the per-crate runner, because a count can't tell a widened pattern
  from the name it replaced.
