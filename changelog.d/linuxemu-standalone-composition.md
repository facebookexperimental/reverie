- reverie-linuxemu: extension tables now carry a `CompositionMode`, so a
  standalone run can register the calls a tool decides where one runs,
  while the default tool-hosted builder and the empty table keep their
  behaviour. `seccomp` left that set and gained its own typed refusal in
  every composition, extension handlers return a typed outcome instead of
  a bare result, and a known Linux call nobody answered records an
  unimplemented refusal in a standalone run only, behind every more
  specific name. The new `reverie-linuxemu-ext-standalone` crate answers
  `getpgrp` from the core's process-group state and composes in one table
  with the procfs claims.
