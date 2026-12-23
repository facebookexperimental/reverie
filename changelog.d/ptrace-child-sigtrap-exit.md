- reverie-ptrace: a child cloned with SIGTRAP as its exit signal now delivers
  its exit notice to the guest, as Linux does. The backend corroborates the
  notice against the zombie, the published terminal status and the child's
  own record, so a forged copy, and a copy of a coalesced or discarded death,
  stay refused. A notice inside a guest pid namespace can't be corroborated,
  and the run ends with the new `ChildSigtrapInPidNamespace` error rather than
  a guessed translation.
