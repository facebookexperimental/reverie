- reverie: `provider::lifecycle` now holds the records for a lifecycle call and
  a task's life, with one pure transition check every backend can call.
  - Nothing records into them yet. No backend installs an observer, so a Tool
    can't see a fork, exec or exit through these types until the wiring slices
    land.
