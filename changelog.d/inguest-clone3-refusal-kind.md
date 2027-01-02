- reverie-inguest: a refused `clone3` is recorded as what it asked for,
  so a thread creation no longer appears in the lifecycle table as a
  refused fork. An unreadable or short `clone_args` still records a
  fork, because the table has no unknown kind and the kernel creates
  nothing from such a record.
