- reverie: `AT_PHDR` now comes from the last `PT_LOAD` whose file range
  holds the program-header table, as Linux computes it, rather than from a
  `PT_PHDR` header a static program may not have.
