- reverie-linuxemu: the first program of a run may be a `#!` script whose
  interpreter is larger than 16 MiB, such as node. The loader applied its own
  limit for a program's `PT_INTERP` interpreter to it. An exec by a guest never
  had that limit for scripts.
