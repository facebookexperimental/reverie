- reverie-inguest: the preload launcher reads a program's `#!` lines and ELF
  headers with the code that the other backends use for an exec
  (`reverie::provider::exec`). Two programs that it let through are refused
  before they start now: a 32-bit one, whose loader can't load the 64-bit
  runtime, so that it ran without the tool, and a file that starts like an ELF
  file but ends within its header.
