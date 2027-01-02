- LinuxEmu: a fork copies only the pages that are in use. On a host that gives
  memory files huge pages, it used to copy the empty rest of every 2 MiB block
  that the program had touched.
