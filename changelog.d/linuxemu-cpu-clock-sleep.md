- reverie-linuxemu: in a standalone run with the host's clock, sleeping on a CPU
  clock answers EOPNOTSUPP again instead of waiting for the CPU clock of the
  process that runs the guests.
