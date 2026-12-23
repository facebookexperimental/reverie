- reverie-linuxemu: a blocking `ppoll` on a signalfd now follows mask
  changes another thread makes through a duplicate descriptor. Adding a
  signal that's already pending for the polling thread, or that arrives for
  it alone afterwards, ends the wait instead of leaving it asleep to its
  timeout, and removing the last ready signal keeps the poll waiting rather
  than returning early with nothing ready.
