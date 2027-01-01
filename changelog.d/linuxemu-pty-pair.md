- reverie-linuxemu: a KVM guest can now grant, unlock, name and talk through
  a pseudoterminal pair, because the executor forwards the named terminal
  ioctls (`TIOCGPTN`, `TIOCSPTLCK`, `TCSETS`, packet mode and its query,
  window size, `FIONREAD`) to the real pty behind the descriptor and
  installs the slave `TIOCGPTPEER` returns in the guest table. A Tool
  doesn't model the line discipline, and the kernel keeps the errnos that
  belong to the device, hung-up terminals included. Only pairs the guest
  opened itself are driven. Opening any other terminal is refused by name as
  `UnsupportedOperation::Terminal`; `/dev/tty` answers `ENXIO` with no
  controlling terminal and keeps that refusal where one was inherited, and a
  terminal the guest inherited keeps only the queries it already answered.
  Opening a slave without `O_NOCTTY`, by path or through a descriptor link,
  the controlling-terminal ioctls, the drain-waiting termios forms and
  unimplemented terminal ioctls get the same typed refusal, so a Tool sees
  it at the open and ioctl boundaries rather than a bare ENOSYS.
