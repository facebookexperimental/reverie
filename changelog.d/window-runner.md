- reverie-window: a new prototype crate and runner that executes Linux
  guests in the calling process over LinuxEmu, without KVM, `ptrace` or a
  second process. Guests run at their own addresses in a reserved range, a
  seccomp filter on the instruction pointer stops their system calls before
  the host kernel sees them, and each guest process has its own host thread.
