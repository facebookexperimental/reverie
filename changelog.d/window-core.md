- reverie-window-core: a new crate that runs a guest's instructions in the
  calling process, at the guest's own addresses. A seccomp filter on the
  instruction pointer stops a guest's system calls before the host kernel sees
  them, and hands them to the caller.
