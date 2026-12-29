- reverie-linuxemu: `fadvise64` now answers as Linux does instead of
  returning ENOSYS, so a guest with no Tool above it can give file advice
  the way a build tool expects to. A descriptor backed by a host file is
  forwarded after LinuxEmu's own lookup, which keeps Linux's check order:
  a closed or `O_PATH` descriptor is EBADF, a pipe is ESPIPE even with bad
  advice, and only a file that takes advice reaches the EINVAL rows.
  - Captured stdout and stderr are pipes to the guest, so they're ESPIPE
    however the supervisor itself was started, including with its own stdout
    closed. Output a guest receives back through SCM_RIGHTS has lost its
    alias by then, so it answers for the supervisor's file, as it does for
    `lseek`, `fstat` and `write` today.
