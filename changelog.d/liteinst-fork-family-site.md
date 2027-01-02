- reverie-inguest and reverie-liteinst: in Tool mode a fork-family trap
  claims and counts its syscall site without patching it, which keeps a
  neighbour's patch off the site and gives a fork child its first event. The
  site then stays unpatched, so each later call there traps. What the fork
  returned to, just past the syscall, is an address the guest may still hold,
  in a signal frame for example, and a jump would cover it. That slows libc's
  generic `syscall()` after one `syscall(SYS_fork)`. An `exit` trap claims its
  site the same way, since a hook would end the thread on a stack the hooks
  share.
  - The built-in compat and strace modes don't change at all. They have no
    fallback continuation, so they still handle a fork-like clone and a wait
    in the handler and still install a hook for the other calls.
