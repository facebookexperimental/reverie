- reverie-inguest: a fixed-gate installation now stacks the runtime's
  seccomp filter on one the process inherited instead of refusing to
  install, so a guest under a container profile or a parent's sandbox
  keeps that profile's verdicts on the calls the runtime forwards. An
  inherited filter that traps a syscall the runtime itself makes still
  can't be served, and the runtime now names that call and ends the
  process with status 127 rather than dying by SIGSYS unnamed.
  - A failure after the fixed page is published names its reason on
    standard error through a write that never waits for a reader, and
    falls back to the reserved Tool output socket when standard error
    can't take the line. Virtual SIGALRM handlers still require no
    inherited filter, and a filter that kills a runtime call still ends
    the process unnamed. Every ordinary in-guest installation, fixed gates or not, now
    proves its own filter by count, so a filter that answers the seccomp
    call itself is refused by name instead of leaving the guest
    uninstrumented; that check needs a readable /proc/self/status. The reporter and the handler's check aren't
    gated on fixed gates, so ordinary builds get the named trap deaths
    too; a private install keeps its silent refusal, since its
    authenticated interval can't trust a diagnostic.
