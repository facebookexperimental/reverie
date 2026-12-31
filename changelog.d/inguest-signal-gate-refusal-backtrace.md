- reverie-inguest: under in-guest signal delivery, the refusal of a raw
  forward that would install a signal mask in the kernel no longer builds an
  anyhow error inside the Tool callback. It writes a plain reason through
  the runtime's trusted gate, as the signal gate's other refusals already
  did, and the status stays 125. This is a cleanup rather than a crash fix:
  the guest crash that prompted it turned out to be a test fixture that
  denied protection key 0 while glibc's rseq area was registered. Linux
  kills such a thread when it next has to update that area, on a signal or
  after a context switch.
  - The message keeps its wording, syscall number included, but it now
    carries the gate's other refusals' frame,
    `reverie-inguest: ...; the process ends`, rather than
    `reverie-liteinst tool error: ...`. A caller that matched on the old
    prefix has to move to the new one. As before, a closed or full standard
    error still loses the line, since the single write isn't checked.
  - A program that denies key 0 with rseq registered still dies at its first
    trapped syscall under the in-guest backends. Natively it dies only if a
    signal or a context switch comes while the key is denied, so a program
    that restores the key quickly can run normally there. That limitation
    isn't addressed here.
