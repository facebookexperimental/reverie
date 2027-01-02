- reverie-liteinst-artifact: on a loaded host, a producer command no longer
  fails with "command cgroup still populated 1 s after cgroup.kill". The
  producer now waits up to 60 seconds for a killed command and everything it
  started to exit, which only a process the kernel can't end should reach.
  - The refusal now names each process that is still there, with its state.
