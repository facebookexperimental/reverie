- reverie-linuxemu: `reverie-standalone` runs a program in a KVM guest
  with no tool above it. The runner admits whoever launched it as the
  guest's identity, registers the standalone handlers and the procfs
  claims on one builder, and loads through the composed loader with an
  open file. A standalone run also gathers its typed refusals now,
  folded by call across every process, because a shell that shrugged
  off three of them would otherwise look like a pass; the runner
  writes them to `--refusals` and exits 125 unless the list is empty.
  In a standalone run `/dev/tty` answers `ENXIO`, because the guest has
  no controlling terminal, and `poll` really waits, moving the run's
  clock to its deadline on a timeout. A guest signal doesn't end that
  wait. A tool-hosted run records nothing and doesn't change.
