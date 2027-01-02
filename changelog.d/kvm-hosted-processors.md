- reverie-kvm: a backend can run its guests without a virtual machine.
  `KvmBackend::new_hosted` takes processors from another crate (`UserCpus`)
  that run the guests' user code in the calling process. Everything else is
  the code KVM's guests use, so a Tool sees the same events with the same
  registers. Such a guest has no branch clock: reading it and asking for a
  timer fail.
  - `KvmBackend::new_placed` gives a KVM guest the addresses of a guest that
    runs elsewhere, so that the two can be compared.
