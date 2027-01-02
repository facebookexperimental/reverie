- reverie-kvm: a backend can run its guests without a virtual machine.
  `KvmBackend::new_hosted` takes processors from another crate (`UserCpus`)
  that run the guests' user code in the calling process. Everything else is
  the code KVM's guests use, so a Tool sees the same events with the same
  registers. Such a guest's branch clock runs if its processor counts branches,
  and a precise timer stops it as far ahead as single steps can take it. Any
  other timer is refused.
  - `KvmBackend::new_placed` gives a KVM guest the addresses of a guest that
    runs elsewhere, so that the two can be compared.
