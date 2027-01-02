- reverie-window-core: `processor::Processors` runs the guests of a
  `reverie-kvm` backend in the calling process, for `KvmBackend::new_hosted`.
  Programs that fork, exec, take signals and start threads give a Tool the
  same events as on KVM.
