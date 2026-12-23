- reverie-signal: the crate now carries Linux's caught-signal restart table
  as `restart`, and the core crate re-exports it as `signal_restart`. The
  mapping is architecture-independent, so `reverie-signal` builds on every
  Linux target; frame construction stays Linux x86-64 only, and only that
  target still depends on `kvm-bindings`. The core crate gains
  `reverie-signal` as a dependency, which on Linux x86-64 brings
  `kvm-bindings` into its transitive set at the version the workspace already
  pins.
