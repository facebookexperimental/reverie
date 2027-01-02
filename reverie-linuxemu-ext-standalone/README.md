# reverie-linuxemu-ext-standalone

The LinuxEmu standalone extension: syscall handlers for the calls
the core leaves to a tool, for compositions where no tool runs.
It answers `getpgrp` and the identity calls from core-owned state.
Later handlers join it as the core state they read lands.

A standalone composition registers it on a standalone extension
table, which takes the run's identity, usually beside the procfs
claims:

```rust
let mut builder = ExtensionTableBuilder::standalone(identity);
reverie_linuxemu_ext_standalone::register(&mut builder)?;
reverie_linuxemu_ext_procfs::register(&mut builder)?;
let table = Arc::new(builder.build());
```

The code above is a sketch of the registration order rather than a
complete program, since loading a guest and installing the table
belong to whichever backend runs it. A tool-hosted builder refuses
these handlers by name, and tool-hosted compositions never link
this crate.

```toml
[dependencies]
reverie-linuxemu-ext-standalone = "0.5"
```

See the [API documentation](https://docs.rs/reverie-linuxemu-ext-standalone).
