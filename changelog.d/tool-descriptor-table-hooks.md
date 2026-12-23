- Tool API: four optional descriptor-table lifecycle hooks join `Tool`
  (`on_descriptor_table_init`, `on_descriptor_table_exec_prepare`,
  `on_descriptor_table_exec_abandon` and `on_descriptor_table_exec`), beside
  the `DescriptorProvider` handle a run can answer descriptor facts through.
  These hooks are callbacks for the layer embedding Reverie to deliver; no
  Reverie runtime delivers them on its own yet, so a Tool that implements
  them observes nothing until its embedding layer calls them at the points
  their contracts name. Their defaults do nothing, and an ordinary run pays
  no probe, lock or allocation for them.
  - No backend installs a concrete `DescriptorProvider` yet, native or
    otherwise, and `Guest::descriptor_provider` answers `None` everywhere.
    That `None` states nothing: it isn't an empty answer from a real
    provider, and nothing here claims descriptor facts for a backend that
    emulates the guest's syscalls itself.
  - `MemoryAccess` now requires its numeric pair, `read_remote_vectored` and
    `write_remote_vectored`, which name the remote side of a copy as
    `RemoteIoVec` ranges. An implementation without them doesn't compile.
    The legacy slice-taking pair remains with defaults that pass each range
    by number, so existing overrides still build, but `read`, `write` and
    the provided copies always go through the numeric pair. An implementor
    mustn't form a Rust reference to a remote range unless it knows that
    range is mapped memory of its own process.
  - The capability methods around them refuse rather than fall back.
    `write_forced`, `write_with_user_access` and `compare_exchange_u32`
    answer `ENOSYS` where a backend lacks the capability, empty writes
    included, and only the ptrace backend implements the forced store.
    That `ENOSYS` names a missing capability: the caller reports a backend
    or Tool failure instead of forwarding it as a guest errno, and it
    mustn't substitute ordinary debugger writes or a separate read and
    write. Callers also own what the interfaces can't prove, such as task
    generation and lifetime around a native write, and keeping other
    writers out of a word a forced store reads back.
