- reverie: `Guest::task_umask` publishes a task's mask as a typed fact
  beside `signal_sets`. Targets are weak and generation-checked, so a
  reused TID can't inherit a dead task's mask and a held status view can't
  keep a registration alive. KVM forwards the fact, and the artifact
  catalog records the replaced `guest.rs` as a rejected prior tuple.
