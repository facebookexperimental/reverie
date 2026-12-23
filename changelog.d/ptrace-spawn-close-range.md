- reverie-ptrace: a launch through `TracerBuilder::spawn` no longer waits for
  ever when the launcher holds 256 or more descriptors. The launch's child
  now closes every descriptor from 3 up with `close_range(2)` before it stops
  for the tracer, so the guest inherits none of them; before, descriptors 256
  and up reached it. Such a launch now needs `close_range` (Linux 5.9 or
  later, and no seccomp policy that refuses it). Where it fails, the launch
  fails with that errno in the `pre_exec` context instead of running. Guests
  forked by `spawn_fn_with_config` are unchanged.
