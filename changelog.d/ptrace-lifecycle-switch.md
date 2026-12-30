- reverie-ptrace: `TracerBuilder::trace_lifecycle_calls` adds stops for
  lifecycle calls the Tool didn't subscribe to, so each gets a record.
  - It's off by default. With it on, an unsubscribed lifecycle call a
    guest's own filter asked to have traced no longer reaches the Tool's
    syscall callback; the tracer runs and records it instead. A near
    precise-timer event is cancelled where the guest has blocked the
    timer's signal, and x86-64 runs refuse to start where the kernel
    accepts x32 calls.
