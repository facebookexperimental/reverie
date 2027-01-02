- reverie-kvm: an exec beside a thread that waits no longer hangs the run.
  The waiting thread's Tool callback ends when the exec cancels the
  workers, so rustc started through rustup can finish.
