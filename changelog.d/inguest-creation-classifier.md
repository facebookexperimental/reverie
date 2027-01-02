- reverie-inguest: dispatch, injection and the tail now share one
  classifier for process creation and one refusal beside it, without
  admitting anything new. A child tid output, a chosen TLS, a pidfd,
  `set_tid`, a cgroup, a namespace or shared state is refused by its own
  name, and every creation the backend refuses by name records exactly one
  call, as what it asked for.
  - A `clone3` flag this backend doesn't know is refused by name before any
    other rule, since a newer kernel may give that bit a meaning that
    creates a child. A shape Linux itself rejects keeps Linux's errno
    instead, whether or not the run admits threads, and a `clone3` record
    is checked again where the copy that runs is made.
