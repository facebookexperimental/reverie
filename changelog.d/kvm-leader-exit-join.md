- reverie-kvm: a guest whose thread-group leader exits while another
  thread lives no longer deadlocks the backend. Terminal and cancelled-child
  joins now run on an owned reaper thread that the backend awaits, so an
  embedder's executor keeps making progress while guest workers finish,
  including when a Tool callback is what those workers are waiting for.
  - The synchronous join and discard calls keep their previous behaviour
    for callers no scheduler depends on.
