- reverie-linuxemu: the executor now records every fork, vfork, thread start,
  exec and exit that runs through it, and it closes the root task's life
  record with the cause that ended it. A child doesn't get a life record
  here yet.
  - Only tests install an observer today. A staged action's record stays with
    the executor until the action is carried out under its call's key, which
    is later work, and calls the backend refuses before dispatch aren't
    recorded yet either.
