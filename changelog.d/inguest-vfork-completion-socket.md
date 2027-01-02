- reverie-inguest: a copying `vfork` child can exec now, and its parent
  resumes at the exec rather than waiting through the new program. The
  runtime makes a close-on-exec completion socket before the fork, so a
  successful exec or the child's death releases the parent and a failed
  exec doesn't, exactly as Linux behaves. The zombie stays untouched
  for the guest's own wait, and the inherited ends close at the fork's
  return, so only the child itself holds the end that releases it.
  - A descriptor table with no room for the socket keeps the old
    behaviour: the vfork still works, the parent waits for the child's
    exit, and an exec in the child gets a named refusal on every route.
    That's the only exit-only wait left. A child that had a socket may
    exec, so a socket that can't carry the wait ends the process by
    name instead of holding the parent through the new program, and
    each end is checked against its socket's device and inode number
    rather than the descriptor number alone, which a sibling thread
    can reuse.
  - The child is still a copy-on-write fork, so it doesn't share memory
    with its parent. `posix_spawn`'s `CLONE_VM|CLONE_VFORK` shape rides
    the same socket in the entry beside this one, with the limit that
    copy carries stated there.
