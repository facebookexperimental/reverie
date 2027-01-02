- reverie-inguest: the Tool host admits `posix_spawn`'s clone shape,
  `CLONE_VM|CLONE_VFORK` with exit signal SIGCHLD, as a copying vfork in
  both `clone` and `clone3`. The child is a copy-on-write fork, it resumes
  on the stack the guest named, and its parent resumes when it execs, so a
  failed exec stays the child's business. The stack bound is the
  architecture's own user limit, not x86-64's on every host.
  `CLONE_CLEAR_SIGHAND` comes with it, since newer glibc adds that flag to
  every spawn: the flag doesn't reach the kernel, and the child resets the
  guest's signal actions itself exactly as the kernel would, with ignored
  signals staying ignored.
  - The memory isn't shared, and glibc writes a failed spawn's errno into
    memory it believes it shares rather than through a pipe. A spawn child
    that ends without execing therefore ends the run by name at its
    parent's wait, because releasing the parent would report success for a
    program that never ran. Copying the pages the child wrote back to the
    suspended parent is the fix that would let the spawn return ENOENT, and
    it isn't here yet.
  - A child stack that still arrives on an installed hook, from a site
    another call patched, is refused by name rather than resuming the
    child inside the patch. The built-in compat and strace runtime still
    refuses `clone3` and a vfork shape outright, because it forwards from
    frames a child can't return through.
