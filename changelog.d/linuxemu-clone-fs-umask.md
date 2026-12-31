- reverie-linuxemu: threads created with `CLONE_FS` now share one file
  creation mask, so a sibling's umask change reaches the mask that later
  creates, mkdirs and fifos actually use. Fork and vfork still copy it,
  exec keeps the surviving context, and an already-open status description
  stays current. Only the mask is shared: the working directory is still
  per thread, unlike Linux. `FsContext`'s public umask field is gone.
