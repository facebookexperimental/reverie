- reverie-linuxemu: the last task's exit now closes a descriptor table's
  derived descriptions along with its files, so an observer holding the
  table no longer keeps a pipe writer open past that exit. Both the
  ordinary and terminal-cleanup paths take the slots, while a live
  `CLONE_FILES` sibling keeps its own.
