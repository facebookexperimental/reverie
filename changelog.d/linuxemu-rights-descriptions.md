- reverie-linuxemu: a proc or epoll descriptor sent in an SCM_RIGHTS
  message on a recorded socket pair comes back as the sender's
  description beside its facts, and aliases in one message group
  into one description. Ordinary descriptors go unrecorded, as they
  did before, so an unseen discard still gives end of file, releases
  a lock and shows a hangup.
