- reverie-linuxemu: an open file description now has an identity of its
  own, created where a file is opened and carried by dup, fork, vfork
  and `pidfd_getfd`. The table no longer derives a description per entry
  at publication, so an entry can't end up undescribed and a dup doesn't
  re-probe facts its source knew. Standard descriptors and rights in
  flight still get fresh identities, which later slices take up.
