- reverie-linuxemu: a standalone guest is whoever launched it.
  `LauncherIdentity::read` admits the calling thread, refusing a
  launcher whose IDs don't describe one user, and `launcher_table`
  registers the identity handlers on one builder. The fifteen identity calls and `chown` follow Linux with
  those IDs. A change Linux would really make can't be modelled, so
  the run ends by name instead: `UnsupportedOperation::Credentials`
  carries what was refused and `Error::GuestCallRefused` carries the
  whole refusal to the caller.
