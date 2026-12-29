- reverie-linuxemu and reverie-kvm: `uname` now answers a run's configured
  `SystemIdentity`, machine included, and never asks the host. A caller
  sets one with `KvmBackend::set_system_identity` before running, and forks,
  clones and execs keep it. Without one, a guest sees Linux 6.0.0 on
  localhost, matching the canonical vDSO note, rather than the supervisor host's identity.
  - No host value can reach a guest any more, including through a copy that
    faults partway and leaves its prefix in a shared file.
  - `SystemIdentity::new` refuses a field longer than 64 bytes or one
    containing a NUL, naming the field. A UNAME26 personality still sees the
    configured release, where Linux would report its 2.6 form.
