- `KvmBackend::set_signal_xsave_reservation` reserves a caller-chosen width
  below a signal frame's ceiling for the XSAVE image, so an embedding layer
  can place KVM frames where a Linux machine with a wider kernel image puts
  them. The reservation enters before Linux's 64-byte rounding, the image
  inside it stays the backend's own x87/SSE/YMM state, and the value is
  fixed before loading and inherited across fork, vfork, threads and exec.
  The default doesn't change.
