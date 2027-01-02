- reverie-linuxemu: a guest whose memory is placed in a host process can raise
  its stack limit up to 64 MiB, which gcc does at every start. Its stack starts
  with 128 KiB below the program's arguments, as on Linux, and a backend lets it
  grow to what the guest touches (`ElfExecutor::grow_stack`) and to what the
  kernel may touch in a system call (`ElfExecutor::grow_stack_for_call`). Under
  a virtual machine nothing changes.
