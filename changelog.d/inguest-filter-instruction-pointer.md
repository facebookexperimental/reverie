- reverie-inguest: a seccomp filter that the guest installs while the runtime
  runs is refused with `EOPNOTSUPP` if its program reads the instruction
  pointer. It was installed before, and then judged the runtime's gate instead
  of the guest's own call. A program that the runtime can't read, because an
  earlier filter refuses `process_vm_writev`, is refused the same way.
