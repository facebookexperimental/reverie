- reverie-inguest: another seccomp filter's trap of a guest call now ends the
  process by SIGSYS, as Linux would. It was taken for the runtime's own trap
  before, so a tool that answers calls itself let the guest carry on.
