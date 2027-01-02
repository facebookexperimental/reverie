- A guest's exec under LinuxEmu, and so under KVM, reads its argument and
  environment strings by the page. Each string used to cost at least one
  lookup of its page. With an environment of 15 KB, the work on the strings
  falls from about 0.21 ms to 0.04 ms for one exec.
