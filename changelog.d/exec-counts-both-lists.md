- A guest's exec under LinuxEmu, and so under KVM, reads the lists of its
  arguments and of its environment strings to their ends before it answers
  E2BIG, as Linux does. If either list lies in memory the guest can't read,
  or runs into such memory, the answer is EFAULT, also for a list that is
  too long.
