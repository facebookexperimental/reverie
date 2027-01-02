- LinuxEmu: a guest that a host process runs itself gets no page tables, which
  only a virtual machine reads. Listing the stack's pages at a fork looks at
  the mapped ones only.
