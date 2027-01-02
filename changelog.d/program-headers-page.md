- LinuxEmu: a program's headers are copied to a page of their own only for a
  program whose segments don't hold them. On a host that gives memory files huge
  pages, that page cost each program and each fork 2 MiB.
