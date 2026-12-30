- reverie: `reverie::provider::exec` now holds the shared, pure checking
  of an ELF image a guest execs. `plan_image` reads the header and program
  headers within Linux's bounds, and `ImagePlan::relocate` checks every
  loadable segment at the addresses its installer will write, before the
  loader writes any of that image. LinuxEmu's loader installs that plan
  instead of keeping its own copy of the rules. The guarantee is per image
  rather than per exec, since an interpreter is checked after the main
  image is installed, and layout, the initial stack and commitment didn't
  move yet. KVM therefore still validates an exec in a second arena.
