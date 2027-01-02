- reverie-linuxemu: a standalone run can use the host's clock instead of its
  own (`ExtensionTableBuilder::with_host_clock`). Its guests then read the
  host's time and really sleep, so their clock agrees with the dates of the
  files they write, as a build needs. Task CPU times stay the guest's own.
  reverie-window uses it.
