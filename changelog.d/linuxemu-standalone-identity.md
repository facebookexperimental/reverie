- reverie-linuxemu: a standalone extension table now requires the identity
  of whoever launched the run, because
  `ExtensionTableBuilder::standalone()` itself takes one; the standalone
  crate's `register()` and `extension_table()` follow from that. Reading the calling thread arrives with the identity calls below.
  Loads carry the table into the stack, exec passes the caller's table on,
  and installing a standalone table after a load is refused by name. A
  table with no identity keeps today's answers exactly, including a
  `/proc/self/status` with no groups or capability lines.
