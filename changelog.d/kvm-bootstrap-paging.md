- KVM: host-side user copies no longer touch the bootstrap paging pages.
  The table builders reserve the fixed tables and the window pool before
  their first raw store. Every host-side user copy checks for a paging
  page before it looks at the image's permission map, which isn't enabled
  yet during bootstrap. Exact copies are refused; counted and vectored
  copies keep the ordinary bytes before the page and stop there. The
  inventory is the provider reads and copyout, scalar and counted-prefix
  copies, the prefix queries, the aligned-word atomic exchange, the lent
  operand, the writable alias (where a denied page stays an inaccessible
  hole), and the `GuestMemory` read, write, zero and vectored copies plus
  `UserMemory` read, write and vectored copies. The reservation survives
  image resets and snapshots, while raw table access and a bare RAM
  mapping that never bootstraps keep their old behavior. This is the copy
  boundary only: the guest can still write the bootstrap paging leaves
  itself, so it claims no hardware isolation.
