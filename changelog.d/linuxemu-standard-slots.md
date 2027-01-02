- reverie-linuxemu: standard descriptors now have table slots and
  descriptions of their own, so duping stdout twice names one open and
  a child's dup names the parent's. Slots also record what carries
  their bytes, preparatory to table authority; the alias sets still
  route captured writes today.
