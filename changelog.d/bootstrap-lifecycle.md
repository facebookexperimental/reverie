- The sealed preload bootstrap gains version 4, naming the lifecycle table
  and pipe descriptors a launcher prepared, and whether the guest is the
  root. Older packets stay valid, and a guest refuses a named descriptor
  that isn't open rather than running unrecorded.
