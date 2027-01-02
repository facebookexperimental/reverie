- reverie-window: a guest that touches a page under `MADV_GUARD_INSTALL` gets
  `SIGSEGV`, as on Linux. It had the access of the mapping around the page.
  `GuestMemory::host_ranges` gives guard pages a range without access, and its
  version now also changes when only the user windows do. A user window can't
  end above the addresses that the memory's placement leaves to the guest.
