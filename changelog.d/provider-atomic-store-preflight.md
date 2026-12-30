- reverie-core: `GuestMemoryAccess` now says whether an atomic scalar store
  may be refused for a reason other than a guest fault, and it can preflight
  such a store without writing anything. A provider whose syscall consumes
  its own state before it stores a result, as a wait takes its child before
  it stores the status, can now surface an implementation's limit before
  anything is consumed. Guests on the KVM backend see no change, since its
  arena answers with the shared-file check the waits already made.
  - Anyone implementing `GuestMemoryAccess` outside this repository must
    provide `atomic_store_may_refuse` and `preflight_atomic_store`. A memory
    whose backing always supports fault-contained atomic stores answers
    `false` from the first and checks writability in the second.
