- reverie-kvm: a Tool now admits a child's exit and runs its consuming
  exit hook before KVM publishes waitability, so a parent's wait can't
  return before the Tool hears the exit. The child-wait callback's
  remainder and process retirement follow publication.
