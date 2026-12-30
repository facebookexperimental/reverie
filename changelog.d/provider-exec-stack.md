- reverie: `reverie::provider::exec` now builds an exec's whole initial
  stack and auxiliary vector as a checked plan, with random bytes and
  identity passed in by the caller. The loader installs those bytes without
  choosing an address.
