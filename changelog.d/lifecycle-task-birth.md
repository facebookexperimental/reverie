- reverie: `TaskKey::Minted` carries a `TaskBirth` rather than a bare
  `u64`, so a bare number no longer passes by accident and every
  conversion has to say `minted`.
