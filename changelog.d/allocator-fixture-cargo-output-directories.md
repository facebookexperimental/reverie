- The LiteInst allocator fixture producer builds again under Cargo 1.100.
  Its declaration controls now get every output directory of the Cargo job
  that built the core rlib, read from that job's own artifact messages,
  because Cargo 1.100 gives each unit its own directory and no one of them
  holds the transitive crates rustc has to resolve. The shared `deps/` of
  earlier Cargo comes out of the same reading, and an artifact outside the
  producer's target is refused rather than searched.
