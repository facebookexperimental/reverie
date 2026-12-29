- Tests: running the workspace tests with cargo-nextest now requires
  0.9.151 or newer, up from 0.9.100. Older releases don't fully
  understand Cargo 1.100's build directory layout, so they can lose
  build-script runtime environment or the dylib search path, and
  versions before 0.9.151 can also drop a test that was waiting for a
  test-group slot without running it.
