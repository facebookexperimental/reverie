- Cargo 1.100 replaces its shared `deps/` directory with one directory
  per compilation unit, so the preload lookups, the tests that find a
  cdylib or a helper binary, and the LiteInst oracles now read both
  layouts exactly. A cdylib no selection asked for has no predictable
  copy any more, and the tests say which build provides one instead of
  picking a variant.
