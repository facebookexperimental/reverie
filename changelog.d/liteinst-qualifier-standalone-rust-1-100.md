- The LiteInst qualifier now enrolls the standalone release bodies Rust
  1.100.0 changes, which the toolchain move hadn't measured. Both realloc
  functions keep their length, operands and transfers and swap only the
  registers holding the old and new sizes, so the standalone runtime
  qualifies again under the new compiler with its own composition tuple.
  The Buck-built runtime isn't covered: its staged target stays gated off
  and its profile delivery is still unmeasured.
