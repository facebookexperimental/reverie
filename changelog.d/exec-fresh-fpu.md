- reverie-kvm: an exec now starts with Linux's initial extended state, so
  the new program doesn't inherit MXCSR or upper YMM values.
