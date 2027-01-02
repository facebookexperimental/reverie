- reverie-linuxemu: a host-kernel probe whose window another thread maps
  between the probe giving it back and mapping the file there now takes a
  fresh reservation, instead of losing the answer for that guest mapping.
