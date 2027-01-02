- reverie-inguest: an exec whose environment the runtime can't copy, because its
  memory is full or the `LD_PRELOAD` entries leave no room for the runtime's
  name, is refused by name. Before, it could end the process. An exec copies no
  more of the environment than Linux accepts.
