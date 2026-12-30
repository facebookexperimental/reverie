- reverie-ptrace: the tracer now records the lifecycle calls it already stops
  for, and `TracerBuilder::lifecycle_observer` hears each record open and
  close.
  - Nothing stops earlier yet. An unsubscribed call still runs unasked until
    the opt-in early stops land, and a Tool that drops a fork ends the run,
    because the fork was already issued and its child arrives as a stop
    nobody expected.
