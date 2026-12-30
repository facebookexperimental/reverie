- reverie-kvm: the lifecycle contract now reads asked and closed from the
  records, and each row asserts every closed record in the run.
  - An unsubscribed call still doesn't cross `LinuxProvider`, and an exit's
    effect is noted where the backend reports it rather than where it acts.
    Both stay named gaps in the table. The observer is crate-private,
    because it runs under the process signal transaction.
