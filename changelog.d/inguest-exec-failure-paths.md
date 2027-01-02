- reverie-inguest: a launch that fails returns only once the processes its exec
  service held or waited for are dead, whoever found the failure, and a launch
  that is dropped ends its run too. A first process that the service can't
  follow is ended instead of left running.
