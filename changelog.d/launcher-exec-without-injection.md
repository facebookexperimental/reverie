- reverie-inguest: under `with_exec_attach`, a guest's exec keeps the Tool also
  when the Tool tail-injects the call or doesn't subscribe to it. Such an exec
  was refused with `EOPNOTSUPP`, so a Tool that subscribes to few calls
  couldn't run a program that executes another one. Only an exec that the Tool
  made with `Guest::inject` went to the launcher.
