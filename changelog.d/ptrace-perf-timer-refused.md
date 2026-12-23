- reverie-ptrace: a host that won't finish building a guest thread's perf
  timer now ends the run with the new `PerfTimerRefused` error, naming the
  process, the thread and the errno, instead of panicking the tracer. Every
  traced thread carries a clock and a timer whatever the Tool asks for, so a
  loaded host could take down a strace of `echo` and, through the unwind,
  every other case in the same binary. The backend still doesn't run the
  thread without its clock, and it doesn't reserve counters or wait for
  them: a caller that needs the run to succeed under this pressure still has
  to bound how many runs compete for the host.
