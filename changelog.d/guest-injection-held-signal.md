- Tool API: `Guest::injection_held_signal` reports what a backend holds
  because a signal stopped an injection, as an enum that separates a backend
  that doesn't track a hold from one that holds nothing. A held signal
  carries its number, a generation that advances at every hold, the siginfo
  it arrived with, and whether the backend's own strict checks prove the
  signal is its mechanism's; the ptrace backend answers from its record, and
  the default tracks nothing.
