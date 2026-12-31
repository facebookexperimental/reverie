- Tool API: `Guest::held_signal_reportable` says whether the signal a backend
  holds will reach `Tool::handle_signal_event` when the guest resumes, judged
  against the return value the tool is about to write. The ptrace backend
  answers from the same checks it applies at the resume, restart blocks and
  temporary masks included. The default is `false`, for a backend that holds
  nothing or doesn't track it.
