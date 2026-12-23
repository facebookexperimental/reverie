- reverie-ptrace: a GDB `vCont` resume that matches no inferior is an error
  reply now, whether it names a process, a specific thread, or a thread
  under another process. The session used to retry the packet's first
  action forever and spin at full CPU without answering the client when a
  process had gone, and a specific thread it didn't hold ended the session
  with no reply at all. The handler moves past actions that miss and
  resumes the left-most one that matches; it still resumes only that one
  action per packet.
