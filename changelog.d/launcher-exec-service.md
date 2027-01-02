- reverie-inguest: an in-guest run can keep its Tool across a guest's own
  `execve`. A launcher that wraps its serving future in `with_exec_attach`
  holds the calling thread through the exec, maps the runtime's gate page into
  the new image before its first instruction, and lets go. The new image's
  runtime loads through `LD_PRELOAD`, checks what it inherited and installs. A
  launcher that doesn't ask for this keeps the old refusal.
  - A new image that ends before its runtime started is a failed run, with the
    reason in the error, whatever its exit status. So is one whose runtime
    could not install. `exec_attach_failure` finds the reason there. This
    includes a program whose loader can't find a library, which on Linux ends
    with status 127 and lets the run go on, and one that another process kills
    while it is loading. A signal sent before or after that stays the guest's
    own.
  - A new image that hasn't started the runtime after two minutes fails the run
    too, whether its loader hangs or skipped the runtime; time the process is
    stopped doesn't count. After any such failure the
    launcher kills the run's first process, every image the runtime hadn't
    taken over and every process it holds, and serves no more execs.
  - An exec that the runtime can't carry across is refused by name and returns
    `EOPNOTSUPP`, never an errno of the runtime's own calls. A process whose
    descriptor table is full is one such case. A host with
    `vm.memfd_noexec=2`, which allows no executable memfd, is another, and so
    is a file-size limit (`RLIMIT_FSIZE`) below the few pages the runtime hands
    to the new image.
  - The runtime comes first in every `LD_PRELOAD` entry the new image gets, so
    the runtime is always loaded. It doesn't run first, though: glibc runs the
    first preloaded library's constructor last, so constructors of the
    program's and the guest's preloaded libraries run before it. The guest can
    still see the runtime in that variable, as it can in the first image.
  - Statically linked images are still refused by name, and so are an image
    that asks for an audit library (`LD_AUDIT`, `DT_AUDIT`, `DT_DEPAUDIT`) and
    an exec requested once the run's first process has exited and no exec is
    pending.
  - Only an exec that the tool makes with `Guest::inject` goes this way. One
    that it tail-injects, or that it doesn't subscribe to, is refused.
  - The new image's loader, and what it runs before the runtime's constructor
    (those constructors, `ifunc` resolvers, the program's `.preinit_array`),
    make their calls straight to Linux: the tool doesn't see them.
  - An exec whose arguments and environment are within a few bytes of Linux's
    limit can fail with `E2BIG`, because the runtime's name is added to them.
