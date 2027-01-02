# reverie-window

Runs unmodified x86-64 Linux programs, and the processes they start, inside
the calling process. There is no virtual machine, no `ptrace` and no second
process. LinuxEmu (`reverie-linuxemu`) answers every system call the programs
make, and none of them reaches the host kernel.

```console
$ reverie-window -- /bin/sh -c 'ls | cat'
```

This is a prototype. It shows that the approach can run real programs: `make`
and gcc build bzip2 1.0.8 in it, and the objects and programs are the same as a
native build's. It doesn't confine its guests: run only programs you would run
directly.

## How it works

- **Addresses.** The runner keeps the addresses from 0x10000 to 0x7d0000000000
  free and is itself linked above them, at 0x7e0000000000. A guest's pages are
  mapped there at the addresses the guest uses, each with the access the guest
  gave it. LinuxEmu reads and writes the same pages through a mapping of its
  own elsewhere. A guest's stack starts small and grows when it is touched.
- **Leaving the guest.** A seccomp filter looks at the address each system call
  comes from. A call from the guest's addresses, or from the kernel's old
  `vsyscall` page, doesn't start: it raises `SIGSYS`. A fault raises its usual
  signal. The handler runs on an alternate stack, puts the host's thread
  pointer back, and returns to the host code that entered the guest. A thread
  that runs guests blocks every other signal, so the runner's own signals go to
  its main thread.
- **Entering the guest.** The kernel saved the guest's whole state in the
  signal's frame: every register, and all extended state the processor has,
  AVX-512 included. The runner keeps a copy, puts the call's result in it, and
  gives it to `rt_sigreturn`, which restores all of it at once.
- **Processes.** Each guest process has a memory and a host thread of its own.
  They share the one range of addresses, so one of them runs at a time, and the
  one that has waited longest is next. A process that waits in a system call
  lets the others run. A `vfork` child runs in its parent's memory while the
  parent waits. Children of a process that has ended get an init outside the run
  as their parent, with the pid 1, and the run goes on until they have ended
  too.
- **Links in `/proc`.** LinuxEmu leaves a process's links to its program,
  working directory and open files to the tool that usually runs over it. The
  runner answers a `readlink` of them as Linux does. A program whose libraries
  lie beside it needs that to start.
- **Time.** Guests read the host's clock, because a build compares it with the
  dates of its files, and those are the host's.

## What it needs

- x86-64 Linux 5.9 or later, on a processor whose programs may set their
  thread pointer themselves (`FSGSBASE`).
- A finite stack limit. With `ulimit -s unlimited` Linux places libraries in
  the range the guests need, and the runner refuses to start.

## What it doesn't do yet

- Guest threads. A program that starts one ends the run with a message.
- Taking the processor away from a guest. One that computes without a system
  call keeps the others waiting until its next one. No signal reaches it before
  that, not even one from its own `alarm`, and a run doesn't end before all of
  its processes have.
- Runs that repeat. Besides the clock, `CPUID`, `RDTSC` and `RDRAND` give a
  guest the host's answers, and the order in which processes run is the host's
  too.
- Interrupting a system call. A signal for a process that waits in one is
  handled when the call has ended by itself. On Linux the handler runs at once,
  and the call fails with `EINTR` or starts again.
- Signals from one process to another. LinuxEmu refuses to send them.
- Sleeping on a CPU clock. `clock_nanosleep` fails with `EOPNOTSUPP` there. The
  CPU time a guest reads is what its own system calls add up to, and that
  stands still while it sleeps.
- More than 1 GiB of memory for a process. A program can map about 800 MiB of
  it.
- A stack of more than 64 MiB. A limit above that is refused.
- Linux's gap below a stack. Linux stops a stack 1 MiB before the mapping
  below it. Here it grows right up to that mapping.
- The rarer links in `/proc`: `/proc/self` itself, a process's `root`, and
  those below its `task` directory. Reading one fails.

## Options

- `--refusals PATH` writes the system calls that LinuxEmu refused, one line for
  each kind. An empty file means a clean run. A run with refusals exits 125.
- `--counts` prints how often guests were entered, how often that changed the
  process that runs, and how many ranges were mapped or unmapped for it.
