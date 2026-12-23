# Reverie

Versions 0.5.1 and 0.5.3 describe selected development snapshots; 0.5.0
describes the registry release. Backend-specific entries retain the limits
of those execution paths.

## Unreleased

- The LiteInst qualifier now enrolls the standalone release bodies Rust
  1.100.0 changes, which the toolchain move hadn't measured. Both realloc
  functions keep their length, operands and transfers and swap only the
  registers holding the old and new sizes, so the standalone runtime
  qualifies again under the new compiler with its own composition tuple.
  The Buck-built runtime isn't covered: its staged target stays gated off
  and its profile delivery is still unmeasured.

- reverie-linuxemu: a blocking `ppoll` on a signalfd now follows mask
  changes another thread makes through a duplicate descriptor. Adding a
  signal that's already pending for the polling thread, or that arrives for
  it alone afterwards, ends the wait instead of leaving it asleep to its
  timeout, and removing the last ready signal keeps the poll waiting rather
  than returning early with nothing ready.

- The pinned Rust toolchain moves to stable 1.100.0, matching Hermit and
  the internal build. The LiteInst qualifier enrolls the two Detcore
  validate bodies the new compiler changes, both realloc functions and
  both register allocation alone, with their composition tuple.
- Tool API: four optional descriptor-table lifecycle hooks join `Tool`
  (`on_descriptor_table_init`, `on_descriptor_table_exec_prepare`,
  `on_descriptor_table_exec_abandon` and `on_descriptor_table_exec`), beside
  the `DescriptorProvider` handle a run can answer descriptor facts through.
  These hooks are callbacks for the layer embedding Reverie to deliver; no
  Reverie runtime delivers them on its own yet, so a Tool that implements
  them observes nothing until its embedding layer calls them at the points
  their contracts name. Their defaults do nothing, and an ordinary run pays
  no probe, lock or allocation for them.
  - No backend installs a concrete `DescriptorProvider` yet, native or
    otherwise, and `Guest::descriptor_provider` answers `None` everywhere.
    That `None` states nothing: it isn't an empty answer from a real
    provider, and nothing here claims descriptor facts for a backend that
    emulates the guest's syscalls itself.
  - `MemoryAccess` now requires its numeric pair, `read_remote_vectored` and
    `write_remote_vectored`, which name the remote side of a copy as
    `RemoteIoVec` ranges. An implementation without them doesn't compile.
    The legacy slice-taking pair remains with defaults that pass each range
    by number, so existing overrides still build, but `read`, `write` and
    the provided copies always go through the numeric pair. An implementor
    mustn't form a Rust reference to a remote range unless it knows that
    range is mapped memory of its own process.
  - The capability methods around them refuse rather than fall back.
    `write_forced`, `write_with_user_access` and `compare_exchange_u32`
    answer `ENOSYS` where a backend lacks the capability, empty writes
    included, and only the ptrace backend implements the forced store.
    That `ENOSYS` names a missing capability: the caller reports a backend
    or Tool failure instead of forwarding it as a guest errno, and it
    mustn't substitute ordinary debugger writes or a separate read and
    write. Callers also own what the interfaces can't prove, such as task
    generation and lifetime around a native write, and keeping other
    writers out of a word a forced store reads back.

- reverie-signal: the crate now carries Linux's caught-signal restart table
  as `restart`, and the core crate re-exports it as `signal_restart`. The
  mapping is architecture-independent, so `reverie-signal` builds on every
  Linux target; frame construction stays Linux x86-64 only, and only that
  target still depends on `kvm-bindings`. The core crate gains
  `reverie-signal` as a dependency, which on Linux x86-64 brings
  `kvm-bindings` into its transitive set at the version the workspace already
  pins.

- reverie-ptrace: a child cloned with SIGTRAP as its exit signal now delivers
  its exit notice to the guest, as Linux does. The backend corroborates the
  notice against the zombie, the published terminal status and the child's
  own record, so a forged copy, and a copy of a coalesced or discarded death,
  stay refused. A notice inside a guest pid namespace can't be corroborated,
  and the run ends with the new `ChildSigtrapInPidNamespace` error rather than
  a guessed translation.

- reverie-ptrace: a sibling's callback can no longer spend a child SIGTRAP
  notice another thread is holding. A reconciliation accounts for the notices
  in the shared queue and in delivery stops, and it expires nothing while a
  receiver thread isn't known to be stopped, since that thread may hold one
  Linux dequeued for it; an exact copy queued in that interval can still be
  admitted, as under a filtered tracer. Children are also recorded at their
  creation event, so a parent that reaps one immediately can't take its
  account id with it. One bound stays: a notice arriving while an injected
  syscall is being stepped is still discarded by that path, which this change
  doesn't fix. A registered breakpoint site just before a stop also no longer
  claims that stop on its own, since both the notice classifier and the
  rewind now require the kernel's `int3` report.

- reverie-ptrace: a launch through `TracerBuilder::spawn` no longer waits for
  ever when the launcher holds 256 or more descriptors. The launch's child
  now closes every descriptor from 3 up with `close_range(2)` before it stops
  for the tracer, so the guest inherits none of them; before, descriptors 256
  and up reached it. Such a launch now needs `close_range` (Linux 5.9 or
  later, and no seccomp policy that refuses it). Where it fails, the launch
  fails with that errno in the `pre_exec` context instead of running. Guests
  forked by `spawn_fn_with_config` are unchanged.

## 0.5.8

Released 2026-12-04. It summarizes the commits since the 0.5.7 cut
(`8143cbd8`), about 185 of them. No crates.io release is planned yet.

- Toolchain: the pinned stable compiler moves from 1.97.1 to 1.99.1. The
  LiteInst artifact qualifier enrolls the one in-guest body whose code
  generation changed under 1.99.1 (`fixed_setup_bitmap_range`: a 217-byte
  arena row for the standalone release image and a 282-byte validate
  template, template 118, for the Detcore image), beside the retained rows
  for earlier compilers. The template-118 native-syscall composition row is
  bitmap-checked by hand only: its composition, allocator and TLS witnesses
  have not been machine-observed on the native producer under 1.99.1 yet.

- reverie-kvm: the vCPU's CPUID table (KVM_SET_CPUID2) no longer offers
  RDRAND, RDSEED, HLE or RTM, on every vendor. KVM keys its own handling of
  those instructions on this table, not on what a Tool answers: on VMX it now
  sets RDRAND and RDSEED exiting where the processor has those controls,
  answered with #UD, and loads TSX_CTRL with RTM_DISABLE where the host has
  it, so RTM aborts. SVM has no RDRAND or
  RDSEED intercept, so on AMD hosts those two still execute natively. A guest
  whose Tool does not subscribe to CPUID reads those four bits clear where it
  read the host's before. A guest whose Tool subscribes reads the Tool's
  answers as before, but on VMX the instructions now behave as the table
  says, whatever the Tool answers. So a Tool that subscribes should hide the
  four bits. Reverie's default answer, the host's rows, passes through any of
  them the host advertises, so its answers can disagree with the instructions
  available to the guest (every Hermit table that runs under KVM hides all
  four) (https://github.com/rrnewton/hermit/issues/5478).
- Unknown syscalls: `Subscription` and `RawSyscall` take an
  `UnknownSyscallPolicy` for a number that the `syscalls` table cannot name:
  `AllowNative` (the default, and the old behaviour: on ptrace the host
  kernel runs it), `Enosys`, `EnosysFast` or `TrapToTool`, with the new
  `Tool::handle_unknown_syscall` (default `ENOSYS`).
  - The ptrace backend builds its seccomp filter to match, and refuses at
    build time a policy whose filter would exceed the BPF limit.
  - On KVM such a number reaches the syscall executor, which answers
    `ENOSYS`, instead of failing the run.
  - The in-guest runtime answers an unsubscribed 335, 336 or 462 to 469
    (numbers the new table names but nobody has reviewed for forwarding)
    with `-ENOSYS` on both of its entry routes, and delivers a subscribed
    one to the Tool.
  - `InjectedSyscallFrame::raw_syscall_number()` keeps the guest's exact
    number, and the frame's number conversion returns a `Result` where it
    panicked.
- Dependencies: syscalls 0.8.1, up from 0.6.18. Its x86-64 table names
  numbers through 469 (462 `mseal`, 463 `setxattrat` and so on) and 335
  `uretprobe` and 336 `uprobe`.
- New crates:
  - reverie-proc-grammar: parsers and byte-exact renderers for
    `/proc/<pid>/stat`, `status`, `comm`, `fdinfo`, `io`, `sched`, `statm`
    and `mountinfo`, each citing the kernel function that prints the file
    (`no_std`, no dependencies). The `/proc` sanitizers now parse, rewrite
    typed fields and render through it, where they edited text. A file they
    cannot parse is refused by name and counted (`sanitize_refusals()`),
    never served empty. A `mountinfo` row with an empty mount source parses,
    and so does an inotify watch line printed without a file handle
    (`show_mark_fhandle` returns before printing one, fs/notify/fdinfo.c).
  - reverie-signal: LinuxEmu's x86-64 signal frame builder, moved into its
    own crate. It now places an `rt_sigframe` where Linux's `get_sigframe`
    does.
  - linux-ns-model: a pure model of Linux mount namespaces and mount tables,
    covering bind mounts and unmounts.
- LinuxEmu composition: `reverie-procfs` is renamed
  `reverie-linuxemu-ext-procfs`, with no alias. LinuxEmu gains extension
  seams: an `ExtensionTable` fixed at composition, per-task extension slots,
  and a dispatch fallback after every core syscall arm. Synthetic
  `/proc/self/maps` moves into the renamed crate's extension, and a
  composition that does not register it gets `EACCES` for a maps open. The
  path, `stat` and `seq_file` mechanics move from the old crate into
  LinuxEmu core.
- LinuxEmu, the KVM backend's syscall executor, answers more as Linux does:
  - `execve` finds its file as `do_open_execat` does: no `PATH` search, a
    relative name from the working-directory handle, and Linux's errors for
    a file without execute permission, a directory, a FIFO or a device. The
    program interpreter (`PT_INTERP`) resolves in the guest's view, not the
    supervisor's.
  - A path below an fd link (`/proc/self/fd/<n>/...`) resolves below the
    guest's descriptor, never the supervisor's.
  - `getsockopt` forwards the options it does not model to the host, where
    it refused all but ten with `ENOPROTOOPT`, and `socket` and `socketpair`
    leave type and protocol checks to the host.
  - `recvmmsg` with a timeout Linux cannot use fails with `EINVAL` at once,
    where a polling caller waited forever.
  - A signal frame gives an XSAVE component in its initial state its
    architectural initial value (MXCSR 0x1f80, for example), as Linux's
    frame does.
  - The legacy `getdents` answers as Linux does, with `struct linux_dirent`
    records, where it failed with `ENOSYS`.
- reverie-kvm:
  - An opt-in `VmTeardownSink` takes a dropped backend's vCPU and VM
    descriptors, with a hold on guest memory, so the kernel's destroy (15 to
    90 ms, measured on one host) runs off the dropping thread.
  - A vCPU starts with XCR0 exactly 0x7 (x87, SSE, AVX), matching its CPUID
    table, where higher bits could accumulate. The facts of a fixed
    x86-64-v3 guest machine and a probe that qualifies a host for it are
    added; nothing admits that machine yet.
  - `guest_probe` runs a caller's position-independent code at CPL3 and
    records KVM statistics around each exit.
- Guest API: `Guest::memory_map_overlaps(tid, start, end)` asks whether a
  mapping that `Guest::memory_map` lists overlaps a range, without reading
  the whole list. The default method answers from `memory_map`, so existing
  `Guest` implementations build and answer as before. The KVM backend
  answers from an index of mapping runs, without walking guest pages.
- Tool API: `BackendChildWaitEvent::forced` marks a child that the backend
  killed with `SIGSEGV` because it could not build or restore a signal
  frame, so a Tool can tell that death from a guest-sent or hardware one.
- reverie-ptrace: a precise timer notification that finds the counter
  already at its target is reported as a late delivery, where the event was
  delivered wherever interrupt latency left the guest, with no report. A
  bounded timer step waits for its stop without a round trip through the
  async runtime. `tracees_started` counts the children that a Tool's
  injected `fork`, `vfork` or `clone` creates. PMU: Intel client hybrid CPUs
  (Alder Lake models 0x97 and 0x9A, Raptor Lake 0xB7, 0xBA and 0xBF) are
  refused alike, where model 0x9A got a profile that could not be qualified.
  A guest launched through libc's `fork` could keep a stray descriptor,
  numbered 256 or above, for its whole run when another thread of the
  tracer's process opened a file during the launch. The launch now holds
  its descriptor guard through `fork`, and the tracer's read of
  `/proc/thread-self/status` waits for a launch in flight. A
  `pthread_atfork` handler that waits for a thread which is itself waiting
  to begin a launch is not supported. The gdb stub opens the guest's `auxv`
  file, and the files a debugger opens through `vFile:open`, close-on-exec,
  so a program the tracer launches across `execve` no longer inherits them.
- rpc-transport: on kernels before 6.16, a guest connection whose process
  had exited and been reaped before the server accepted it was refused
  with a bare "Invalid argument (os error 22)". It now gets the same named
  refusal as on 6.16 and later.
- aarch64 (ptrace): an injected call that swaps in a temporary signal mask
  (`ppoll`, `pselect6`, `rt_sigsuspend`, `epoll_pwait`) runs between syscall
  stops, as on x86-64, so the Tool gets the call's own result and an
  interrupting signal reaches the Tool at its own stop. A restart code that
  a Tool returns goes to the kernel's restart processing, where it reached
  the guest as errno 512-516. Where the kernel's route is closed, the new
  hooks `Tool::handle_unresolved_restart` and
  `Tool::resolve_restart_under_pending_mask_restore` decide (the defaults
  refuse), and the backend's own refusals are typed (`RestartRefusal`).
- gdb server: stock GDB's `watch` and `awatch` set hardware watchpoints for
  the whole inferior on the ptrace backend (packets `Z2` to `Z4`, with the
  protocol's type numbers). Before, the server answered none of them, and
  GDB fell back to software watchpoints or found none.
- reverie-memory: `MemoryAccess::try_read_value` reads a type that has
  invalid bit patterns (`bool`, an enum) and returns `EINVAL` for bytes that
  are not a valid value. `read_value_unchecked`, `read_values_unchecked`,
  `write_value_unchecked` and `write_values_unchecked` are `unsafe` forms
  with a written safety contract. The safe typed methods are unchanged.
- reverie-process: `Bind` gains `readonly` and parses a `:ro` or `:rw`
  suffix. `Mount::optional()` skips a bind whose source has vanished.
  `Command::spawn` no longer stalls behind a sibling child that inherited
  its exec-status pipe. A guest forked by `spawn_fn_with_config` whose setup
  fails writes an `ERROR:` line to its stderr and exits 127, where it hung.
  A container with local networking only now mounts its fresh `/sys`
  read-only on every host. On a host that locks `/sys` read-only, such a
  container could not start; it now starts, and its guest sees the same
  read-only `/sys` as on any other host. A mount failure during container
  setup names the mount's target and filesystem type, where it said only
  "mount failed".
- In-guest runtime: a guest `sendmsg` or `sendmmsg` whose `SCM_RIGHTS`
  names one of the runtime's reserved descriptors no longer hands that
  descriptor to the peer: the runtime sends from its own copies of the
  headers and control data. On aarch64 the LiteInst bootstrap installers run
  with site patching off, serving every syscall by trap, where they refused.
  `prctl(PR_TASK_PERF_EVENTS_DISABLE)` and `PR_TASK_PERF_EVENTS_ENABLE` are
  refused by name, through the new `UnsupportedOperation::PerfEventsPrctl`,
  where they reached the host and could switch off the counters the
  instrumentation relies on.
- LiteInst: a guest whose code has a `CPUID` followed five bytes later by an
  `RDTSC`, a layout compilers emit, no longer dies. The `RDTSC` starts
  inside the eight-byte window of the `CPUID` patch, and the neighbour check
  refused it as a possible conflict. An instruction in the unmodified tail
  of an active patch is now emulated through the continuation, with the same
  tool callbacks and counts. An instruction inside the jump itself, a tail
  that differs, or an incomplete patch still fails closed.
- LiteInst artifact: a consumer may depend on its Reverie checkout by path.
  The checkout is bound to the pinned commit's tree by content, at least as
  strictly as the git form. Consumers declare their own compiled sources, a
  consumer may name the Reverie repository it builds from (for example
  facebookexperimental/reverie), and Buck builds get a declared-content
  authority. `CommandEvidence` keeps its fields private behind accessors.
- Packaging: reverie-loader and reverie-liteinst-artifact may be published
  to crates.io. Both were marked unpublishable, though earlier versions are
  there.
- The other 129 commits changed tests, CI, validation tooling,
  documentation, formatting, build plumbing, pins or internal code with no
  effect a Tool author sees, or fixed changes made earlier in this cycle.

Incompatible changes:

- `reverie-procfs` is renamed `reverie-linuxemu-ext-procfs`, with no alias.
  A LinuxEmu composition must register that crate's extension to keep
  synthetic `/proc/self/maps`; without it a maps open fails with `EACCES`.
- New public fields break struct literals: `reverie_process::Bind::readonly`
  and `BackendChildWaitEvent::forced`.
- reverie-process: `Error` is no longer `Copy`, and its conversions to and
  from `[u8; 8]` are removed. It can now carry a `MountFailure`, read
  through `Error::mount_failure()`.
- reverie-liteinst-artifact: `CommandEvidence`'s fields are private. Read
  them through its accessors (`program()`, `arguments()` and so on).
- syscalls 0.8.1: `Sysno` names more numbers, so a call that reached a Tool
  as an unnamed `RawSyscall` may now arrive named.
- aarch64: where the kernel's restart route is closed, the default restart
  hooks refuse, where the guest received errno 512-516.

## 0.5.7

Release cut for the 2026-11-11 fbsource import, taken at Reverie main. It
summarizes the commits from the 0.5.6 cut (`f2129d99`) to this one, 88 of
them.

- reverie-procfs: a new crate of pure `/proc` helpers. LinuxEmu's path
  classification, single-record `seq_file` positioning, synthetic `stat` and
  `statx` metadata, and the `maps` line and `status` name formats move into
  it, with unchanged output. It also holds strict `mountinfo` and fdinfo
  `mnt_id` parsers, an fdinfo renderer, and the 36 fixed system-wide procfs
  files, rendered from a caller-supplied machine description. A purity guard
  (clippy's disallowed types and methods, and a source scan in
  `tests/purity.rs`) keeps clocks, files, the environment, randomness,
  threads, processes and the network out of the crate.
- LinuxEmu signals: `pidfd_send_signal`, which answered `ENOSYS`, makes
  Linux's checks in Linux's order; a pidfd from outside the run and
  `PIDFD_SIGNAL_PROCESS_GROUP` are refused by name, and the KVM executor
  declares the Linux 6.17 spelling of `PIDFD_SELF_THREAD` and
  `PIDFD_SELF_THREAD_GROUP`, so a Tool forwards them unchanged. A Tool that
  selects recipients can ask for signals between processes
  (`ProcessSignalControl::enable_cross_process_signals`); such a send then
  queues on the target as Linux's `do_send_sig_info` does, choosing and
  waking no thread, and without the request it stays refused. `kill` and
  `rt_sigqueueinfo` accept any live thread's id; a stop signal and
  `SIGCONT` flush each other from a process's queues; and a caller's
  siginfo of unknown layout must be readable (`EFAULT`) and end in zeros
  (`E2BIG`).
- LinuxEmu memory map: a file on overlayfs, as in podman's and docker's
  default container root, gets its `VmFlags` from a probe mapping of the
  same open file on the host kernel, and the new `MappingFact::thp_eligible`
  carries the kernel's `THPeligible` for files on overlayfs and tmpfs. A
  file `mmap` no longer reads the supervisor's whole `/proc/self/mountinfo`:
  the superblock device comes from `statmount(2)` on Linux 6.8 and later,
  and elsewhere from a table read again only after a mount event. Two KVM
  runs of a git workload in a container with 886 mounts had spent 1.81 s of
  their 6.28 s in those reads.
- In-guest runtime on aarch64: exec-stop's capture, drain and restore of a
  stopped entry context, and its `svc` child syscall bridge, build and pass
  their tests natively; the exec-private features still refuse to compile
  there. safeptrace adds aarch64 accessors for `TPIDR_EL0` and for the
  syscall number at an exec stop.
- In-guest launcher: the retention frame and confirmed retirement of a
  mapped first-image launch move from Hermit into reverie-inguest
  (`exec_stop::mapped_launch`), so other embedders can reuse them. A frame
  retains only a spawn made with its own receipt.
- Loader: a mapped successor decodes the coordinator endpoint stamped with
  its packet and refuses an absent, duplicate or empty one by name;
  `valid_mapped_input_range` checks a mapped entry's input bounds.
- LiteInst artifact: the mapped-entry producer picks its consumer (Detcore
  or literoot) once per source transaction, from a closed descriptor. A new
  Cargo git binding requires every Reverie crate at the pinned revision and
  refuses local path patches, forks, registry swaps and stale revisions.
  Detcore's selection, link arguments and refusal texts are unchanged;
  literoot images do not link yet.
- Stable Rust: the LiteInst artifact qualifier accepts what rustc 1.97.1
  builds: the native Detcore runtime, whose `INSTALLATION_DEPTH` TLS cell
  is at 0xf8 (its allocation body and FnOnce thunk), and the release
  LiteInst constructor (cell 0x30). Each new template is copied from the
  real image, and no mask is widened. `scripts/detcore-alloc-recipe.py`
  derives Detcore recipe rows from an ELF, and validation runs its
  `--self-test`.
- safeptrace: before Linux 6.9, a wait built right after a successful
  resume no longer reads `TracerPid` from `/proc/<tid>/status`, so the
  outcome after a non-leader `exec` no longer depends on host timing, and
  the observation worker's wakeup costs about two fewer context switches
  per non-leader stop.
- Build: `cargo check --workspace --all-targets` passes on aarch64, except
  for reverie-liteinst-preload, which refuses aarch64 by design. Reverie's
  BUCK files equal fbsource's copies, and the ten generic conformance tests
  move to `tests/BUCK` (`reverie//:generic-basics` is now
  `reverie//tests:basics`).
- Packaging: the `oss_cargo/` manifest copies are retired. Each crate's
  `Cargo.toml` exists once, at its crate path.
- Align every first-party package and internal requirement at 0.5.7. The
  LiteInst artifact identity checks now require 0.5.7 and still reject
  0.5.6, 0.5.5, 0.5.4, 0.5.1 and older identities. A new reviewed TLS source
  tuple records the version-only change to the two runtime manifests.

## 0.5.6

Release cut for the 2026-11-10 fbsource import, taken at Reverie main. It
summarizes the commits from the 0.5.5 cut (`78d41ebd`) to this one, about 190
of them.

- In-guest runtime: a watched exec supervisor that follows fork trees, stops
  each successor and forwards ordinary execs; static executables and malformed
  ELF files are refused before spawn; `CLONE_THREAD` behind an off-by-default
  capability; a Tool TLS registry at the control publication point; refused
  fork-like calls and signal controls are recorded for the Tool to report.
- Exec-stop producer: the new opt-in `exec-stop-producer` feature of
  reverie-inguest qualifies a mapped first image (one syscall gate, and an
  instruction audit of every executable page), leases the descriptors its
  birth inherits, and fixes its placement.
- LiteInst: mapped successor seams, lazy trap-and-patch promotion on aarch64,
  and the runtime's refusal readers re-exported for Tools. aarch64 builds
  compile, refuse patching by name, and run in their own validation lane.
- Loader: decodes the successor init packet (HLISUC01) with its state digest,
  accepts up to 64 segments, and derives its handoff size bound from the wire
  maxima.
- LinuxEmu: `pidfd_open` for another guest process, with Linux's readiness;
  pidfd epolls and descriptor rights in flight stay inside the run.
- RPC transport: a birth authority routes each stage, and a pending EOF gets a
  terminal verdict.
- ptrace: SIGSEGV trap repair on aarch64.
- Packaging: each oss_cargo manifest twin equals its crate's Cargo.toml, and
  `make check-oss-cargo-twins` keeps them equal.
- Align every first-party package and internal requirement at 0.5.6. The
  LiteInst artifact identity checks now require 0.5.6 and still reject 0.5.5,
  0.5.4, 0.5.1 and older identities. A new reviewed TLS source tuple records
  the version-only change to the two runtime manifests.

## 0.5.5

Release cut for the 2026-11-09 fbsource import, taken at Reverie
`78d41ebd`, the commit Hermit pinned; Reverie main continued past it. It
summarizes the commits from the 0.5.4 alignment to that cut, about 700 of
them.

- Split Reverie into its first-party core: ptrace, KVM, LiteInst and the
  in-guest runtime stay here; DBT, SaBRe, e9patch and their tools live in the
  satellite repositories listed in `docs/BACKEND_SOURCES.md`.
- KVM: a preemption timer with precise and imprecise timer events, signal
  delivery at timer boundaries and at every return to user mode, vfork
  children that share file views with their parent, and named, bounded
  refusals when an exec runs out of host resources.
- LinuxEmu: Linux-faithful answers for signalfd, pidfd, inotify, mincore,
  protection keys and descriptor limits, with tests pinned against the native
  host.
- In-guest runtime: aarch64 trap dispatch, signal frames and SIGSYS handling,
  and groundwork for per-thread Tool TLS.
- gdb stub: guest signals are reported as stops, and signal numbers are
  translated between gdb and Linux.
- safeptrace: register writes stay in a cache until they are needed;
  `set_syscall` writes dirty registers back first.
- Dependencies: tokio 1.54.1.
- Align every first-party package and internal requirement at 0.5.5. The
  LiteInst artifact identity checks now require 0.5.5 and still reject 0.5.4,
  0.5.1 and older identities.

## 0.5.4

- Package-version alignment for the native import
  ([a131082c](https://github.com/rrnewton/reverie/commit/a131082c93759d2666984a639e6d02813cd16e23)).
  Changes made between the 0.5.3 snapshot and this alignment have no entries
  of their own.

## 0.5.3 (Development snapshot)

- Give KVM syscall callbacks the guest's saved instruction pointer, flags and
  argument registers instead of the trampoline's overwritten state. `RAX`
  still contains the transport hypercall number; `orig_rax` names the syscall.
- Complete ordinary KVM syscall injections without a boxed completion future
  when no process action is pending. Exec and other lifecycle operations keep
  their existing completion path.
- Reuse KVM Tool scratch-mapping checks and memory handles while their
  ownership and mapping versions remain valid. Reuse PMU event encodings only
  within a validated CPU domain, preserving fallback checks elsewhere.
- Remove KVM's incomplete `/proc/self/cmdline` copy. Hermit's shared Tool
  supplies contents from guest memory; unsupported standalone paths retain
  their procfs refusals.
- Align package versions and internal dependencies at 0.5.3, extending runtime
  source-identity checks to that manifest set while retaining historical sets
  and rejection of mixed versions.

[Selected source](https://github.com/rrnewton/reverie/commit/befaebe7482ef3fa8becb242bd020ec882963205).

## 0.5.2

- No separate Reverie release. Hermit's
  [0.5.2 compatibility update](https://github.com/rrnewton/hermit/pull/4549)
  changes only `hermit-detcore` and `hermit-replay`; its Reverie dependencies
  remain at 0.5.0.

## 0.5.1 (Development snapshot)

- Add opt-in Tool hooks to announce, commit or withdraw a predicted signal
  delivery, plus predicted-death and resume-mask interfaces. These prepare
  in-guest delivery and require backend opt-in; that protocol is inactive in
  this snapshot.
- Expose separate backend capabilities for kernel signal-state ownership,
  predictable signal targets, host-task access and host-timed signals, so
  Tools can select behaviour from each backend's supported facts.
- Check held ptrace stops before resuming a tracee that may have reached its
  exit stop, and recognize `SIGKILL` at exec return as death. The stop check
  and resume remain non-atomic.
- Extend the experimental exec-stop launcher to initialize private libc, TLS
  and the installed Tool before restoring the program's first instruction.
  Unsupported startup signals and incomplete cleanup remain explicit refusals.
- Leave `SIGTRAP` to the guest on the shared LiteInst Tool path when site
  patching is disabled, and preserve ordinary coordinator sockets' descriptor
  allocation so guest `dup2` behaviour remains stable.
- Correct KVM descriptor access checks and writes through partly unreadable
  buffers. Random devices retain their real host descriptor identity;
  Hermit's Tool supplies deterministic random bytes.
- Add a guarded mapping-capture interface for cooperative DBT observations;
  unsupported runtime domains report a typed unavailable error.
- Clean up DBT namespace descendants by signalling and reaping direct children,
  including adopted descendants. Reject procfs from another PID namespace
  before using its process IDs.

[Selected source](https://github.com/rrnewton/reverie/commit/32cd7a75bd15b0c72e933b41a0ff2cc6aa2f8c14).

## 0.5.0

Ptrace remains the reference path. KVM, DBT and optional rewriting integrations
retain their development or experimental limits.

- Report and deliver realtime signals under ptrace, and deliver a guest's own
  `int3` trap instead of silently continuing past it.
- Preserve guest signal masks and `SIGTRAP` state around injected syscalls and
  single-stepping. Restore `SIGSEGV` state affected by trapped `rdtsc` and
  `cpuid` instructions.
- Let Tools read, replace and filter signal metadata, set a stopped thread's
  signal mask, and request restart-code exposure with
  `Guest::inject_restartable`. Unsupported operations report their limits.
- Make ptrace Tool writes respect guest page protections at every size. Small
  scalar writes spanning a page boundary fail without modifying a prefix.
- Improve KVM's initial stack and interpreted PIE layout, and implement
  `MAP_FIXED_NOREPLACE` and shared anonymous mappings across `fork`.
- Extend KVM descriptor support with `FIONBIO` and socket `SO_ERROR`, retaining
  explicit refusals for unsupported operations.
- Share the in-guest syscall and instruction dispatcher behind an optional
  patcher interface; unpatched sites use the common trap path and Tool.
- Align release packages at 0.5.0. Keep native third-party implementations
  source-only and publish `reverie-loader` for the in-guest launch API. The
  registry release omits native injection and an unpublished LiteInst API.

Known issue: ptrace cleanup after a nonleader replacement exec can still fail
intermittently, as documented in the
[release source](https://github.com/rrnewton/reverie/commit/ee9fbe258e39ca90983b840285f684e1bea1762c).

## 0.4.1

- Support stable Rust in the public crate graph and fix libunwind/LZMA linking
  on Ubuntu.
- Provide an explicit ptracer-thread interface for older-kernel operation,
  used by Hermit's ptrace path and qualified on Ubuntu 24.04's stock Linux 6.8.
  The generic Safeptrace interface for sibling-thread waits requires
  `PIDFD_THREAD` support from Linux 6.9 or newer and fails clearly below it.
  Linux 5.15 remains a design target, with no qualification claim yet. See the
  [compatibility follow-up](https://github.com/rrnewton/reverie/issues/943).
- Select Native production waits only from an original retained thread pidfd,
  avoiding the strict explicit interface's repeated target checks on that
  path. Linux 6.8 keeps the strict explicit interface. Managed Native waits
  retain the original controller and unfinished capabilities across callback
  refusals and cancellation; Native memory access keeps its existing generic
  semantics. This does not close the existing numeric ptrace exec/reuse
  limitation in [the lifetime issue](https://github.com/rrnewton/reverie/issues/860).
- Eight SDK controls require physical performance counters. Their `EACCES`
  prerequisite failures in a stock VM are expected and do not block this
  release; they do not establish precise-preemption support.
- The unchanged exec/callback regression intermittently misses its
  three-second raw `ESRCH` deadline (three failures in five stock Linux 6.8
  runs). This is a test gating bug; no plain ptrace failure has been
  demonstrated. See
  [the callback issue](https://github.com/rrnewton/reverie/issues/951).
- Nested KVM qualification is deferred; see
  [the nested KVM issue](https://github.com/rrnewton/reverie/issues/940).

## 0.1.0 (December 1, 2021)

 - Initial release
