# reverie-ptrace

The reference Linux `ptrace` execution backend for
[Reverie](https://docs.rs/reverie-core), the instrumentation framework beneath
[Hermit](https://hermetic-infra.org). It launches and supervises guest process
trees, intercepts selected syscalls and signals, and runs a Reverie `Tool`.
Hermit's command-line interface is packaged as
[`hermit-run`](https://crates.io/crates/hermit-run).

## Build requirements

The default features build on stable Rust. On Ubuntu 24.04, install the native
compiler and libunwind development dependencies first:

```sh
sudo apt-get install -y build-essential pkg-config libunwind-dev liblzma-dev
```

```toml
[dependencies]
reverie-ptrace = "0.5"
```

The build uses the system `libunwind-ptrace` and discovers its private link
dependencies through pkg-config. No extra LZMA linker flag is needed.
Guest launch also requires permission to use ptrace and any namespaces
requested by the command. See the
[`hermit-run` installation guide](https://crates.io/crates/hermit-run) for its
kernel and Ubuntu AppArmor requirements.

## Kernel compatibility and fatal cleanup

The ordinary ptrace engine selects its wait and decode mode from each task's
original retained target handle. An actual `PIDFD_THREAD` handle selects the
Native notifier and decoder. Other retained handles use safeptrace's explicit
`*_on_ptracer_thread` mode, including on Linux 6.8. Selection preserves the
original generation and controller through child creation, exec and
cancellation. Managed Native waits, reservations and exit delivery recheck
that same controller after waker callbacks before consuming a status or
transferring a stop capability.

Safeptrace's generic sibling-pollable SDK interfaces retain their native
`PIDFD_THREAD` requirement from Linux 6.9. Native memory operations retain the
existing generic SDK contract; further owner-thread memory enforcement remains
open in [the tracked limitation](https://github.com/rrnewton/reverie/issues/860).
Optional LiteInst cleanup also requires native thread pidfds. If its outer exit
adapter is abandoned after the original driver has claimed a stop, the cleanup
owner retains that driver. Cleanup can refuse with `EALREADY`; it cannot reset
the claim as unclaimed, and automatic recovery is not guaranteed.

On the legacy ordinary path, Reverie's fatal-tree cleanup requests SIGSTOP
through already captured regular group pidfds, relays actual signal-delivery
stops, and holds every owned task at a genuine stop or observes its actual
terminal state before killing the tree. Coalesced signals and successful
requests are never treated as stop acknowledgments. Existing exit hooks and
terminal waits still finish through their original owners.

Legacy nonleader observations wake the existing ptracer task, which consumes
reports on the actual ptrace-owning OS thread. Retained target and host-owner
directories authenticate that wait authority independently of signal
permissions. Background hints never substitute for consumed stop or terminal
reports, including when a host ptracer thread exits or reattaches.
The explicit local SDK wrappers are `!Send` and `!Sync`; the backend retains their
original authority in Send, non-Future drivers and explicitly polls them on
the owning ptracer thread. Guest trait and callback futures keep their existing
Send contracts. A refused or cancelled adapter retains its driver in the
enclosing task's cleanup owner.

This cleanup barrier proves physical stops of the owned tasks; it does not
claim job-control completion for unowned members. Standalone safeptrace
`TerminalCleanup::request_sigstop` still requires a native thread pidfd for
exact thread delivery: live legacy handles return `EOPNOTSUPP`, and dead
retained identities return `ESRCH`. Native API errors and signal metadata
remain unchanged.

## Timer counter diagnostics

`REVERIE_GROUPED_TIMER_SAMPLES=1` selects an experimental overflow diagnostic.
The existing continuous counting event becomes the sampling event's group
leader. Each kernel sample then contains both exact, unscaled counts, their
event identities, the sampled period and enabled/running times. The original
counting event survives sampler replacement and exec; its count is never reset
to accommodate the diagnostic. Invalid, lost, throttled or multiplexed sample
evidence fails the diagnostic instead of being scaled or silently discarded.

Enable DEBUG for `reverie_ptrace::timer_counter_probe` to retain the records.
They include the continuous count at programming, the expected overflow,
the kernel sample and the later collection stop. The collection stop need not
be the first signal-delivery stop. Equal event identities and periods also do
not, by themselves, authenticate a repeated programming of the same event.

Grouping changes PMU scheduling and overhead. Failure to reproduce a late
timer with this diagnostic does not establish its cause or a fix. Neither
the requested target, continuous clock nor overshoot policy changes. With the
variable absent or `0`, ordinary counter construction remains selected.

`REVERIE_GROUPED_TIMER_SAMPLES=independent` instead samples only the separate
sampling event. Both events keep their original independent pinned layout;
the continuous counter keeps its original creation order and clock domain.
The records contain actual sampling-counter values at overflow and collection,
and actual continuous counts at programming and collection. A continuous value
at overflow is only an inference in this layout: it is labeled separately and
emitted only when endpoint offsets, identities and periods are consistent.
Endpoint agreement does not prove agreement at every intermediate instant.
This layout still adds sample/read work, so it too is an instrumented diagnostic.

## Retained compute diagnostics

For a Tool using `ComputeRegionTimerPolicy::RetainedImprecisePolls`,
`REVERIE_RETAINED_POLL_SEED=<decimal u64>` enables a diagnostic that splits
new retained polling requests into shorter physical requests. An absent
variable preserves request distances; zero is an enabled seed. Invalid values
fail with `compute-region-retained-poll-seed-invalid` before compute starts.
Ordinary and precise-policy execution do not read this variable.

The sequence is private to each task, with no PID, wall time or global RNG
input. New tasks start independent sequences; exec in the same task preserves
its sequence and draw ordinal. One draw occurs per new retained request,
including Progress rearm, never on the timer's internal spurious rearm. DEBUG
rows named `retained physical poll split` record `guest_tid`, `requested`,
`selected`, `draw` and `origin`; the host TID is diagnostic output only.
The existing timer notification rows record the actual counter and physical
minimum. A selected distance does not prove that a late PMU notification
actually interrupted at a different point: controls must inspect real polls.

The Tool must retain its requested horizon independently of physical reports.
`ComputeRegionProgress::minimum()` names the selected physical minimum, and
`clock()` always carries the full observed counter. No count is rounded or
reset. `Arrived` receives `Some(ComputeRegionEndpoint)` with the existing
forced-switch-out counter in retained policy, and `None` in ordinary policy.
The seed changes neither precise timer alignment nor observable timer delivery.

At an original seccomp stop the endpoint also carries `Some` from `seccomp()`:
the kernel-reported ABI, raw syscall number, six operands, instruction and stack
pointers, and a task-local boundary ordinal. Other endpoint causes carry no
syscall identity. The ptrace backend inhibits execution across this callback,
retains recovery in the terminal owner, and checks the same generation and a
fresh `PTRACE_GET_SYSCALL_INFO` reply before original syscall dispatch. Changed
entries fail with `compute-region-seccomp-entry-changed`; callback abandonment
fails without permitting the syscall, and terminal cleanup releases custody.

These copied fields grant no execution authority and do not freeze pointed-to
memory. The interlock covers registered safeptrace execution requests, not raw
ptrace or register/memory writes. A later rewritten injection needs its own
request validation. Returning `Guest::inject` keeps its existing Linux behavior;
this boundary adds no file policy or new syscall semantics. Retained compute and
an installed execution-boundary observer cannot be combined. Ordinary execution
adds no new ptrace or counter read; the empty handoff field/lookup is host work.

## Function guests in tests

`TracerBuilder` launches ordinary subprocesses and works on stable Rust.
`spawn_fn` and the `testing::test_fn` helpers also work on stable Rust, but
libtest normally captures printing macros before they reach stdout/stderr.
To collect `println!` and `eprintln!` from a forked function guest, run stable
tests with `--nocapture`, or use nightly Rust and explicitly enable the
off-by-default `nightly` feature:

```sh
cargo +stable test -- --nocapture
cargo +nightly test --features reverie-ptrace/nightly
```

Direct `std::io::Write` calls to `std::io::stdout()` and `std::io::stderr()`
bypass libtest's printing-macro capture and are captured by the backend on
stable Rust. This limitation concerns function guests inside libtest; it does
not affect subprocess output capture.

See the [API documentation](https://docs.rs/reverie-ptrace) for launch, event,
and cleanup contracts. For background, read
[Hermit: Deterministic Linux for Controlled Testing and Software Bug-finding](https://developers.facebook.com/blog/post/2022/11/22/hermit-deterministic-linux-testing/).
