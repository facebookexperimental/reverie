/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! L1 serve (aarch64): a single-threaded guest binary installs a
//! getpid-only Tool through the bootstrap installer and serves exactly
//! one raw getpid SVC through LiteInst's fallback dispatch.
//!
//! The parent here owns the coordinator and supervises the guest
//! (`src/bin/aarch64_trap_serve_guest.rs`, which installs on its main
//! thread as the process's only thread) under a deadline with capped
//! output, printing everything captured before asserting. The guest
//! prints one evidence line: Threads: 1 asserted before install, the
//! pre-install real pid, fallback entry/callback/completion counters
//! around the single raw `svc #0`, and the Tool-forged result above
//! any possible pid. Acceptance is that line's values - each counter
//! advanced by exactly one - which shows this SVC, not just some
//! syscall, entered the fallback continuation and completed through
//! `dispatch_fallback_context`.
//!
//! No test exists on other architectures, so nothing runs there and
//! the binary lists zero tests.

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod imp {
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::Child;
    use std::process::Command;
    use std::process::ExitStatus;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use std::time::Instant;

    use reverie_rpc_transport::RpcServer;

    /// Bound on the whole guest run, enforced by the parent on its own
    /// child handle. Install (PMU setup, socket connect, filter install)
    /// plus debug-binary startup need far more headroom than the 5 s the
    /// rpc_tool owned-frame precedent gives its already-warm guest.
    const GUEST_DEADLINE: Duration = Duration::from_secs(60);

    /// Per-pipe capture cap for guest output (precedent: the owned-frame
    /// reader in tests/rpc_tool.rs).
    const OUTPUT_LIMIT: u64 = 1024 * 1024;

    /// How long the parent waits for the coordinator bind before spawning.
    const READY_DEADLINE: Duration = Duration::from_secs(10);

    /// The sentinel the guest's Tool forges; keep in step with the guest.
    const SENTINEL: i64 = 1_000_000_007;

    /// The evidence line prefix the guest prints.
    const EVIDENCE_PREFIX: &str = "trap-serve:";

    /// Runtime selector variables the guest must never inherit: an
    /// ambient value (site patching above all) would silently change
    /// the install this test measures. Removed by name only; their
    /// values are never read or printed.
    const RUNTIME_SELECTOR_ENV: [&str; 7] = [
        "REVERIE_LITEINST_STATS_COORDINATOR",
        "REVERIE_LITEINST_SITE_PATCHING",
        "REVERIE_LITEINST_SIGALRM_HANDLERS",
        "REVERIE_LITEINST_ALT_STACK",
        "REVERIE_LITEINST_PROCESS_FORK",
        "REVERIE_LITEINST_IN_GUEST_STAGE_STREAM",
        // Absent already selects the socket transport; removal pins the
        // guest to it regardless of the caller's environment.
        "REVERIE_RPC_TRANSPORT",
    ];

    pub fn run() {
        // Runtime lookup, never the compile-time CARGO_TARGET_TMPDIR: that
        // variable does not exist in every build system this test compiles
        // under, and env!() would fail such a build outright.
        let base = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let directory = tempfile::Builder::new()
            .prefix("trap-serve-")
            .tempdir_in(&base)
            .expect("create socket directory");
        let socket = directory.path().join("coordinator.sock");
        assert!(
            socket.as_os_str().len() < 108,
            "socket path exceeds the sun_path limit: {socket:?}"
        );

        // Coordinator thread: bind first and report readiness, then serve
        // until the parent sends shutdown.
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let coordinator_socket = socket.clone();
        let coordinator = thread::spawn(move || -> Result<(), String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let server = match RpcServer::bind_exclusive(&coordinator_socket, Arc::new(()), ())
                {
                    Ok(server) => {
                        let _ = ready_tx.send(Ok(()));
                        server
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error.to_string()));
                        return Err(error.to_string());
                    }
                };
                server
                    .serve_until(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
                    .map_err(|error| error.to_string())
            })
        });
        match ready_rx.recv_timeout(READY_DEADLINE) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => panic!("coordinator bind failed: {error}"),
            Err(error) => panic!("coordinator not ready in {READY_DEADLINE:?}: {error}"),
        }

        let mut command = Command::new(env!("CARGO_BIN_EXE_reverie-liteinst-trap-serve-guest"));
        command.arg(&socket);
        for name in RUNTIME_SELECTOR_ENV {
            command.env_remove(name);
        }
        let run = supervised_output(command, GUEST_DEADLINE, OUTPUT_LIMIT);

        // Everything captured is printed BEFORE any assertion, so partial
        // guest evidence always reaches the log (including on a deadline
        // hit), and the coordinator is shut down either way.
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
        println!("guest stdout:\n{stdout}");
        eprintln!("guest stderr:\n{stderr}");
        let _ = shutdown_tx.send(());
        let coordinator_result = coordinator
            .join()
            .expect("coordinator thread did not panic");

        assert!(
            !run.bounded,
            "guest deadline ({GUEST_DEADLINE:?}) or output cap hit: hang outcome"
        );
        assert!(run.status.success(), "guest exit status: {:?}", run.status);
        assert!(
            coordinator_result.is_ok(),
            "coordinator failed: {coordinator_result:?}"
        );
        let evidence =
            parse_evidence(&stdout).expect("guest evidence line present and well-formed");
        assert_eq!(evidence.threads, 1, "guest installed single-threaded");
        assert_eq!(evidence.result, SENTINEL, "svc result is the sentinel");
        assert_ne!(
            evidence.result, evidence.real_pid as i64,
            "sentinel must differ from the real pid"
        );
        assert_eq!(
            evidence.after[0].wrapping_sub(evidence.before[0]),
            1,
            "exactly one fallback entry"
        );
        assert_eq!(
            evidence.after[1].wrapping_sub(evidence.before[1]),
            1,
            "exactly one ordinary callback"
        );
        assert_eq!(
            evidence.after[2].wrapping_sub(evidence.before[2]),
            1,
            "exactly one prepared completion"
        );
    }

    struct Evidence {
        threads: u64,
        real_pid: u64,
        before: [u64; 3],
        after: [u64; 3],
        result: i64,
    }

    fn parse_evidence(stdout: &str) -> Option<Evidence> {
        let line = stdout
            .lines()
            .find(|line| line.starts_with(EVIDENCE_PREFIX) && line.contains("result="))?;
        let field = |name: &str| -> Option<&str> {
            line.split_whitespace()
                .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
        };
        let counters = |name: &str| -> Option<[u64; 3]> {
            let mut parts = field(name)?.split(',');
            Some([
                parts.next()?.parse().ok()?,
                parts.next()?.parse().ok()?,
                parts.next()?.parse().ok()?,
            ])
        };
        Some(Evidence {
            threads: field("threads")?.parse().ok()?,
            real_pid: field("real_pid")?.parse().ok()?,
            before: counters("before")?,
            after: counters("after")?,
            result: field("result")?.parse().ok()?,
        })
    }

    /// The output of a supervised guest run. `bounded` is true when the
    /// deadline or a size cap fired and the parent killed its own child.
    struct SupervisedOutput {
        status: ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        bounded: bool,
    }

    /// Run `command` draining both pipes on reader threads under a size
    /// cap, against a deadline. On the deadline or an overflow the child
    /// is killed through its own handle and reaped; whatever output was
    /// captured up to that point is returned. Follows the owned-frame
    /// supervision in tests/rpc_tool.rs, minus its assertions (the caller
    /// prints the output first, then asserts).
    fn supervised_output(mut command: Command, deadline: Duration, limit: u64) -> SupervisedOutput {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child: Child = command.spawn().expect("spawn guest");
        let exceeded = Arc::new(AtomicBool::new(false));
        let read = |pipe: Box<dyn Read + Send>, exceeded: Arc<AtomicBool>| {
            thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = pipe.take(limit + 1).read_to_end(&mut bytes);
                if bytes.len() as u64 > limit {
                    exceeded.store(true, Ordering::Relaxed);
                }
                bytes
            })
        };
        // Drain while the guest runs: waiting for exit first would
        // deadlock on a full pipe.
        let stdout = read(
            Box::new(child.stdout.take().expect("guest stdout")),
            exceeded.clone(),
        );
        let stderr = read(
            Box::new(child.stderr.take().expect("guest stderr")),
            exceeded.clone(),
        );
        let deadline = Instant::now() + deadline;
        let mut bounded = false;
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll guest") {
                break status;
            }
            if Instant::now() >= deadline || exceeded.load(Ordering::Relaxed) {
                bounded = true;
                let _ = child.kill();
                break child.wait().expect("reap guest");
            }
            thread::sleep(Duration::from_millis(5));
        };
        SupervisedOutput {
            status,
            stdout: stdout.join().expect("stdout reader did not panic"),
            stderr: stderr.join().expect("stderr reader did not panic"),
            bounded: bounded || exceeded.load(Ordering::Relaxed),
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[test]
fn aarch64_bootstrap_install_serves_one_trapped_svc() {
    imp::run();
}
