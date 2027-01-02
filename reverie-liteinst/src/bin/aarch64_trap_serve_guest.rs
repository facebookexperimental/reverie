/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Guest half of the aarch64 trap-serve test: a single-threaded
//! process that installs a getpid-only Tool on its main thread and
//! serves exactly one raw getpid SVC. Spawned by
//! tests/aarch64_trap_serve.rs, which owns the coordinator and all
//! assertions; this binary only installs, serves, prints one
//! evidence line, and exits on the installing thread.
//!
//! Usage: `reverie-liteinst-trap-serve-guest <coordinator-socket>`

// Legacy embedded Tool root: intentionally retains scoped allocation behavior.
reverie_liteinst::declare_legacy_scoped_tool_allocator!();

// Dispatcher: the real guest body is aarch64-only (the raw svc and the
// legacy-stack trap path it exercises). Other targets get the named stub.

#[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
fn main() {
    eprintln!("reverie-liteinst-trap-serve-guest is only supported on aarch64");
    std::process::exit(2);
}

#[cfg(all(target_arch = "aarch64", target_os = "linux", not(test)))]
mod real {
    use std::io::Write;
    use std::path::PathBuf;

    use reverie::Error;
    use reverie::Guest;
    use reverie::Subscription;
    use reverie::Tool;
    use reverie::syscalls::Syscall;
    use reverie::syscalls::Sysno;

    /// The result the Tool forges for getpid. Above the 64-bit
    /// PID_MAX_LIMIT (4194304), so no real pid can ever equal it.
    const SENTINEL: i64 = 1_000_000_007;

    /// The evidence line prefix the parent test parses.
    const EVIDENCE_PREFIX: &str = "trap-serve:";

    /// The Tool: getpid only, never injected, answered with the sentinel.
    #[derive(Debug)]
    struct GetpidSentinelTool;

    // Hand-written, not derived: rustc's dead-code pass ignores derived
    // impls, so a derive would leave this struct "never constructed"
    // even though the runtime builds it through Default.
    impl Default for GetpidSentinelTool {
        fn default() -> Self {
            Self
        }
    }

    #[reverie::tool]
    impl Tool for GetpidSentinelTool {
        type GlobalState = ();
        type ThreadState = ();

        fn subscriptions(_cfg: &()) -> Subscription {
            let mut subscriptions = Subscription::none();
            subscriptions.syscall(Sysno::getpid);
            subscriptions
        }

        async fn handle_syscall_event<G: Guest<Self>>(
            &self,
            guest: &mut G,
            syscall: Syscall,
        ) -> Result<i64, Error> {
            match syscall {
                // Suppress the call: the return value is the guest's x0.
                Syscall::Getpid(_) => Ok(SENTINEL),
                // Unreachable under the subscription above; forward anything
                // else faithfully rather than inventing a result.
                other => guest.tail_inject(other).await,
            }
        }
    }

    unsafe extern "C" {
        /// The runtime's no-mangle fallback counters (entries, callbacks,
        /// completions). Reads are const-initialized thread-locals and
        /// make no syscall, so snapshotting cannot dirty the window.
        fn reverie_liteinst_owned_fallback_observation(selector: u32) -> u64;
    }

    fn observe(selector: u32) -> u64 {
        unsafe { reverie_liteinst_owned_fallback_observation(selector) }
    }

    fn observe_all() -> [u64; 3] {
        [observe(0), observe(1), observe(2)]
    }

    /// One raw getpid `svc`. Deliberately not `pure`/`nomem`, so the
    /// snapshot calls around it cannot be moved across it.
    fn raw_getpid_svc() -> i64 {
        let result: i64;
        unsafe {
            core::arch::asm!(
                "svc #0",
                inlateout("x0") 0_i64 => result,
                in("x8") 172_i64,
                options(nostack),
            );
        }
        result
    }

    /// The `Threads:` value of this process, from /proc/self/status.
    fn thread_count() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))?
            .trim()
            .parse()
            .ok()
    }

    /// Flush both streams, then leave through `_exit` on this thread:
    /// exit_group is unsubscribed, so the host runs its exit staging and
    /// forwards it as a non-returning call. Used for every exit,
    /// success or failure, so no atexit path ever runs here.
    fn flush_and_exit(code: i32) -> ! {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        unsafe { libc::_exit(code) }
    }

    pub fn main() {
        let socket = std::env::args_os()
            .nth(1)
            .map(PathBuf::from)
            .expect("coordinator socket path argument");
        // Nothing in this process may start a thread before install:
        // the TSYNC filter would strand it without a continuation.
        let threads = thread_count().unwrap_or(0);
        if threads != 1 {
            eprintln!("trap-serve: guest must be single-threaded at install, Threads: {threads}");
            flush_and_exit(3);
        }
        let real_pid = unsafe { libc::getpid() };
        if let Err(error) =
            unsafe { reverie_liteinst::install_tool_from_bootstrap::<GetpidSentinelTool>(&socket) }
        {
            eprintln!("trap-serve: install error: {error}");
            flush_and_exit(4);
        }

        let before = observe_all();
        let result = raw_getpid_svc();
        let after = observe_all();

        println!(
            "{EVIDENCE_PREFIX} threads={threads} real_pid={real_pid} \
             before={},{},{} after={},{},{} result={result}",
            before[0], before[1], before[2], after[0], after[1], after[2],
        );
        let served = result == SENTINEL
            && result != i64::from(real_pid)
            && after[0].wrapping_sub(before[0]) == 1
            && after[1].wrapping_sub(before[1]) == 1
            && after[2].wrapping_sub(before[2]) == 1;
        flush_and_exit(if served { 0 } else { 5 });
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux", not(test)))]
use real::main;
