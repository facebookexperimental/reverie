/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 * Licensed under the BSD-style license in the root LICENSE file.
 */

//! Real stopped-entry controls. The Tool injects ordinary Linux writes; these
//! tests establish neither file independence nor parallel execution.

use std::cell::RefCell;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use reverie::ComputeRegionEndpoint;
use reverie::ComputeRegionSyscall;
use reverie::ComputeRegionTimerPolicy;
use reverie::Error;
use reverie::ExitStatus;
use reverie::GlobalTool;
use reverie::Guest;
use reverie::Pid;
use reverie::Subscription;
use reverie::Tool;
use reverie::native_syscall::NativeSyscallAbi;
use reverie::syscalls::Syscall;
use reverie::syscalls::SyscallInfo;
use reverie::syscalls::Sysno;
use serde::Deserialize;
use serde::Serialize;

use crate::regs::RegAccess;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
enum Case {
    #[default]
    Inject,
    RawSetRegset,
    Cancel,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Config {
    case: Case,
    destination: i32,
    alternate: i32,
}

#[derive(Default)]
struct Evidence {
    original: Mutex<Option<ComputeRegionSyscall>>,
    handlers: AtomicUsize,
    alias_refusals: AtomicUsize,
    altered: AtomicUsize,
}

thread_local! {
    static EVIDENCE: RefCell<Arc<Evidence>> = RefCell::new(Arc::default());
}

#[derive(Default)]
struct Global;

#[reverie::global_tool]
impl GlobalTool for Global {
    type Config = Config;
    type Request = ();
    type Response = ();

    async fn receive_rpc(&self, _: Pid, _: ()) {}
}

#[derive(Default)]
struct EntryTool {
    config: Config,
    evidence: Arc<Evidence>,
}

#[reverie::tool]
impl Tool for EntryTool {
    type GlobalState = Global;
    type ThreadState = ();

    fn new(_: Pid, config: &Config) -> Self {
        Self {
            config: config.clone(),
            evidence: EVIDENCE.with(|slot| slot.borrow().clone()),
        }
    }

    fn subscriptions(_: &Config) -> Subscription {
        Subscription::all_syscalls()
    }

    fn observes_compute_regions(_: &Config) -> bool {
        true
    }

    fn compute_region_timer_policy(_: &Config) -> ComputeRegionTimerPolicy {
        ComputeRegionTimerPolicy::RetainedImprecisePolls
    }

    async fn handle_compute_region_ready<G: Guest<Self>>(
        &self,
        guest: &mut G,
    ) -> Result<(), Error> {
        // Initialize the real continuous counter, without scheduling a timer.
        let _ = guest.read_clock()?;
        Ok(())
    }

    async fn handle_compute_region_arrived<G: Guest<Self>>(
        &self,
        guest: &mut G,
        endpoint: Option<ComputeRegionEndpoint>,
    ) -> Result<(), Error> {
        let Some(entry) = endpoint.and_then(ComputeRegionEndpoint::seccomp) else {
            return Ok(());
        };
        let request = entry.request();
        if request.number != libc::SYS_write as u64
            || request.args[0] != self.config.destination as u64
        {
            return Ok(());
        }
        assert_eq!(
            request.abi,
            NativeSyscallAbi::Linux {
                audit_arch: 0xc000003e
            }
        );
        assert_eq!(request.args[2..], [1, 0, 0, 0]);
        assert_ne!(entry.instruction_pointer(), 0);
        assert_ne!(entry.stack_pointer(), 0);
        assert_ne!(entry.boundary(), 0);
        let previous = self.evidence.original.lock().unwrap().replace(entry);
        assert!(previous.is_none());

        let alias = safeptrace::Stopped::try_new_current_unchecked(guest.tid()).unwrap();
        // Prime the real backend cache before the raw mutation. A stale-cache
        // implementation must not satisfy this negative control by accident.
        assert_eq!(alias.getregs().unwrap().args().0, request.args[0]);
        assert!(matches!(
            alias.resume(None),
            Err(safeptrace::Error::ResumeInhibited)
        ));
        self.evidence.alias_refusals.fetch_add(1, Ordering::SeqCst);
        match self.config.case {
            Case::Inject => {}
            Case::RawSetRegset => {
                // This is an actual ptrace write, deliberately bypassing the
                // backend's register cache and its normal mutation interface.
                let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
                let mut iov = libc::iovec {
                    iov_base: (&mut regs as *mut libc::user_regs_struct).cast(),
                    iov_len: std::mem::size_of_val(&regs),
                };
                assert_eq!(
                    unsafe {
                        libc::ptrace(
                            libc::PTRACE_GETREGSET,
                            guest.tid().as_raw(),
                            libc::NT_PRSTATUS as usize,
                            &mut iov as *mut libc::iovec,
                        )
                    },
                    0
                );
                assert_eq!(iov.iov_len, std::mem::size_of_val(&regs));
                assert_eq!(regs.rdi, self.config.destination as u64);
                regs.rdi = self.config.alternate as u64;
                // Reborrow after the mutation so the SETREGSET buffer visibly
                // contains the changed registers, rather than an earlier raw alias.
                let mut changed = libc::iovec {
                    iov_base: (&mut regs as *mut libc::user_regs_struct).cast(),
                    iov_len: std::mem::size_of_val(&regs),
                };
                assert_eq!(
                    unsafe {
                        libc::ptrace(
                            libc::PTRACE_SETREGSET,
                            guest.tid().as_raw(),
                            libc::NT_PRSTATUS as usize,
                            &mut changed as *mut libc::iovec,
                        )
                    },
                    0
                );
                self.evidence.altered.fetch_add(1, Ordering::SeqCst);
            }
            Case::Cancel => {
                assert_eq!(
                    unsafe { libc::kill(guest.tid().as_raw(), libc::SIGKILL) },
                    0
                );
                std::future::pending::<()>().await;
                unreachable!("a killed Arrived callback cannot grant execution");
            }
        }
        Ok(())
    }

    async fn handle_syscall_event<G: Guest<Self>>(
        &self,
        guest: &mut G,
        syscall: Syscall,
    ) -> Result<i64, Error> {
        if syscall.number() == Sysno::write {
            let (_, args) = syscall.into_parts();
            if args.arg0 == self.config.destination as usize
                || args.arg0 == self.config.alternate as usize
            {
                self.evidence.handlers.fetch_add(1, Ordering::SeqCst);
                let entry = self
                    .evidence
                    .original
                    .lock()
                    .unwrap()
                    .expect("missing authentic entry");
                assert_eq!(
                    entry.request().args,
                    [
                        args.arg0 as u64,
                        args.arg1 as u64,
                        args.arg2 as u64,
                        args.arg3 as u64,
                        args.arg4 as u64,
                        args.arg5 as u64
                    ]
                );
                assert_eq!(entry.request().number, syscall.number() as u64);
                return guest.inject(syscall).await.map_err(Into::into);
            }
        }
        guest.inject(syscall).await.map_err(Into::into)
    }
}

struct Sentinels {
    directory: PathBuf,
    destination: File,
    alternate: File,
}

impl Sentinels {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "reverie-entry-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let make = |name| {
            let mut file = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(directory.join(name))
                .unwrap();
            file.write_all(b"keep").unwrap();
            // The child writes at an actual offset zero; parent validation
            // opens the path separately and never changes this shared offset.
            std::io::Seek::rewind(&mut file).unwrap();
            // init_tracee closes inherited slots 3..255. Carry an actual
            // duplicate above that range; fork preserves it (there is no exec).
            let inherited = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 256) };
            assert!(
                inherited >= 256,
                "duplicate authentic sentinel for function guest"
            );
            unsafe { File::from_raw_fd(inherited) }
        };
        let destination = make("destination");
        let alternate = make("alternate");
        Self {
            directory,
            destination,
            alternate,
        }
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.directory.join(name)).unwrap()
    }
}

impl Drop for Sentinels {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn run(case: Case) {
    let files = Sentinels::new();
    let evidence = Arc::new(Evidence::default());
    EVIDENCE.with(|slot| *slot.borrow_mut() = evidence.clone());
    let config = Config {
        case,
        destination: files.destination.as_raw_fd(),
        alternate: files.alternate.as_raw_fd(),
    };
    let completed = crate::testing::run_tokio_test(async {
        let destination = config.destination;
        let tracer = crate::spawn_fn_with_config::<EntryTool, _>(
            move || {
                let byte = b'X';
                let result: i64;
                unsafe {
                    core::arch::asm!("syscall", inlateout("rax") libc::SYS_write => result,
                        in("rdi") destination as u64, in("rsi") &byte as *const u8,
                        in("rdx") 1_u64, in("r10") 0_u64, in("r8") 0_u64, in("r9") 0_u64,
                        lateout("rcx") _, lateout("r11") _, options(nostack));
                }
                assert_eq!(
                    result, 1,
                    "returning injection did not report the real write count"
                );
            },
            config,
            true,
        )
        .await
        .unwrap();
        let outcome = tracer.wait_with_output_completion().await;
        let crate::ToolRunOutcome::Complete(completed) = outcome else {
            panic!("stopped-entry fixture did not confirm physical terminal cleanup");
        };
        completed
    });
    assert_eq!(evidence.alias_refusals.load(Ordering::SeqCst), 1);
    assert!(evidence.original.lock().unwrap().is_some());
    if case == Case::Inject {
        let output = completed.result.unwrap();
        assert_eq!(
            output.status,
            ExitStatus::Exited(0),
            "guest output stdout={:?}, stderr={:?}; actual files={:?}/{:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            files.bytes("destination"),
            files.bytes("alternate")
        );
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        assert_eq!(evidence.handlers.load(Ordering::SeqCst), 1);
        assert_eq!(files.bytes("destination"), b"Xeep");
    } else {
        assert_eq!(
            evidence.handlers.load(Ordering::SeqCst),
            0,
            "a changed or abandoned original entry must not dispatch its syscall handler"
        );
        let error = completed.result.unwrap_err();
        assert_eq!(
            error.primary().to_string(),
            match case {
                Case::RawSetRegset => "compute-region-seccomp-entry-changed",
                Case::Cancel => "compute-region-seccomp-callback-abandoned",
                Case::Inject => unreachable!(),
            }
        );
        assert_eq!(files.bytes("destination"), b"keep");
    }
    assert_eq!(
        evidence.altered.load(Ordering::SeqCst),
        usize::from(case == Case::RawSetRegset)
    );
    assert_eq!(files.bytes("alternate"), b"keep");
}

#[test]
fn authentic_entry_allows_returning_native_write() {
    run(Case::Inject);
}

#[test]
fn raw_setregset_cannot_change_original_write_before_dispatch() {
    run(Case::RawSetRegset);
}

#[test]
fn killed_arrived_callback_releases_terminal_custody_without_writing() {
    run(Case::Cancel);
}
