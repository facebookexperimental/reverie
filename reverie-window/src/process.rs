/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Guest processes: one host thread each, from its first instruction to its
//! parent's `wait`.
//!
//! LinuxEmu decides what every system call does and keeps every process's
//! state. What is left here is the order in which a machine carries out what
//! LinuxEmu staged: the copy of a fork, the new image of an exec, and the
//! steps of an exit that other processes can see.

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc;

use futures::executor::block_on;
use reverie::ChildExitCompletion;
use reverie::ChildExitPublicationResult;
use reverie::syscalls::Errno;
use reverie_kvm_core::bootstrap::SegmentBase;
use reverie_kvm_core::provider_memory::ProviderMemory;
use reverie_kvm_core::supervisor_thread;
use reverie_linuxemu::Error as EmulationError;
use reverie_linuxemu::ExitStatus;
use reverie_linuxemu::GuestMemory;
use reverie_linuxemu::SyscallRequest;
use reverie_linuxemu::credentials::LauncherIdentity;
use reverie_linuxemu::elf::SystemIdentity;
use reverie_linuxemu::elf::TaskLifecycleTable;
use reverie_linuxemu::elf::load_static_elf_file_composed;
use reverie_linuxemu::elf::load_static_elf_image_of;
use reverie_linuxemu::executor::ChildCompletion;
use reverie_linuxemu::executor::ChildCompletionSlot;
use reverie_linuxemu::executor::ChildStartCommand;
use reverie_linuxemu::executor::ChildStartGate;
use reverie_linuxemu::executor::ChildThread;
use reverie_linuxemu::executor::ElfExecutor;
use reverie_linuxemu::executor::ProcessAction;
use reverie_linuxemu::executor::ProcessExit;
use reverie_linuxemu::executor::ProcessFamilyExit;
use reverie_linuxemu::extension::ExtensionTableBuilder;
use reverie_linuxemu::extension::RecordedRefusal;
use reverie_linuxemu::extension::RefusalLog;
use reverie_linuxemu::machine::FixedMachine;
use reverie_window_core::cpu::Cpu;
use reverie_window_core::push;
use reverie_window_core::trap::Thread;
use reverie_window_core::trap::Trap;
use reverie_window_core::window::Counts;
use reverie_window_core::window::PLACEMENT;
use reverie_window_core::window::Window;
use reverie_window_core::window::WindowGuest;

use crate::Error;
use crate::Result;

/// The memory of each guest process. Only pages a guest writes take host
/// memory.
const MEMORY_BYTES: usize = 1 << 30;

/// The pid of the first process's parent, which isn't part of the run. It is
/// the init that gets the children of a process that ends before them.
const INIT_PID: i32 = 1;

/// The pid of a run's first process.
const ROOT_PID: i32 = 2;

/// The program a run starts with.
pub struct Program<'a> {
    /// The program's file.
    pub file: File,
    /// The name it is started by, as `execve` is given it.
    pub name: &'a OsStr,
    /// Its arguments, the first one included.
    pub arguments: Vec<&'a str>,
    /// Its environment, each entry `NAME=value`.
    pub environment: Vec<&'a str>,
    /// Its working directory.
    pub directory: &'a Path,
}

/// How a run ended.
pub struct Outcome {
    /// The first process's exit status, or why the run stopped before it had
    /// one.
    pub status: Result<ExitStatus>,
    /// What LinuxEmu refused to do for any process of the run.
    pub refusals: Vec<RecordedRefusal>,
    /// What the window did.
    pub counts: Counts,
}

/// Runs `program` and every process it starts, and returns once all of them
/// have ended, or one of them did something this runner can't do. After such
/// a failure, other guests may still be running on their threads, so the
/// caller should report it and exit.
pub fn run(program: Program<'_>) -> Result<Outcome> {
    let machine = Arc::new(Machine {
        window: Window::reserve()?,
        stdin: duplicate(std::io::stdin().as_fd())?,
    });
    let (ended, outcome) = mpsc::channel();
    let report = Report { ended };
    let (root, refusals) = load(&program, &machine, report)?;
    supervisor_thread::builder()
        .name("guest-1".to_owned())
        .spawn(move || root.run_as_root())
        .map_err(|error| Error::Host {
            operation: "starting the first guest's thread",
            error,
        })?;
    let status = outcome.recv().expect("every guest thread reports its end");
    Ok(Outcome {
        status,
        refusals: refusals.snapshot(),
        counts: machine.window.counts(),
    })
}

/// What every guest process of a run shares.
struct Machine {
    window: Window,
    /// This process's own standard input, which the guests' is.
    stdin: File,
}

/// Another descriptor of the standard input.
fn duplicate(stdin: BorrowedFd<'_>) -> Result<File> {
    match stdin.try_clone_to_owned() {
        Ok(stdin) => Ok(stdin.into()),
        Err(error) => Err(Error::Host {
            operation: "duplicating the standard input",
            error,
        }),
    }
}

/// Tells the run's caller how the run ended. The first report counts.
#[derive(Clone)]
struct Report {
    ended: mpsc::Sender<Result<ExitStatus>>,
}

impl Report {
    fn end(&self, status: Result<ExitStatus>) {
        // Nobody listens once the run has ended.
        let _ = self.ended.send(status);
    }
}

impl Drop for Report {
    fn drop(&mut self) {
        // Every other end of a guest's thread has a result, which its owner
        // reports.
        if std::thread::panicking() {
            self.end(Err(Error::Unsupported(
                "a guest's thread that panicked".to_owned(),
            )));
        }
    }
}

/// One guest process.
pub(crate) struct Process {
    machine: Arc<Machine>,
    pub(crate) memory: GuestMemory,
    pub(crate) cpu: Cpu,
    pub(crate) executor: ElfExecutor,
    /// In a vfork child, until it execs or exits: its parent waits for this to
    /// be dropped.
    vfork_parent: Option<mpsc::Sender<()>>,
    report: Report,
}

/// Loads the first process. Returns it with the log of refusals that every
/// process of the run shares.
fn load(
    program: &Program<'_>,
    machine: &Arc<Machine>,
    report: Report,
) -> Result<(Process, Arc<RefusalLog>)> {
    let refused =
        |what: &str, error: &dyn std::fmt::Display| Error::Unsupported(format!("{what}: {error}"));
    let identity =
        LauncherIdentity::read().map_err(|error| refused("running guests as this user", &error))?;
    let mut builder = ExtensionTableBuilder::standalone(identity)
        .with_machine(FixedMachine {
            memory: MEMORY_BYTES as u64,
            ..FixedMachine::standalone()
        })
        .map_err(|error| refused("describing the guests' machine", &error))?
        // The files guests write carry this host's dates.
        .with_host_clock();
    reverie_linuxemu_ext_standalone::register(&mut builder)
        .map_err(|error| refused("registering the standalone calls", &error))?;
    reverie_linuxemu_ext_procfs::register(&mut builder)
        .map_err(|error| refused("registering the procfs files", &error))?;

    let mut memory = GuestMemory::placed(0, MEMORY_BYTES, PLACEMENT)?;
    let file = program.file.try_clone().map_err(|error| Error::Host {
        operation: "duplicating the program's file",
        error,
    })?;
    let mut loaded = load_static_elf_file_composed(
        &mut memory,
        file,
        Some(program.name.as_bytes()),
        &program.arguments,
        &program.environment,
        program.directory,
        Arc::new(builder.build()),
    )?;
    loaded.ids_per_task = reverie::task_ids::LINUX_IDS_PER_TASK;
    loaded.pid = ROOT_PID;
    loaded.pgid = ROOT_PID;
    loaded.tid = ROOT_PID;
    loaded.ppid = INIT_PID;
    loaded.task_lifecycle = Arc::new(Mutex::new(TaskLifecycleTable::with_root(
        ROOT_PID,
        ROOT_PID,
        ROOT_PID,
        loaded.dumpable,
    )));
    loaded.stdin = Some(duplicate(machine.stdin.as_fd())?);
    memory.enable_user_access();
    let refusals = loaded.refusal_log.clone();
    let cpu = Cpu::at_entry(loaded.entry_point, loaded.stack_pointer);
    let mut executor =
        ElfExecutor::with_output_and_system_identity(loaded, None, SystemIdentity::default());
    executor.bind_address_space(&memory);
    block_on(executor.ready_terminal_cleanup())?;
    let root = Process {
        machine: machine.clone(),
        memory,
        cpu,
        executor,
        vfork_parent: None,
        report,
    };
    Ok((root, refusals))
}

/// What a child's exit needs besides the child.
struct ChildExit {
    child: reverie::SignalProcessId,
    completion: Arc<ChildCompletionSlot>,
    /// Keeps the parent's identity while the child still has to report to it.
    _parent: reverie_linuxemu::executor::ProcessSignalBindingGuard,
}

/// A process's only thread, as the guests know it that want the window next.
/// Nothing takes it out of its own code yet, so they wait until it stops by
/// itself.
struct OnlyThread {
    host_tid: i32,
}

impl WindowGuest for OnlyThread {
    fn id(&self) -> i32 {
        self.host_tid
    }

    fn pushed(&self) -> bool {
        false
    }

    fn push(&self) {}
}

impl Process {
    /// The first process's thread.
    fn run_as_root(mut self) {
        let status = self.run().and_then(|status| {
            self.executor.process_family_exit()?;
            block_on(self.executor.join_all_child_processes_async())?;
            Ok(status)
        });
        self.report.end(status);
    }

    /// A child process's thread.
    fn run_as_child(
        mut self,
        start: &mpsc::Receiver<ChildStartCommand>,
        exit: &ChildExit,
    ) -> reverie_linuxemu::Result<()> {
        let result = match start.recv() {
            Ok(ChildStartCommand::Start) => self.run().and_then(|status| {
                self.publish_exit(status, exit)?;
                block_on(self.executor.join_all_child_processes_async())?;
                Ok(())
            }),
            // Only a tool takes a child back before it ran. This runner has
            // none, and starts each child as soon as it is registered.
            Ok(ChildStartCommand::Cancel) => Ok(()),
            _ => Err(Error::Unsupported(
                "a child process its parent never started".to_owned(),
            )),
        };
        if let Err(error) = result {
            self.report.end(Err(error));
            exit.completion.fail_if_pending();
            self.executor.fail_child_wait_publication(exit.child);
            return Err(EmulationError::RunAborted);
        }
        Ok(())
    }

    /// Runs the process until it has exited, as far as that is its own doing.
    fn run(&mut self) -> Result<ExitStatus> {
        let thread = Thread::new()?;
        let guest: Arc<dyn WindowGuest> = Arc::new(OnlyThread {
            host_tid: push::host_tid(),
        });
        loop {
            let trap = self
                .machine
                .window
                .run(&guest, &thread, &mut self.cpu, &self.memory)?;
            let exit = match trap {
                // Somebody outside the run sent the signal of a push. The
                // guest has nothing to do then, and goes on.
                Trap::Pushed => None,
                Trap::Call(number) => self.call(number)?,
                Trap::Fault(fault) => {
                    self.raise(fault)?;
                    self.executor.take_exit()
                }
            };
            if let Some(exit) = exit {
                return self.finish(exit);
            }
        }
    }

    /// Answers one system call, and carries out what it staged.
    fn call(&mut self, number: u64) -> Result<Option<ProcessExit>> {
        if number == libc::SYS_rt_sigreturn as u64 {
            self.return_from_handler();
        } else {
            let registers = &self.cpu.registers;
            self.executor.set_current_user_stack_pointer(registers.rsp);
            self.executor
                .grow_stack_for_call(&self.memory, registers.rsp)?;
            let request = SyscallRequest::new(
                number,
                [
                    registers.rdi,
                    registers.rsi,
                    registers.rdx,
                    registers.r10,
                    registers.r8,
                    registers.r9,
                ],
            );
            let result = match self.answer(&request) {
                Ok(result) => result,
                Err(EmulationError::ChildWaitGroupExit { status }) => {
                    return Ok(Some(self.executor.retire_child_wait_group_exit(status)?));
                }
                Err(error) => return Err(error.into()),
            };
            self.cpu.registers.rax = result as u64;
            match self.executor.take_segment() {
                Some((SegmentBase::Fs, base)) => self.cpu.fs_base = base,
                Some((SegmentBase::Gs, base)) => self.cpu.gs_base = base,
                None => {}
            }
            if let Some(action) = self.executor.take_process_action() {
                self.act(action)?;
            }
        }
        if let Some(exit) = self.executor.take_exit() {
            return Ok(Some(exit));
        }
        self.deliver_signals()?;
        Ok(self.executor.take_exit())
    }

    /// The result of a system call.
    fn answer(&mut self, request: &SyscallRequest) -> reverie_linuxemu::Result<i64> {
        match self.read_link(request) {
            Some(result) => Ok(result),
            None => self.executor.execute_checked(request, &self.memory),
        }
    }

    /// Carries out a fork or an exec.
    fn act(&mut self, action: ProcessAction) -> Result<()> {
        match action {
            ProcessAction::Fork {
                child_pid,
                child_stack,
                parent_tid,
                child_tid,
                clear_child_tid,
                clear_sighand,
                share_address_space,
                clone_flags,
            } => {
                // A vfork child runs in its parent's memory while the parent
                // waits, as on Linux.
                let memory = if share_address_space {
                    self.memory.clone()
                } else {
                    self.memory.snapshot()?
                };
                let mut executor = self.executor.fork_child_with_clone_flags(
                    child_pid,
                    clear_sighand,
                    share_address_space,
                    clone_flags,
                )?;
                write_tid(&self.memory, parent_tid, child_pid);
                if !share_address_space {
                    ElfExecutor::<GuestMemory>::inherit_mappings_in_forked_child(&ProviderMemory(
                        &memory,
                    ))?;
                }
                executor.set_clear_child_tid(clear_child_tid);
                executor.bind_address_space(&memory);
                write_tid(&memory, child_tid, child_pid);
                let mut cpu = self.cpu.clone();
                cpu.registers.rax = 0;
                if let Some(stack) = child_stack {
                    cpu.registers.rsp = stack;
                }
                self.executor.record_staged_child(&mut executor);
                self.cpu.registers.rax = child_pid as u64;
                self.start_child(
                    child_pid,
                    Process {
                        machine: self.machine.clone(),
                        memory,
                        cpu,
                        executor,
                        vfork_parent: None,
                        report: self.report.clone(),
                    },
                    share_address_space,
                )
            }
            ProcessAction::Thread { .. } => {
                Err(Error::Unsupported("a guest's second thread".to_owned()))
            }
            ProcessAction::Exec {
                executable_path,
                executable_file,
                interpreter,
                execfn,
                image,
                argv,
                envp,
                plan,
            } => {
                self.executor.prepare_parent_death_exec()?;
                let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
                let envp: Vec<&str> = envp.iter().map(String::as_str).collect();
                let mut memory = self.memory.empty_like()?;
                let mut loaded = match plan {
                    // The plan the exec checked, with its 64 MiB of
                    // host stack room and starting step: installation
                    // chooses nothing again.
                    Some(plan) => {
                        reverie_linuxemu::elf::install_checked_exec_plan(&mut memory, *plan)?
                    }
                    None => load_static_elf_image_of(
                        &mut memory,
                        &image,
                        executable_file.clone(),
                        interpreter.as_ref(),
                        execfn.as_deref(),
                        &argv,
                        &envp,
                        self.executor.fs_context(),
                        self.executor.extension_table().clone(),
                    )?,
                };
                loaded.executable_path = executable_file
                    .as_deref()
                    .and_then(opened_path)
                    .unwrap_or(executable_path);
                loaded.executable_file = executable_file;
                loaded.stdin = Some(duplicate(self.machine.stdin.as_fd())?);
                memory.enable_user_access();
                let cpu = Cpu::at_entry(loaded.entry_point, loaded.stack_pointer);
                self.executor.replace_after_exec(loaded)?;
                self.executor.record_staged_exec();
                self.executor.bind_address_space(&memory);
                self.cpu = cpu;
                let replaced = std::mem::replace(&mut self.memory, memory);
                // A vfork child leaves its parent's memory, which goes on.
                if self.vfork_parent.take().is_none() {
                    self.machine.window.forget(&replaced)?;
                }
                Ok(())
            }
        }
    }

    /// Starts `child` on a thread of its own. A vfork child's parent returns
    /// only when the child has left its memory.
    fn start_child(&mut self, pid: i32, mut child: Process, vfork: bool) -> Result<()> {
        let identity = child.executor.signal_task_identity().ok_or_else(|| {
            Error::Unsupported("a child process without an identity of its own".to_owned())
        })?;
        let completion = Arc::new(ChildCompletionSlot::default());
        let exit = ChildExit {
            child: identity.process,
            completion: completion.clone(),
            _parent: self.executor.retain_signal_process_binding(),
        };
        let released = vfork.then(|| {
            let (release, released) = mpsc::channel();
            child.vfork_parent = Some(release);
            released
        });
        let (command, start) = mpsc::channel();
        let gate = ChildStartGate::new(command);
        let thread = ChildThread::spawn_owned(
            supervisor_thread::builder().name(format!("guest-{pid}")),
            (child, start, exit),
            |(child, start, exit)| child.run_as_child(&start, &exit),
        )
        .map_err(|(error, _)| Error::Host {
            operation: "starting a child process's thread",
            error,
        })?;
        self.executor.register_child_process_with_panic_owner(
            pid,
            gate.clone(),
            completion,
            thread,
            None,
        );
        gate.start()
            .map_err(|_| Error::Unsupported("a child process that never started".to_owned()))?;
        if let Some(released) = released {
            // The child drops its end when it execs or exits.
            let _ = released.recv();
        }
        Ok(())
    }

    /// The steps of an exit up to where a parent can see it.
    fn finish(&mut self, exit: ProcessExit) -> Result<ExitStatus> {
        self.executor.retire_current_thread(exit.status, exit.group);
        self.executor.check_parent_death_failure()?;
        if let Some(address) = self.executor.take_clear_child_tid() {
            write_tid(&self.memory, Some(address), 0);
        }
        // Linux lets a vfork parent go on once its child has left the memory
        // they share, and closes the child's files after that.
        if self.vfork_parent.take().is_none() {
            self.machine.window.forget(&self.memory)?;
        }
        block_on(self.executor.finish_terminal_cleanup())?;
        self.executor.process_exit_status().ok_or_else(|| {
            Error::Unsupported("a process that ended without an exit status".to_owned())
        })
    }

    /// Makes a child's exit visible to its parent.
    fn publish_exit(&self, status: ExitStatus, exit: &ChildExit) -> Result<()> {
        let ChildExit {
            child, completion, ..
        } = exit;
        match self.executor.claim_process_family_exit()? {
            ProcessFamilyExit::Child(snapshot) => {
                let report = snapshot.completion;
                if report.child != *child || report.status != status {
                    return Err(Error::Unsupported(format!(
                        "an exit of process {child:?} with {status:?} that is recorded as {report:?}"
                    )));
                }
                self.executor
                    .begin_child_wait_publication(*child, completion)?;
                // Linux sends the signal before the parent's wait can find the
                // child, so the parent handles it before that wait returns.
                self.signal_parent(report)?;
                self.executor.publish_child_wait(
                    *child,
                    ChildCompletion::from_waitability(report.status, report.waitable),
                    completion,
                    true,
                )?;
            }
            ProcessFamilyExit::RunTeardownChild { status }
            | ProcessFamilyExit::ReapedByNamespaceInit { status } => {
                self.executor.publish_child_wait(
                    *child,
                    ChildCompletion::AutoReaped(status),
                    completion,
                    false,
                )?;
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "a child process whose exit is recorded as {other:?}"
                )));
            }
        }
        Ok(())
    }

    /// Sends the parent the `SIGCHLD` of this process's `exit`. LinuxEmu knows
    /// what the parent does with it, and leaves it to its caller to send it.
    fn signal_parent(&self, exit: ChildExitCompletion) -> Result<()> {
        let control = self.executor.backend_signal_control().process;
        loop {
            return match control.publish_child_exit(exit) {
                ChildExitPublicationResult::Committed(_) => Ok(()),
                // The parent's exec has just replaced the image that LinuxEmu
                // was about to signal.
                ChildExitPublicationResult::RejectedBeforeCommit(Errno::EAGAIN) => {
                    std::thread::yield_now();
                    continue;
                }
                // The parent has ended too.
                ChildExitPublicationResult::RejectedBeforeCommit(Errno::ESRCH) => Ok(()),
                failure => Err(Error::Unsupported(format!(
                    "telling a parent that its child ended: {failure:?}"
                ))),
            };
        }
    }
}

/// Stores a task's id, or the zero that says it has ended. Linux ignores an
/// address that can't be written.
fn write_tid(memory: &GuestMemory, address: Option<u64>, tid: i32) {
    if let Some(address) = address {
        let _ = memory.user().copy_to_user(address, &tid.to_le_bytes());
    }
}

/// The path of an open file.
fn opened_path(file: &File) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}
