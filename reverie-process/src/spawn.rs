/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

use std::io;
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;

use syscalls::Errno;

use super::Child;
use super::Command;
use super::clone::clone;
use super::clone::clone_with_pid;
use super::container::ChildContext;
use super::error::Context;
use super::error::Error;
use super::error::MAX_ERROR_WIRE_BYTES;
use super::fd::Fd;
use super::fd::pipe;
use super::id_map::make_id_map;
use super::launch_window::Launch;
use super::launch_window::TransientOpen;
use super::seccomp::SeccompNotif;
use super::stdio::ChildStderr;
use super::stdio::ChildStdin;
use super::stdio::ChildStdout;
use super::util::CStringArray;
use super::util::SharedValue;

#[cfg(test)]
mod tests;

/// The allocated parts of a launch, made before its lock (`Command::prepare`).
struct Prepared {
    env: CStringArray,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
}

/// The marker `spawn_launched` returns when the child it just cloned died
/// before publishing its seccomp listener. `Command::spawn` recognizes it
/// so it can still read the child's exact setup error from the error pipe.
fn child_died_before_seccomp_listener(err: &Error) -> bool {
    err.errno() == Errno::ECHILD && err.context() == Context::Seccomp
}

/// Whether `pid` has already exited, reaping it if it has. The listener
/// wait polls this so a setup failure before `setup_filter` cannot leave
/// the parent spinning on a descriptor that will never be published.
fn seccomp_listener_child_exited(pid: libc::pid_t) -> Result<bool, Error> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is writable, and `pid` names the child this
        // launch just cloned and has not handed out yet.
        match Errno::result(unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) }) {
            Ok(0) => return Ok(false),
            Ok(_) => return Ok(true),
            Err(Errno::EINTR) => continue,
            Err(Errno::ECHILD) => return Ok(true),
            Err(errno) => return Err(Error::new(errno, Context::Seccomp)),
        }
    }
}

impl Command {
    /// Executes the command as a child process, returning a handle to it.
    ///
    /// By default, stdin, stdout and stderr are inherited from the parent.
    ///
    /// Signal dispositions: if the executable recorded its launcher's
    /// dispositions
    /// ([`register_before_constructors!`](crate::register_before_constructors)),
    /// the program starts with them, as a shell's child would: this process's
    /// own differing ignores, such as the SIGPIPE ignore of Rust's runtime or a
    /// signal it took over ([`crate::host_signal`]), are not passed on. Without
    /// a record the program gets this process's ignores, apart from SIGPIPE,
    /// which is reset to the default action. Either way, set a disposition the
    /// program must have in a `pre_exec` callback; it runs after the restore.
    /// A child that runs a closure in this image (`Container::run`) keeps this
    /// process's own dispositions.
    pub fn spawn(&mut self) -> Result<Child, Error> {
        self.container.validate_pinned_clone()?;
        self.validate_requested_pid()?;
        let prepared = self.prepare();

        // Every descriptor the child may inherit is made under the launch
        // lock, which ends when clone returns (see `launch_window`). On an
        // early return the lock, declared later, ends before `prepared` is
        // freed.
        let launch = Launch::begin();

        // Create a pipe to send back errors to the parent process if `execve`
        // fails.
        let (reader, writer) = launch.allocate(pipe, Errno::into_raw)?;

        // The child writes an error to its own copy of the writer, by number.
        // The parent's copy is closed under the launch lock, as soon as clone
        // returns (`spawn_launched`). Closed only after the lock, a launch
        // that another thread began in between could clone a child that
        // inherits it; that child holds it until its own exec or exit, and
        // the read below waits for every copy to close.
        let writer_fd = writer.as_raw_fd();
        let child = match self.spawn_launched(prepared, launch, Some(writer), move |err| {
            // SAFETY: the child's copy of the writer is open at `writer_fd`;
            // it is not closed here, as the child exits next.
            let mut fd = std::mem::ManuallyDrop::new(unsafe { Fd::from_raw_fd(writer_fd) });
            send_error(&mut fd, err);
            1
        }) {
            Ok(child) => child,
            Err(err) if child_died_before_seccomp_listener(&err) => {
                // The child has been reaped, so every copy of the error
                // pipe's writer is closed: this read returns the child's
                // exact setup error instead of blocking for a listener
                // that will never be published.
                recv_error(reader)?;
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        recv_error(reader)?;

        Ok(child)
    }

    /// Spawn the child with helper functions. The `onfail` callback runs in the
    /// child process if an error occurs during execution of the process. The
    /// `wait` function can be used to wait for the child to fully start up and
    /// to transform it into another type.
    pub fn spawn_with<F>(&mut self, onfail: F) -> Result<Child, Error>
    where
        F: FnMut(Error) -> i32,
    {
        self.container.validate_pinned_clone()?;
        self.validate_requested_pid()?;
        let prepared = self.prepare();
        self.spawn_launched(prepared, Launch::begin(), None, onfail)
    }

    /// Refuses a requested process ID beside a namespace (`Command::pid`),
    /// before the launch allocates anything.
    fn validate_requested_pid(&self) -> Result<(), Error> {
        if self.pid.is_some() && !self.container.namespace.is_empty() {
            return Err(Error::new(Errno::EINVAL, Context::Clone));
        }
        Ok(())
    }

    /// Builds what a launch needs that allocates, before the launch lock is
    /// taken. Nothing may allocate or free under that lock: an allocator
    /// can hold its own lock, or call code that needs a transient open, while
    /// it waits for the launch to end.
    fn prepare(&self) -> Prepared {
        Prepared {
            env: self.container.env.array(),
            uid_map: make_id_map(&self.container.uid_map),
            gid_map: make_id_map(&self.container.gid_map),
        }
    }

    /// `close_after_clone`, if any, is the parent's copy of a descriptor the
    /// child alone keeps: it is closed while the launch lock is still held,
    /// right after clone returns, so no other thread's launch can clone a
    /// child that inherits it.
    fn spawn_launched<F>(
        &mut self,
        prepared: Prepared,
        launch: Launch,
        close_after_clone: Option<Fd>,
        mut onfail: F,
    ) -> Result<Child, Error>
    where
        F: FnMut(Error) -> i32,
    {
        let Prepared {
            env,
            uid_map,
            gid_map,
        } = prepared;

        let clone_flags = self.container.namespace.bits() | libc::SIGCHLD;

        // Under the lock: the child's descriptors, its shared page and the
        // clone, all system calls. On failure only descriptors and that page
        // are released, which frees no memory, and the error is plain data.
        let launched = (|| {
            // Set up IO pipes
            let (stdin, child_stdin) =
                launch.allocate(|| self.container.stdin.pipes(true), Errno::into_raw)?;
            let (stdout, child_stdout) =
                launch.allocate(|| self.container.stdout.pipes(false), Errno::into_raw)?;
            let (stderr, child_stderr) =
                launch.allocate(|| self.container.stderr.pipes(false), Errno::into_raw)?;

            let seccomp_fd = if self.container.seccomp_notify {
                Some(SharedValue::new(core::sync::atomic::AtomicI32::new(0))?)
            } else {
                None
            };

            let context = ChildContext {
                stdin: child_stdin.as_ref(),
                stdout: child_stdout.as_ref(),
                stderr: child_stderr.as_ref(),
                uid_map: &uid_map,
                gid_map: &gid_map,
                seccomp_fd: seccomp_fd.as_ref().map(|x| x.as_ref()),
            };

            let requested_pid = self.pid;
            let mut child = || -> i32 {
                let code = onfail(self.do_exec(&context, &env));
                unsafe { libc::_exit(code) }
            };
            let pid = match requested_pid {
                Some(pid) => clone_with_pid(&mut child, clone_flags, pid)
                    .map_err(|errno| Error::new(errno, Context::Clone))?,
                None => clone(&mut child, clone_flags)?,
            };
            Ok::<_, Error>((
                pid,
                [stdin, stdout, stderr],
                [child_stdin, child_stdout, child_stderr],
                seccomp_fd,
            ))
        })();
        // The child exists, so it cannot inherit what the parent opens from
        // here on. The waits below for the child's startup must not hold the
        // lock: the child's setup may wait on a thread that needs it.
        drop(close_after_clone);
        drop(launch);
        let (pid, [stdin, stdout, stderr], [child_stdin, child_stdout, child_stderr], seccomp_fd) =
            launched?;

        drop(child_stdin);
        drop(child_stdout);
        drop(child_stderr);
        drop(self.container.pty.take());

        let seccomp_notif = match seccomp_fd {
            Some(shared_fd) => {
                use core::sync::atomic::Ordering;

                // Spin until the value changes in the child, but do not
                // wait forever if setup fails first: that child exits
                // without ever publishing a listener descriptor.
                let mut targetfd = 0;
                while targetfd == 0 {
                    targetfd = shared_fd.as_ref().load(Ordering::Relaxed);
                    if targetfd == 0 && seccomp_listener_child_exited(pid.as_raw())? {
                        return Err(Error::new(Errno::ECHILD, Context::Seccomp));
                    }
                    std::thread::yield_now();
                }

                // Use pidfd_getfd to copy the file descriptor
                let fd = {
                    let _open = TransientOpen::begin();
                    let pidfd = Fd::pidfd_open(pid.into(), 0)?;
                    pidfd.pidfd_getfd(targetfd, 0)?
                };

                // We've successfully duplicated the file descriptor. Let the
                // child continue on to execve.
                shared_fd.as_ref().store(0, Ordering::Relaxed);

                Some(SeccompNotif::new(fd)?)
            }
            None => None,
        };

        let stdin = stdin.map(ChildStdin::new).transpose()?;
        let stdout = stdout.map(ChildStdout::new).transpose()?;
        let stderr = stderr.map(ChildStderr::new).transpose()?;

        Ok(Child {
            pid,
            exit_status: None,
            seccomp_notif,
            stdin,
            stdout,
            stderr,
        })
    }

    /// Note: This function MUST NOT allocate or deallocate any memory. Doing so
    /// can cause deadlocks.
    ///
    /// Only returns if an error occurs, thus it is only possible for it to
    /// return an error.
    fn do_exec(&mut self, context: &ChildContext, env: &CStringArray) -> Error {
        // Refuse before child setup can publish an irreversible filter.
        if self.terminal_execve.is_some() && !self.program.to_bytes().starts_with(b"/") {
            return Error::new(Errno::EINVAL, Context::Exec);
        }
        if let Err(err) = self.container.setup(
            context,
            &mut self.pre_exec,
            crate::container::ChildEntry::Exec,
        ) {
            return err;
        }
        if let Some(entry) = self.terminal_execve {
            // SAFETY: installer supplied the trusted terminal entry. The
            // actual prepared vectors are borrowed unchanged until exec.
            unsafe { entry(self.program.as_ptr(), self.args.as_ptr(), env.as_ptr()) }
        }

        Error::result(
            unsafe { execvpe_zeroed_tail(&self.program, self.args.as_ptr(), env.as_ptr()) },
            Context::Exec,
        )
        .unwrap_err()
    }
}

/// Issues `execve` with the three argument registers `execve` ignores
/// (arg3..arg5) set to zero.
///
/// `libc::execvpe` reaches the `execve` instruction with whatever the launcher
/// last left in those registers. The kernel ignores them and clears them in the
/// new image, but a ptrace tracer records all six argument registers at the
/// seccomp stop, so leftover launcher state would enter the recorded launch.
/// glibc's `syscall(3)` moves its fifth, sixth and seventh arguments into r10,
/// r8 and r9, so passing explicit zeros defines them.
///
/// Returns -1 with `errno` set, like `execve(2)`.
unsafe fn execve_zeroed_tail(
    path: *const libc::c_char,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> libc::c_int {
    let zero: libc::c_long = 0;
    unsafe { libc::syscall(libc::SYS_execve, path, argv, envp, zero, zero, zero) as libc::c_int }
}

/// Behaves like glibc `execvpe(3)`, but issues every `execve` through
/// [`execve_zeroed_tail`]. The `PATH` search and its error precedence follow
/// glibc: `EACCES` is remembered, and `ENOENT`, `ESTALE`, `ENOTDIR`, `ENODEV`
/// and `ETIMEDOUT` move on to the next entry. A candidate that fails with
/// `ENOEXEC` is handed to `libc::execvpe`, which runs it through `/bin/sh`.
///
/// MUST NOT allocate: this runs in the child between `clone` and `execve`.
unsafe fn execvpe_zeroed_tail(
    program: &std::ffi::CStr,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> libc::c_int {
    const NAME_MAX: usize = libc::NAME_MAX as usize;
    const PATH_MAX: usize = libc::PATH_MAX as usize;
    let errno = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let set_errno = |value| unsafe { *libc::__errno_location() = value };

    let file = program.to_bytes();
    if file.is_empty() {
        set_errno(libc::ENOENT);
        return -1;
    }
    if file.contains(&b'/') {
        unsafe { execve_zeroed_tail(program.as_ptr(), argv, envp) };
        if errno() == libc::ENOEXEC {
            return unsafe { libc::execvpe(program.as_ptr(), argv, envp) };
        }
        return -1;
    }
    if file.len() > NAME_MAX {
        set_errno(libc::ENAMETOOLONG);
        return -1;
    }

    let path = unsafe { libc::getenv(c"PATH".as_ptr()) };
    let path = if path.is_null() {
        &b"/bin:/usr/bin"[..]
    } else {
        unsafe { std::ffi::CStr::from_ptr(path) }.to_bytes()
    };

    let mut buffer = [0u8; PATH_MAX + NAME_MAX + 2];
    let mut got_eacces = false;
    for dir in path.split(|byte| *byte == b':') {
        if dir.len() >= PATH_MAX {
            continue;
        }
        // An empty entry means the current directory, as in glibc.
        let mut len = dir.len();
        buffer[..len].copy_from_slice(dir);
        if !dir.is_empty() {
            buffer[len] = b'/';
            len += 1;
        }
        buffer[len..len + file.len()].copy_from_slice(file);
        buffer[len + file.len()] = 0;
        let candidate = buffer.as_ptr() as *const libc::c_char;

        unsafe { execve_zeroed_tail(candidate, argv, envp) };
        match errno() {
            libc::ENOEXEC => return unsafe { libc::execvpe(candidate, argv, envp) },
            libc::EACCES => got_eacces = true,
            libc::ENOENT | libc::ESTALE | libc::ENOTDIR | libc::ENODEV | libc::ETIMEDOUT => {}
            _ => return -1,
        }
    }
    if got_eacces {
        set_errno(libc::EACCES);
    }
    -1
}

/// Sends an error and closes the pipe. Ignore any errors if this fails.
pub fn send_error(fd: &mut Fd, err: Error) {
    // Writes up to PIPE_BUF (4096) should be atomic. The encoded error,
    // mount name included, is bounded well below that. There's also
    // nothing we can do with an error if this fails.
    let mut bytes = [0u8; MAX_ERROR_WIRE_BYTES];
    let frame = err.encode_wire(&mut bytes);
    let _ = fd.write(frame);
}

/// Tries to receive an error code from the pipe. If the other end of the
/// pipe is closed before sending an error, then `Ok(())` is returned.
pub fn recv_error(mut fd: Fd) -> Result<(), Error> {
    use std::io::Read;
    let mut frame = [0u8; MAX_ERROR_WIRE_BYTES];
    let mut used = 0;
    loop {
        match fd.read(&mut frame[used..]) {
            Ok(0) => {
                if used == 0 {
                    return Ok(());
                }
                return Err(Error::decode_wire(&frame[..used]).unwrap_or_else(|| {
                    panic!("execve pipe: got a malformed error frame of {used} bytes")
                }));
            }
            Ok(n) => {
                used += n;
                if used == frame.len() {
                    // A full buffer is only valid as one maximum frame;
                    // decode now instead of blocking for a close that an
                    // over-long writer would delay.
                    return Err(Error::decode_wire(&frame).unwrap_or_else(|| {
                        panic!("execve pipe: got a malformed error frame of {used} bytes")
                    }));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                panic!("execve pipe: read returned unexpected error {}", err);
            }
        }
    }
}
