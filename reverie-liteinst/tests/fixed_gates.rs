//! Actual FullTool installation in a disposable guest and coordinator.

use std::path::Path;
use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

struct Coordinator(std::process::Child);

impl Drop for Coordinator {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn bounded_output(mut command: Command) -> std::process::Output {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    const LIMIT: usize = 64 * 1024;
    let mut child = Coordinator(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = child.0.stdout.take().unwrap();
    let mut stderr = child.0.stderr.take().unwrap();
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut bytes = [Vec::new(), Vec::new()];
    let mut done = [false; 2];
    let mut status = None;
    loop {
        assert!(
            Instant::now() < deadline,
            "fixed-gate guest timed out: {bytes:?}"
        );
        for (index, pipe) in [&mut stdout as &mut dyn Read, &mut stderr as &mut dyn Read]
            .into_iter()
            .enumerate()
        {
            if done[index] {
                continue;
            }
            let mut buffer = [0; 8192];
            match pipe.read(&mut buffer) {
                Ok(0) => done[index] = true,
                Ok(count) => {
                    assert!(
                        bytes[index].len() + count <= LIMIT,
                        "fixed-gate output limit"
                    );
                    bytes[index].extend_from_slice(&buffer[..count]);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => panic!("fixed-gate output read: {error}"),
            }
        }
        if status.is_none() {
            status = child.0.try_wait().unwrap();
        }
        if let Some(status) = status
            && done == [true, true]
        {
            let [stdout, stderr] = bytes;
            return std::process::Output {
                status,
                stdout,
                stderr,
            };
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn start_coordinator(binary: &str, socket: &Path) -> Coordinator {
    let mut coordinator = Coordinator(
        Command::new(binary)
            .arg("coordinator")
            .arg(socket)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        assert!(
            coordinator.0.try_wait().unwrap().is_none(),
            "coordinator exited"
        );
        assert!(Instant::now() < deadline, "coordinator did not bind");
        std::thread::sleep(Duration::from_millis(10));
    }
    coordinator
}

#[test]
fn full_tool_uses_fixed_gates_and_protects_them_across_fork() {
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command.arg("fixed-gates").arg(&socket);
    let output = bounded_output(command);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.stdout, b"fixed FullTool: private=untrapped guest=trapped legacy=trapped errno=EBADF mappings=8-refused outside=usable brk=unchanged fork=inherited restorer=fixed\n");
}

/// A collision and invalid selectors are refused by name; a filter the
/// process inherited that traps none of the runtime's calls is stacked
/// beneath the runtime's (its verdict on a forwarded call is the guest's).
#[test]
fn fixed_gate_installation_refuses_collisions_and_stacks_on_inherited_filters() {
    for (mode, expected) in [
        (
            "fixed-gate-collision",
            "fixed gate collision: EEXIST original-page=preserved dispatcher=absent\n",
        ),
        (
            "fixed-gate-inherited-filter",
            "fixed gate inherited filter: stacked page=fixed filters=2 guest=trapped mkdir=EPERM\n",
        ),
        (
            "fixed-gate-inherited-filter-patching",
            "fixed gate inherited filter: stacked patching=on filters=2 guest=trapped mkdir=EPERM\n",
        ),
        (
            "fixed-gate-invalid-site-patching",
            "fixed gate invalid site patching: refused before publication page=absent \
             dispatcher=absent\n",
        ),
        (
            "fixed-gate-invalid-straddler-ticks",
            "fixed gate invalid straddler ticks: refused before publication page=absent \
             dispatcher=absent\n",
        ),
        (
            "fixed-gate-connect-failure",
            "fixed gate connect failure: refused before publication page=absent \
             dispatcher=absent\n",
        ),
    ] {
        let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
        let directory = tempfile::tempdir().unwrap();
        // Collision is detected at publication, after the coordinator
        // connect and faulting admission, and a stacked installation
        // completes, so only they get a live server; every other case
        // refuses before connecting.
        let (socket, _coordinator) = if matches!(
            mode,
            "fixed-gate-collision"
                | "fixed-gate-inherited-filter"
                | "fixed-gate-inherited-filter-patching"
        ) {
            let socket = directory.path().join("coordinator.sock");
            let coordinator = start_coordinator(binary, &socket);
            (socket, Some(coordinator))
        } else {
            (directory.path().join("no-server"), None)
        };
        let mut command = Command::new(binary);
        command.arg(mode).arg(&socket);
        let output = bounded_output(command);
        assert!(output.status.success(), "{mode}: {output:?}");
        assert_eq!(output.stdout, expected.as_bytes());
        assert!(output.stderr.is_empty(), "{mode}: {output:?}");
    }
}

#[test]
fn preflight_refusal_never_connects() {
    // A preflight (selector) refusal must not complete any coordinator
    // connection: the launcher's pre-connect error, which carries the
    // guest stderr diagnostic, is the ordinary refusal report. (An
    // earlier config-only handshake here flipped the launcher's
    // connected determination and masked the refusal as a connected
    // run; it was removed.)
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest"));
    command.arg("fixed-gate-invalid-site-patching").arg(&socket);
    let output = bounded_output(command);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        output.stdout,
        b"fixed gate invalid site patching: refused before publication page=absent \
          dispatcher=absent\n"
    );
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(
        matches!(
            listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ),
        "preflight refusal connected to the coordinator"
    );
}

/// A failure after publication ends the process through the fixed gate with
/// status 127, and names its reason on standard error.
#[test]
fn failed_installation_after_publication_terminates_through_fixed_gate() {
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command.arg("fixed-gate-install-failure").arg(&socket);
    let output = bounded_output(command);
    assert_eq!(output.status.code(), Some(127), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "reverie-inguest: installation failed after the fixed syscall gates were published, \
         so the process ends: in-guest signal delivery refuses a runtime with site patching on\n",
        "{output:?}"
    );
}

/// A filter the process inherited that traps getpid, a syscall installation
/// makes itself: the installation's SIGSYS reporter names the call (number
/// 39, the filter's data 42) and ends the process with status 127.
#[test]
fn an_inherited_filter_trapping_the_installation_is_named() {
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command.arg("fixed-gate-inherited-trap-filter").arg(&socket);
    let output = bounded_output(command);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(127), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        stderr.starts_with(
            "reverie-inguest: a seccomp filter other than the runtime's traps syscall 39 \
             (filter data 42) at 0x"
        ) && stderr.ends_with(
            ", which the runtime makes while it installs; the runtime cannot serve this \
             process under that filter, so it ends\n"
        ),
        "{output:?}"
    );
}

/// Every syscall number trapped in turn: no number dies without a message
/// except rt_sigaction (13, it arms the reporter), rt_sigprocmask (14) and
/// statx (332, the reporter itself uses both), and rt_sigreturn (15, trapped
/// on the way out of a handler). exit_group (231) is named and then killed,
/// because the reporter ends the process with it. fcntl (72) and prlimit64
/// (302) are named: they run while the coordinator socket moves, with every
/// signal but SIGSYS blocked. The set that finishes installation isn't
/// pinned, because it can differ by host.
#[test]
fn no_trapped_installation_call_dies_without_a_message() {
    use std::os::unix::process::ExitStatusExt;
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let silent = [13, 14, 15, 332];
    let results: Vec<(i64, Option<i32>, Option<i32>, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..472i64)
            .collect::<Vec<_>>()
            .chunks(24)
            .map(|chunk| {
                let chunk = chunk.to_vec();
                scope.spawn(move || {
                    chunk
                        .into_iter()
                        .map(|number| {
                            let directory = tempfile::tempdir().unwrap();
                            let socket = directory.path().join("coordinator.sock");
                            let _coordinator = start_coordinator(binary, &socket);
                            let mut command = Command::new(binary);
                            command
                                .arg("fixed-gate-inherited-trap-number")
                                .arg(&socket)
                                .arg(number.to_string());
                            let output = bounded_output(command);
                            (
                                number,
                                output.status.code(),
                                output.status.signal(),
                                String::from_utf8_lossy(&output.stderr).into_owned(),
                            )
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    for (number, code, signal, stderr) in &results {
        let named = stderr.contains(&format!("traps syscall {number} (filter data 42)"));
        if stderr.trim().is_empty() {
            assert!(
                silent.contains(number),
                "syscall {number} died without a message: code {code:?} signal {signal:?} {stderr:?}"
            );
        }
        if [72, 302].contains(number) {
            assert_eq!(*code, Some(127), "syscall {number}: {stderr:?}");
            assert!(named, "syscall {number} wasn't named: {stderr:?}");
        }
        if *number == 231 {
            assert!(named, "exit_group wasn't named: {stderr:?}");
        }
    }
}

/// A filter the process inherited that traps sigaltstack (number 131, the
/// filter's data 44). Installation makes that call once, when it registers
/// the SIGSYS handler's alternate stack: after preparing the guest's signal
/// state, which resets the reporter's action with every other one and blocks
/// every signal, and before the runtime's own handler exists. The reporter,
/// armed again after that preparation, names the call and ends the process
/// with status 127. Without that second arming the trap meets SIGSYS's
/// default action and the process dies by SIGSYS, unnamed.
///
/// December trapped the counter pause here. The exact clock is opt-in now,
/// and a Tool that asks for it under an inherited filter is refused by name
/// before publication, so nothing pauses a counter under one and that call
/// never happens in this window. This one needs no PMU, so there's no
/// unmeasured outcome left.
#[test]
fn an_inherited_filter_trapping_installation_after_signal_preparation_is_named() {
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command
        .arg("fixed-gate-inherited-rearm-trap-filter")
        .arg(&socket);
    let output = bounded_output(command);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(127), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        stderr.starts_with(
            "reverie-inguest: a seccomp filter other than the runtime's traps syscall 131 \
             (filter data 44) at 0x"
        ) && stderr.ends_with(
            ", which the runtime makes while it installs; the runtime cannot serve this \
             process under that filter, so it ends\n"
        ),
        "{output:?}"
    );
}

/// A filter the process inherited that traps getppid, which installation
/// does not make: installation completes, and when the Tool forwards the
/// guest's getppid through the runtime's gate, the runtime's SIGSYS handler
/// names the trapped call (number 110, data 43, at the return address of one
/// of the fixed page's two gates) and ends the process with status 127.
#[test]
fn an_inherited_filter_trapping_a_forwarded_call_is_named() {
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command
        .arg("fixed-gate-inherited-late-trap-filter")
        .arg(&socket);
    let output = bounded_output(command);
    assert_eq!(output.status.code(), Some(127), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        ["0x500000000082", "0x500000000202"].iter().any(|gate| {
            stderr
                == format!(
                    "reverie-inguest: a seccomp filter other than the runtime's traps syscall \
                     110 (filter data 43) at {gate}, which the runtime makes through its own \
                     gate; the runtime cannot serve this process under that filter, so it ends\n"
                )
        }),
        "{output:?}"
    );
}

/// A filter the guest installs once the runtime runs, newer than the run's
/// own, traps getppid with data 0x1234: the trap of the guest's getppid
/// carries that data, at the guest's own call. The runtime ends the process
/// by SIGSYS, as Linux would, never with status 127, after one line on
/// standard error naming the call (number 110, data 4660), and the counting
/// Tool never sees the call (no "getppid seen" on standard output).
#[test]
fn a_newer_guest_filter_trap_ends_by_sigsys_with_a_line() {
    use std::os::unix::process::ExitStatusExt;
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command
        .arg("fixed-gate-newer-guest-trap-filter")
        .arg(&socket);
    let output = bounded_output(command);
    assert_eq!(output.status.signal(), Some(libc::SIGSYS), "{output:?}");
    assert_ne!(output.status.code(), Some(127), "{output:?}");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("getppid seen"),
        "{output:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 1, "{output:?}");
    assert!(lines[0].starts_with("reverie-inguest: "), "{output:?}");
    assert!(
        lines[0].contains("traps syscall 110 (filter data 4660)"),
        "{output:?}"
    );
    assert!(lines[0].contains("a call the guest made"), "{output:?}");
}

#[test]
fn failed_published_installation_exits_even_with_saturated_stderr() {
    use std::os::fd::FromRawFd;
    let mut descriptors = [-1; 2];
    assert_eq!(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
        0
    );
    let reader = unsafe { std::fs::File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(descriptors[1]) };
    let buffer = [b'x'; 4096];
    loop {
        let count = unsafe { libc::write(descriptors[1], buffer.as_ptr().cast(), buffer.len()) };
        if count < 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EAGAIN)
            );
            break;
        }
        assert!(count > 0);
    }
    let flags = unsafe { libc::fcntl(descriptors[1], libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(descriptors[1], libc::F_SETFL, flags & !libc::O_NONBLOCK) },
        0
    );
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut child = Coordinator(
        Command::new(binary)
            .arg("fixed-gate-install-failure")
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(writer)
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "fatal path blocked on a full stderr pipe"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(127));
    drop(reader);
}

/// The reason a failure after publication names in the
/// `fixed-gate-install-failure` modes.
const PUBLISHED_FAILURE: &str = "reverie-inguest: installation failed after the fixed syscall \
                                 gates were published, so the process ends: in-guest signal \
                                 delivery refuses a runtime with site patching on\n";

/// Waits for `child`, at most 20 seconds.
fn wait_bounded(child: &mut Coordinator) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "fixed-gate guest timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A pipe whose blocking writing end has no room left: (reader, writer).
fn full_pipe() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd;
    let mut descriptors = [-1; 2];
    assert_eq!(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
        0
    );
    let reader = unsafe { std::fs::File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(descriptors[1]) };
    let buffer = [b'x'; 4096];
    while unsafe { libc::write(descriptors[1], buffer.as_ptr().cast(), buffer.len()) } > 0 {}
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EAGAIN)
    );
    let flags = unsafe { libc::fcntl(descriptors[1], libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(descriptors[1], libc::F_SETFL, flags & !libc::O_NONBLOCK) },
        0
    );
    (reader, writer)
}

/// A failure after publication whose standard error is a regular file names
/// its reason there, whole. The file lies in the temporary directory, btrfs
/// on this project's hosts, which answers a non-waiting (`RWF_NOWAIT`) write
/// to a copy-on-write file with EAGAIN; the plain write a regular file gets
/// takes it. Where the file system takes such a write (tmpfs, ext4), both
/// forms would write the line, and the test reports "unmeasured" for that
/// distinction.
#[test]
fn failed_published_installation_names_its_reason_in_a_regular_file() {
    use std::os::fd::AsRawFd;
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let path = directory.path().join("stderr");
    let file = std::fs::File::create(&path).unwrap();
    // A write this probe makes lands at offset 0, before the guest's line.
    let vector = libc::iovec {
        iov_base: b"x".as_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let written = unsafe { libc::pwritev2(file.as_raw_fd(), &vector, 1, 0, libc::RWF_NOWAIT) };
    let error = std::io::Error::last_os_error().raw_os_error();
    if written != -1 || error != Some(libc::EAGAIN) {
        eprintln!(
            "failed_published_installation_names_its_reason_in_a_regular_file: unmeasured: this \
             file system answers an RWF_NOWAIT write with {written} (errno {error:?}), not \
             EAGAIN, so this run cannot tell a plain write from a non-waiting one"
        );
    }
    let mut child = Coordinator(
        Command::new(binary)
            .arg("fixed-gate-install-failure")
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(file)
            .spawn()
            .unwrap(),
    );
    assert_eq!(wait_bounded(&mut child).code(), Some(127));
    assert_eq!(
        String::from_utf8_lossy(&std::fs::read(&path).unwrap()),
        PUBLISHED_FAILURE
    );
}

/// A failure after publication whose standard error is a full pipe sends its
/// reason, whole, to the Tool output socket the guest reserved (where an
/// embedder reads its Tool's records), leaves the pipe as it was, and waits
/// for nothing.
#[test]
fn failed_published_installation_sends_its_reason_to_the_tool_output_socket() {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::fd::FromRawFd;
    use std::os::fd::OwnedFd;
    use std::os::unix::process::CommandExt;
    // The number at which the guest finds its end of the socket.
    const GUEST_SOCKET: libc::c_int = 100;
    let (mut reader, writer) = full_pipe();
    let mut pair = [-1; 2];
    assert_eq!(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        },
        0
    );
    let (guest_end, receiver) =
        unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
    let guest_end_number = guest_end.as_raw_fd();
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command
        .arg("fixed-gate-install-failure-tool-output")
        .arg(&socket)
        .arg(GUEST_SOCKET.to_string())
        .stdout(Stdio::null())
        .stderr(writer);
    // SAFETY: dup2 and fcntl are async-signal-safe. They give the child its
    // end of the socket at GUEST_SOCKET without close-on-exec.
    unsafe {
        command.pre_exec(move || {
            let placed = if guest_end_number == GUEST_SOCKET {
                libc::fcntl(GUEST_SOCKET, libc::F_SETFD, 0)
            } else {
                libc::dup2(guest_end_number, GUEST_SOCKET)
            };
            if placed < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = Coordinator(command.spawn().unwrap());
    drop(command);
    drop(guest_end);
    assert_eq!(wait_bounded(&mut child).code(), Some(127));
    let mut message = [0_u8; 512];
    let count = unsafe {
        libc::recv(
            receiver.as_raw_fd(),
            message.as_mut_ptr().cast(),
            message.len(),
            libc::MSG_DONTWAIT,
        )
    };
    assert_eq!(
        String::from_utf8_lossy(&message[..count.max(0) as usize]),
        PUBLISHED_FAILURE,
        "recv returned {count}"
    );
    let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
    let mut held = Vec::new();
    let _ = reader.read_to_end(&mut held);
    assert!(!held.is_empty() && held.iter().all(|&byte| byte == b'x'));
}

/// A filter that lies about installation, in the ways that matter.
/// Installation proves its filter by count, so each
/// case refuses by name with status 127 rather than serving a guest nothing
/// instruments.
#[test]
fn a_filter_that_lies_about_installation_is_refused_by_name() {
    for (mode, reason) in [
        (
            "fixed-gate-inherited-faked-seccomp-filter",
            "the runtime's seccomp filter isn't installed: the process had 1 filter(s) \
             before installation and 1 after it, so a filter this process inherited \
             answered the seccomp call itself",
        ),
        (
            "fixed-gate-inherited-refused-seccomp-filter",
            "the runtime couldn't install its seccomp filter: PermissionDenied (errno 1)",
        ),
    ] {
        let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("coordinator.sock");
        let _coordinator = start_coordinator(binary, &socket);
        let mut command = Command::new(binary);
        command.arg(mode).arg(&socket);
        let output = bounded_output(command);
        assert_eq!(output.status.code(), Some(127), "{mode}: {output:?}");
        assert!(output.stdout.is_empty(), "{mode}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            format!(
                "reverie-inguest: installation failed after the fixed syscall gates were \
                 published, so the process ends: {reason}\n"
            ),
            "{mode}: {output:?}"
        );
    }
}

/// Where fixed gates meet the paused clock: a Tool asking for exact deltas
/// under an inherited filter is refused by name, and no page was published.
#[test]
fn the_exact_clock_under_an_inherited_filter_is_refused_before_publication() {
    let binary = env!("CARGO_BIN_EXE_reverie-liteinst-rpc-tool-guest");
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("coordinator.sock");
    let _coordinator = start_coordinator(binary, &socket);
    let mut command = Command::new(binary);
    command.arg("fixed-gate-inherited-exact-clock").arg(&socket);
    let output = bounded_output(command);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        output.stdout,
        b"fixed gate inherited exact clock: refused before publication page=absent\n"
    );
}
