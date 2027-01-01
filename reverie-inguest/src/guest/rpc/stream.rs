//! Byte-stream I/O for the existing shared blocking RPC owner.
//! Native initialization retains its exact scalar mechanism through installation.

use std::io;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::RawFd;
#[cfg(feature = "exec-private-init")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
#[cfg(feature = "exec-private-init")]
use std::path::Path;

#[cfg(feature = "exec-private-init")]
use crate::guest::exec_private::NativeControl;
#[cfg(feature = "exec-private-init")]
use crate::guest::exec_private::NativeGateIoBinding;
use crate::guest::support::raw_result;
use crate::guest::support::tool_callback_active;
use crate::trap::raw_syscall6;

/// Move an owned ordinary coordinator socket into the runtime range, at or
/// above [`crate::guest::protect::RUNTIME_FD_MIN`], above the guest's low
/// descriptors.
///
/// This preserves the same open-file description and connection, setting
/// close-on-exec on its new descriptor. It neither connects nor authenticates a
/// client and does not reserve a protection slot. Call before publishing the
/// coordinator descriptor or wrapping it in an authenticated client. Success
/// drops the original owner exactly once; failure drops it and returns the
/// actual duplication error. Native inherited-gate streams do not use this.
pub fn move_ordinary_coordinator_stream(stream: UnixStream) -> io::Result<UnixStream> {
    // InitialImage placement, which fails rather than keep a low number; the
    // ordinary connection uses `protect::place_runtime_fd`, which falls back.
    // An occupied high descriptor is skipped, never overwritten.
    let reserved_fd = raw_result(unsafe {
        raw_syscall6(
            libc::SYS_fcntl,
            [
                stream.as_raw_fd() as u64,
                libc::F_DUPFD_CLOEXEC as u64,
                crate::guest::protect::RUNTIME_FD_MIN as u64,
                0,
                0,
                0,
            ],
        )
    })? as libc::c_int;
    // SAFETY: successful fcntl returned a fresh descriptor owned only here.
    let reserved_stream = unsafe { UnixStream::from_raw_fd(reserved_fd) };
    drop(stream);
    Ok(reserved_stream)
}

/// One socket retained by the shared client; this adds no wire/admission owner.
pub enum GuestRpcStream {
    /// Existing ordinary socket semantics, including all EOF/error distinctions.
    Ordinary(UnixStream),
    /// Shared-memory SPSC transport (C1). Carries no retained descriptor:
    /// `as_raw_fd` reports -1 and fd placement/relocation do not apply.
    #[cfg(target_os = "linux")]
    Mapped(reverie_rpc_transport::mapped::MappedStream),
    /// Qualified physical native I/O; construction alone is not admission.
    #[cfg(feature = "exec-private-init")]
    Native(NativeGateStream),
}

impl GuestRpcStream {
    /// Transport-selection kind string for
    /// [`reverie_rpc_transport::RpcTransport::require`].
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ordinary(_) => "socket",
            #[cfg(target_os = "linux")]
            Self::Mapped(_) => "mapped",
            #[cfg(feature = "exec-private-init")]
            Self::Native(_) => "socket",
        }
    }

    /// Whether this stream is the mapped transport (no descriptor).
    pub fn is_mapped(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::Mapped(_) => true,
            _ => false,
        }
    }
}

impl From<UnixStream> for GuestRpcStream {
    fn from(stream: UnixStream) -> Self {
        Self::Ordinary(stream)
    }
}

impl GuestRpcStream {
    /// Connect using the inherited scalar gate without publishing its selector.
    /// The same socket must be consumed by the shared Initial/Successor factory.
    ///
    /// # Safety
    /// The actual controlled runner must exclusively own the qualified inherited
    /// page/filter, private Tool FS/stack and protected native control for the
    /// stream's entire lifetime. No Guest or worker may have run. Endpoint
    /// provenance and subsequent one-use admission remain the caller/server's
    /// duty; a packet/path never supplies that authority. The checked mechanism
    /// may not be substituted for `publish_authenticated_control` or a permit.
    #[cfg(feature = "exec-private-init")]
    pub unsafe fn connect_native(path: &Path, control: *mut NativeControl) -> io::Result<Self> {
        let bytes = path.as_os_str().as_bytes();
        let mut address: libc::sockaddr_un = unsafe { core::mem::zeroed() };
        if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (destination, source) in address.sun_path.iter_mut().zip(bytes) {
            *destination = *source as libc::c_char;
        }
        let binding = unsafe { NativeGateIoBinding::bind_bootstrap_io(control)? };
        let fd = {
            let scope = binding.scope();
            unsafe {
                scope.call(
                    libc::SYS_socket,
                    [
                        libc::AF_UNIX as u64,
                        (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                        0,
                        0,
                        0,
                        0,
                    ],
                )
            }
        };
        if fd < 0 {
            return Err(io::Error::from_raw_os_error(-fd as i32));
        }
        if fd > i64::from(i32::MAX) {
            binding.terminal();
        }
        let stream = NativeGateStream {
            fd: fd as i32,
            binding,
        };
        let length = core::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
        let result = {
            let scope = stream.binding.scope();
            unsafe {
                scope.call(
                    libc::SYS_connect,
                    [
                        stream.fd as u64,
                        (&raw const address) as u64,
                        length as u64,
                        0,
                        0,
                        0,
                    ],
                )
            }
        };
        if result != 0 {
            // No request byte was sent. Drop closes this exact owned fd once;
            // do not retry an interrupted/uncertain connect or send a ticket.
            return Err(if result < 0 {
                io::Error::from_raw_os_error(-result as i32)
            } else {
                io::Error::from(io::ErrorKind::InvalidData)
            });
        }
        Ok(Self::Native(stream))
    }
}

impl AsRawFd for GuestRpcStream {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Ordinary(stream) => stream.as_raw_fd(),
            // Mapped streams retain no descriptor by construction.
            #[cfg(target_os = "linux")]
            Self::Mapped(_) => -1,
            #[cfg(feature = "exec-private-init")]
            Self::Native(stream) => stream.fd,
        }
    }
}

impl Read for GuestRpcStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Ordinary(stream) if tool_callback_active() => {
                // SAFETY: this is the runtime-owned socket and a live borrowed
                // buffer during a real Tool callback. Use its private gate so
                // the runtime's own I/O does not recursively raise SIGSYS.
                // Preserve one kernel attempt even for an empty buffer.
                let result = unsafe {
                    raw_syscall6(
                        libc::SYS_recvfrom,
                        [
                            stream.as_raw_fd() as u64,
                            buffer.as_mut_ptr() as u64,
                            buffer.len() as u64,
                            0,
                            0,
                            0,
                        ],
                    )
                };
                raw_result(result).map(|count| count as usize)
            }
            Self::Ordinary(stream) => stream.read(buffer),
            #[cfg(target_os = "linux")]
            Self::Mapped(stream) => stream.read(buffer),
            #[cfg(feature = "exec-private-init")]
            Self::Native(stream) => stream.read(buffer),
        }
    }
}

impl Write for GuestRpcStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Ordinary(stream) if tool_callback_active() => {
                // SAFETY: the owned socket and borrowed bytes stay live for
                // this synchronous Tool call. Match UnixStream's MSG_NOSIGNAL
                // and short/error results; the shared framing owns retries.
                let result = unsafe {
                    raw_syscall6(
                        libc::SYS_sendto,
                        [
                            stream.as_raw_fd() as u64,
                            buffer.as_ptr() as u64,
                            buffer.len() as u64,
                            libc::MSG_NOSIGNAL as u64,
                            0,
                            0,
                        ],
                    )
                };
                raw_result(result).map(|count| count as usize)
            }
            // Outside a callback, libc must still reach guest interception:
            // a guest cannot use the installed accessor's protected socket.
            Self::Ordinary(stream) => stream.write(buffer),
            #[cfg(target_os = "linux")]
            Self::Mapped(stream) => stream.write(buffer),
            #[cfg(feature = "exec-private-init")]
            Self::Native(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Ordinary(stream) => stream.flush(),
            #[cfg(target_os = "linux")]
            Self::Mapped(stream) => stream.flush(),
            #[cfg(feature = "exec-private-init")]
            Self::Native(stream) => stream.flush(),
        }
    }
}

/// Opaque sole fd owner; only the qualified constructor can create this type.
/// No UnixStream/OwnedFd destructor can perform unqualified libc close.
#[cfg(feature = "exec-private-init")]
pub struct NativeGateStream {
    fd: i32,
    binding: NativeGateIoBinding,
}

#[cfg(feature = "exec-private-init")]
impl NativeGateStream {
    fn transfer(&self, pointer: u64, length: usize, sending: bool) -> io::Result<usize> {
        let scope = self.binding.scope();
        if length == 0 {
            return Ok(0);
        }
        let number = if sending {
            libc::SYS_sendto
        } else {
            libc::SYS_recvfrom
        };
        let result = unsafe {
            scope.call(
                number,
                [
                    self.fd as u64,
                    pointer,
                    length as u64,
                    if sending {
                        libc::MSG_NOSIGNAL as u64
                    } else {
                        0
                    },
                    0,
                    0,
                ],
            )
        };
        if result == -i64::from(libc::EINTR) {
            // Shared framing loops retry only the untransferred suffix. This
            // constructs an OS error without querying libc/TLS errno.
            return Err(io::Error::from_raw_os_error(libc::EINTR));
        }
        if result <= 0 || result as u64 > length as u64 {
            // EOF/hard failure must precede request/ACK Vec destruction in the
            // generic factory. A caller guard would run too late.
            self.binding.terminal();
        }
        Ok(result as usize)
    }
}

#[cfg(feature = "exec-private-init")]
impl Read for NativeGateStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.transfer(buffer.as_mut_ptr() as u64, buffer.len(), false)
    }
}

#[cfg(feature = "exec-private-init")]
impl Write for NativeGateStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.transfer(buffer.as_ptr() as u64, buffer.len(), true)
    }

    fn flush(&mut self) -> io::Result<()> {
        // The scope checks and its destructor use direct gate queries only.
        // No allocation or syscall through libc separates final write/read.
        let _scope = self.binding.scope();
        Ok(())
    }
}

#[cfg(feature = "exec-private-init")]
impl Drop for NativeGateStream {
    fn drop(&mut self) {
        let scope = self.binding.scope();
        let result = unsafe { scope.call(libc::SYS_close, [self.fd as u64, 0, 0, 0, 0, 0]) };
        if result != 0 {
            // Never retry close: the descriptor may already have been retired.
            self.binding.terminal();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each exact test runs alone in a subprocess: descriptor-number and rlimit
    // checks must not race other tests opening descriptors in the same process.
    fn isolated_coordinator_move_test(name: &str, body: impl FnOnce()) {
        const CHILD: &str = "REVERIE_ORDINARY_COORDINATOR_MOVE_TEST";
        if std::env::var(CHILD).ok().as_deref() == Some(name) {
            body();
            return;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture", name])
            .env(CHILD, name)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let output = child.wait_with_output().unwrap();
                assert!(
                    status.success(),
                    "{status}: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .lines()
                        .any(|line| line == format!("test {name} ... ok")),
                    "selected relocation control did not execute: {}",
                    String::from_utf8_lossy(&output.stdout)
                );
                return;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                let status = child.wait().unwrap();
                panic!("coordinator relocation control exceeded its bound: {status}");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[derive(Default)]
    struct OrdinaryConnectionModel;

    #[reverie::tool]
    impl reverie::GlobalTool for OrdinaryConnectionModel {
        type Request = u64;
        type Response = u64;
        type Config = u64;

        async fn receive_rpc(&self, _: reverie::Pid, request: u64) -> u64 {
            request
        }
    }

    #[test]
    fn ordinary_coordinator_connect_and_rpc_do_not_require_high_descriptors() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::ordinary_coordinator_connect_and_rpc_do_not_require_high_descriptors",
            || {
                use std::os::unix::net::UnixListener;
                use std::time::Duration;

                use reverie::GlobalRPC;
                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::encode;

                // The production connection must work below the opt-in move's
                // minimum. The existing high-FD move error control separately
                // requires the real EINVAL under this same soft limit.
                let mut original = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: only this isolated subprocess changes its soft limit.
                assert_eq!(
                    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut original) },
                    0
                );
                assert!(original.rlim_max >= 1024);
                let restricted = libc::rlimit {
                    rlim_cur: 1024,
                    rlim_max: original.rlim_max,
                };
                assert_eq!(
                    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &restricted) },
                    0
                );
                let mut actual = original;
                assert_eq!(
                    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut actual) },
                    0
                );
                assert_eq!(actual.rlim_cur, 1024);
                assert_eq!(actual.rlim_max, original.rlim_max);

                let directory =
                    std::env::temp_dir().join(format!("ordinary-rpc-lowfd-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                // Keep the socket inside the caller's TMPDIR even when its
                // literal pathname exceeds sockaddr_un's bounded sun_path.
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                // SAFETY: gettid reads the actual test thread identity.
                let tid = reverie::Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
                let peer = std::thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let config = encode(&73_u64).unwrap();
                    socket
                        .write_all(&(config.len() as u32).to_be_bytes())
                        .unwrap();
                    socket.write_all(&config).unwrap();
                    let expected = encode(&RequestEnvelope {
                        from: tid,
                        request: 19_u64,
                    })
                    .unwrap();
                    let mut prefix = [0; 4];
                    socket.read_exact(&mut prefix).unwrap();
                    assert_eq!(u32::from_be_bytes(prefix) as usize, expected.len());
                    let mut request = vec![0; expected.len()];
                    socket.read_exact(&mut request).unwrap();
                    assert_eq!(request, expected);
                    let response = encode(&91_u64).unwrap();
                    socket
                        .write_all(&(response.len() as u32).to_be_bytes())
                        .unwrap();
                    socket.write_all(&response).unwrap();
                    assert_eq!(socket.read(&mut [0]).unwrap(), 0);
                });
                let rpc = crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                    &path,
                    |_, _| panic!("ordinary connection unexpectedly reconnected"),
                )
                .unwrap();
                assert!((0..1024).contains(&rpc.raw_fd()));
                assert_eq!(*rpc.config(), 73);
                assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                drop(rpc);
                peer.join().unwrap();
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
                assert_eq!(
                    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &original) },
                    0
                );
            },
        );
    }

    /// A coordinator connection the runtime moves off its number for a guest
    /// call (CoordinatorRpc::relocate, as protect::relocate_runtime_fd uses it)
    /// answers the next request on its new number, with the old one closed,
    /// and is recorded there as the coordinator's. A relocation while a
    /// request of this process holds the connection refuses (EBUSY) rather
    /// than wait for itself.
    #[test]
    fn a_relocated_coordinator_connection_answers_the_next_request() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::a_relocated_coordinator_connection_answers_the_next_request",
            || {
                use std::os::unix::net::UnixListener;
                use std::time::Duration;

                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::encode;

                let directory = std::env::temp_dir()
                    .join(format!("ordinary-rpc-relocate-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                // SAFETY: gettid reads the actual test thread identity.
                let tid = reverie::Pid::from_raw(unsafe { libc::syscall(libc::SYS_gettid) } as i32);
                let peer = std::thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let send = |socket: &mut UnixStream, bytes: Vec<u8>| {
                        socket
                            .write_all(&(bytes.len() as u32).to_be_bytes())
                            .unwrap();
                        socket.write_all(&bytes).unwrap();
                    };
                    send(&mut socket, encode(&73_u64).unwrap());
                    for (request, response) in [(19_u64, 91_u64), (23, 97)] {
                        let expected = encode(&RequestEnvelope { from: tid, request }).unwrap();
                        let mut prefix = [0; 4];
                        socket.read_exact(&mut prefix).unwrap();
                        assert_eq!(u32::from_be_bytes(prefix) as usize, expected.len());
                        let mut received = vec![0; expected.len()];
                        socket.read_exact(&mut received).unwrap();
                        assert_eq!(received, expected);
                        send(&mut socket, encode(&response).unwrap());
                    }
                    assert_eq!(socket.read(&mut [0]).unwrap(), 0);
                });
                let rpc = crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                    &path,
                    |_, _| panic!("ordinary connection unexpectedly reconnected"),
                )
                .unwrap();
                let from = rpc.raw_fd();
                crate::guest::protect::reserve_coordinator_fd(from).unwrap();
                assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                {
                    let conn = rpc.thread_connection();
                    let _in_flight = conn.lock();
                    assert_eq!(
                        rpc.relocate(from).unwrap_err().raw_os_error(),
                        Some(libc::EBUSY)
                    );
                }
                assert_eq!(rpc.raw_fd(), from, "a refused relocation moves nothing");
                let moved = rpc.relocate(from).unwrap();
                assert_ne!(moved, from);
                assert_eq!(rpc.raw_fd(), moved);
                assert_eq!(crate::guest::protect::coordinator_fd(), Some(moved));
                // The caller closes the old number, as relocate_runtime_fd does.
                // SAFETY: `from` is owned by no one after the relocation.
                unsafe { raw_syscall6(libc::SYS_close, [from as u64, 0, 0, 0, 0, 0]) };
                assert_eq!(rpc.send_blocking_unless_in_flight(23).unwrap(), 97);
                drop(rpc);
                peer.join().unwrap();
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
            },
        );
    }

    /// Two guest threads get independent coordinator connections: the
    /// server reads both requests (one per connection, stamped with the
    /// sending thread's tid) before replying to either, so a single
    /// shared blocking connection would serialize or deadlock them.
    #[test]
    fn per_thread_coordinator_connections_block_independently() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::per_thread_coordinator_connections_block_independently",
            || {
                use std::os::unix::net::UnixListener;
                use std::time::Duration;

                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::decode;
                use reverie_rpc_transport::codec::encode;

                let directory = std::env::temp_dir()
                    .join(format!("ordinary-rpc-threads-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                let peer = std::thread::spawn(move || {
                    // Three connections arrive: the root thread's (opened
                    // by CoordinatorRpc::connect, never sends here) and
                    // one per worker thread. Config goes to all three;
                    // requests are read from the two worker sockets.
                    let mut sockets = Vec::new();
                    for _ in 0..3 {
                        let (mut socket, _) = listener.accept().unwrap();
                        socket
                            .set_read_timeout(Some(Duration::from_secs(10)))
                            .unwrap();
                        socket
                            .set_write_timeout(Some(Duration::from_secs(10)))
                            .unwrap();
                        let config = encode(&73_u64).unwrap();
                        socket
                            .write_all(&(config.len() as u32).to_be_bytes())
                            .unwrap();
                        socket.write_all(&config).unwrap();
                        sockets.push(socket);
                    }
                    // Read BOTH worker requests before replying to
                    // either: with a single shared connection the second
                    // request could never be stamped by its own thread,
                    // and with one connection lock the second sender
                    // would never send.
                    let mut from_tids = Vec::new();
                    for socket in &mut sockets[1..] {
                        let mut prefix = [0; 4];
                        socket.read_exact(&mut prefix).unwrap();
                        let mut bytes = vec![0; u32::from_be_bytes(prefix) as usize];
                        socket.read_exact(&mut bytes).unwrap();
                        let envelope: RequestEnvelope<u64> = decode(&bytes).unwrap();
                        assert_eq!(envelope.request, 19);
                        from_tids.push(envelope.from.as_raw());
                    }
                    for socket in &mut sockets[1..] {
                        let response = encode(&91_u64).unwrap();
                        socket
                            .write_all(&(response.len() as u32).to_be_bytes())
                            .unwrap();
                        socket.write_all(&response).unwrap();
                    }
                    from_tids
                });
                let rpc = std::sync::Arc::new(
                    crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                        &path,
                        |_, _| panic!("ordinary connection unexpectedly reconnected"),
                    )
                    .unwrap(),
                );
                // Join handles keep (my tid, result) per worker thread,
                // so a line that outlives its scope variable keeps the
                // borrow checker from conflating the two `let`.
                let work = |rpc: std::sync::Arc<
                    crate::guest::rpc::CoordinatorRpc<OrdinaryConnectionModel>,
                >| {
                    move || {
                        let my_tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                        let result = rpc.send_blocking_unless_in_flight(19).unwrap();
                        (my_tid, result)
                    }
                };
                let first = std::thread::spawn(work(rpc.clone()));
                let second = std::thread::spawn(work(rpc.clone()));
                let mut got: Vec<(i32, u64)> = vec![first.join().unwrap(), second.join().unwrap()];
                got.sort_unstable();
                assert!(got.iter().all(|(_, result)| *result == 91));
                let mut from_tids = peer.join().unwrap();
                from_tids.sort_unstable();
                let want: Vec<i32> = got.iter().map(|(tid, _)| *tid).collect();
                assert_eq!(from_tids, want, "each request carried its own thread's tid");
                drop(rpc);
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
            },
        );
    }

    /// Regression witness for the W7 review MEDIUM: a sibling connection
    /// whose lock state was copied mid-exchange by fork must still be
    /// closed by the drain (via the lock-free descriptor mirror), and
    /// must not keep a stale protected-fd record.
    #[test]
    fn fork_drain_closes_copied_locked_connection() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::fork_drain_closes_copied_locked_connection",
            || {
                use std::os::unix::net::UnixListener;
                use std::time::Duration;

                use reverie_rpc_transport::codec::encode;

                let directory =
                    std::env::temp_dir().join(format!("ordinary-rpc-drain-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                let peer = std::thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    let config = encode(&73_u64).unwrap();
                    socket
                        .write_all(&(config.len() as u32).to_be_bytes())
                        .unwrap();
                    socket.write_all(&config).unwrap();
                    // Hold the socket open until the test body ends.
                    std::thread::sleep(Duration::from_secs(2));
                });
                let rpc = crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                    &path,
                    |_, _| panic!("ordinary connection unexpectedly reconnected"),
                )
                .unwrap();
                let root_tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                // Lock the (only) connection and drain it as a sibling of
                // an unrelated keep tid: the drain treats every entry the
                // same, and the held lock is exactly the copied
                // mid-exchange shape a fork produces.
                let root = rpc.thread_connection();
                let fd = root.fd();
                assert!(fd >= 0);
                crate::guest::protect::register_coordinator_conn_fd(fd).unwrap();
                let guard = root.lock();
                let drained = rpc.connection.ordinary().drain_except(root_tid + 999);
                assert_eq!(drained.len(), 1);
                crate::guest::rpc::close_drained_connections(drained);
                // Closed despite the copied lock being held, and no
                // protected-fd record remains.
                assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
                assert!(!crate::guest::protect::is_runtime_owned_fd(fd));
                drop(guard);
                peer.join().unwrap();
                drop(rpc);
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
            },
        );
    }

    /// Thread exit closes exactly that thread's connection: its
    /// descriptor is closed, the root connection keeps answering, and a
    /// repeated close on the exiting thread is a no-op. (The abort this
    /// guards against -- std dropping the stream through libc under the
    /// guest filter -- needs the liteinst node suites to reproduce;
    /// this pins the close semantics themselves.)
    #[test]
    fn close_current_thread_closes_only_the_callers_connection() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::close_current_thread_closes_only_the_callers_connection",
            || {
                use std::os::unix::net::UnixListener;
                use std::time::Duration;

                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::decode;
                use reverie_rpc_transport::codec::encode;

                let directory = std::env::temp_dir()
                    .join(format!("ordinary-rpc-close-thread-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                // Two connects arrive: root, then the worker's. Each
                // handler sends config, then answers requests until EOF.
                let peer = std::thread::spawn(move || {
                    let mut handlers = Vec::new();
                    for _ in 0..2 {
                        let (mut socket, _) = listener.accept().unwrap();
                        socket
                            .set_read_timeout(Some(Duration::from_secs(10)))
                            .unwrap();
                        handlers.push(std::thread::spawn(move || {
                            let config = encode(&73_u64).unwrap();
                            socket
                                .write_all(&(config.len() as u32).to_be_bytes())
                                .unwrap();
                            socket.write_all(&config).unwrap();
                            loop {
                                let mut prefix = [0; 4];
                                if socket.read_exact(&mut prefix).is_err() {
                                    return;
                                }
                                let mut bytes = vec![0; u32::from_be_bytes(prefix) as usize];
                                socket.read_exact(&mut bytes).unwrap();
                                let envelope: RequestEnvelope<u64> = decode(&bytes).unwrap();
                                assert_eq!(envelope.request, 19);
                                let response = encode(&91_u64).unwrap();
                                socket
                                    .write_all(&(response.len() as u32).to_be_bytes())
                                    .unwrap();
                                socket.write_all(&response).unwrap();
                            }
                        }));
                    }
                    for handler in handlers {
                        handler.join().unwrap();
                    }
                });
                let rpc = std::sync::Arc::new(
                    crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                        &path,
                        crate::guest::protect::replace_coordinator_fd,
                    )
                    .unwrap(),
                );
                crate::guest::protect::reserve_coordinator_fd(rpc.raw_fd()).unwrap();
                let root_fd = rpc.raw_fd();
                let worker_rpc = rpc.clone();
                let worker_fd = std::thread::spawn(move || {
                    assert_eq!(worker_rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                    let fd = worker_rpc
                        .connection
                        .ordinary()
                        .snapshot()
                        .iter()
                        .map(|connection| connection.fd())
                        .find(|fd| *fd != root_fd)
                        .expect("worker connection recorded");
                    worker_rpc.close_current_thread();
                    // A repeated close on the same thread is a no-op.
                    worker_rpc.close_current_thread();
                    fd
                })
                .join()
                .unwrap();
                // The worker's descriptor is closed; the root survives and
                // still answers.
                assert_eq!(unsafe { libc::fcntl(worker_fd, libc::F_GETFD) }, -1);
                assert_ne!(unsafe { libc::fcntl(root_fd, libc::F_GETFD) }, -1);
                assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                rpc.close_current_thread();
                assert_eq!(unsafe { libc::fcntl(root_fd, libc::F_GETFD) }, -1);
                peer.join().unwrap();
                drop(rpc);
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
            },
        );
    }

    /// Real-fork regression (W7 P2): in the child, the first send must
    /// drain and close every inherited connection copy (root and
    /// sibling) and rebind the root descriptor record to the child's
    /// fresh connection, instead of opening a fresh per-thread
    /// connection beside the inherited ones (which leaks the parent's
    /// sockets and leaves the root record naming a dead copy).
    #[test]
    fn fork_child_drains_inherited_connections_and_rebinds_root() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::fork_child_drains_inherited_connections_and_rebinds_root",
            || {
                use std::os::unix::net::UnixListener;
                use std::time::Duration;

                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::decode;
                use reverie_rpc_transport::codec::encode;

                let directory =
                    std::env::temp_dir().join(format!("ordinary-rpc-fork-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                // Sequential server: config each accepted connection,
                // then answer one request per connection, in accept
                // order (root handshake, worker request, child request).
                let peer = std::thread::spawn(move || {
                    // One handler thread per accepted connection: each
                    // sends config, then answers at most one request.
                    // (Sequential handling would deadlock the test: the
                    // sibling's reply must arrive before the fork, while
                    // the child's connection is only accepted after it.)
                    // Five connects arrive: root, sibling, the fork
                    // child's newborn thread, the fork child's rebound
                    // root, grandchild.
                    let mut handlers = Vec::new();
                    for index in 0..5 {
                        let (mut socket, _) = listener.accept().unwrap();
                        socket
                            .set_read_timeout(Some(Duration::from_secs(10)))
                            .unwrap();
                        handlers.push(std::thread::spawn(move || {
                            let config = encode(&73_u64).unwrap();
                            socket
                                .write_all(&(config.len() as u32).to_be_bytes())
                                .unwrap();
                            socket.write_all(&config).unwrap();
                            // The root connection never sends; do not wait
                            // out a read timeout on it (the isolated
                            // harness kills the whole test at 5 seconds).
                            if index == 0 {
                                return;
                            }
                            let mut prefix = [0; 4];
                            if socket.read_exact(&mut prefix).is_ok() {
                                let mut bytes = vec![0; u32::from_be_bytes(prefix) as usize];
                                socket.read_exact(&mut bytes).unwrap();
                                let envelope: RequestEnvelope<u64> = decode(&bytes).unwrap();
                                assert_eq!(envelope.request, 19);
                                let response = encode(&91_u64).unwrap();
                                socket
                                    .write_all(&(response.len() as u32).to_be_bytes())
                                    .unwrap();
                                socket.write_all(&response).unwrap();
                            }
                        }));
                    }
                    for handler in handlers {
                        handler.join().unwrap();
                    }
                });
                let rpc = std::sync::Arc::new(
                    crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                        &path,
                        crate::guest::protect::replace_coordinator_fd,
                    )
                    .unwrap(),
                );
                crate::guest::protect::reserve_coordinator_fd(rpc.raw_fd()).unwrap();
                let root_fd = rpc.raw_fd();
                // A sibling thread opens the second connection.
                let sibling_rpc = rpc.clone();
                let sibling = std::thread::spawn(move || {
                    assert_eq!(sibling_rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                });
                sibling.join().unwrap();
                let sibling_fd = rpc
                    .connection
                    .ordinary()
                    .snapshot()
                    .iter()
                    .map(|connection| connection.fd())
                    .find(|fd| *fd != root_fd)
                    .expect("sibling connection recorded");
                // The sibling socket's cookie survives number reuse, so
                // the child can prove the copy itself is closed.
                let sibling_cookie = {
                    let mut cookie = 0u64;
                    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
                    assert_eq!(
                        unsafe {
                            libc::getsockopt(
                                sibling_fd,
                                libc::SOL_SOCKET,
                                libc::SO_COOKIE,
                                (&mut cookie as *mut u64).cast(),
                                &mut len,
                            )
                        },
                        0
                    );
                    cookie
                };
                // SAFETY: fork with no other live test threads (sibling
                // joined above); the child exits by _exit below.
                let forked = unsafe { libc::fork() };
                assert!(
                    forked >= 0,
                    "fork failed: {}",
                    std::io::Error::last_os_error()
                );
                if forked == 0 {
                    // Child: host fork paths call this first thing.
                    super::super::note_fork_in_child();
                    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        // A newborn thread sending first performs the
                        // reset: it must open its own connection, not
                        // adopt the inherited root entry, which is
                        // rekeyed to the leader (this thread) whoever
                        // resets.
                        let newborn_rpc = rpc.clone();
                        let newborn_fd = std::thread::spawn(move || {
                            assert_eq!(newborn_rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                            newborn_rpc.thread_connection().fd()
                        })
                        .join()
                        .unwrap();
                        // At the reset boundary (the newborn's send ran
                        // it): the sibling copy is drained and closed
                        // (proved by cookie: the newborn's socket may
                        // already reuse the sibling's number), every
                        // inherited connection object is forgotten
                        // without being locked (the root may have been
                        // copied mid-exchange), the inherited root
                        // descriptor stays open as the pending rebind,
                        // and the newborn has its own connection.
                        rpc.fork_child_reset_if_needed();
                        for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
                            let Ok(fd) = entry
                                .unwrap()
                                .file_name()
                                .to_string_lossy()
                                .parse::<libc::c_int>()
                            else {
                                continue;
                            };
                            let mut cookie = 0u64;
                            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
                            if unsafe {
                                libc::getsockopt(
                                    fd,
                                    libc::SOL_SOCKET,
                                    libc::SO_COOKIE,
                                    (&mut cookie as *mut u64).cast(),
                                    &mut len,
                                )
                            } == 0
                            {
                                assert_ne!(cookie, sibling_cookie);
                            }
                        }
                        let remaining: Vec<_> = rpc
                            .connection
                            .ordinary()
                            .snapshot()
                            .iter()
                            .map(|connection| connection.fd())
                            .collect();
                        assert_eq!(remaining, vec![newborn_fd]);
                        assert_ne!(unsafe { libc::fcntl(root_fd, libc::F_GETFD) }, -1);
                        assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                        // The leader's own connection is the rebound root.
                        assert_eq!(rpc.thread_connection().fd(), rpc.raw_fd());
                        // The rebind opened its socket before closing
                        // the inherited root copy, so the new root number
                        // differs from root_fd, the record moved off
                        // root_fd, and the inherited number is closed.
                        assert_ne!(rpc.raw_fd(), root_fd);
                        assert_eq!(crate::guest::protect::coordinator_fd(), Some(rpc.raw_fd()));
                        assert_eq!(unsafe { libc::fcntl(root_fd, libc::F_GETFD) }, -1);
                        // Second fork level: the grandchild inherits this
                        // child's completed reset record. Completion that
                        // does not change across fork (e.g. a plain bool)
                        // makes the grandchild skip its own reset:
                        // it would open a fresh connection on the map miss,
                        // leak this child's root socket copy, and leave the
                        // root record pointing at it.
                        let child_root_fd = rpc.raw_fd();
                        // SAFETY: fork with no other live threads in this
                        // child; the grandchild exits by _exit below.
                        let grandchild = unsafe { libc::fork() };
                        assert!(grandchild >= 0, "second fork failed");
                        if grandchild == 0 {
                            super::super::note_fork_in_child();
                            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                // Reset runs again for this pid: the
                                // inherited (child) root descriptor is
                                // kept open as the pending rebind.
                                rpc.fork_child_reset_if_needed();
                                assert_ne!(
                                    unsafe { libc::fcntl(child_root_fd, libc::F_GETFD) },
                                    -1
                                );
                                assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                                // Reconnect rebound the root and
                                // closed the inherited copy.
                                assert_ne!(rpc.raw_fd(), child_root_fd);
                                assert_eq!(
                                    crate::guest::protect::coordinator_fd(),
                                    Some(rpc.raw_fd())
                                );
                                assert_eq!(
                                    unsafe { libc::fcntl(child_root_fd, libc::F_GETFD) },
                                    -1
                                );
                            }));
                            // SAFETY: _exit avoids inherited atexit state.
                            unsafe { libc::_exit(if ok.is_ok() { 0 } else { 71 }) };
                        }
                        let mut gc_status = 0;
                        // SAFETY: `grandchild` is this child's direct child.
                        assert_eq!(
                            unsafe { libc::waitpid(grandchild, &mut gc_status, 0) },
                            grandchild
                        );
                        assert!(
                            libc::WIFEXITED(gc_status) && libc::WEXITSTATUS(gc_status) == 0,
                            "fork grandchild failed with status {gc_status:#x}"
                        );
                    }));
                    // SAFETY: _exit avoids parent atexit/flush state.
                    unsafe { libc::_exit(if ok.is_ok() { 0 } else { 71 }) };
                }
                let mut status = 0;
                // SAFETY: `forked` is this test's direct child.
                assert_eq!(unsafe { libc::waitpid(forked, &mut status, 0) }, forked);
                assert!(
                    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                    "fork child failed with status {status:#x}"
                );
                // The parent's own connections are untouched.
                assert_ne!(unsafe { libc::fcntl(root_fd, libc::F_GETFD) }, -1);
                peer.join().unwrap();
                drop(rpc);
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
            },
        );
    }

    /// A fork child opens its own connection even when its pid is its parent's,
    /// as it is when pid 1 of one PID namespace forks pid 1 of a new one. This
    /// process stands for both generations of that line: it notes two forks
    /// while its pid stays the same.
    #[test]
    fn a_fork_child_with_its_parents_pid_opens_its_own_connection() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::a_fork_child_with_its_parents_pid_opens_its_own_connection",
            || {
                use std::os::unix::net::UnixListener;

                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::decode;
                use reverie_rpc_transport::codec::encode;

                let directory = std::env::temp_dir()
                    .join(format!("ordinary-rpc-same-pid-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                // Answers every request with its connection's number, in
                // accept order, until that connection closes.
                std::thread::spawn(move || {
                    for number in 0..=u64::MAX {
                        let (mut socket, _) = listener.accept().unwrap();
                        std::thread::spawn(move || {
                            let mut send = |bytes: Vec<u8>| {
                                let length = (bytes.len() as u32).to_be_bytes();
                                socket.write_all(&length).unwrap();
                                socket.write_all(&bytes).unwrap();
                                let mut prefix = [0; 4];
                                socket.read_exact(&mut prefix).ok()?;
                                let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
                                socket.read_exact(&mut request).ok()?;
                                let envelope: RequestEnvelope<u64> = decode(&request).unwrap();
                                Some(envelope.request)
                            };
                            let mut next = send(encode(&73_u64).unwrap());
                            while next.is_some() {
                                next = send(encode(&number).unwrap());
                            }
                        });
                    }
                });
                let rpc = crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                    &path,
                    crate::guest::protect::replace_coordinator_fd,
                )
                .unwrap();
                crate::guest::protect::reserve_coordinator_fd(rpc.raw_fd()).unwrap();
                let answers = [0, 1, 2].map(|fork| {
                    if fork > 0 {
                        super::super::note_fork_in_child();
                    }
                    // Twice: one fork costs one connection, not one a request.
                    [19, 19].map(|request| rpc.send_blocking_unless_in_flight(request).unwrap())
                });
                assert_eq!(
                    answers,
                    [[0, 0], [1, 1], [2, 2]],
                    "each fork's requests must go out on that fork's own connection"
                );
                std::fs::remove_dir_all(&directory).unwrap();
            },
        );
    }

    /// A coordinator that answers every request with its connection's number, in
    /// accept order. Returns its directory, that directory's descriptor (the
    /// socket path goes through it) and the socket path.
    fn numbering_coordinator() -> (std::path::PathBuf, std::fs::File, std::path::PathBuf) {
        use reverie_rpc_transport::RequestEnvelope;
        use reverie_rpc_transport::codec::decode;
        use reverie_rpc_transport::codec::encode;
        let directory = std::env::temp_dir().join(format!("rpc-order-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let owner = std::fs::File::open(&directory).unwrap();
        let path = std::path::PathBuf::from(format!("/proc/self/fd/{}/socket", owner.as_raw_fd()));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            for number in 0..=u64::MAX {
                let (mut socket, _) = listener.accept().unwrap();
                std::thread::spawn(move || {
                    let mut send = |bytes: Vec<u8>| {
                        socket.write_all(&(bytes.len() as u32).to_be_bytes()).ok()?;
                        socket.write_all(&bytes).ok()?;
                        let mut prefix = [0; 4];
                        socket.read_exact(&mut prefix).ok()?;
                        let mut request = vec![0; u32::from_be_bytes(prefix) as usize];
                        socket.read_exact(&mut request).ok()?;
                        let envelope: RequestEnvelope<u64> = decode(&request).unwrap();
                        Some(envelope.request)
                    };
                    let mut next = send(encode(&73_u64).unwrap());
                    while next.is_some() {
                        next = send(encode(&number).unwrap());
                    }
                });
            }
        });
        (directory, owner, path)
    }

    /// A handle must not record the fork before the inherited map is replaced:
    /// a second thread that read the new count then would use that map. This
    /// doesn't cover the reset's later steps; the store comes after those too.
    #[test]
    fn a_handle_records_the_fork_only_after_its_reset_is_complete() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::a_handle_records_the_fork_only_after_its_reset_is_complete",
            || {
                let (directory, _owner, path) = numbering_coordinator();
                let rpc = std::sync::Arc::new(
                    crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                        &path,
                        crate::guest::protect::replace_coordinator_fd,
                    )
                    .unwrap(),
                );
                crate::guest::protect::reserve_coordinator_fd(rpc.raw_fd()).unwrap();
                super::super::note_fork_in_child();
                // The reset has to take this lock to replace the map, so the
                // first thread stops inside it.
                let map = rpc.connection.ordinary().by_tid.lock();
                let first = {
                    let rpc = std::sync::Arc::clone(&rpc);
                    std::thread::spawn(move || rpc.fork_child_reset_if_needed())
                };
                while rpc.fork_reset.try_lock().is_some() {
                    std::thread::yield_now();
                }
                // Time for a wrong order to show; a right one passes however
                // long this takes.
                std::thread::sleep(std::time::Duration::from_millis(50));
                assert!(
                    rpc.owed_fork_generation().is_some(),
                    "the reset was recorded before the inherited map was gone"
                );
                drop(map);
                first.join().unwrap();
                assert!(rpc.owed_fork_generation().is_none());
                std::fs::remove_dir_all(&directory).unwrap();
            },
        );
    }

    /// Regression (W7 respin BLOCKING 1): a non-root thread forks
    /// while the root thread is parked inside a real exchange,
    /// holding the root connection's lock. The child leader's first
    /// send must complete without ever locking the inherited root
    /// connection (rekeying and locking it deadlocked ~250/269 forks
    /// in the reviewers' probes).
    #[test]
    fn fork_child_never_locks_inherited_root_connection() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::fork_child_never_locks_inherited_root_connection",
            || {
                use std::os::unix::net::UnixListener;
                use std::sync::atomic::AtomicBool;
                use std::sync::atomic::Ordering;
                use std::time::Duration;

                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::decode;
                use reverie_rpc_transport::codec::encode;

                let directory = std::env::temp_dir()
                    .join(format!("ordinary-rpc-root-parked-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                let root_parked = std::sync::Arc::new(AtomicBool::new(false));
                let release_root = std::sync::Arc::new(AtomicBool::new(false));
                let peer = {
                    let root_parked = std::sync::Arc::clone(&root_parked);
                    let release_root = std::sync::Arc::clone(&release_root);
                    std::thread::spawn(move || {
                        // Two connects: the root, then the fork child's
                        // rebound root. The root's one reply is held
                        // until the test releases it.
                        let mut handlers = Vec::new();
                        for index in 0..2 {
                            let (mut socket, _) = listener.accept().unwrap();
                            socket
                                .set_read_timeout(Some(Duration::from_secs(10)))
                                .unwrap();
                            let root_parked = std::sync::Arc::clone(&root_parked);
                            let release_root = std::sync::Arc::clone(&release_root);
                            handlers.push(std::thread::spawn(move || {
                                let config = encode(&73_u64).unwrap();
                                socket
                                    .write_all(&(config.len() as u32).to_be_bytes())
                                    .unwrap();
                                socket.write_all(&config).unwrap();
                                let mut prefix = [0; 4];
                                if socket.read_exact(&mut prefix).is_err() {
                                    return;
                                }
                                let mut bytes = vec![0; u32::from_be_bytes(prefix) as usize];
                                socket.read_exact(&mut bytes).unwrap();
                                let envelope: RequestEnvelope<u64> = decode(&bytes).unwrap();
                                assert_eq!(envelope.request, 19);
                                if index == 0 {
                                    root_parked.store(true, Ordering::Release);
                                    while !release_root.load(Ordering::Acquire) {
                                        std::thread::sleep(Duration::from_millis(2));
                                    }
                                }
                                let response = encode(&91_u64).unwrap();
                                socket
                                    .write_all(&(response.len() as u32).to_be_bytes())
                                    .unwrap();
                                socket.write_all(&response).unwrap();
                            }));
                        }
                        for handler in handlers {
                            handler.join().unwrap();
                        }
                    })
                };
                let rpc = std::sync::Arc::new(
                    crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                        &path,
                        crate::guest::protect::replace_coordinator_fd,
                    )
                    .unwrap(),
                );
                crate::guest::protect::reserve_coordinator_fd(rpc.raw_fd()).unwrap();
                // The forker is a NON-root thread which has never sent.
                // It forks once the root request is parked at the peer.
                let forker = {
                    let rpc = std::sync::Arc::clone(&rpc);
                    let root_parked = std::sync::Arc::clone(&root_parked);
                    let release_root = std::sync::Arc::clone(&release_root);
                    std::thread::spawn(move || {
                        while !root_parked.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        // SAFETY: fork with the root thread parked in
                        // its exchange; the child _exits below.
                        let child = unsafe { libc::fork() };
                        assert!(child >= 0, "fork failed");
                        if child == 0 {
                            super::super::note_fork_in_child();
                            // SAFETY: as in finish_fork_child — this
                            // child is single-threaded here and holds
                            // none of the registry locks.
                            unsafe { rpc.reinit_after_fork() };
                            let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                            }));
                            // SAFETY: _exit avoids inherited state.
                            unsafe { libc::_exit(if ok.is_ok() { 0 } else { 71 }) };
                        }
                        let deadline = std::time::Instant::now() + Duration::from_millis(3500);
                        let status = loop {
                            let mut status = 0;
                            // SAFETY: `child` is this thread's child.
                            if unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } == child
                            {
                                break status;
                            }
                            if std::time::Instant::now() >= deadline {
                                // SAFETY: killing this thread's child.
                                unsafe { libc::kill(child, libc::SIGKILL) };
                                // SAFETY: reaping this thread's child.
                                unsafe { libc::waitpid(child, &mut status, 0) };
                                break -1;
                            }
                            std::thread::sleep(Duration::from_millis(2));
                        };
                        release_root.store(true, Ordering::Release);
                        status
                    })
                };
                // Root send parks inside the exchange, holding the root
                // connection lock; the forker releases it after the
                // child finishes.
                assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                let status = forker.join().unwrap();
                assert!(
                    status >= 0 && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                    "fork child deadlocked or failed with status {status:#x}"
                );
                peer.join().unwrap();
                drop(rpc);
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
            },
        );
    }

    /// Multi-threaded fork stress (W7 respin): while sibling threads
    /// churn per-thread connections (send, close, reopen — registry
    /// inserts/removes and exchanges in flight), repeated real forks
    /// produce children that reset, send on the leader and on a
    /// newborn thread, and exit — each reaped under a hang deadline.
    #[test]
    fn multithreaded_fork_stress_children_reset_and_send() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::multithreaded_fork_stress_children_reset_and_send",
            || {
                use std::os::unix::net::UnixListener;
                use std::sync::atomic::AtomicBool;
                use std::sync::atomic::AtomicU64;
                use std::sync::atomic::Ordering;
                use std::time::Duration;

                use reverie_rpc_transport::RequestEnvelope;
                use reverie_rpc_transport::codec::decode;
                use reverie_rpc_transport::codec::encode;

                let directory = std::env::temp_dir()
                    .join(format!("ordinary-rpc-fork-stress-{}", std::process::id()));
                std::fs::create_dir(&directory).unwrap();
                let directory_owner = std::fs::File::open(&directory).unwrap();
                let path = std::path::PathBuf::from(format!(
                    "/proc/self/fd/{}/socket",
                    directory_owner.as_raw_fd()
                ));
                let listener = UnixListener::bind(&path).unwrap();
                // Accept loop: one handler per connection, answering
                // until EOF. Detached; the isolated subprocess exits
                // with the test.
                std::thread::spawn(move || {
                    while let Ok((mut socket, _)) = listener.accept() {
                        socket
                            .set_read_timeout(Some(Duration::from_secs(10)))
                            .unwrap();
                        std::thread::spawn(move || {
                            let config = encode(&73_u64).unwrap();
                            socket
                                .write_all(&(config.len() as u32).to_be_bytes())
                                .unwrap();
                            socket.write_all(&config).unwrap();
                            loop {
                                let mut prefix = [0; 4];
                                if socket.read_exact(&mut prefix).is_err() {
                                    return;
                                }
                                let mut bytes = vec![0; u32::from_be_bytes(prefix) as usize];
                                if socket.read_exact(&mut bytes).is_err() {
                                    return;
                                }
                                let envelope: RequestEnvelope<u64> = decode(&bytes).unwrap();
                                assert_eq!(envelope.request, 19);
                                let response = encode(&91_u64).unwrap();
                                socket
                                    .write_all(&(response.len() as u32).to_be_bytes())
                                    .unwrap();
                                socket.write_all(&response).unwrap();
                            }
                        });
                    }
                });
                let rpc = std::sync::Arc::new(
                    crate::guest::rpc::CoordinatorRpc::<OrdinaryConnectionModel>::connect(
                        &path,
                        crate::guest::protect::replace_coordinator_fd,
                    )
                    .unwrap(),
                );
                crate::guest::protect::reserve_coordinator_fd(rpc.raw_fd()).unwrap();
                let stop = std::sync::Arc::new(AtomicBool::new(false));
                let churn_errors = std::sync::Arc::new(AtomicU64::new(0));
                let churn: Vec<_> = (0..2)
                    .map(|_| {
                        let rpc = std::sync::Arc::clone(&rpc);
                        let stop = std::sync::Arc::clone(&stop);
                        let churn_errors = std::sync::Arc::clone(&churn_errors);
                        std::thread::spawn(move || {
                            while !stop.load(Ordering::Acquire) {
                                if rpc.send_blocking_unless_in_flight(19).unwrap() != 91 {
                                    churn_errors.fetch_add(1, Ordering::AcqRel);
                                }
                                rpc.close_current_thread();
                            }
                        })
                    })
                    .collect();
                for _ in 0..8 {
                    // SAFETY: fork with sibling churn live; the child
                    // _exits below without returning into test code.
                    let child = unsafe { libc::fork() };
                    assert!(child >= 0, "fork failed");
                    if child == 0 {
                        super::super::note_fork_in_child();
                        // SAFETY: as in finish_fork_child — this
                        // child is single-threaded here (the churn
                        // threads do not exist in it) and holds none
                        // of the registry locks. Skipping this wedged
                        // the suite once on a copied held by_tid lock.
                        unsafe { rpc.reinit_after_fork() };
                        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                            let newborn = std::sync::Arc::clone(&rpc);
                            std::thread::spawn(move || {
                                assert_eq!(newborn.send_blocking_unless_in_flight(19).unwrap(), 91);
                                newborn.close_current_thread();
                            })
                            .join()
                            .unwrap();
                        }));
                        // SAFETY: _exit avoids inherited state.
                        unsafe { libc::_exit(if ok.is_ok() { 0 } else { 71 }) };
                    }
                    let deadline = std::time::Instant::now() + Duration::from_millis(3500);
                    let status = loop {
                        let mut status = 0;
                        // SAFETY: `child` is this test's direct child.
                        if unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } == child {
                            break status;
                        }
                        if std::time::Instant::now() >= deadline {
                            // SAFETY: killing this test's direct child.
                            unsafe { libc::kill(child, libc::SIGKILL) };
                            // SAFETY: reaping this test's direct child.
                            unsafe { libc::waitpid(child, &mut status, 0) };
                            break -1;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    };
                    assert!(
                        status >= 0 && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                        "stress fork child hung or failed with status {status:#x}"
                    );
                }
                stop.store(true, Ordering::Release);
                for thread in churn {
                    thread.join().unwrap();
                }
                assert_eq!(churn_errors.load(Ordering::Acquire), 0);
                assert_eq!(rpc.send_blocking_unless_in_flight(19).unwrap(), 91);
                drop(rpc);
                std::fs::remove_file(directory.join("socket")).unwrap();
                drop(directory_owner);
                std::fs::remove_dir(&directory).unwrap();
            },
        );
    }

    #[test]
    fn ordinary_coordinator_move_preserves_ofd_peer_and_closes_original() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::ordinary_coordinator_move_preserves_ofd_peer_and_closes_original",
            || {
                let (original, mut peer) = UnixStream::pair().unwrap();
                let alias = original.try_clone().unwrap();
                let low = original.as_raw_fd();
                assert!(low < 1024);
                let mut moved = move_ordinary_coordinator_stream(original).unwrap();
                assert!(moved.as_raw_fd() >= 1024);
                // SAFETY: queries do not acquire or close descriptor ownership.
                assert_eq!(
                    unsafe {
                        raw_syscall6(
                            libc::SYS_fcntl,
                            [low as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
                        )
                    },
                    -i64::from(libc::EBADF)
                );
                // CLOEXEC belongs to the new descriptor; O_NONBLOCK belongs to
                // the OFD and therefore changes on the retained alias too.
                assert_ne!(
                    unsafe {
                        raw_syscall6(
                            libc::SYS_fcntl,
                            [moved.as_raw_fd() as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
                        )
                    } & i64::from(libc::FD_CLOEXEC),
                    0
                );
                alias.set_nonblocking(true).unwrap();
                assert_ne!(
                    unsafe {
                        raw_syscall6(
                            libc::SYS_fcntl,
                            [moved.as_raw_fd() as u64, libc::F_GETFL as u64, 0, 0, 0, 0],
                        )
                    } & i64::from(libc::O_NONBLOCK),
                    0
                );
                moved.set_nonblocking(false).unwrap();
                moved.write_all(b"same socket").unwrap();
                let mut bytes = [0; 11];
                peer.read_exact(&mut bytes).unwrap();
                assert_eq!(&bytes, b"same socket");
                peer.write_all(b"reply").unwrap();
                let mut reply = [0; 5];
                moved.read_exact(&mut reply).unwrap();
                assert_eq!(&reply, b"reply");
                drop(alias);
                drop(moved);
                assert_eq!(peer.read(&mut reply).unwrap(), 0);
            },
        );
    }

    #[test]
    fn ordinary_coordinator_move_skips_occupied_high_descriptor() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::ordinary_coordinator_move_skips_occupied_high_descriptor",
            || {
                let (first, mut first_peer) = UnixStream::pair().unwrap();
                let mut first = move_ordinary_coordinator_stream(first).unwrap();
                let occupied = first.as_raw_fd();
                let (second, mut second_peer) = UnixStream::pair().unwrap();
                let mut second = move_ordinary_coordinator_stream(second).unwrap();
                assert!(second.as_raw_fd() > occupied);
                first.write_all(b"a").unwrap();
                second.write_all(b"b").unwrap();
                let mut byte = [0];
                first_peer.read_exact(&mut byte).unwrap();
                assert_eq!(byte, [b'a']);
                second_peer.read_exact(&mut byte).unwrap();
                assert_eq!(byte, [b'b']);
                assert_eq!(first.as_raw_fd(), occupied);
            },
        );
    }

    #[test]
    fn ordinary_coordinator_move_returns_real_duplication_error_and_cleans_owner() {
        isolated_coordinator_move_test(
            "guest::rpc::stream::tests::ordinary_coordinator_move_returns_real_duplication_error_and_cleans_owner",
            || {
                let (original, mut peer) = UnixStream::pair().unwrap();
                let low = original.as_raw_fd();
                let mut limits = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: this isolated process owns the soft limit change;
                // both structures are live and the hard limit is unchanged.
                assert_eq!(
                    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limits) },
                    0
                );
                let restricted = libc::rlimit {
                    rlim_cur: limits.rlim_cur.min(1024),
                    rlim_max: limits.rlim_max,
                };
                assert_eq!(
                    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &restricted) },
                    0
                );
                let result = move_ordinary_coordinator_stream(original);
                assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);
                // Linux rejects an F_DUPFD minimum at/above RLIMIT_NOFILE.
                assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EINVAL));
                assert_eq!(
                    unsafe {
                        raw_syscall6(
                            libc::SYS_fcntl,
                            [low as u64, libc::F_GETFD as u64, 0, 0, 0, 0],
                        )
                    },
                    -i64::from(libc::EBADF)
                );
                let mut byte = [0];
                assert_eq!(peer.read(&mut byte).unwrap(), 0);
            },
        );
    }

    #[test]
    fn ordinary_adapter_preserves_real_stream_partial_io_and_eof() {
        crate::run_isolated(
            crate::isolated_name!(ordinary_adapter_preserves_real_stream_partial_io_and_eof),
            ordinary_adapter_preserves_real_stream_partial_io_and_eof_isolated,
        );
    }

    fn ordinary_adapter_preserves_real_stream_partial_io_and_eof_isolated() {
        let (client, mut peer) = UnixStream::pair().unwrap();
        let fd = client.as_raw_fd();
        let mut stream = GuestRpcStream::from(client);
        assert_eq!(stream.as_raw_fd(), fd);
        assert!(matches!(&stream, GuestRpcStream::Ordinary(_)));
        peer.write_all(b"abc").unwrap();
        let mut first = [0; 2];
        assert_eq!(stream.read(&mut first).unwrap(), 2);
        assert_eq!(&first, b"ab");
        let mut second = [0; 4];
        assert_eq!(stream.read(&mut second).unwrap(), 1);
        assert_eq!(second[0], b'c');
        stream.write_all(b"reply").unwrap();
        let mut reply = [0; 5];
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"reply");
        stream.flush().unwrap();
        drop(peer);
        assert_eq!(stream.read(&mut second).unwrap(), 0);
        assert_eq!(stream.read(&mut []).unwrap(), 0);
    }

    /// This guard exercises return/error semantics only. The installed
    /// lifecycle fixture separately proves actual callback provenance and
    /// the presence or absence of SIGSYS with the real filter installed.
    fn callback_io<T>(operation: impl FnOnce() -> T) -> T {
        let _callback = crate::guest::support::ToolCallbackGuard::enter();
        operation()
    }

    #[test]
    fn callback_socket_keeps_short_io_empty_calls_and_kernel_errors() {
        crate::run_isolated(
            crate::isolated_name!(callback_socket_keeps_short_io_empty_calls_and_kernel_errors),
            callback_socket_keeps_short_io_empty_calls_and_kernel_errors_isolated,
        );
    }

    fn callback_socket_keeps_short_io_empty_calls_and_kernel_errors_isolated() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let fd = socket.as_raw_fd();
        let mut adapter = GuestRpcStream::from(socket);
        assert_eq!(adapter.as_raw_fd(), fd);

        // recvfrom with length zero still reaches the kernel: without input,
        // Linux reports EAGAIN on a nonblocking stream instead of success.
        let empty = callback_io(|| adapter.read(&mut []));
        assert_eq!(empty.unwrap_err().raw_os_error(), Some(libc::EAGAIN));
        assert_eq!(callback_io(|| adapter.write(&[])).unwrap(), 0);
        peer.write_all(b"abc").unwrap();
        let mut bytes = [0; 8];
        assert_eq!(callback_io(|| adapter.read(&mut [])).unwrap(), 0);
        assert_eq!(callback_io(|| adapter.read(&mut bytes[..2])).unwrap(), 2);
        assert_eq!(&bytes[..2], b"ab");
        assert_eq!(callback_io(|| adapter.read(&mut bytes)).unwrap(), 1);
        assert_eq!(bytes[0], b'c');
        assert_eq!(
            callback_io(|| adapter.read(&mut bytes))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EAGAIN),
        );
        assert_eq!(callback_io(|| adapter.write(b"reply")).unwrap(), 5);
        let mut reply = [0; 5];
        peer.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"reply");
        callback_io(|| adapter.flush()).unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(callback_io(|| adapter.read(&mut bytes)).unwrap(), 0);
        drop(peer);
        assert_eq!(
            callback_io(|| adapter.write(&[]))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPIPE),
        );
        assert_eq!(
            callback_io(|| adapter.write(b"x"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPIPE),
        );
        assert_eq!(adapter.as_raw_fd(), fd);
    }

    #[test]
    fn callback_socket_returns_short_writes_without_retrying() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let buffer_size: libc::c_int = 4096;
        // SAFETY: live socket, valid value and its exact length.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const buffer_size).cast(),
                    core::mem::size_of_val(&buffer_size) as _,
                )
            },
            0
        );
        let mut adapter = GuestRpcStream::from(socket);
        let payload = [42; 65536];
        let written = callback_io(|| adapter.write(&payload)).unwrap();
        assert!(written > 0 && written < payload.len(), "{written}");
        assert_eq!(
            callback_io(|| adapter.write(&payload))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EAGAIN),
        );
        let mut received = vec![0; written];
        peer.read_exact(&mut received).unwrap();
        assert_eq!(&received, &payload[..written]);
    }

    #[test]
    fn callback_socket_does_not_raise_sigpipe() {
        crate::run_isolated(
            crate::isolated_name!(callback_socket_does_not_raise_sigpipe),
            callback_socket_does_not_raise_sigpipe_isolated,
        );
    }

    fn callback_socket_does_not_raise_sigpipe_isolated() {
        // This is an isolated child, not the multi-threaded test runner.
        // SAFETY: setting SIG_DFL does not install a Rust signal handler.
        assert_ne!(
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) },
            libc::SIG_ERR
        );
        let (socket, peer) = UnixStream::pair().unwrap();
        let mut adapter = GuestRpcStream::from(socket);
        drop(peer);
        assert_eq!(
            callback_io(|| adapter.write(b"x"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPIPE),
        );
    }
}
