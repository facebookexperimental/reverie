/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Sockets (gVisor: pkg/sentry/socket, syscalls/linux/sys_socket.go).

use super::*;

// TODO-HUMAN-REVIEW(PR-92): Review this KVM compatibility implementation.
// TODO-HUMAN-REVIEW(PR-213): Review host-backed AF_INET socket creation.
pub(super) fn socket<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let domain = args[0] as libc::c_int;
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(PR-235): Review host-backed AF_INET6 socket creation.
    // TODO-HUMAN-REVIEW(PR-261): Review host-backed AF_NETLINK creation.
    if !matches!(
        domain,
        libc::AF_UNIX | libc::AF_INET | libc::AF_INET6 | libc::AF_NETLINK
    ) {
        return negative_errno(libc::EAFNOSUPPORT);
    }
    let protocol = args[2] as libc::c_int;
    let socket_type = args[1] as libc::c_int;
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(kvm-socket-parity): Review forward-to-host socket
    // type/protocol validation.
    //
    // Detcore's golden handle_socket (hermit detcore/src/syscalls/files.rs)
    // forwards every socket type to the host and lets the kernel validate
    // the (family, type, protocol) triple, so an executor-side allowlist
    // only invents refusals the ptrace backend never produces. Forward the
    // type and protocol and let the host call below decide, exactly as
    // injected calls from Detcore already expect. For AF_UNIX, the kernel
    // accepts SOCK_RAW (normalizing it to SOCK_DGRAM) and protocols 0 and
    // PF_UNIX only; it rejects other protocols.
    //
    // The domain check above is not a bound on the resulting family or
    // host surface: Linux maps an AF_INET/SOCK_PACKET request to an
    // AF_PACKET socket, and raw AF_INET/AF_INET6 requests reach the
    // host capability check. That matches ptrace, whose guests already
    // make the same host calls. The determinism exposure from raw and
    // packet sockets is tracked at:
    // https://github.com/facebookexperimental/hermit/issues/123
    //
    // SAFETY: domain is restricted above; the kernel validates the type
    // and protocol and returns a new owned descriptor on success.
    let host_fd = unsafe { libc::socket(domain, socket_type | libc::SOCK_CLOEXEC, protocol) };
    if host_fd < 0 {
        return io_error(std::io::Error::last_os_error());
    }
    // SAFETY: socket returned a new owned descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(host_fd) };
    insert_file_with_flags(state, file, socket_type & libc::SOCK_CLOEXEC != 0, None)
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(kvm-socket-parity): Review captured-pipe and O_PATH precedence.
pub(super) fn captured_output_socket_error<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    number: u64,
    args: &[u64; 6],
    capture_output: bool,
) -> Option<i64> {
    if !capture_output
        || ![
            libc::SYS_setsockopt as u64,
            libc::SYS_getsockopt as u64,
            libc::SYS_getsockname as u64,
            libc::SYS_getpeername as u64,
        ]
        .contains(&number)
    {
        return None;
    }
    let fd = args[0] as libc::c_int;
    output_alias(state, fd)?;
    // Captured output is a guest pipe even if its inherited host descriptor
    // is a socket. These four calls reject the descriptor before inspecting
    // guest pointers. Do not inspect ambient host fd 1/2 for implicit output.
    // A proc-fd O_PATH reopen retains its alias but must still report EBADF.
    if let Some(file) = state.files.get(&fd) {
        match file_status_flags(file) {
            Ok(flags) if flags & libc::O_PATH != 0 => return Some(negative_errno(libc::EBADF)),
            Err(error) => return Some(error),
            _ => {}
        }
    }
    Some(negative_errno(libc::ENOTSOCK))
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(kvm-socket-parity): Review socket error precedence preflight.
/// One scalar SOL_SOCKET option read back from the host socket, if the
/// host names it.
fn host_socket_sol_option(host_fd: RawFd, option: libc::c_int) -> Option<libc::c_int> {
    let mut value = 0_i32;
    let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: both output pointers name initialized host storage and
    // host_fd is held live by the guest file table for this dispatch.
    if unsafe {
        libc::getsockopt(
            host_fd,
            libc::SOL_SOCKET,
            option,
            std::ptr::from_mut(&mut value).cast::<libc::c_void>(),
            &mut length,
        )
    } == 0
    {
        Some(value)
    } else {
        None
    }
}

/// Whether IPPROTO_TCP is this socket's own option level: an Internet
/// stream socket whose protocol is TCP. A raw socket created with
/// IPPROTO_TCP is not a TCP socket: Linux routes its getsockopt calls
/// to the raw handler, which answers a TCP level with EOPNOTSUPP, so
/// protocol alone cannot classify it. An unnamed domain, type, or
/// protocol fails closed to modelled, keeping the bounded set.
fn host_socket_is_tcp(host_fd: RawFd) -> bool {
    let Some(domain) = host_socket_sol_option(host_fd, libc::SO_DOMAIN) else {
        return true;
    };
    if !matches!(domain, libc::AF_INET | libc::AF_INET6) {
        return false;
    }
    let Some(kind) = host_socket_sol_option(host_fd, libc::SO_TYPE) else {
        return true;
    };
    if kind != libc::SOCK_STREAM {
        return false;
    }
    host_socket_sol_option(host_fd, libc::SO_PROTOCOL).unwrap_or(libc::IPPROTO_TCP)
        == libc::IPPROTO_TCP
}

/// Whether this host socket is served by packet's iter-based
/// getsockopt. The obsolete AF_INET/SOCK_PACKET socket reports type
/// SOCK_PACKET and uses the legacy ops instead, so it is excluded.
fn host_socket_is_packet_iter(host_fd: RawFd) -> bool {
    // SOCK_PACKET (10); the numeric type avoids libc's deprecated alias.
    const SOCK_PACKET: libc::c_int = 10;
    host_socket_sol_option(host_fd, libc::SO_DOMAIN) == Some(libc::AF_PACKET)
        && host_socket_sol_option(host_fd, libc::SO_TYPE) != Some(SOCK_PACKET)
}

fn ensure_host_socket(host_fd: RawFd) -> Result<(), i64> {
    let mut socket_type = 0_i32;
    let mut length = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    // SAFETY: both output pointers name initialized host storage and host_fd is
    // held live by the guest file table for this dispatch.
    if unsafe {
        libc::getsockopt(
            host_fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            std::ptr::from_mut(&mut socket_type).cast::<libc::c_void>(),
            &mut length,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io_error(std::io::Error::last_os_error()))
    }
}

// TODO-HUMAN-REVIEW(PR-213): Review bounded guest socket-option translation.
pub(super) fn setsockopt<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    if let Err(error) = ensure_host_socket(host_fd) {
        return error;
    }
    // The syscall ABI consumes a 32-bit socklen_t and ignores higher register
    // bits. A low word above the bounded staging limit is rejected below.
    let length = args[4] as libc::socklen_t;
    let length_usize = length as usize;
    if length_usize > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }
    let mut value = vec![0; length_usize];
    if length_usize != 0 && memory.read_exact(args[3], &mut value).is_err() {
        return negative_errno(libc::EFAULT);
    }
    let value_ptr = if value.is_empty() {
        std::ptr::null()
    } else {
        value.as_ptr().cast::<libc::c_void>()
    };
    // SAFETY: value_ptr is null for an empty option or readable for length
    // bytes; host_fd belongs to the guest descriptor table.
    zero_or_errno(unsafe {
        libc::setsockopt(
            host_fd,
            args[1] as libc::c_int,
            args[2] as libc::c_int,
            value_ptr,
            length,
        )
    })
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-230): Review bounded SO_TYPE copy-out semantics.
pub(super) fn getsockopt<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let guest_fd = args[0] as libc::c_int;
    let Some(host_fd) = host_fd(state, crate::elf::GuestFd(guest_fd)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    if let Err(error) = ensure_host_socket(host_fd) {
        return error;
    }
    if args[4] == 0 {
        return negative_errno(libc::EFAULT);
    }
    let Ok(mut length) = read_guest_struct::<libc::socklen_t>(memory, args[4]) else {
        return negative_errno(libc::EFAULT);
    };
    let capacity = length as usize;
    if capacity > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }

    // The host kernel answers every option below, as it does for the ptrace
    // backend. Where its answer is host state (the TCP_INFO counters,
    // SO_COOKIE, SO_NETNS_COOKIE and SO_INCOMING_CPU), a Tool that needs a
    // reproducible value rewrites it after the call, as on every backend.
    // Forwarding whole unmodeled levels likewise makes run-varying
    // host/connection values reachable on KVM, including
    // PACKET_STATISTICS, MPTCP_INFO, and IP_MTU; ptrace guests read the
    // same host values today. See the determinism tracking issue below.
    // SO_ERROR reads and clears the socket's pending error; a guest polls for
    // a nonblocking connect's completion before asking.
    //
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(kvm-socket-parity): Review the widened
    // configuration-option forward set.
    //
    // Most of the newly forwarded options are the ones Detcore itself
    // treats as host-readable configuration (hermit
    // detcore/src/syscalls/network_trace.rs
    // `is_configuration_option`): the guest set them through the already
    // forwarded `setsockopt`, or Linux fixes them, so reading them back
    // from the host socket is the ptrace backend's answer bit for bit.
    // SO_SNDBUF, SO_RCVBUF, and SO_SNDLOWAT are not in Detcore's list
    // (its test explicitly excludes SO_RCVBUF). Those buffer options are
    // forwarded to the host, matching ptrace, even though they report
    // host and connection state and are not determinised on any backend
    // today; that exposure is tracked at:
    // https://github.com/facebookexperimental/hermit/issues/123
    //
    // SOL_SOCKET, and IPPROTO_TCP on a TCP socket, are the levels this
    // executor models with a bounded forward set. Every other level is
    // forwarded whole to the host call below, so the kernel's answer
    // (value or refusal, including for SOL_NETLINK, SOL_RAW,
    // SOL_ICMPV6, and cross-protocol levels) is the answer, exactly as
    // on ptrace; no errno is computed here for those levels.
    let level = args[1] as libc::c_int;
    let option = args[2] as libc::c_int;
    let forwarded = match level {
        libc::SOL_SOCKET => matches!(
            option,
            libc::SO_TYPE
                | libc::SO_DOMAIN
                | libc::SO_PROTOCOL
                | libc::SO_ACCEPTCONN
                | libc::SO_REUSEADDR
                | libc::SO_REUSEPORT
                | libc::SO_KEEPALIVE
                | libc::SO_BROADCAST
                | libc::SO_OOBINLINE
                | libc::SO_LINGER
                | libc::SO_SNDBUF
                | libc::SO_RCVBUF
                | libc::SO_SNDLOWAT
                | libc::SO_RCVLOWAT
                | libc::SO_RCVTIMEO
                | libc::SO_SNDTIMEO
                | libc::SO_ERROR
                | libc::SO_COOKIE
                | libc::SO_NETNS_COOKIE
                | libc::SO_INCOMING_CPU
        ),
        libc::IPPROTO_TCP if host_socket_is_tcp(host_fd) => {
            matches!(
                option,
                libc::TCP_INFO
                    | libc::TCP_NODELAY
                    | libc::TCP_CORK
                    | libc::TCP_KEEPIDLE
                    | libc::TCP_KEEPINTVL
                    | libc::TCP_KEEPCNT
                    | libc::TCP_USER_TIMEOUT
            )
        }
        _ => true,
    };
    if !forwarded {
        // Only a modeled level reaches this refusal (SOL_SOCKET, or
        // IPPROTO_TCP on its own socket), where Linux answers an
        // unknown option with ENOPROTOOPT. A real but unlisted option
        // at a modeled level is a known divergence from ptrace: the
        // bounded set above is deliberate, and no guest bytes are
        // published for it. Tracked in
        // https://github.com/facebookexperimental/hermit/issues/125
        return negative_errno(libc::ENOPROTOOPT);
    }
    if capacity != 0 && args[3] == 0 {
        return negative_errno(libc::EFAULT);
    }

    let mut value = vec![0; capacity];
    if !value.is_empty() {
        // Some getsockopt options read the guest's buffer as input
        // (IP_MSFILTER and MCAST_MSFILTER's filter identity,
        // PACKET_HDRLEN's requested TPACKET version). Stage the
        // readable guest prefix so the host call sees those bytes
        // rather than zeroes; the unread tail stays zero-filled, and a
        // translation failure is the guest fault the input copy takes.
        // Known edge: a wholly unreadable optval therefore gets EFAULT
        // here before the host's level/option refusal, and a short
        // readable prefix is zero-padded where Linux's handler copy
        // would fault. Preserving the readable prefix is what lets
        // output-only options keep their Linux fault order below.
        if memory.copy_from_user_prefix(args[3], &mut value).is_err() {
            return negative_errno(libc::EFAULT);
        }
    }
    let value_pointer = if value.is_empty() {
        std::ptr::null_mut()
    } else {
        value.as_mut_ptr().cast::<libc::c_void>()
    };
    let packet_iter = level != libc::SOL_SOCKET && host_socket_is_packet_iter(host_fd);
    // SAFETY: value_pointer is null for a zero-length request or writable for
    // capacity bytes; host_fd belongs to the guest descriptor table.
    if unsafe { libc::getsockopt(host_fd, level, option, value_pointer, &mut length) } != 0 {
        let error = std::io::Error::last_os_error();
        // For an iter-based packet handler, do_sock_getsockopt writes
        // optlen back even when the handler returned an error (Linux
        // v7.1 net/socket.c, the getsockopt_iter branch). The host call
        // has already written that length to our staging length;
        // publish it before returning the handler's error. A fault on
        // that write replaces the handler error, as in Linux.
        if packet_iter && memory.copy_to_user(args[4], &length.to_ne_bytes()).is_err() {
            return negative_errno(libc::EFAULT);
        }
        return io_error(error);
    }
    let copy_length = capacity.min(length as usize);
    // Linux copies the option bytes and optlen with copy_to_sockptr, which
    // respects guest write permissions and keeps a copied prefix if a later
    // page faults, unlike move_addr_to_user's scalar length store. The order
    // depends on the level: sk_getsockopt copies the value first,
    // https://github.com/torvalds/linux/blob/v6.18/net/core/sock.c#L2159
    // do_tcp_getsockopt's TCP_INFO publishes optlen first,
    // https://github.com/torvalds/linux/blob/v6.18/net/ipv4/tcp.c#L4494
    // and packet's iter handler copies the value with copy_to_iter
    // before do_sock_getsockopt writes optlen back after it returns
    // (net/packet/af_packet.c and net/socket.c in v7.1), so a faulting
    // value copy still leaves the published optlen behind; the packet
    // case below therefore continues to the length copy after a value
    // fault instead of returning at once.
    let length = length.to_ne_bytes();
    let copies = if level == libc::IPPROTO_TCP {
        [(args[4], &length[..]), (args[3], &value[..copy_length])]
    } else {
        [(args[3], &value[..copy_length]), (args[4], &length[..])]
    };
    let mut value_copy_failed = false;
    for (address, bytes) in copies {
        if memory.copy_to_user(address, bytes).is_err() {
            if packet_iter && address == args[3] {
                value_copy_failed = true;
                continue;
            }
            return negative_errno(libc::EFAULT);
        }
    }
    if value_copy_failed {
        return negative_errno(libc::EFAULT);
    }
    0
}

// TODO-HUMAN-REVIEW(PR-213): Review bounded host-backed AF_INET bind translation.
// TODO-HUMAN-REVIEW(PR-217): Review filesystem-backed AF_UNIX bind translation.
pub(super) fn bind<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    let Ok(length) = libc::socklen_t::try_from(args[2]) else {
        return negative_errno(libc::EINVAL);
    };
    let length_usize = length as usize;
    if length_usize < std::mem::size_of::<libc::sa_family_t>()
        || length_usize > std::mem::size_of::<libc::sockaddr_storage>()
    {
        return negative_errno(libc::EINVAL);
    }
    let mut address = vec![0; length_usize];
    if memory.read_exact(args[1], &mut address).is_err() {
        return negative_errno(libc::EFAULT);
    }
    let family = libc::sa_family_t::from_ne_bytes(
        address[..std::mem::size_of::<libc::sa_family_t>()]
            .try_into()
            .expect("family slice has exact size"),
    );
    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(PR-261): Review deterministic AF_NETLINK bind forwarding.
    // TODO-HUMAN-REVIEW(PR-349): Review host-backed AF_INET6 bind translation.
    // AF_INET6 is forwarded to the host exactly like AF_INET; Detcore's golden
    // handle_bind determinizes the port for both families
    // (hermit detcore/src/syscalls/files.rs:2175) before the syscall reaches
    // this executor, so the guest-visible port is already deterministic.
    if !matches!(
        family as libc::c_int,
        libc::AF_INET | libc::AF_INET6 | libc::AF_UNIX | libc::AF_NETLINK
    ) {
        return negative_errno(libc::EAFNOSUPPORT);
    }
    // SAFETY: address is readable for length bytes and host_fd belongs to the
    // guest descriptor table. Detcore has already determinized port zero.
    zero_or_errno(unsafe { libc::bind(host_fd, address.as_ptr().cast::<libc::sockaddr>(), length) })
}

// TODO-HUMAN-REVIEW(PR-213): Review host-backed listen translation.
pub(super) fn listen<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    // SAFETY: host_fd belongs to the guest descriptor table; listen validates
    // whether it is a stream socket.
    zero_or_errno(unsafe { libc::listen(host_fd, args[1] as libc::c_int) })
}

// TODO-HUMAN-REVIEW(PR-213): Review bounded getsockname copyback semantics.
pub(super) fn getsockname<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    socket_name(memory, state, args, SocketNameOperation::Local)
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(kvm-socket-parity): Review peer-name error and copyout ordering.
pub(super) fn getpeername<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    socket_name(memory, state, args, SocketNameOperation::Peer)
}

#[derive(Clone, Copy)]
pub(super) enum SocketNameOperation {
    Local,
    Peer,
}

fn socket_name<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
    operation: SocketNameOperation,
) -> i64 {
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };

    // Query into fixed host storage before touching guest pointers. Linux gives
    // EBADF, ENOTSOCK, and (for getpeername) ENOTCONN precedence over guest
    // copy faults. A sockaddr_storage covers every admitted socket family.
    // SAFETY: zero is a valid initialization for scratch sockaddr storage.
    let mut address =
        unsafe { std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed().assume_init() };
    let mut returned_length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: both pointers name initialized host storage and host_fd belongs to
    // the guest descriptor table. The selected syscall does not retain them.
    let result = unsafe {
        match operation {
            SocketNameOperation::Local => libc::getsockname(
                host_fd,
                std::ptr::from_mut(&mut address).cast::<libc::sockaddr>(),
                &mut returned_length,
            ),
            SocketNameOperation::Peer => libc::getpeername(
                host_fd,
                std::ptr::from_mut(&mut address).cast::<libc::sockaddr>(),
                &mut returned_length,
            ),
        }
    };
    if result != 0 {
        return io_error(std::io::Error::last_os_error());
    }

    if args[2] == 0 {
        return negative_errno(libc::EFAULT);
    }
    let Ok(capacity) = read_guest_struct::<libc::socklen_t>(memory, args[2]) else {
        return negative_errno(libc::EFAULT);
    };
    // Linux stores socklen_t in a signed kernel int and rejects high-bit input.
    if capacity > libc::c_int::MAX as libc::socklen_t {
        return negative_errno(libc::EINVAL);
    }
    let copy_length = (capacity as usize)
        .min(returned_length as usize)
        .min(std::mem::size_of::<libc::sockaddr_storage>());

    // Linux >= 6.18 publishes the full returned length before copying the
    // bounded address; addr/addrlen overlap and address faults expose the order.
    // move_addr_to_user changed this in the following upstream commit; older
    // kernels copied the address first:
    // https://github.com/torvalds/linux/commit/1fb0e471611dc6a79dee609a7e0037eb1d124400
    // The length is a scalar put_user, followed by a possibly partial
    // copy_to_user. Neither may write through a guest read-only page.
    if memory
        .put_user_i32(args[2], returned_length as i32)
        .is_err()
    {
        return negative_errno(libc::EFAULT);
    }
    if copy_length != 0 && args[1] == 0 {
        return negative_errno(libc::EFAULT);
    }
    if copy_length != 0
        && memory
            .copy_to_user(
                args[1],
                // SAFETY: address is initialized and copy_length is bounded by
                // sockaddr_storage above.
                unsafe {
                    std::slice::from_raw_parts(
                        std::ptr::from_ref(&address).cast::<u8>(),
                        copy_length,
                    )
                },
            )
            .is_err()
    {
        return negative_errno(libc::EFAULT);
    }
    0
}

// TODO-HUMAN-REVIEW(PR-218): Review blocking accept outside the shared descriptor-table lock.
pub(super) fn accept_socket<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
    flags: libc::c_int,
) -> Result<std::fs::File, i64> {
    let allowed_flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    if flags & !allowed_flags != 0 {
        return Err(negative_errno(libc::EINVAL));
    }
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return Err(negative_errno(libc::EBADF));
    };

    // SAFETY: a zeroed sockaddr_storage is valid scratch space for accept4.
    let mut address =
        unsafe { std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed().assume_init() };
    let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let guest_capacity = if args[1] == 0 {
        0
    } else {
        if args[2] == 0 {
            return Err(negative_errno(libc::EFAULT));
        }
        let capacity = read_guest_struct::<libc::socklen_t>(memory, args[2])
            .map_err(|_| negative_errno(libc::EFAULT))?;
        length = length.min(capacity);
        capacity as usize
    };
    let address_pointer = if args[1] == 0 {
        std::ptr::null_mut()
    } else {
        std::ptr::from_mut(&mut address).cast::<libc::sockaddr>()
    };
    let length_pointer = if args[1] == 0 {
        std::ptr::null_mut()
    } else {
        std::ptr::from_mut(&mut length)
    };

    // SAFETY: host_fd belongs to the guest descriptor table. The optional
    // address and length pointers refer to initialized host storage.
    let accepted_fd = unsafe {
        libc::accept4(
            host_fd,
            address_pointer,
            length_pointer,
            flags | libc::SOCK_CLOEXEC,
        )
    };
    if accepted_fd < 0 {
        return Err(io_error(std::io::Error::last_os_error()));
    }
    // SAFETY: accept4 returned a new owned descriptor.
    let accepted = unsafe { std::fs::File::from_raw_fd(accepted_fd) };

    if args[1] != 0 {
        let copy_length = guest_capacity
            .min(length as usize)
            .min(std::mem::size_of::<libc::sockaddr_storage>());
        if copy_length != 0 {
            // SAFETY: address is initialized storage and copy_length is bounded
            // by its size.
            let bytes = unsafe {
                std::slice::from_raw_parts(std::ptr::from_ref(&address).cast::<u8>(), copy_length)
            };
            if memory.write_exact(args[1], bytes).is_err() {
                return Err(negative_errno(libc::EFAULT));
            }
        }
        let result = write_struct(memory, args[2], &length);
        if result < 0 {
            return Err(result);
        }
    }
    Ok(accepted)
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-205): Review socketpair descriptor ownership.
pub(super) fn socketpair<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let domain = args[0] as libc::c_int;
    let socket_type = args[1] as libc::c_int;
    let protocol = args[2] as libc::c_int;

    // Linux's `__sys_socketpair` (net/socket.c) first rejects flag bits
    // outside SOCK_CLOEXEC/SOCK_NONBLOCK, then reserves both descriptor
    // numbers and writes them to the user array, and only then asks the
    // family to create the sockets. Preserve that precedence here:
    // EINVAL, then the guest table's EMFILE, then EFAULT, all before a
    // family, type, or protocol refusal from the host.
    const SOCK_TYPE_MASK: libc::c_int = 0xf;
    if socket_type & !(SOCK_TYPE_MASK | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) != 0 {
        return negative_errno(libc::EINVAL);
    }
    let mut available = (0..state_nofile_limit(state))
        .filter(|fd| !is_open_standard(state, *fd) && !state.files.copies().contains_key(fd));
    let (Some(first_reserved), Some(second_reserved)) = (available.next(), available.next()) else {
        return negative_errno(libc::EMFILE);
    };
    // The numbers are only selected, not inserted: insert_file_pair
    // allocates with the same predicate below and no guest-table
    // mutation happens between this write and that insertion, so on
    // success it publishes these same two numbers again.
    let second_address = args[3].checked_add(std::mem::size_of::<libc::c_int>() as u64);
    if memory
        .write_exact(args[3], &first_reserved.to_ne_bytes())
        .is_err()
        || second_address.is_none_or(|address| {
            memory
                .write_exact(address, &second_reserved.to_ne_bytes())
                .is_err()
        })
    {
        return negative_errno(libc::EFAULT);
    }

    // AUTONOMOUS-BOT-IMPLEMENTED
    // TODO-HUMAN-REVIEW(kvm-socket-parity): Review forward-to-host pair
    // type/protocol validation.
    //
    // A pair of any host-accepted family and type is host mechanics
    // exactly as a stream or datagram pair is: the host kernel holds
    // the pair, and every later call on its ends is the host call on
    // their host descriptors (`sendmsg`, `recvmsg` and the rest below),
    // so the kernel keeps each record whole, ends a receive at a
    // record's end, and decides MSG_TRUNC, MSG_EOR and the descriptors
    // an SCM_RIGHTS message carries. A receive copies at most the
    // caller's buffer even where MSG_TRUNC returns a record's whole
    // length. The kernel accepts AF_UNIX protocols 0 and PF_UNIX only
    // and rejects others. Forward domain, type, and protocol to the
    // host call below instead of pre-validating them into refusals the
    // ptrace backend never produces, as socket() above does. This also
    // lets families whose protocol implements socketpair (for example
    // AF_TIPC) succeed exactly as they do on the host.
    let mut host_fds = [-1; 2];
    // SAFETY: host_fds has room for both descriptors; the kernel
    // validates the type and protocol.
    if unsafe {
        libc::socketpair(
            domain,
            socket_type | libc::SOCK_CLOEXEC,
            protocol,
            host_fds.as_mut_ptr(),
        )
    } != 0
    {
        return io_error(std::io::Error::last_os_error());
    }
    // SAFETY: socketpair initialized both owned descriptors on success.
    let first = unsafe { std::fs::File::from_raw_fd(host_fds[0]) };
    // SAFETY: socketpair initialized both owned descriptors on success.
    let second = unsafe { std::fs::File::from_raw_fd(host_fds[1]) };
    let ends =
        [&first, &second].map(|end| file_identity_stat(end).map(|stat| (stat.st_dev, stat.st_ino)));
    let result = insert_file_pair(
        memory,
        state,
        args[3],
        [first, second],
        socket_type & libc::SOCK_CLOEXEC != 0,
        None,
    );
    // Pair-route bookkeeping models Unix socket queues only; a
    // host-made pair of any other family is just two host-backed files.
    if result == 0
        && domain == libc::AF_UNIX
        && let [Some(first), Some(second)] = ends
    {
        record_socket_pair(state, [first, second]);
    }
    result
}

/// Records the two ends of a Unix socket pair the run made, by their host
/// objects `ends`, each with its own identity and its peer's
/// (`sends_into_the_run`), and forgets the ends that no guest holds any
/// longer.
fn record_socket_pair<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    ends: [(libc::dev_t, libc::ino_t); 2],
) {
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let [Some(first), Some(second)] = ends.map(|end| table.objects.get(&end)) else {
        return;
    };
    table
        .socket_peers
        .retain(|_, end| end.own.strong_count() != 0);
    let end = |own, peer, peer_object| crate::elf::SocketPairEnd {
        own: Arc::downgrade(own),
        peer: Arc::downgrade(peer),
        peer_object,
    };
    table
        .socket_peers
        .insert(ends[0], end(&first, &second, ends[1]));
    table
        .socket_peers
        .insert(ends[1], end(&second, &first, ends[0]));
}

/// The host object of host descriptor `fd`, if it can be read. For the
/// socket a receive is on, sampled before the host receive, it names the
/// end that description records were queued on (`DescriptionTransfer`).
pub(super) fn host_object(fd: RawFd) -> Option<crate::elf::HostObject> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: stat is writable; fstat checks the descriptor.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: fstat initialized stat on success.
    let stat = unsafe { stat.assume_init() };
    Some((stat.st_dev, stat.st_ino))
}

/// Whether a message that a socket at host object `sender` sends to its peer
/// can reach no receiver outside the run, by `table`, the identity table,
/// locked: the socket is one end of a Unix socket pair the run made
/// (`record_socket_pair`), made since the last message that may leave the run
/// carried a Unix socket (`admit_socket_export`), and not connected since
/// (`forget_pair_before_connect`). Its peer has then never left the run,
/// alone or in the queue of a socket that left: a guest holds it, a message
/// in the run carries it, or it is closed, and the host refuses the send. A
/// message on any other socket may leave the run, to a receiver that no
/// record sees: one inherited or received from outside the run, one that
/// connect or accept made, and an unconnected datagram socket's, as may a
/// datagram that names its destination (`sendmsg`, whose `sender` is then
/// `None`). The caller holds the lock across this answer and what it admits
/// (`register_epoll_transfer`, `admit_socket_export`), and takes a reliance
/// on the route with it (`RouteReliance`), so no export or connect comes
/// between them and the host send.
pub(super) fn sends_into_the_run(
    table: &crate::elf::GuestFileIdentityTable,
    sender: Option<(libc::dev_t, libc::ino_t)>,
) -> bool {
    let Some(key) = sender else {
        return false;
    };
    let Some(end) = table.socket_peers.get(&key) else {
        return false;
    };
    // The record is this socket's, not an earlier one's at the same host
    // object.
    table
        .objects
        .get(&key)
        .is_some_and(|identity| std::ptr::eq(Arc::as_ptr(&identity), end.own.as_ptr()))
}

/// A send's reliance on its socket pair's route, from the check that its
/// message goes into the run (`sends_into_the_run`) until its host send
/// ends, however it ends: a connect of the sending socket meanwhile, which
/// could give it a peer outside the run, is refused
/// (`forget_pair_before_connect`). A send takes one whether its message
/// carries an epoll set (`register_epoll_transfer`) or only a Unix socket
/// (`admit_socket_export`). Counted in the identity table by the socket's
/// host object, which names its one open file description, whichever
/// descriptor reaches it in whichever process: Linux opens no socket anew
/// (`sock_no_open`), so every alias of one duplicates that description. The
/// send's rights in flight keep it (`RightTransfers`), until sendmsg returns.
pub(super) struct RouteReliance {
    table: Arc<Mutex<crate::elf::GuestFileIdentityTable>>,
    socket: (libc::dev_t, libc::ino_t),
}

impl RouteReliance {
    /// Takes a reliance on the route of the socket at host object `socket`,
    /// under `table`, the lock of `state`'s identity table, held.
    pub(super) fn take<S: reverie::provider::AddressSpaceOwner>(
        state: &LoadedStaticElf<S>,
        table: &mut crate::elf::GuestFileIdentityTable,
        socket: (libc::dev_t, libc::ino_t),
    ) -> Self {
        *table.route_reliances.entry(socket).or_default() += 1;
        Self {
            table: state.file_identity_table.clone(),
            socket,
        }
    }
}

impl std::fmt::Debug for RouteReliance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RouteReliance")
            .field("socket", &self.socket)
            .finish()
    }
}

impl Drop for RouteReliance {
    fn drop(&mut self) {
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let std::collections::btree_map::Entry::Occupied(mut count) =
            table.route_reliances.entry(self.socket)
        {
            *count.get_mut() -= 1;
            if *count.get() == 0 {
                count.remove();
            }
        }
    }
}

/// Before a connect of host socket `fd`, which can give a datagram socket a
/// new peer (`unix_dgram_connect`): forgets the socket pair whose end it is,
/// so that no message relies on the pair's route any more
/// (`sends_into_the_run`). A send from the socket that relies on that route
/// now (`RouteReliance`) could reach the new peer after its check, so the
/// connect is then refused by name before any effect (`CONNECT_REFUSAL`).
/// A stream or seqpacket socket pair's ends stay connected to each other:
/// Linux refuses their connect.
fn forget_pair_before_connect<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    fd: RawFd,
) -> Result<(), i64> {
    if !is_datagram_socket(fd) {
        return Ok(());
    }
    let Some(key) = host_object(fd) else {
        return Ok(());
    };
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if table.route_reliances.contains_key(&key) {
        drop(table);
        state.pidfd_refusal = Some(CONNECT_REFUSAL);
        return Err(negative_errno(libc::ENOSYS));
    }
    if let Some(end) = table.socket_peers.remove(&key) {
        table
            .socket_peers
            .retain(|_, other| !std::ptr::eq(other.own.as_ptr(), end.peer.as_ptr()));
    }
    Ok(())
}

/// Admits a message that a socket at host object `sender` sends with a Unix
/// socket among its rights. A socket that leaves the run takes its queue
/// with it. An epoll right sent in the run (`EpollTransfer`), queued there or
/// in the queue of a socket queued there, would reach a receiver outside the
/// run whose close no record sees. So while any epoll right is in flight, a
/// message that may leave the run is refused by name before any effect
/// (`SOCKET_EXPORT_REFUSAL`). Otherwise every socket pair recorded so far is
/// forgotten (`sends_into_the_run`), since an end of one may be in the queue
/// that leaves. A message into the run is admitted as it is.
///
/// The check and the forgetting are one critical section under the identity
/// table's lock, as are an epoll right's check and its reservation
/// (`register_epoll_transfer`). A send that reserved first is in flight here,
/// and one that comes after finds its pair forgotten. A message into the run
/// relies on its route until its host send ends (`route`).
fn admit_socket_export<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    sender: Option<(libc::dev_t, libc::ino_t)>,
    route: &mut Option<RouteReliance>,
) -> Result<(), OutgoingRightRefusal> {
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(key) = sender
        && sends_into_the_run(&table, sender)
    {
        if route.is_none() {
            *route = Some(RouteReliance::take(state, &mut table, key));
        }
        return Ok(());
    }
    if epoll_rights_in_flight_in(&table) != 0 {
        return Err(OutgoingRightRefusal::Pidfd(SOCKET_EXPORT_REFUSAL));
    }
    table.socket_peers.clear();
    Ok(())
}

// TODO-HUMAN-REVIEW(PR-92): Review this KVM compatibility implementation.
// TODO-HUMAN-REVIEW(PR-217): Review filesystem-backed AF_UNIX connect translation.
// TODO-HUMAN-REVIEW(PR-349): Review host-backed AF_INET/AF_INET6 connect translation.
pub(super) fn connect<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    let Ok(length) = libc::socklen_t::try_from(args[2]) else {
        return negative_errno(libc::EINVAL);
    };
    let length_usize = length as usize;
    if length_usize < std::mem::size_of::<libc::sa_family_t>()
        || length_usize > std::mem::size_of::<libc::sockaddr_storage>()
    {
        return negative_errno(libc::EINVAL);
    }
    let mut address = vec![0; length_usize];
    if memory.read_exact(args[1], &mut address).is_err() {
        return negative_errno(libc::EFAULT);
    }
    let family = libc::sa_family_t::from_ne_bytes(
        address[..std::mem::size_of::<libc::sa_family_t>()]
            .try_into()
            .expect("family slice has exact size"),
    );
    match family as libc::c_int {
        libc::AF_UNIX => {
            // AF_UNIX addresses never exceed sockaddr_un; reject a longer buffer
            // exactly as the kernel would before touching the path.
            if length_usize > std::mem::size_of::<libc::sockaddr_un>() {
                return negative_errno(libc::EINVAL);
            }
            let path = &address[std::mem::size_of::<libc::sa_family_t>()..];
            let path = path.split(|byte| *byte == 0).next().unwrap_or(path);
            if path == b"/dev/log" {
                return 0;
            }
            if let Err(refused) = forget_pair_before_connect(state, host_fd) {
                return refused;
            }
        }
        // AF_INET / AF_INET6 connect is forwarded to the host exactly like the
        // already-supported bind/listen/getsockname INET paths. Detcore's golden
        // handle_connect (hermit detcore/src/syscalls/io.rs:1138) performs no
        // address rewriting for connect: it executes the call against the kernel
        // and only records a best-effort loopback-peer scheduling hint. The
        // deterministic endpoint identity for a port-zero bind was already
        // established by handle_bind's RequestPort rewrite
        // (detcore/src/syscalls/files.rs:2158) before the peer's connect reaches
        // this executor, so forwarding here introduces no new nondeterministic
        // surface and matches the ptrace backend's forward-to-host errno.
        libc::AF_INET | libc::AF_INET6 => {}
        _ => return negative_errno(libc::EAFNOSUPPORT),
    }
    // SAFETY: address is readable for length bytes and host_fd belongs to the
    // guest descriptor table. The host kernel validates the sockaddr for its
    // family.
    zero_or_errno(unsafe {
        libc::connect(host_fd, address.as_ptr().cast::<libc::sockaddr>(), length)
    })
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-205): Review host-backed AF_UNIX shutdown semantics.
pub(super) fn shutdown<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    let how = args[1] as libc::c_int;
    if !matches!(how, libc::SHUT_RD | libc::SHUT_WR | libc::SHUT_RDWR) {
        return negative_errno(libc::EINVAL);
    }
    // SAFETY: host_fd is a live guest-owned descriptor; shutdown validates
    // whether it refers to a socket.
    zero_or_errno(unsafe { libc::shutdown(host_fd, how) })
}

// TODO-HUMAN-REVIEW(PR-218): Review bounded guest sendto translation and SIGPIPE suppression.
pub(super) fn sendto<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Ok(fd) = libc::c_int::try_from(args[0]) else {
        return negative_errno(libc::EBADF);
    };
    let Some(host_fd) = host_fd(state, crate::elf::GuestFd(fd)).map(crate::elf::HostFd::raw) else {
        return negative_errno(libc::EBADF);
    };
    let Ok(flags) = libc::c_int::try_from(args[3]) else {
        return negative_errno(libc::EINVAL);
    };
    let Ok(requested_length) = usize::try_from(args[2]) else {
        return negative_errno(libc::EINVAL);
    };
    let length = requested_length.min(MAX_HOST_IO);
    let mut bytes = vec![0; length];
    if length != 0 && memory.read_exact(args[1], &mut bytes).is_err() {
        return negative_errno(libc::EFAULT);
    }

    let Ok(address_length) = libc::socklen_t::try_from(args[5]) else {
        return negative_errno(libc::EINVAL);
    };
    if address_length as usize > std::mem::size_of::<libc::sockaddr_storage>() {
        return negative_errno(libc::EINVAL);
    }
    let mut address = vec![0; address_length as usize];
    if args[4] != 0 && address_length != 0 && memory.read_exact(args[4], &mut address).is_err() {
        return negative_errno(libc::EFAULT);
    }
    let address_pointer = if args[4] == 0 {
        std::ptr::null()
    } else {
        address.as_ptr().cast::<libc::sockaddr>()
    };

    // SAFETY: the payload and optional address are readable host buffers and
    // host_fd belongs to the guest descriptor table. MSG_NOSIGNAL keeps a
    // guest EPIPE from delivering SIGPIPE to the supervisor; no guest SIGPIPE
    // is raised in its place yet
    // (https://github.com/rrnewton/reverie/issues/1089).
    let result = unsafe {
        libc::sendto(
            host_fd,
            bytes.as_ptr().cast::<libc::c_void>(),
            bytes.len(),
            flags | libc::MSG_NOSIGNAL,
            address_pointer,
            address_length,
        )
    };
    if result < 0 {
        io_error(std::io::Error::last_os_error())
    } else {
        result as i64
    }
}

// TODO-HUMAN-REVIEW(PR-218): Review bounded recvfrom buffer and peer-address copyback semantics.
pub(super) fn recvfrom<
    M: GuestMemoryAccess<Error: crate::RunMemoryError> + AddressSpace,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Ok(fd) = libc::c_int::try_from(args[0]) else {
        return negative_errno(libc::EBADF);
    };
    let Some(host_fd) = host_fd(state, crate::elf::GuestFd(fd)).map(crate::elf::HostFd::raw) else {
        return negative_errno(libc::EBADF);
    };
    let Ok(flags) = libc::c_int::try_from(args[3]) else {
        return negative_errno(libc::EINVAL);
    };
    let Ok(requested_length) = usize::try_from(args[2]) else {
        return negative_errno(libc::EINVAL);
    };
    if !range_is_valid(memory, args[1], args[2]) {
        return negative_errno(libc::EFAULT);
    }
    let length = requested_length.min(MAX_HOST_IO);
    // The host receives into staging whose inaccessible part is PROT_NONE
    // where the guest's is (`StagedIoVector`), so its kernel makes Linux's
    // decisions for the guest's buffer: a datagram or seqpacket record is
    // taken off the queue before the copy that faults, and freed (EFAULT,
    // unix_dgram_recvmsg); a stream returns what it copied before the fault;
    // MSG_PEEK takes nothing. One that would free a right this backend tracks
    // unseen is refused first (`refuse_unwritable_record_buffer`).
    let accessible = memory
        .accessible_prefix(args[1], length, Access::Write)
        .unwrap_or(0);
    let mut staged = match StagedIoVector::new(
        GuestIoVec {
            base: args[1],
            length,
        },
        accessible,
        PAGE_SIZE as usize,
    ) {
        Ok(staged) => staged,
        Err(error) => return error,
    };
    if accessible != 0
        && memory
            .read_exact(args[1], staged.accessible_slice_mut(accessible))
            .is_err()
    {
        return negative_errno(libc::EFAULT);
    }
    let mut host_iov = staged_host_iovecs(std::slice::from_mut(&mut staged))[0];

    // SAFETY: a zeroed sockaddr_storage is valid scratch space for recvfrom.
    let mut address =
        unsafe { std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed().assume_init() };
    let mut address_length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let guest_address_capacity = if args[4] == 0 {
        0
    } else {
        if args[5] == 0 {
            return negative_errno(libc::EFAULT);
        }
        let capacity = match read_guest_struct::<libc::socklen_t>(memory, args[5]) {
            Ok(capacity) => capacity,
            Err(_) => return negative_errno(libc::EFAULT),
        };
        address_length = address_length.min(capacity);
        capacity as usize
    };
    let address_pointer = if args[4] == 0 {
        std::ptr::null_mut()
    } else {
        std::ptr::from_mut(&mut address).cast::<libc::sockaddr>()
    };
    let length_pointer = if args[4] == 0 {
        std::ptr::null_mut()
    } else {
        std::ptr::from_mut(&mut address_length)
    };

    // A receive from a Unix socket that asks for no control data still sees
    // the rights it consumes, to release them (`receive_discarding_rights`).
    let unix = is_unix_socket(host_fd);
    let received = if unix {
        receive_discarding_rights(
            state,
            host_fd,
            std::slice::from_mut(&mut host_iov),
            flags,
            (!address_pointer.is_null()).then_some((address_pointer, length_pointer)),
            receives_records(host_fd) && accessible < length,
        )
    } else {
        // SAFETY: host_iov is the staging for the guest's `length` bytes (its
        // inaccessible suffix PROT_NONE), the optional peer address points to
        // initialized host storage, and host_fd is guest-owned.
        let result = unsafe {
            libc::recvfrom(
                host_fd,
                host_iov.iov_base,
                host_iov.iov_len,
                flags,
                address_pointer,
                length_pointer,
            )
        };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    };
    let result = match received {
        Ok(count) => count as isize,
        Err(error) => {
            // Linux may have copied into the accessible prefix before the fault.
            // The staging was filled from guest memory, so publishing all of it
            // keeps both the changed and the untouched bytes.
            if error.raw_os_error() == Some(libc::EFAULT)
                && accessible != 0
                && memory
                    .write_exact(args[1], staged.accessible_slice(accessible))
                    .is_err()
            {
                return negative_errno(libc::EFAULT);
            }
            return io_error(error);
        }
    };
    let copy_length = (result as usize).min(length).min(accessible);
    if copy_length != 0
        && memory
            .write_exact(args[1], staged.accessible_slice(copy_length))
            .is_err()
    {
        // The prefix was accessible when the receive began.
        return if unix {
            end_run_for_late_receive_fault("recvfrom", args[1])
        } else {
            negative_errno(libc::EFAULT)
        };
    }

    if args[4] != 0 {
        let address_copy_length = guest_address_capacity
            .min(address_length as usize)
            .min(std::mem::size_of::<libc::sockaddr_storage>());
        if address_copy_length != 0 {
            // SAFETY: address is initialized storage and address_copy_length
            // is bounded by its size.
            let address_bytes = unsafe {
                std::slice::from_raw_parts(
                    std::ptr::from_ref(&address).cast::<u8>(),
                    address_copy_length,
                )
            };
            if memory.write_exact(args[4], address_bytes).is_err() {
                return negative_errno(libc::EFAULT);
            }
        }
        let copy_result = write_struct(memory, args[5], &address_length);
        if copy_result < 0 {
            return copy_result;
        }
    }
    result as i64
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ControlMessage {
    pub(super) offset: usize,
    pub(super) data_offset: usize,
    pub(super) end: usize,
    pub(super) record_end: usize,
    pub(super) level: libc::c_int,
    pub(super) kind: libc::c_int,
}

pub(super) fn cmsg_align(length: usize) -> Option<usize> {
    let alignment = std::mem::size_of::<usize>();
    length
        .checked_add(alignment - 1)
        .map(|length| length & !(alignment - 1))
}

pub(super) fn control_messages(control: &[u8]) -> Result<Vec<ControlMessage>, i64> {
    let header_size = std::mem::size_of::<libc::cmsghdr>();
    let header_space = cmsg_align(header_size).ok_or_else(|| negative_errno(libc::EINVAL))?;
    let mut messages = Vec::new();
    let mut offset = 0usize;

    while offset < control.len() {
        // A final alignment tail is not another message. Linux's CMSG_NXTHDR
        // makes the same distinction by requiring room for a complete header.
        if control.len() - offset < header_size {
            break;
        }
        // SAFETY: the length check above provides a complete header and
        // read_unaligned accepts byte-buffer alignment.
        let header = unsafe {
            control
                .as_ptr()
                .add(offset)
                .cast::<libc::cmsghdr>()
                .read_unaligned()
        };
        if header.cmsg_len < header_space {
            return Err(negative_errno(libc::EINVAL));
        }
        let end = offset
            .checked_add(header.cmsg_len)
            .filter(|end| *end <= control.len())
            .ok_or_else(|| negative_errno(libc::EINVAL))?;
        let aligned_length =
            cmsg_align(header.cmsg_len).ok_or_else(|| negative_errno(libc::EINVAL))?;
        let aligned_end = offset
            .checked_add(aligned_length)
            .ok_or_else(|| negative_errno(libc::EINVAL))?;
        let record_end = aligned_end.min(control.len());
        messages.push(ControlMessage {
            offset,
            data_offset: offset + header_space,
            end,
            record_end,
            level: header.cmsg_level,
            kind: header.cmsg_type,
        });
        if aligned_end >= control.len() {
            break;
        }
        offset = aligned_end;
    }
    Ok(messages)
}

pub(super) fn read_control_fd(control: &[u8], offset: usize) -> Result<libc::c_int, i64> {
    let bytes = control
        .get(offset..offset + std::mem::size_of::<libc::c_int>())
        .ok_or_else(|| negative_errno(libc::EINVAL))?;
    Ok(libc::c_int::from_ne_bytes(
        bytes.try_into().expect("fd slice has exact size"),
    ))
}

fn write_control_fd(control: &mut [u8], offset: usize, fd: libc::c_int) -> Result<(), i64> {
    let destination = control
        .get_mut(offset..offset + std::mem::size_of::<libc::c_int>())
        .ok_or_else(|| negative_errno(libc::EINVAL))?;
    destination.copy_from_slice(&fd.to_ne_bytes());
    Ok(())
}

pub(super) fn is_socket_timestamp_cmsg(message: ControlMessage) -> bool {
    message.level == libc::SOL_SOCKET
        && matches!(
            message.kind,
            SCM_TIMESTAMP_OLD
                | SCM_TIMESTAMPNS_OLD
                | SCM_TIMESTAMPING_OLD
                | SCM_TIMESTAMP_NEW
                | SCM_TIMESTAMPNS_NEW
                | SCM_TIMESTAMPING_NEW
        )
}

/// The description of a right with facts to restore, as
/// [`EpollTransfer`] is an epoll: the description itself, held strongly
/// because no table may hold it while the message is queued, a pin a
/// receive compares its host descriptor with by open file description,
/// and how many rights are in flight. Procfs and epoll rights keep
/// their own fact registries, so this record carries identity alone;
/// a received descriptor's pipe or poll records still don't come back,
/// which is the limit this slice names rather than hides.
///
/// Only a send on a recorded pair is recorded
/// (`sends_into_the_run`): a connect/accept pair, an inherited pair,
/// a named datagram destination and a pair recorded before an
/// unrelated export all send unrecorded, even inside the run. Pinning a
/// right the host takes outside could only leak, since no receive here
/// would ever release it, so an exported descriptor, and one received
/// from outside, mints a fresh description as before.
///
/// Only a right with facts to restore gets one of these. Its pin
/// can still outlive an unseen discard, which the fact record it
/// sits beside already did.
#[derive(Debug)]
pub(crate) struct DescriptionTransfer {
    description: Arc<crate::elf::OpenDescription>,
    /// The end of the pair the right was queued on, by its host object.
    /// Only a receive on that end may take this record, so forgetting
    /// the pair list can't strand the pin and an outside copy can't
    /// claim it. Not its identity, which ends when no guest holds the
    /// end: one that crosses the run in a message comes back with a new
    /// identity and the same queue.
    receiver: crate::elf::HostObject,
    pin: std::fs::File,
    in_flight: usize,
}

/// One registered right, named exactly enough for a failed send to
/// take back its own record rather than another receiver's.
#[derive(Clone, Debug)]
pub(super) struct RecordedDescription {
    description: Arc<crate::elf::OpenDescription>,
    receiver: crate::elf::HostObject,
}

/// What [`register_description_transfer`] did with a right.
pub(super) enum DescriptionRight {
    Recorded(RecordedDescription),
    /// The message may leave the run, or the descriptor has no entry
    /// a guest route made, so nothing is pinned.
    Unrecorded,
    /// This host can't compare open file descriptions, so the right
    /// keeps its facts and loses only identity.
    Incomparable,
}

/// How many description records are in flight, for cases.
#[cfg(test)]
pub(super) fn description_rights_in_flight_in(table: &crate::elf::GuestFileIdentityTable) -> usize {
    table
        .description_transfers
        .iter()
        .map(|transfer| transfer.in_flight)
        .sum()
}

/// Every tracked right in flight, across kinds, for the one bound.
pub(super) fn tracked_rights_in_flight_in(table: &crate::elf::GuestFileIdentityTable) -> usize {
    proc_rights_in_flight_in(table) + epoll_rights_in_flight_in(table)
}

/// Forgets records no peek window keeps any more, returning them for
/// the caller to drop with no lock held: dropping one closes its pin.
pub(super) fn prune_description_transfers(
    table: &mut crate::elf::GuestFileIdentityTable,
) -> Vec<DescriptionTransfer> {
    if !table.open_peek_windows.is_empty() {
        return Vec::new();
    }
    let (kept, pruned) = std::mem::take(&mut table.description_transfers)
        .into_iter()
        .partition(|transfer| transfer.in_flight != 0);
    table.description_transfers = kept;
    pruned
}

/// Records the description of one right with facts to restore. The
/// route check and the record are one critical section, and the send
/// relies on the route until its host send ends, exactly as an epoll
/// right does.
pub(super) fn register_description_transfer<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    host_fd: RawFd,
    socket: RawFd,
    route: &mut Option<RouteReliance>,
) -> Result<DescriptionRight, i64> {
    let Some(description) = state.entry(guest_fd).map(|entry| entry.description.clone()) else {
        // Entries are unconditional, so this is a broken invariant
        // rather than a route: refuse instead of minting quietly.
        return Err(negative_errno(libc::ENOSYS));
    };
    let _pruned: Vec<_>;
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let sender = host_object(socket);
    let Some(key) = sender.filter(|_| sends_into_the_run(&table, sender)) else {
        return Ok(DescriptionRight::Unrecorded);
    };
    let Some(receiver) = table.socket_peers.get(&key).map(|end| end.peer_object) else {
        return Ok(DescriptionRight::Unrecorded);
    };
    if !super::mapping_list::descriptions_comparable() {
        return Ok(DescriptionRight::Incomparable);
    }
    if route.is_none() {
        *route = Some(RouteReliance::take(state, &mut table, key));
    }
    _pruned = prune_description_transfers(&mut table);
    match table.description_transfers.iter_mut().find(|transfer| {
        Arc::ptr_eq(&transfer.description, &description) && transfer.receiver == receiver
    }) {
        Some(transfer) => transfer.in_flight += 1,
        None => {
            let pin = duplicate_epoll(host_fd).map_err(io_error)?;
            table.description_transfers.push(DescriptionTransfer {
                description: description.clone(),
                receiver,
                pin,
                in_flight: 1,
            });
        }
    }
    Ok(DescriptionRight::Recorded(RecordedDescription {
        description,
        receiver,
    }))
}

/// The record naming the description whose host descriptor is `file`.
/// The probe found a way to compare, so a comparison of two live
/// descriptors that fails both ways breaks this backend's invariant:
/// it panics rather than give one description a second identity.
fn match_description_transfer(
    table: &crate::elf::GuestFileIdentityTable,
    file: &std::fs::File,
    receiver: crate::elf::HostObject,
) -> Option<usize> {
    table.description_transfers.iter().position(|transfer| {
        transfer.receiver == receiver
            && super::mapping_list::compare_descriptions(transfer.pin.as_raw_fd(), file.as_raw_fd())
                .unwrap_or_else(|| {
                    panic!(
                        "neither kcmp nor F_DUPFD_QUERY compared host descriptor {} (a \
                     description's pin) with host descriptor {} (a received descriptor), \
                     though the probe found {:?}",
                        transfer.pin.as_raw_fd(),
                        file.as_raw_fd(),
                        super::mapping_list::comparison_probe(),
                    )
                })
    })
}

/// Takes one right of the record at `index`. A record whose last
/// right goes while a peek window is open stays, with none in flight,
/// until no window is open (`prune_description_transfers`): the peek
/// may have got the descriptor, and it owns the description only
/// once it has looked the record up.
fn take_description_transfer(
    table: &mut crate::elf::GuestFileIdentityTable,
    index: usize,
) -> Option<DescriptionTransfer> {
    let transfer = &mut table.description_transfers[index];
    if transfer.in_flight == 0 {
        return None;
    }
    transfer.in_flight -= 1;
    (transfer.in_flight == 0 && table.open_peek_windows.is_empty())
        .then(|| table.description_transfers.remove(index))
}

/// The description a received host descriptor names, if a send in
/// the run recorded it. A peek leaves the right queued, so only a
/// consuming receive takes it.
pub(super) fn received_description<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    file: &std::fs::File,
    peek: bool,
    receiver: crate::elf::HostObject,
) -> Option<Arc<crate::elf::OpenDescription>> {
    if !super::mapping_list::descriptions_comparable() {
        return None;
    }
    let mut _released = Vec::new();
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    _released.extend(prune_description_transfers(&mut table));
    let index = match_description_transfer(&table, file, receiver)?;
    let description = table.description_transfers[index].description.clone();
    if !peek {
        _released.extend(take_description_transfer(&mut table, index));
    }
    Some(description)
}

/// Takes back one right of each description in `descriptions`, whose
/// send queued nothing.
pub(super) fn release_description_transfers<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    descriptions: &[RecordedDescription],
) {
    let mut _released = Vec::new();
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for recorded in descriptions {
        if let Some(index) = table.description_transfers.iter().position(|transfer| {
            Arc::ptr_eq(&transfer.description, &recorded.description)
                && transfer.receiver == recorded.receiver
        }) {
            _released.extend(take_description_transfer(&mut table, index));
        }
    }
}

/// Takes back the recorded rights among `files`, which a receive got
/// from the host and drops. A peek leaves them queued.
pub(super) fn release_dropped_description_transfers<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    files: &[&std::fs::File],
    peek: bool,
    receiver: crate::elf::HostObject,
) {
    if peek || !super::mapping_list::descriptions_comparable() {
        return;
    }
    let mut _released = Vec::new();
    let mut table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    _released.extend(prune_description_transfers(&mut table));
    for file in files {
        if let Some(index) = match_description_transfer(&table, file, receiver) {
            _released.extend(take_description_transfer(&mut table, index));
        }
    }
}

/// The rights in flight that a send registered: process proc descriptions,
/// by their pinned memfds, and epolls ([`EpollTransfer`]), with the send's
/// reliance on its socket pair's route, if it took one ([`RouteReliance`]),
/// which the caller keeps until its host send ends.
#[derive(Debug, Default)]
pub(super) struct RightTransfers {
    proc: Vec<(libc::dev_t, libc::ino_t)>,
    epolls: Vec<Arc<EpollIdentity>>,
    descriptions: Vec<RecordedDescription>,
    route: Option<RouteReliance>,
}

/// Equal when they name the same rights, epolls by identity.
#[cfg(test)]
impl PartialEq for RightTransfers {
    fn eq(&self, other: &Self) -> bool {
        self.proc == other.proc
            && self.epolls.len() == other.epolls.len()
            && std::iter::zip(&self.epolls, &other.epolls).all(|(a, b)| Arc::ptr_eq(a, b))
            && self.descriptions.len() == other.descriptions.len()
            && std::iter::zip(&self.descriptions, &other.descriptions).all(|(a, b)| {
                Arc::ptr_eq(&a.description, &b.description) && a.receiver == b.receiver
            })
    }
}

impl RightTransfers {
    fn is_empty(&self) -> bool {
        self.proc.is_empty() && self.epolls.is_empty() && self.descriptions.is_empty()
    }

    /// Takes the rights back, as the host queued none of them.
    pub(super) fn release<S: reverie::provider::AddressSpaceOwner>(
        &self,
        state: &LoadedStaticElf<S>,
    ) {
        release_proc_transfers(state, &self.proc);
        release_epoll_transfers(state, &self.epolls);
        release_description_transfers(state, &self.descriptions);
    }
}

/// Returns the rights in flight registered for `control`, which host socket
/// `socket` sends to its peer, or which a message that names its own
/// destination carries, for `socket` -1. The caller releases them if the
/// host does not queue the message, and keeps them until its host send ends.
pub(super) fn translate_outgoing_control<S: reverie::provider::AddressSpaceOwner>(
    control: &mut [u8],
    state: &mut LoadedStaticElf<S>,
    socket: RawFd,
) -> Result<RightTransfers, i64> {
    let mut transfers = RightTransfers::default();
    let result = translate_outgoing_rights(control, state, &mut transfers, socket);
    if let Err(error) = result {
        transfers.release(state);
        return Err(error);
    }
    Ok(transfers)
}

pub(super) fn translate_outgoing_rights<S: reverie::provider::AddressSpaceOwner>(
    control: &mut [u8],
    state: &mut LoadedStaticElf<S>,
    transfers: &mut RightTransfers,
    socket: RawFd,
) -> Result<(), i64> {
    let mut exported = Vec::new();
    match check_outgoing_rights(control, state, transfers, &mut exported, socket) {
        // The refusal of a pidfd, or of an epoll or a Unix socket that may
        // leave the run, marks nothing as exported, as the typed refusal
        // promises (`UnsupportedOperation::Pidfd`); the caller releases the
        // rights in flight registered so far (`translate_outgoing_control`).
        Err(OutgoingRightRefusal::Pidfd(reason)) => {
            state.pidfd_refusal = Some(reason);
            Err(negative_errno(libc::ENOSYS))
        }
        // Otherwise each right that got past its own checks is marked as
        // exported, as a send exports it; a refusal by a later right leaves
        // those marked, conservatively.
        Err(OutgoingRightRefusal::Errno(error)) => {
            mark_exported_rights(state, &exported)?;
            Err(error)
        }
        Ok(()) => mark_exported_rights(state, &exported),
    }
}

/// Why an outgoing `SCM_RIGHTS` message is refused.
enum OutgoingRightRefusal {
    /// A right Linux refuses, or this backend refuses by errno alone.
    Errno(i64),
    /// A pidfd for a guest process (`PIDFD_RIGHTS_REFUSAL`), or, in a message
    /// that may leave the run, an epoll (`EPOLL_EXPORT_REFUSAL`) or a Unix
    /// socket while an epoll right is in flight (`SOCKET_EXPORT_REFUSAL`),
    /// which this backend refuses by name.
    Pidfd(&'static str),
}

impl From<i64> for OutgoingRightRefusal {
    fn from(error: i64) -> Self {
        Self::Errno(error)
    }
}

/// Records a right's description beside any fact record its kind
/// keeps. On a host that can't compare, the right keeps its facts
/// and loses only identity.
fn record_description<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    host_fd: RawFd,
    socket: RawFd,
    transfers: &mut RightTransfers,
) -> Result<(), OutgoingRightRefusal> {
    match register_description_transfer(state, guest_fd, host_fd, socket, &mut transfers.route)? {
        DescriptionRight::Recorded(description) => transfers.descriptions.push(description),
        DescriptionRight::Unrecorded => {}
        DescriptionRight::Incomparable => {}
    }
    Ok(())
}

/// Checks the rights of `control`, which host socket `socket` sends, in
/// order, and puts each right's host descriptor in place of its guest
/// descriptor. Each guest descriptor that passed its own checks goes in
/// `exported`, for its export marks ([`mark_exported_rights`]), which wait
/// until every right is checked. A message with a Unix socket among its
/// rights is admitted last (`admit_socket_export`).
fn check_outgoing_rights<S: reverie::provider::AddressSpaceOwner>(
    control: &mut [u8],
    state: &LoadedStaticElf<S>,
    transfers: &mut RightTransfers,
    exported: &mut Vec<libc::c_int>,
    socket: RawFd,
) -> Result<(), OutgoingRightRefusal> {
    let sender = host_object(socket);
    let mut carries_unix_socket = false;
    for message in control_messages(control)? {
        // SCM_RIGHTS is the only ancillary input whose payload is meaningful in
        // the guest descriptor namespace. Other control inputs (credentials,
        // pidfds, interface selectors, and queue metadata) need their own
        // virtualization rules; fail before sendmsg rather than forwarding
        // guest/host identity bytes under an accidental pass-through policy.
        if message.level != libc::SOL_SOCKET || message.kind != libc::SCM_RIGHTS {
            return Err(negative_errno(libc::EOPNOTSUPP).into());
        }
        let data_length = message.end - message.data_offset;
        if data_length == 0 || data_length % std::mem::size_of::<libc::c_int>() != 0 {
            return Err(negative_errno(libc::EINVAL).into());
        }
        for offset in (message.data_offset..message.end).step_by(std::mem::size_of::<libc::c_int>())
        {
            let guest_fd = read_control_fd(control, offset)?;
            let host_fd = host_fd(state, crate::elf::GuestFd(guest_fd))
                .map(crate::elf::HostFd::raw)
                .ok_or_else(|| negative_errno(libc::EBADF))?;
            if state.guest_pidfd(guest_fd).is_some() {
                // The receiver would get the supervisor's pidfd that stands
                // in for it, which neither names the process nor shows its
                // readiness. Refuse before host sendmsg sends anything.
                return Err(OutgoingRightRefusal::Pidfd(PIDFD_RIGHTS_REFUSAL));
            }
            if state
                .pipe_owner(guest_fd)
                .is_some_and(|owner| owner.export_refused())
            {
                return Err(negative_errno(libc::ENOSYS).into());
            }
            exported.push(guest_fd);
            if state.fdinfo(guest_fd).is_some_and(|description| {
                matches!(description.source, SeqProcSource::Process { .. })
            }) {
                // The receiver restores this description from the registry.
                transfers
                    .proc
                    .push(register_proc_transfer(state, guest_fd, host_fd)?);
                record_description(state, guest_fd, host_fd, socket, transfers)?;
            } else if let Some(NativePollDescription::Epoll(epoll)) =
                native_poll_description(state, guest_fd)
            {
                // The message owns the epoll while it is in flight, and the
                // receiver's descriptor joins its identity (`EpollTransfer`).
                // One that may leave the run is refused before host sendmsg
                // sends anything: a receiver outside the run would hold the
                // epoll where no record sees (`EPOLL_EXPORT_REFUSAL`). A host
                // that cannot compare open file descriptions records no
                // epoll, and holds none.
                match register_epoll_transfer(state, &epoll, host_fd, sender, &mut transfers.route)?
                {
                    EpollRight::Recorded => {
                        transfers.epolls.push(epoll);
                        record_description(state, guest_fd, host_fd, socket, transfers)?;
                    }
                    EpollRight::Unrecorded => {}
                    EpollRight::MayLeave => {
                        return Err(OutgoingRightRefusal::Pidfd(EPOLL_EXPORT_REFUSAL));
                    }
                }
            } else if state.fdinfo(guest_fd).is_some() || signalfd_mask(state, guest_fd).is_some() {
                // The receiver cannot reconstruct private stream/signalfd
                // metadata. Refuse before host sendmsg delivers any payload or
                // descriptors.
                return Err(negative_errno(libc::ENOSYS).into());
            }
            // An ordinary descriptor goes unrecorded, as it did before
            // descriptions had identities. A record needs a pin, and a
            // pin nothing releases keeps a pipe from end of file, a
            // lock held and a peer from its hangup; no production code
            // reads the identity yet, so that buys nothing. Aliases in
            // one message still group at the receive, which needs no
            // pin.
            carries_unix_socket |= is_unix_socket(host_fd);
            write_control_fd(control, offset, host_fd)?;
        }
    }
    if carries_unix_socket {
        admit_socket_export(state, sender, &mut transfers.route)?;
    }
    Ok(())
}

/// Marks each of the guest descriptors `exported` as exported, before host
/// sendmsg: a pipe's owner record, and the provenance of a native poll
/// description.
fn mark_exported_rights<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    exported: &[libc::c_int],
) -> Result<(), i64> {
    for &guest_fd in exported {
        if let Some(owner) = state.pipe_owner(guest_fd) {
            owner.before_export()?;
        }
        if let Some(description) = native_poll_description(state, guest_fd) {
            // Once an untracked receiver might control this description,
            // no known alias can prove its registration set. Invalidate
            // BEFORE host sendmsg, then release the leaf lock. Even a
            // later malformed element/failed send keeps new syscall 441
            // outside admission; the existing send result is unchanged.
            let mut domain = state
                .epoll_domain
                .lock()
                .expect("KVM epoll provenance lock poisoned");
            match &description {
                NativePollDescription::Epoll(identity) => {
                    if let Some(proof) = domain.proofs.get_mut(&epoll_identity_key(identity)) {
                        proof.unsafe_history = true;
                    }
                }
                NativePollDescription::EventFd(identity) => {
                    // A foreign writer controls readiness even when nobody
                    // exports the epoll itself. Never infer determinism
                    // from the native carrier merely being an eventfd.
                    identity.escaped.store(true, Ordering::SeqCst);
                }
            }
        }
    }
    Ok(())
}

pub(super) struct PendingReceivedRight {
    pub(super) control_offset: usize,
    pub(super) file: std::fs::File,
}

pub(super) struct SanitizedReceivedControl {
    pub(super) bytes: Vec<u8>,
    pub(super) rights: Vec<PendingReceivedRight>,
    pub(super) stripped_unsupported: bool,
}

#[derive(Clone, Copy)]
pub(super) enum ReceivedRawFdKind {
    Right { control_offset: usize },
    Unsupported,
}

fn close_received_raw_fds(raw_fds: &[(libc::c_int, ReceivedRawFdKind)]) {
    let mut closed = std::collections::BTreeSet::new();
    for &(fd, _) in raw_fds {
        if fd >= 0 && closed.insert(fd) {
            // SAFETY: descriptors returned in recvmsg control data belong to
            // this process. This error path has not wrapped them in File yet.
            unsafe { libc::close(fd) };
        }
    }
}

pub(super) fn sanitize_received_control(control: &[u8]) -> Result<SanitizedReceivedControl, i64> {
    let messages = match control_messages(control) {
        Ok(messages) => messages,
        Err(error) => {
            // The host kernel constructs recvmsg control records, so malformed
            // output is not expected. No descriptor can be identified safely
            // without a valid header; fail closed instead of copying bytes.
            return Err(error);
        }
    };
    let mut bytes = Vec::with_capacity(control.len());
    let mut raw_fds = Vec::new();
    let mut stripped_unsupported = false;

    for message in messages {
        if message.level == libc::SOL_SOCKET && message.kind == libc::SCM_RIGHTS {
            let data_length = message.end - message.data_offset;
            if data_length == 0 || data_length % std::mem::size_of::<libc::c_int>() != 0 {
                close_received_raw_fds(&raw_fds);
                return Err(negative_errno(libc::EBADMSG));
            }
            let output_start = bytes.len();
            bytes.resize(output_start + (message.record_end - message.offset), 0);
            bytes[output_start..output_start + (message.end - message.offset)]
                .copy_from_slice(&control[message.offset..message.end]);
            for offset in
                (message.data_offset..message.end).step_by(std::mem::size_of::<libc::c_int>())
            {
                let raw_fd = read_control_fd(control, offset)?;
                if raw_fd < 0 {
                    close_received_raw_fds(&raw_fds);
                    return Err(negative_errno(libc::EBADMSG));
                }
                raw_fds.push((
                    raw_fd,
                    ReceivedRawFdKind::Right {
                        control_offset: output_start + (offset - message.offset),
                    },
                ));
            }
        } else if is_socket_timestamp_cmsg(message) {
            // Detcore canonicalizes these six timestamp ABIs to logical time
            // immediately after the executor returns. Preserve the record but
            // zero alignment padding so stale host bytes never become visible.
            let output_start = bytes.len();
            bytes.resize(output_start + (message.record_end - message.offset), 0);
            bytes[output_start..output_start + (message.end - message.offset)]
                .copy_from_slice(&control[message.offset..message.end]);
        } else {
            stripped_unsupported = true;
            // SCM_PIDFD installs one host descriptor just like SCM_RIGHTS. KVM
            // has no virtual process-fd donation model yet, so close it and
            // report ancillary truncation rather than leaking its host number.
            if message.level == libc::SOL_SOCKET && message.kind == SCM_PIDFD {
                if message.end - message.data_offset != std::mem::size_of::<libc::c_int>() {
                    close_received_raw_fds(&raw_fds);
                    return Err(negative_errno(libc::EBADMSG));
                }
                let raw_fd = read_control_fd(control, message.data_offset)?;
                // Older kernels put a negative errno here when the
                // sender was already reaped, so there's no descriptor
                // to close. The host has taken the message by now, and
                // refusing would lose data Linux returns; strip the
                // record like any unsupported one.
                if raw_fd >= 0 {
                    raw_fds.push((raw_fd, ReceivedRawFdKind::Unsupported));
                }
            }
            // Credentials, pidfds, security labels, packet/interface data and
            // queue/error metadata are host identity/state. Until each has a
            // deterministic virtual form, omit it and set MSG_CTRUNC below.
        }
    }

    let mut unique = std::collections::BTreeSet::new();
    if raw_fds.iter().any(|(fd, _)| !unique.insert(*fd)) {
        close_received_raw_fds(&raw_fds);
        return Err(negative_errno(libc::EBADMSG));
    }

    let mut rights = Vec::new();
    for (raw_fd, kind) in raw_fds {
        // SAFETY: recvmsg returned each nonnegative descriptor exactly once and
        // the duplicate check above guarantees unique ownership.
        let file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
        if let ReceivedRawFdKind::Right { control_offset } = kind {
            rights.push(PendingReceivedRight {
                control_offset,
                file,
            });
        }
        // Unsupported fd-bearing records are closed when `file` drops here.
    }

    Ok(SanitizedReceivedControl {
        bytes,
        rights,
        stripped_unsupported,
    })
}

#[cfg(test)]
pub(super) fn available_guest_fds_with_limit<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    count: usize,
    limit: libc::c_int,
) -> Result<Vec<libc::c_int>, i64> {
    let fds = available_guest_fds_up_to(state, count, limit);
    if fds.len() == count {
        Ok(fds)
    } else {
        Err(negative_errno(libc::EMFILE))
    }
}

/// The lowest free guest descriptor numbers under `limit`, at most `count`.
pub(super) fn available_guest_fds_up_to<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    count: usize,
    limit: libc::c_int,
) -> Vec<libc::c_int> {
    (0..limit)
        .filter(|fd| !is_open_standard(state, *fd) && !state.files.contains_key(fd))
        .take(count)
        .collect()
}

/// Room, past the guest's own, that a receive from a Unix socket asks the
/// host for (`is_unix_socket`): enough for every record one message carries,
/// the rights of one message (`SCM_MAX_FD`, 253 descriptors) among them.
const RECEIVE_CONTROL_ROOM: usize = 4096;

/// The control data a receive with room for `capacity` bytes gets, from
/// `control`, which the host returned with room for every record: Linux puts
/// each record where the last one ended and cuts it to the room left
/// (`put_cmsg`), puts a pidfd only whole (`scm_pidfd_recv`), and of the
/// rights as many as fit (`scm_detach_fds`). Returns those bytes, the host
/// descriptors that did not fit, for the caller to release
/// ([`release_dropped_rights`]) and close, and whether a record did not fit
/// (MSG_CTRUNC).
fn truncate_received_control(
    control: &[u8],
    capacity: usize,
) -> Result<(Vec<u8>, Vec<std::fs::File>, bool), i64> {
    let header = std::mem::size_of::<libc::cmsghdr>();
    let int = std::mem::size_of::<libc::c_int>();
    let messages = control_messages(control)?;
    let mut bytes = Vec::with_capacity(capacity.min(control.len()));
    let mut dropped = Vec::new();
    let mut truncated = false;
    let mut room = capacity;
    for message in messages {
        let data = &control[message.data_offset..message.end];
        let descriptors = data
            .chunks_exact(int)
            .map(|chunk| libc::c_int::from_ne_bytes(chunk.try_into().expect("an int's bytes")));
        let fd_bearing = message.level == libc::SOL_SOCKET
            && (message.kind == libc::SCM_RIGHTS || message.kind == SCM_PIDFD);
        // How many bytes of the record go to the guest, of how many.
        let (kept, length) =
            if message.level == libc::SOL_SOCKET && message.kind == libc::SCM_RIGHTS {
                let fitting = if room > header {
                    ((room - header) / int).min(data.len() / int)
                } else {
                    0
                };
                truncated |= fitting < data.len() / int;
                for fd in descriptors.skip(fitting).filter(|fd| *fd >= 0) {
                    // SAFETY: the host installed each received descriptor once.
                    dropped.push(unsafe { std::fs::File::from_raw_fd(fd) });
                }
                if fitting == 0 {
                    continue;
                }
                (header + fitting * int, header + fitting * int)
            } else if fd_bearing {
                if room < header + data.len() {
                    truncated = true;
                    for fd in descriptors.filter(|fd| *fd >= 0) {
                        // SAFETY: the host installed each received descriptor once.
                        dropped.push(unsafe { std::fs::File::from_raw_fd(fd) });
                    }
                    continue;
                }
                (header + data.len(), header + data.len())
            } else {
                if room < header {
                    truncated = true;
                    continue;
                }
                let length = header + data.len();
                truncated |= room < length;
                (length.min(room), length)
            };
        let start = bytes.len();
        bytes.extend_from_slice(&control[message.offset..message.offset + header]);
        // `cmsg_len`, the header's first field, is what the guest got.
        bytes[start..start + std::mem::size_of::<usize>()].copy_from_slice(&kept.to_ne_bytes());
        bytes.extend_from_slice(&data[..kept - header]);
        // The record takes its whole space, as far as the room goes.
        let advance = cmsg_align(length).unwrap_or(length).min(room);
        bytes.resize(start + advance, 0);
        room -= advance;
    }
    Ok((bytes, dropped, truncated))
}

/// The host descriptors that `control`, the control data of a receive, gave
/// this process.
fn received_descriptors(control: &[u8]) -> Vec<std::fs::File> {
    let int = std::mem::size_of::<libc::c_int>();
    control_messages(control)
        .unwrap_or_default()
        .into_iter()
        .filter(|message| {
            message.level == libc::SOL_SOCKET
                && (message.kind == libc::SCM_RIGHTS || message.kind == SCM_PIDFD)
        })
        .flat_map(|message| {
            control[message.data_offset..message.end]
                .chunks_exact(int)
                .map(|chunk| libc::c_int::from_ne_bytes(chunk.try_into().expect("an int's bytes")))
                .collect::<Vec<_>>()
        })
        .filter(|fd| *fd >= 0)
        // SAFETY: the host installed each received descriptor once.
        .map(|fd| unsafe { std::fs::File::from_raw_fd(fd) })
        .collect()
}

/// Whether host descriptor `fd` is a Unix socket, whose messages can carry
/// rights (`SCM_RIGHTS`). Every receive from one asks the host for room for
/// every right, whatever is in flight when it starts: another process can
/// send a right this backend tracks before the host receive ends, and a
/// receive with only the guest's room would let the host discard it unseen.
pub(super) fn is_unix_socket(fd: RawFd) -> bool {
    let mut domain: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: domain and length are writable and describe each other.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            std::ptr::from_mut(&mut domain).cast(),
            &mut length,
        )
    };
    result == 0 && domain == libc::AF_UNIX
}

/// Whether host socket `fd` is a Unix datagram or seqpacket socket, whose
/// receive takes a record, and its rights, off the queue before the copy
/// that can fault, and frees them if it does (`__unix_dgram_recvmsg`): the
/// host's receive into staging that faults where the guest's buffer does
/// (`StagedIoVector::new`) frees them unseen (`refuse_unwritable_record_buffer`).
/// A stream's receive leaves a message whose copy faults queued, with its
/// rights (`unix_stream_read_generic`), as does a peek.
pub(super) fn receives_records(fd: RawFd) -> bool {
    is_unix_socket(fd) && !is_stream_socket(fd)
}

/// The most rights one message carries (`SCM_MAX_FD`).
const SCM_MAX_FD: libc::rlim_t = 253;

/// Where this process has a descriptor free for every right one message can
/// carry, for a receive from a Unix socket: the host installs each right it
/// gets as a descriptor of this process, and drops, unseen, those it cannot
/// (`scm_detach_fds`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiveRoom {
    /// Under the soft `RLIMIT_NOFILE`: the receive runs as it is.
    Soft,
    /// Only under the hard limit: the receive, which cannot wait, runs with
    /// the soft limit raised to it (`with_hard_nofile_limit`).
    Hard,
    /// Under neither, or a count that cannot be made: the receive is refused
    /// (`refuse_receive_for_descriptors`).
    Short,
}

/// The descriptors this process has open, counted from `/proc/self/fd`,
/// whose listing takes a descriptor of its own, if one is free.
fn open_descriptors() -> Option<libc::rlim_t> {
    let entries = std::fs::read_dir("/proc/self/fd").ok()?;
    // The listing's own descriptor is among the entries.
    Some(entries.count().saturating_sub(1) as libc::rlim_t)
}

/// The room a receive from a Unix socket has for one message's rights
/// (`ReceiveRoom`): under the soft limit, or, for a receive that cannot wait
/// (`raisable`), under the hard one. The soft limit is raised only when it
/// leaves too little, to count and then to receive, so that the limit that
/// every process this one creates meanwhile inherits stays the guest's.
fn host_receive_room(raisable: bool) -> ReceiveRoom {
    let fits = |limit: libc::rlim_t| {
        open_descriptors().is_some_and(|open| open.saturating_add(SCM_MAX_FD) <= limit)
    };
    let Some(limit) = nofile_limit() else {
        return ReceiveRoom::Soft;
    };
    if fits(limit.rlim_cur) {
        ReceiveRoom::Soft
    } else if raisable
        && limit.rlim_cur < limit.rlim_max
        && with_hard_nofile_limit(|| nofile_limit().is_some_and(|limit| fits(limit.rlim_max)))
    {
        ReceiveRoom::Hard
    } else {
        ReceiveRoom::Short
    }
}

std::thread_local! {
    /// Whether this thread's receive refused for want of host descriptors
    /// (`refuse_receive_for_descriptors`), for the call's end to report.
    static RECEIVE_REFUSED_FOR_DESCRIPTORS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Refuses a receive from a Unix socket for want of host descriptors
/// (`host_receive_room`), before the host sees it: ENOMEM, which Linux's
/// recvmsg answers when it cannot allocate, and which the call's end reports
/// as the typed refusal (`receive_descriptors_refusal`).
fn refuse_receive_for_descriptors() -> i64 {
    RECEIVE_REFUSED_FOR_DESCRIPTORS.with(|refused| refused.set(true));
    negative_errno(libc::ENOMEM)
}

/// Whether this thread's receive refused for want of host descriptors since
/// the last call, which forgets it.
pub(super) fn take_receive_refused_for_descriptors() -> bool {
    RECEIVE_REFUSED_FOR_DESCRIPTORS.with(|refused| refused.replace(false))
}

std::thread_local! {
    /// The failure that ends the run, which this thread's call recorded
    /// (`end_run`), for the call's end to return in place of the call's
    /// result (`take_run_failure`).
    static RUN_FAILURE: std::cell::RefCell<Option<crate::Error>> =
        const { std::cell::RefCell::new(None) };
}

/// Ends the run with `failure`, for a call where no guest result can stand
/// for what it did. The call returns the failure in place of its result,
/// which the guest never sees (`take_run_failure`). The first failure of a
/// call stands.
fn end_run(failure: crate::Error) {
    RUN_FAILURE.with(|recorded| {
        recorded.borrow_mut().get_or_insert(failure);
    });
}

/// Ends the run, for a call that ran out of host descriptors where no guest
/// result can stand for what it did: `diagnostic` says what
/// (`crate::Error::HostResources`, `end_run`). The result returned here is
/// for the caller to return meanwhile.
pub(super) fn end_run_for_descriptors(diagnostic: String) -> i64 {
    end_run(crate::Error::HostResources {
        resource: reverie_kvm_core::host_limits::HostResource::Descriptors,
        diagnostic,
    });
    negative_errno(libc::ENOMEM)
}

/// Ends the run for a receive from a Unix socket, made by `operation`, whose
/// copy of the data it received into the guest's buffer, at `address`,
/// faulted after the host's receive had taken effect: it took the data, and
/// any rights, off the queue, or moved the socket's peek offset
/// (`SO_PEEK_OFF`). The copy reaches only the part of the buffer that was
/// accessible when the receive began, where the host's receive stops
/// (`StagedIoVector`, `prepare_host_read`), so another thread sharing the
/// guest's memory changed its mapping meanwhile. Linux faults inside its own
/// copy, before those
/// effects, and they cannot be undone here, so not even EFAULT stands for
/// what the receive did (`crate::Error::LateReceiveFault`, `end_run`). The
/// result returned here is for the caller to return meanwhile.
///
/// Holding the guest's mapping still through the copy instead would hold the
/// lock of every change to its layout across a host receive that can wait
/// for a message, which a thread that maps memory before it sends would then
/// wait for in turn. Such a lease would need a regression on real threads
/// for the order it allows, not one that makes the thread changing the
/// mapping finish while the lease is held.
pub(super) fn end_run_for_late_receive_fault(operation: &'static str, address: u64) -> i64 {
    end_run(crate::Error::LateReceiveFault { operation, address });
    negative_errno(libc::EFAULT)
}

/// The failure that ends the run, if this thread's call since the last one
/// recorded one (`end_run`), which this forgets.
pub(super) fn take_run_failure() -> Option<crate::Error> {
    RUN_FAILURE.with(|failure| failure.borrow_mut().take())
}

/// Ends the run for a host receive from Unix socket `fd` that returned
/// MSG_CTRUNC though it had room for every record: it could not install
/// every right as a descriptor of this process (`scm_detach_fds`). A receive
/// that consumed the message lost those rights, and which ones is unknown, so
/// their records cannot be released; a peek's guest would get fewer rights
/// than Linux gives it. The rights the receive did get, in `control`, are
/// released and closed (`release_dropped_rights`). Returns what
/// `end_run_for_descriptors` returns.
fn end_run_for_lost_rights<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    fd: RawFd,
    control: &[u8],
    peek: bool,
    recorded: Option<crate::elf::HostObject>,
) -> i64 {
    let rights = received_descriptors(control);
    release_dropped_rights(state, &rights, peek, recorded);
    drop(rights);
    end_run_for_descriptors(format!(
        "KVM receive: a host receive from a Unix socket (host descriptor {fd}) could not \
         install every right its message carries as a descriptor of this process, with room \
         for every record, under {}; the rights it lost are unknown, so the run ends here",
        reverie_kvm_core::host_limits::descriptor_limit_text(),
    ))
}

std::thread_local! {
    /// Whether this thread's last receive was refused for a buffer that is
    /// not all writable (`refuse_unwritable_record_buffer`), for the call's
    /// typed refusal (`unwritable_record_buffer_refusal`).
    static RECEIVE_REFUSED_FOR_UNWRITABLE_BUFFER: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Whether a right this backend tracks is in flight across the namespace: an
/// epoll set (`epoll_rights_in_flight_in`) or a process proc description
/// (`proc_rights_in_flight_in`) sent in the run, whose record only a receive
/// that sees the right can release.
fn tracked_rights_in_flight<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
) -> bool {
    let table = state
        .file_identity_table
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    epoll_rights_in_flight_in(&table) != 0 || proc_rights_in_flight_in(&table) != 0
}

/// Refuses, before it asks the host, a consuming receive from a Unix datagram
/// or seqpacket socket into a buffer that is not all writable (`at_risk`)
/// while a right this backend tracks is in flight
/// (`tracked_rights_in_flight`). The host's receive into staging that faults
/// where the guest's buffer does makes Linux's decisions: a copy that faults
/// takes and frees the record, but moves no peek offset (`SO_PEEK_OFF`,
/// `__unix_dgram_recvmsg`). It frees the record's rights unseen, though, and
/// the record of a tracked right it freed would stay in flight for the rest
/// of the run. So while one is in flight the receive answers ENOSYS
/// (`UNWRITABLE_RECORD_BUFFER_REFUSAL`), and the host receives nothing: a
/// conservative restriction, which also refuses receives that Linux
/// completes, of a record that fits the writable part, of an empty record,
/// or from an empty queue. A right sent after this check, which the host's
/// receive frees unseen, ends the run instead
/// (`end_run_for_unseen_right_discard`). A peek takes nothing, a buffer that
/// is all writable or empty faults nothing, and with no tracked right in
/// flight, the receive runs as Linux's does.
pub(super) fn refuse_unwritable_record_buffer<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    at_risk: bool,
) -> Option<i64> {
    (at_risk && tracked_rights_in_flight(state)).then(|| {
        RECEIVE_REFUSED_FOR_UNWRITABLE_BUFFER.with(|refused| refused.set(true));
        negative_errno(libc::ENOSYS)
    })
}

/// Ends the run for a consuming receive from a Unix datagram or seqpacket
/// socket into a buffer that is not all writable, whose host receive faulted
/// (`at_risk`, EFAULT), freeing the record it took with its rights unseen,
/// while a right this backend tracks is in flight: one sent after the check
/// that found none (`refuse_unwritable_record_buffer`). The record may have
/// carried it, and so no guest result stands for the receive
/// (`crate::Error::UnseenRightDiscard`, `end_run`). Returns `error` for the
/// caller to return meanwhile, or nothing if no tracked right is in flight:
/// the fault, the host kernel's, is then Linux's.
fn end_run_for_unseen_right_discard<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    at_risk: bool,
    error: &std::io::Error,
) -> Option<std::io::Error> {
    (at_risk && error.raw_os_error() == Some(libc::EFAULT) && tracked_rights_in_flight(state)).then(
        || {
            end_run(crate::Error::UnseenRightDiscard);
            std::io::Error::from_raw_os_error(libc::EFAULT)
        },
    )
}

/// Whether this thread's last receive was refused for a buffer that is not
/// all writable (`refuse_unwritable_record_buffer`), which this clears.
pub(super) fn take_receive_refused_for_unwritable_buffer() -> bool {
    RECEIVE_REFUSED_FOR_UNWRITABLE_BUFFER.with(|refused| refused.replace(false))
}

#[cfg(test)]
std::thread_local! {
    /// Runs once on the calling thread when a send has admitted the rights
    /// it carries, relying on its socket pair's route (`RouteReliance`), and
    /// has yet to ask the host: where another process can connect the socket
    /// meanwhile.
    pub(crate) static SEND_BEGUN_TEST_HOOK: OneShotTestHook =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    /// Runs once on the calling thread when a receive from a socket has
    /// decided how much control room to ask for and has yet to ask the host:
    /// where another process can send meanwhile.
    pub(crate) static RECEIVE_BEGUN_TEST_HOOK: OneShotTestHook =
        const { std::cell::RefCell::new(None) };
}

/// A receive on host socket `fd` into `iovecs`, with `flags` and room for the
/// sender's address in `name`, as a read, readv, preadv2 or recvfrom makes
/// it, which asks for no control data, but with room for every right the
/// message carries: Linux discards them, and this backend releases those it
/// tracks ([`release_dropped_rights`]) and closes them all. A peek's rights
/// stay in flight. Returns the host's count, or its error. A receive that
/// consumed the message and lost rights it could not install ends the run
/// (`end_run_for_lost_rights`); a peek lost none, and its guest gets none. A
/// consuming receive of a record (`receives_records`) into a buffer that is
/// not all writable (`unwritable`) may be refused, or end the run
/// (`refuse_unwritable_record_buffer`).
pub(super) fn receive_discarding_rights<S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    fd: RawFd,
    iovecs: &mut [libc::iovec],
    flags: libc::c_int,
    name: Option<(*mut libc::sockaddr, *mut libc::socklen_t)>,
    unwritable: bool,
) -> std::io::Result<usize> {
    let peek = flags & libc::MSG_PEEK != 0;
    let recorded = host_object(fd);
    let at_risk = unwritable && !peek;
    if host_receive_room(false) == ReceiveRoom::Short {
        return Err(std::io::Error::from_raw_os_error(
            -refuse_receive_for_descriptors() as i32,
        ));
    }
    let mut control = vec![0_u8; RECEIVE_CONTROL_ROOM];
    let mut header = libc::msghdr {
        msg_name: name.map_or(std::ptr::null_mut(), |(address, _)| address.cast()),
        // SAFETY: a name's length pointer is the caller's live length.
        msg_namelen: name.map_or(0, |(_, length)| unsafe { *length }),
        msg_iov: iovecs.as_mut_ptr(),
        msg_iovlen: iovecs.len(),
        msg_control: control.as_mut_ptr().cast(),
        msg_controllen: control.len(),
        msg_flags: 0,
    };
    if let Some(refused) = refuse_unwritable_record_buffer(state, at_risk) {
        return Err(std::io::Error::from_raw_os_error(-refused as i32));
    }
    #[cfg(test)]
    run_one_shot_test_hook(&RECEIVE_BEGUN_TEST_HOOK);
    // SAFETY: the header names the caller's live buffers, and the control
    // buffer of its length; fd is a live socket.
    let result = unsafe { libc::recvmsg(fd, &mut header, flags | libc::MSG_CMSG_CLOEXEC) };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        return Err(end_run_for_unseen_right_discard(state, at_risk, &error).unwrap_or(error));
    }
    if let Some((_, length)) = name {
        // SAFETY: as above.
        unsafe { *length = header.msg_namelen };
    }
    let used = header.msg_controllen.min(control.len());
    if header.msg_flags & libc::MSG_CTRUNC != 0 && !peek {
        let ended = end_run_for_lost_rights(state, fd, &control[..used], peek, recorded);
        return Err(std::io::Error::from_raw_os_error(-ended as i32));
    }
    let rights = received_descriptors(&control[..used]);
    release_dropped_rights(state, &rights, peek, recorded);
    Ok(result as usize)
}

/// Takes back the rights in flight among `files`, which a receive got from
/// the host and drops: procfs descriptions and epolls. A peek leaves them
/// queued, so in flight.
pub(super) fn release_dropped_rights<'a, S: reverie::provider::AddressSpaceOwner>(
    state: &LoadedStaticElf<S>,
    files: impl IntoIterator<Item = &'a std::fs::File>,
    peek: bool,
    recorded: Option<crate::elf::HostObject>,
) {
    let files: Vec<_> = files.into_iter().collect();
    release_dropped_proc_transfers(state, files.iter().copied(), peek);
    if let Some(receiver) = recorded {
        release_dropped_description_transfers(state, &files, peek, receiver);
    }
    release_dropped_epoll_transfers(state, files, peek);
}

fn rollback_received_rights<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    guest_fds: &[libc::c_int],
) {
    for &fd in guest_fds.iter().rev() {
        let result = close(state, fd as u64);
        debug_assert_eq!(result, 0);
    }
}

/// Cuts the `SCM_RIGHTS` record of a receive's control data `control`, the
/// last record, whose first descriptor is at byte `first`, to its first
/// `kept` descriptors: Linux writes only the descriptors it installed, and
/// no record for none (`scm_detach_fds`).
fn shorten_rights_record(control: &mut Vec<u8>, first: usize, kept: usize) {
    let header = cmsg_align(std::mem::size_of::<libc::cmsghdr>()).expect("a header's space");
    let record = first - header;
    if kept == 0 {
        control.truncate(record);
        return;
    }
    let length = header + kept * std::mem::size_of::<libc::c_int>();
    control[record..record + std::mem::size_of::<usize>()].copy_from_slice(&length.to_ne_bytes());
    control.truncate(record + cmsg_align(length).expect("a record's space"));
}

/// Installs the rights a receive got, as guest descriptors, and writes their
/// numbers into `control`. The guest gets as many as its descriptor limit
/// leaves room for (`guest_nofile_limit`), as Linux's receive stops at the
/// first descriptor it cannot install; the rest are released and closed.
/// Fewer installed than given means MSG_CTRUNC, and a record the caller cuts
/// to the installed ones (`shorten_rights_record`).
pub(super) fn install_received_rights<S: reverie::provider::AddressSpaceOwner>(
    state: &mut LoadedStaticElf<S>,
    control: &mut [u8],
    rights: Vec<PendingReceivedRight>,
    close_on_exec: bool,
    peek: bool,
    recorded: Option<crate::elf::HostObject>,
) -> Result<Vec<libc::c_int>, i64> {
    let mut rights: Vec<_> = rights
        .into_iter()
        .map(|right| {
            (
                right.control_offset,
                state.file_retirement.stage(right.file),
            )
        })
        .collect();
    let guest_fds = available_guest_fds_up_to(state, rights.len(), state_nofile_limit(state));
    let excess = rights.split_off(guest_fds.len().min(rights.len()));
    release_dropped_rights(
        state,
        excess.iter().map(|(_, file)| file.as_file()),
        peek,
        recorded,
    );
    let mut installed = Vec::with_capacity(rights.len());
    let mut pending = rights.into_iter().zip(guest_fds);

    while let Some(((control_offset, file), guest_fd)) = pending.next() {
        // A real procfs right is refused, as every procfs object is.
        let prepared = ensure_not_procfs(file.as_file()).and_then(|()| {
            let timestamps = received_carrier_timestamps(state, file.as_file());
            let object_inode =
                allocate_received_fd_object_inode(state, file.as_file(), timestamps)?;
            let transfer = received_proc_transfer(state, file.as_file(), peek)?;
            Ok((object_inode, transfer))
        });
        let (object_inode, transfer) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                rollback_received_rights(state, &installed);
                let rest: Vec<_> = pending.map(|((_, file), _)| file).collect();
                release_dropped_rights(
                    state,
                    std::iter::once(&file)
                        .chain(&rest)
                        .map(|file| file.as_file()),
                    peek,
                    recorded,
                );
                return Err(error);
            }
        };
        // An epoll joins its sender's identity, taking one of its rights in
        // flight, whose record goes only once the new descriptor owns the
        // epoll (`received_epoll`). One whose identity cannot be kept has
        // ended the run, and the receive installs nothing.
        let epoll = match received_epoll(state, file.as_file(), peek) {
            Ok(epoll) => epoll,
            Err(error) => {
                rollback_received_rights(state, &installed);
                let rest: Vec<_> = pending.map(|((_, file), _)| file).collect();
                release_dropped_rights(
                    state,
                    std::iter::once(&file)
                        .chain(&rest)
                        .map(|file| file.as_file()),
                    peek,
                    recorded,
                );
                return Err(error);
            }
        };
        // Looked up only once the receive can't fail on this right, so
        // a dropped right is released once rather than taken twice.
        let description = recorded
            .and_then(|receiver| received_description(state, file.as_file(), peek, receiver))
            .or_else(|| {
                // Aliases in one message are one description, recorded
                // or not: comparing them needs no retained pin.
                installed.iter().find_map(|&installed_fd| {
                    let previous = state.files.get(&installed_fd)?;
                    (super::mapping_list::compare_descriptions(
                        previous.as_raw_fd(),
                        file.as_file().as_raw_fd(),
                    ) == Some(true))
                    .then(|| state.slots[&installed_fd].entry.description.clone())
                })
            });
        let retired = state.insert_file(guest_fd, file.into_file());
        if let Some(description) = description {
            state.set_entry(
                guest_fd,
                Arc::new(crate::elf::FdEntry::sharing(description)),
            );
        }
        state.file_retirement.retire(retired);
        if let Some((identity, _taken)) = epoll {
            install_native_poll_description(
                state,
                guest_fd,
                NativePollDescription::Epoll(identity),
            );
        }
        state
            .set_object_inode(guest_fd, Some(object_inode))
            .expect("an object identity is set on a descriptor the call just installed");
        state
            .set_synthetic_nofollow(guest_fd, false)
            .expect("a synthetic mark is cleared on a descriptor the call just installed");
        if let Some((description, inode, nofollow)) = transfer {
            // The received descriptor shares the sender's open description.
            state
                .set_fdinfo(guest_fd, Some(description))
                .expect("an fdinfo description is set on a descriptor the call just installed");
            state
                .set_proc_inode(guest_fd, Some(inode))
                .expect("a proc inode is set on a descriptor the call just installed");
            if nofollow {
                state
                    .set_synthetic_nofollow(guest_fd, true)
                    .expect("a synthetic mark is set on a descriptor the call just installed");
            }
        } else {
            state
                .set_fdinfo(guest_fd, None)
                .expect("an fdinfo description is cleared on a descriptor the call just installed");
            state
                .set_proc_inode(guest_fd, None)
                .expect("a proc inode is set on a descriptor the call just installed");
        }
        if close_on_exec {
            state
                .set_cloexec(guest_fd, true)
                .expect("close-on-exec is set on an open descriptor");
        } else {
            state
                .set_cloexec(guest_fd, false)
                .expect("close-on-exec is cleared on an open descriptor");
        }
        set_output_alias(state, guest_fd, None);
        if let Err(error) = write_control_fd(control, control_offset, guest_fd) {
            installed.push(guest_fd);
            rollback_received_rights(state, &installed);
            let rest: Vec<_> = pending.map(|((_, file), _)| file).collect();
            release_dropped_rights(
                state,
                rest.iter().map(|file| file.as_file()),
                peek,
                recorded,
            );
            return Err(error);
        }
        installed.push(guest_fd);
    }
    Ok(installed)
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-385): Review bounded sendmsg translation, SCM_RIGHTS
// guest-to-host descriptor mapping, and deterministic ancillary policy.
//
// The single-message send sibling of `sendto`/`recvmmsg`. Detcore already
// classifies `sendmsg` as Determinized and drives it through the backend's
// nonblockable-fd path (see hermit detcore/src/lib.rs `handle_sendrecv`), so
// this executor arm only has to translate the guest `msghdr` — gathering the
// iovec payload and name and mapping SCM_RIGHTS descriptors — before forwarding
// it to the host socket.
pub(super) fn sendmsg<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(host_fd) =
        host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
    else {
        return negative_errno(libc::EBADF);
    };
    if args[1] == 0 {
        return negative_errno(libc::EFAULT);
    }
    let message: libc::msghdr = match read_guest_struct(memory, args[1]) {
        Ok(message) => message,
        Err(error) => return error,
    };

    let iov_count = message.msg_iovlen;
    if iov_count > libc::UIO_MAXIOV as usize {
        return negative_errno(libc::EMSGSIZE);
    }
    if iov_count != 0 && message.msg_iov.is_null() {
        return negative_errno(libc::EFAULT);
    }
    let guest_iov_address = message.msg_iov as usize as u64;
    let mut payload: Vec<u8> = Vec::new();
    for iov_index in 0..iov_count {
        let Some(iov_address) =
            guest_iov_address.checked_add((iov_index * std::mem::size_of::<libc::iovec>()) as u64)
        else {
            return negative_errno(libc::EFAULT);
        };
        let iov: libc::iovec = match read_guest_struct(memory, iov_address) {
            Ok(iov) => iov,
            Err(error) => return error,
        };
        let Some(next_length) = payload.len().checked_add(iov.iov_len) else {
            return negative_errno(libc::EINVAL);
        };
        if next_length > MAX_HOST_IO {
            return negative_errno(libc::EINVAL);
        }
        if iov.iov_len != 0 {
            let mut segment = vec![0u8; iov.iov_len];
            if memory
                .read_exact(iov.iov_base as usize as u64, &mut segment)
                .is_err()
            {
                return negative_errno(libc::EFAULT);
            }
            payload.extend_from_slice(&segment);
        }
    }

    // A header that names no buffer has no name length (__copy_msghdr).
    let name_capacity = if message.msg_name.is_null() {
        0
    } else {
        message.msg_namelen as usize
    };
    let control_capacity = message.msg_controllen;
    if name_capacity > MAX_HOST_IO || control_capacity > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }
    if control_capacity != 0 && message.msg_control.is_null() {
        return negative_errno(libc::EFAULT);
    }
    let mut name = vec![0u8; name_capacity];
    let mut control = vec![0u8; control_capacity];
    if name_capacity != 0
        && memory
            .read_exact(message.msg_name as usize as u64, &mut name)
            .is_err()
    {
        return negative_errno(libc::EFAULT);
    }
    if control_capacity != 0
        && memory
            .read_exact(message.msg_control as usize as u64, &mut control)
            .is_err()
    {
        return negative_errno(libc::EFAULT);
    }
    // A datagram socket sends a message that names a destination there, not
    // to its peer (`unix_dgram_sendmsg`), so the socket's pair says nothing
    // about where it goes. A seqpacket send ignores the name
    // (`unix_seqpacket_sendmsg`), and a stream send with one fails.
    let route = if !name.is_empty() && is_datagram_socket(host_fd) {
        -1
    } else {
        host_fd
    };
    let transfers = match translate_outgoing_control(&mut control, state, route) {
        Ok(transfers) => transfers,
        Err(error) => return error,
    };

    let mut host_iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let host_header = libc::msghdr {
        msg_name: if name.is_empty() {
            std::ptr::null_mut()
        } else {
            name.as_mut_ptr().cast()
        },
        msg_namelen: name.len() as libc::socklen_t,
        msg_iov: std::ptr::from_mut(&mut host_iov),
        msg_iovlen: usize::from(!payload.is_empty()),
        msg_control: if control.is_empty() {
            std::ptr::null_mut()
        } else {
            control.as_mut_ptr().cast()
        },
        msg_controllen: control.len(),
        msg_flags: 0,
    };
    let flags = args[2] as libc::c_int;
    #[cfg(test)]
    run_one_shot_test_hook(&SEND_BEGUN_TEST_HOOK);
    // SAFETY: payload/name/control are readable host buffers matching the
    // header's declared lengths, and host_fd belongs to the guest descriptor
    // table. The supervisor cannot safely accept a guest SIGPIPE, so KVM's
    // explicit policy is to suppress the host signal and return EPIPE. Guest
    // SIGPIPE synthesis remains a separate signal-delivery capability
    // (https://github.com/rrnewton/reverie/issues/1089).
    let result = unsafe {
        libc::sendmsg(
            host_fd,
            std::ptr::from_ref(&host_header),
            flags | libc::MSG_NOSIGNAL,
        )
    };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        // A failed sendmsg queues no rights.
        transfers.release(state);
        io_error(error)
    } else {
        // A stream socket queues the rights with the first byte it sends, so
        // a send of no byte queues none (`unix_stream_sendmsg`).
        if result == 0 && !transfers.is_empty() && is_stream_socket(host_fd) {
            transfers.release(state);
        }
        result as i64
    }
}

/// Whether host descriptor `fd` is a datagram socket.
fn is_datagram_socket(fd: RawFd) -> bool {
    let mut kind: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: kind and length are writable and describe each other.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            std::ptr::from_mut(&mut kind).cast(),
            &mut length,
        )
    };
    result == 0 && kind == libc::SOCK_DGRAM
}

/// Whether host descriptor `fd` is a stream socket.
fn is_stream_socket(fd: RawFd) -> bool {
    let mut kind: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: kind and length are writable and describe each other.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            std::ptr::from_mut(&mut kind).cast(),
            &mut length,
        )
    };
    result == 0 && kind == libc::SOCK_STREAM
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-385): Review bounded recvmsg translation, transactional
// SCM_RIGHTS installation, CLOEXEC modeling, and ancillary-data filtering.
//
// The single-message receive form; `recvmmsg` is its multi-message sibling and
// this reuses the same translation shape for exactly one `msghdr`. Detcore
// classifies `recvmsg` as Determinized and canonicalizes any host socket
// timestamps in the ancillary control buffer after this returns (see hermit
// detcore/src/syscalls/io.rs `handle_recvmsg` / `canonicalize_socket_timestamps`),
// so the executor only faithfully performs the host receive and copies the
// control/name bytes back into guest memory for Detcore to sanitize.
pub(super) fn recvmsg<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    let Some(host_fd) = state
        .waiting_receive_socket
        .as_ref()
        .map(|socket| socket.as_raw_fd())
        .or_else(|| {
            host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
        })
    else {
        return negative_errno(libc::EBADF);
    };
    let message_address = args[1];
    if message_address == 0 {
        return negative_errno(libc::EFAULT);
    }
    let message: libc::msghdr = match read_guest_struct(memory, message_address) {
        Ok(message) => message,
        Err(error) => return error,
    };
    // Validate the final header copyout before consuming a datagram,
    // field by field exactly as the receive will write it back: Linux
    // never writes the header's padding, so neither does this probe
    // (a whole-struct copy would also carry host stack padding).
    if !write_back_received_header(
        memory,
        message_address,
        &message,
        message.msg_namelen,
        message.msg_flags,
        message.msg_controllen,
    ) {
        return negative_errno(libc::EFAULT);
    }

    let iov_count = message.msg_iovlen;
    if iov_count > libc::UIO_MAXIOV as usize {
        return negative_errno(libc::EMSGSIZE);
    }
    if iov_count != 0 && message.msg_iov.is_null() {
        return negative_errno(libc::EFAULT);
    }
    let guest_iov_address = message.msg_iov as usize as u64;
    let mut guest_iovecs = Vec::with_capacity(iov_count);
    let mut payload_length = 0usize;
    for iov_index in 0..iov_count {
        let Some(iov_address) =
            guest_iov_address.checked_add((iov_index * std::mem::size_of::<libc::iovec>()) as u64)
        else {
            return negative_errno(libc::EFAULT);
        };
        let iov: libc::iovec = match read_guest_struct(memory, iov_address) {
            Ok(iov) => iov,
            Err(error) => return error,
        };
        let Some(next_length) = payload_length.checked_add(iov.iov_len) else {
            return negative_errno(libc::EINVAL);
        };
        if next_length > MAX_HOST_IO {
            return negative_errno(libc::EINVAL);
        }
        // import_iovec checks each segment's address range (access_ok)
        // before anything is received; accessibility decides only the copy.
        if let Err(error) = validate_guest_iovec_address(iov.iov_base as usize as u64, iov.iov_len)
        {
            return error;
        }
        payload_length = next_length;
        guest_iovecs.push(iov);
    }

    // A header that names no buffer has no name length (__copy_msghdr).
    let name_capacity = if message.msg_name.is_null() {
        0
    } else {
        message.msg_namelen as usize
    };
    let control_capacity = message.msg_controllen;
    if name_capacity > MAX_HOST_IO || control_capacity > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }
    if control_capacity != 0 && message.msg_control.is_null() {
        return negative_errno(libc::EFAULT);
    }
    let mut name = vec![0u8; name_capacity];
    // A Unix socket's receive asks the host for room for every record, so
    // that this backend sees, and releases, the rights that the guest's room
    // drops (`truncate_received_control`), whatever is in flight now
    // (`is_unix_socket`).
    let full_control = is_unix_socket(host_fd);
    let mut control = vec![
        0u8;
        control_capacity
            + if full_control {
                RECEIVE_CONTROL_ROOM
            } else {
                0
            }
    ];
    for (address, length) in [
        (message.msg_name as usize as u64, name_capacity),
        (message.msg_control as usize as u64, control_capacity),
    ] {
        if length != 0 {
            let mut probe = vec![0; length];
            if memory.read_exact(address, &mut probe).is_err() {
                return negative_errno(libc::EFAULT);
            }
        }
    }

    // Each segment is received into staging whose inaccessible part is
    // PROT_NONE where the guest's is, as `recvfrom` receives, so the host
    // kernel takes and frees a record whose copy faults, as Linux does. One
    // that would free a right this backend tracks unseen is refused first
    // (`refuse_unwritable_record_buffer`).
    let mut staged_vectors = Vec::with_capacity(guest_iovecs.len());
    for iov in &guest_iovecs {
        let guest = GuestIoVec {
            base: iov.iov_base as usize as u64,
            length: iov.iov_len,
        };
        let accessible = memory
            .accessible_prefix(guest.base, guest.length, Access::Write)
            .unwrap_or(0);
        let mut staged = match StagedIoVector::new(guest, accessible, PAGE_SIZE as usize) {
            Ok(staged) => staged,
            Err(error) => return error,
        };
        if accessible != 0
            && memory
                .read_exact(guest.base, staged.accessible_slice_mut(accessible))
                .is_err()
        {
            return negative_errno(libc::EFAULT);
        }
        staged_vectors.push(staged);
    }
    let mut host_iovecs = staged_host_iovecs(&mut staged_vectors);
    let mut host_header = libc::msghdr {
        msg_name: if name.is_empty() {
            std::ptr::null_mut()
        } else {
            name.as_mut_ptr().cast()
        },
        msg_namelen: name.len() as libc::socklen_t,
        msg_iov: host_iovecs.as_mut_ptr(),
        msg_iovlen: host_iovecs.len(),
        msg_control: if control.is_empty() {
            std::ptr::null_mut()
        } else {
            control.as_mut_ptr().cast()
        },
        msg_controllen: control.len(),
        msg_flags: 0,
    };
    let flags = args[2] as libc::c_int;
    let peek = flags & libc::MSG_PEEK != 0;
    let room = if full_control {
        host_receive_room(true)
    } else {
        ReceiveRoom::Soft
    };
    if room == ReceiveRoom::Short {
        return refuse_receive_for_descriptors();
    }
    let at_risk = receives_records(host_fd)
        && !peek
        && staged_vectors
            .iter()
            .any(|vector| vector.accessible_length < vector.guest.length);
    if let Some(refused) = refuse_unwritable_record_buffer(state, at_risk) {
        return refused;
    }
    // A peek keeps the epolls whose last right a consuming receive takes
    // meanwhile until it has looked up what it got (`PeekWindow`).
    let recorded = host_object(host_fd);
    let _peek_window = (full_control && peek).then(|| PeekWindow::open(state));
    #[cfg(test)]
    run_one_shot_test_hook(&RECEIVE_BEGUN_TEST_HOOK);
    // Keep the VM executor cooperative under a tool: its scheduler owns
    // blocking and retries EAGAIN. A standalone run has no scheduler, so
    // a blocking socket waits in the host as a read does; dispatch waited
    // for readability with the table lock released first. Always ask the
    // host for CLOEXEC descriptors so a supervisor exec cannot leak them;
    // guest CLOEXEC state is modeled from the caller's original flag. A
    // Unix socket's receive runs under the hard descriptor limit where
    // the soft one leaves too little room, so that it gets every right
    // the message carries (`host_receive_room`).
    let dontwait = libc::MSG_DONTWAIT;
    let mut receive = || unsafe {
        libc::recvmsg(
            host_fd,
            std::ptr::from_mut(&mut host_header),
            flags | dontwait | libc::MSG_CMSG_CLOEXEC,
        )
    };
    let received = if room == ReceiveRoom::Hard {
        with_hard_nofile_limit(receive)
    } else {
        receive()
    };
    if received < 0 {
        let error = std::io::Error::last_os_error();
        if let Some(ended) = end_run_for_unseen_right_discard(state, at_risk, &error) {
            return io_error(ended);
        }
        // Linux may have copied into the segments' accessible prefixes, up to
        // the first fault, before reporting EFAULT; the staging was filled
        // from guest memory, so publishing those prefixes keeps both the
        // changed and the untouched bytes. A faulting receive's descriptors
        // were released by the host kernel, as by Linux.
        if error.raw_os_error() == Some(libc::EFAULT) {
            for vector in &staged_vectors {
                if vector.accessible_length != 0
                    && memory
                        .write_exact(
                            vector.guest.base,
                            vector.accessible_slice(vector.accessible_length),
                        )
                        .is_err()
                {
                    return negative_errno(libc::EFAULT);
                }
                if vector.accessible_length < vector.guest.length {
                    break;
                }
            }
        }
        return io_error(error);
    }

    let used_control = host_header.msg_controllen.min(control.len());
    if full_control && host_header.msg_flags & libc::MSG_CTRUNC != 0 {
        return end_run_for_lost_rights(state, host_fd, &control[..used_control], peek, recorded);
    }
    let (received_control, truncated) = if full_control {
        match truncate_received_control(&control[..used_control], control_capacity) {
            Ok((bytes, dropped, truncated)) => {
                release_dropped_rights(state, &dropped, flags & libc::MSG_PEEK != 0, recorded);
                (std::borrow::Cow::Owned(bytes), truncated)
            }
            Err(error) => return error,
        }
    } else {
        (std::borrow::Cow::Borrowed(&control[..used_control]), false)
    };
    let SanitizedReceivedControl {
        bytes: mut control_bytes,
        rights,
        stripped_unsupported,
    } = match sanitize_received_control(&received_control) {
        Ok(control) => control,
        Err(error) => return error,
    };

    let mut remaining = (received as usize).min(payload_length);
    for vector in &staged_vectors {
        let transferred = remaining.min(vector.guest.length);
        let copied = transferred.min(vector.accessible_length);
        if copied != 0
            && memory
                .write_exact(vector.guest.base, vector.accessible_slice(copied))
                .is_err()
        {
            let dropped = rights.iter().map(|right| &right.file);
            release_dropped_rights(state, dropped, flags & libc::MSG_PEEK != 0, recorded);
            // The prefix was accessible when the receive began.
            return if full_control {
                end_run_for_late_receive_fault("recvmsg", vector.guest.base)
            } else {
                negative_errno(libc::EFAULT)
            };
        }
        remaining -= transferred;
        if remaining == 0 {
            break;
        }
    }
    if name_capacity != 0
        && memory
            .write_exact(
                message.msg_name as usize as u64,
                &name[..name_capacity.min(host_header.msg_namelen as usize)],
            )
            .is_err()
    {
        let dropped = rights.iter().map(|right| &right.file);
        release_dropped_rights(state, dropped, flags & libc::MSG_PEEK != 0, recorded);
        return negative_errno(libc::EFAULT);
    }

    let (offered, first) = (
        rights.len(),
        rights.first().map(|right| right.control_offset),
    );
    let installed = match install_received_rights(
        state,
        &mut control_bytes,
        rights,
        flags & libc::MSG_CMSG_CLOEXEC != 0,
        flags & libc::MSG_PEEK != 0,
        recorded,
    ) {
        Ok(installed) => installed,
        Err(error) => return error,
    };
    if let Some(first) = first
        && installed.len() < offered
    {
        shorten_rights_record(&mut control_bytes, first, installed.len());
    }
    if !publish_received_control(memory, message.msg_control as usize as u64, &control_bytes) {
        rollback_received_rights(state, &installed);
        return negative_errno(libc::EFAULT);
    }
    let mut message_flags = host_header.msg_flags;
    if flags & libc::MSG_CMSG_CLOEXEC == 0 {
        message_flags &= !libc::MSG_CMSG_CLOEXEC;
    }
    if stripped_unsupported || truncated || installed.len() < offered {
        message_flags |= libc::MSG_CTRUNC;
    }
    if !write_back_received_header(
        memory,
        message_address,
        &message,
        host_header.msg_namelen,
        message_flags,
        control_bytes.len(),
    ) {
        rollback_received_rights(state, &installed);
        return negative_errno(libc::EFAULT);
    }
    received as i64
}

/// Writes the control messages a receive returned, `control` (already
/// sanitized, with the guest's descriptor numbers), to the guest's control
/// buffer at `address`, and nothing past them: Linux writes each control
/// message where the previous one ended (`put_cmsg`) and leaves the rest of
/// the buffer as the caller left it, so a buffer that also covers the
/// caller's own header or payload keeps those bytes. Its length goes back in
/// `msg_controllen`, which is what a reader of the buffer after the call
/// reads. False if the bytes cannot be written.
fn publish_received_control<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &M,
    address: u64,
    control: &[u8],
) -> bool {
    control.is_empty() || memory.write_exact(address, control).is_ok()
}

/// Writes back, to the guest `msghdr` at `address` (`message`, as read
/// before the call), the fields Linux writes after a receive, in its order:
/// the name's length where the header names a buffer (`move_addr_to_user`),
/// then `msg_flags` and `msg_controllen` (`____sys_recvmsg`). The rest of the
/// header stays as the guest left it, which a receive may have overwritten
/// with its own payload. False if a field cannot be written.
fn write_back_received_header<M: GuestMemoryAccess<Error: crate::RunMemoryError>>(
    memory: &M,
    address: u64,
    message: &libc::msghdr,
    namelen: libc::socklen_t,
    flags: libc::c_int,
    controllen: usize,
) -> bool {
    let field = |offset: usize| address.checked_add(offset as u64);
    if !message.msg_name.is_null() {
        let Some(at) = field(std::mem::offset_of!(libc::msghdr, msg_namelen)) else {
            return false;
        };
        if write_struct(memory, at, &namelen) != 0 {
            return false;
        }
    }
    let (Some(flags_at), Some(controllen_at)) = (
        field(std::mem::offset_of!(libc::msghdr, msg_flags)),
        field(std::mem::offset_of!(libc::msghdr, msg_controllen)),
    ) else {
        return false;
    };
    write_struct(memory, flags_at, &flags) == 0
        && write_struct(memory, controllen_at, &controllen) == 0
}

// AUTONOMOUS-BOT-IMPLEMENTED
// TODO-HUMAN-REVIEW(PR-210): Review guest mmsghdr translation and nonblocking receive semantics.
pub(super) fn recvmmsg<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &mut M,
    state: &mut LoadedStaticElf<S>,
    args: &[u64; 6],
) -> i64 {
    // Linux checks the call's own arguments before the descriptor, in
    // this order: `MSG_CMSG_COMPAT` is EINVAL at the entry point
    // (net/socket.c:3065-3066 at v6.17; the bit names a compat control
    // layout, include/linux/socket.h:338, and libc does not export it),
    // then the timeout is copied (EFAULT), then a timeout Linux cannot
    // use is EINVAL (`do_recvmmsg`, net/socket.c:2934-2937, through
    // `poll_select_set_timeout`, fs/select.c:271-276, and
    // `timespec64_valid`, include/linux/time64.h:97-106) -- all before
    // the descriptor check (net/socket.c:2941-2947). Without this an
    // unusable timeout became a would-block result the caller's polling
    // waits on forever. A usable timeout bounds only the messages after
    // the first; the attempts below are nonblocking, so nothing here
    // waits by it.
    const MSG_CMSG_COMPAT: u64 = 0x8000_0000;
    if args[3] & MSG_CMSG_COMPAT != 0 {
        return negative_errno(libc::EINVAL);
    }
    if args[4] != 0 {
        let timeout: libc::timespec = match read_guest_struct(memory, args[4]) {
            Ok(timeout) => timeout,
            Err(error) => return error,
        };
        if timeout.tv_sec < 0 || !(0..1_000_000_000).contains(&timeout.tv_nsec) {
            return negative_errno(libc::EINVAL);
        }
    }
    let Some(host_fd) = state
        .waiting_receive_socket
        .as_ref()
        .map(|socket| socket.as_raw_fd())
        .or_else(|| {
            host_fd(state, crate::elf::GuestFd(args[0] as libc::c_int)).map(crate::elf::HostFd::raw)
        })
    else {
        return negative_errno(libc::EBADF);
    };
    let Ok(message_count) = usize::try_from(args[2]) else {
        return negative_errno(libc::EINVAL);
    };
    if message_count == 0 || message_count > libc::UIO_MAXIOV as usize {
        return negative_errno(libc::EINVAL);
    }

    let message_size = std::mem::size_of::<libc::mmsghdr>();
    let Some(total_header_bytes) = message_count.checked_mul(message_size) else {
        return negative_errno(libc::EINVAL);
    };
    if total_header_bytes > MAX_HOST_IO {
        return negative_errno(libc::EINVAL);
    }

    let mut delivered = 0usize;
    for index in 0..message_count {
        let Some(message_address) = args[1].checked_add((index * message_size) as u64) else {
            return if delivered == 0 {
                negative_errno(libc::EFAULT)
            } else {
                delivered as i64
            };
        };
        let message: libc::mmsghdr = match read_guest_struct(memory, message_address) {
            Ok(message) => message,
            Err(error) => {
                return if delivered == 0 {
                    error
                } else {
                    delivered as i64
                };
            }
        };
        let iov_count = message.msg_hdr.msg_iovlen;
        if iov_count > libc::UIO_MAXIOV as usize {
            return if delivered == 0 {
                negative_errno(libc::EMSGSIZE)
            } else {
                delivered as i64
            };
        }

        let guest_iov_address = message.msg_hdr.msg_iov as usize as u64;
        let mut guest_iovecs = Vec::with_capacity(iov_count);
        let mut payload_length = 0usize;
        for iov_index in 0..iov_count {
            let Some(iov_address) = guest_iov_address
                .checked_add((iov_index * std::mem::size_of::<libc::iovec>()) as u64)
            else {
                return if delivered == 0 {
                    negative_errno(libc::EFAULT)
                } else {
                    delivered as i64
                };
            };
            let iov: libc::iovec = match read_guest_struct(memory, iov_address) {
                Ok(iov) => iov,
                Err(error) => {
                    return if delivered == 0 {
                        error
                    } else {
                        delivered as i64
                    };
                }
            };
            let Some(next_length) = payload_length.checked_add(iov.iov_len) else {
                return if delivered == 0 {
                    negative_errno(libc::EINVAL)
                } else {
                    delivered as i64
                };
            };
            if next_length > MAX_HOST_IO {
                return if delivered == 0 {
                    negative_errno(libc::EINVAL)
                } else {
                    delivered as i64
                };
            }
            if iov.iov_len != 0 {
                // Unlike recvmsg, this checks the buffer before receiving, so
                // an inaccessible one leaves the record queued where Linux
                // frees it (https://github.com/rrnewton/reverie/issues/1235).
                let mut probe = vec![0; iov.iov_len];
                if memory
                    .read_exact(iov.iov_base as usize as u64, &mut probe)
                    .is_err()
                {
                    return if delivered == 0 {
                        negative_errno(libc::EFAULT)
                    } else {
                        delivered as i64
                    };
                }
            }
            payload_length = next_length;
            guest_iovecs.push(iov);
        }

        // A header that names no buffer has no name length (__copy_msghdr).
        let name_capacity = if message.msg_hdr.msg_name.is_null() {
            0
        } else {
            message.msg_hdr.msg_namelen as usize
        };
        let control_capacity = message.msg_hdr.msg_controllen;
        if name_capacity > MAX_HOST_IO || control_capacity > MAX_HOST_IO {
            return if delivered == 0 {
                negative_errno(libc::EINVAL)
            } else {
                delivered as i64
            };
        }
        let mut payload = vec![0u8; payload_length];
        let mut name = vec![0u8; name_capacity];
        // As for recvmsg: room for every record from a Unix socket
        // (`truncate_received_control`).
        let full_control = is_unix_socket(host_fd);
        let mut control = vec![
            0u8;
            control_capacity
                + if full_control {
                    RECEIVE_CONTROL_ROOM
                } else {
                    0
                }
        ];
        if name_capacity != 0
            && memory
                .read_exact(message.msg_hdr.msg_name as usize as u64, &mut name)
                .is_err()
        {
            return if delivered == 0 {
                negative_errno(libc::EFAULT)
            } else {
                delivered as i64
            };
        }
        if control_capacity != 0
            && memory
                .read_exact(
                    message.msg_hdr.msg_control as usize as u64,
                    &mut control[..control_capacity],
                )
                .is_err()
        {
            return if delivered == 0 {
                negative_errno(libc::EFAULT)
            } else {
                delivered as i64
            };
        }

        let mut host_iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut host_header = libc::msghdr {
            msg_name: if name.is_empty() {
                std::ptr::null_mut()
            } else {
                name.as_mut_ptr().cast()
            },
            msg_namelen: name.len() as libc::socklen_t,
            msg_iov: std::ptr::from_mut(&mut host_iov),
            msg_iovlen: usize::from(!payload.is_empty()),
            msg_control: if control.is_empty() {
                std::ptr::null_mut()
            } else {
                control.as_mut_ptr().cast()
            },
            msg_controllen: control.len(),
            msg_flags: 0,
        };
        let flags = args[3] as libc::c_int & !libc::MSG_WAITFORONE;
        let room = if full_control {
            host_receive_room(true)
        } else {
            ReceiveRoom::Soft
        };
        if room == ReceiveRoom::Short {
            let error = refuse_receive_for_descriptors();
            return if delivered == 0 {
                error
            } else {
                take_receive_refused_for_descriptors();
                delivered as i64
            };
        }
        // As for recvmsg (`PeekWindow`).
        let recorded = host_object(host_fd);
        let _peek_window =
            (full_control && flags & libc::MSG_PEEK != 0).then(|| PeekWindow::open(state));
        #[cfg(test)]
        run_one_shot_test_hook(&RECEIVE_BEGUN_TEST_HOOK);
        // Keep the VM executor cooperative. Detcore retries EAGAIN through its
        // scheduler, while already queued datagrams are returned immediately.
        // As for recvmsg, under the hard descriptor limit where needed.
        let mut receive = || unsafe {
            libc::recvmsg(
                host_fd,
                std::ptr::from_mut(&mut host_header),
                flags | libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        let received = if room == ReceiveRoom::Hard {
            with_hard_nofile_limit(receive)
        } else {
            receive()
        };
        if received < 0 {
            let error = io_error(std::io::Error::last_os_error());
            return if delivered == 0 {
                error
            } else {
                delivered as i64
            };
        }

        let used_control = host_header.msg_controllen.min(control.len());
        // Whatever the messages before it delivered (`end_run_for_lost_rights`).
        if full_control && host_header.msg_flags & libc::MSG_CTRUNC != 0 {
            return end_run_for_lost_rights(
                state,
                host_fd,
                &control[..used_control],
                flags & libc::MSG_PEEK != 0,
                recorded,
            );
        }
        let (received_control, truncated) = if full_control {
            match truncate_received_control(&control[..used_control], control_capacity) {
                Ok((bytes, dropped, truncated)) => {
                    release_dropped_rights(state, &dropped, flags & libc::MSG_PEEK != 0, recorded);
                    (std::borrow::Cow::Owned(bytes), truncated)
                }
                Err(error) => {
                    return if delivered == 0 {
                        error
                    } else {
                        delivered as i64
                    };
                }
            }
        } else {
            (std::borrow::Cow::Borrowed(&control[..used_control]), false)
        };
        let SanitizedReceivedControl {
            bytes: mut control_bytes,
            rights,
            stripped_unsupported,
        } = match sanitize_received_control(&received_control) {
            Ok(control) => control,
            Err(error) => {
                return if delivered == 0 {
                    error
                } else {
                    delivered as i64
                };
            }
        };

        let copied_length = (received as usize).min(payload.len());
        let mut copied = 0usize;
        for iov in &guest_iovecs {
            let length = iov.iov_len.min(copied_length.saturating_sub(copied));
            if length != 0
                && memory
                    .write_exact(
                        iov.iov_base as usize as u64,
                        &payload[copied..copied + length],
                    )
                    .is_err()
            {
                let dropped = rights.iter().map(|right| &right.file);
                release_dropped_rights(state, dropped, flags & libc::MSG_PEEK != 0, recorded);
                // The buffer was accessible when the receive began.
                if full_control {
                    return end_run_for_late_receive_fault(
                        "recvmmsg",
                        iov.iov_base as usize as u64,
                    );
                }
                return if delivered == 0 {
                    negative_errno(libc::EFAULT)
                } else {
                    delivered as i64
                };
            }
            copied += length;
        }
        if name_capacity != 0
            && memory
                .write_exact(
                    message.msg_hdr.msg_name as usize as u64,
                    &name[..name_capacity.min(host_header.msg_namelen as usize)],
                )
                .is_err()
        {
            let dropped = rights.iter().map(|right| &right.file);
            release_dropped_rights(state, dropped, flags & libc::MSG_PEEK != 0, recorded);
            return if delivered == 0 {
                negative_errno(libc::EFAULT)
            } else {
                delivered as i64
            };
        }
        let (offered, first) = (
            rights.len(),
            rights.first().map(|right| right.control_offset),
        );
        let installed = match install_received_rights(
            state,
            &mut control_bytes,
            rights,
            flags & libc::MSG_CMSG_CLOEXEC != 0,
            flags & libc::MSG_PEEK != 0,
            recorded,
        ) {
            Ok(installed) => installed,
            Err(error) => {
                return if delivered == 0 {
                    error
                } else {
                    delivered as i64
                };
            }
        };
        if let Some(first) = first
            && installed.len() < offered
        {
            shorten_rights_record(&mut control_bytes, first, installed.len());
        }
        if !publish_received_control(
            memory,
            message.msg_hdr.msg_control as usize as u64,
            &control_bytes,
        ) {
            rollback_received_rights(state, &installed);
            return if delivered == 0 {
                negative_errno(libc::EFAULT)
            } else {
                delivered as i64
            };
        }
        let mut message_flags = host_header.msg_flags;
        if flags & libc::MSG_CMSG_CLOEXEC == 0 {
            message_flags &= !libc::MSG_CMSG_CLOEXEC;
        }
        if stripped_unsupported || truncated || installed.len() < offered {
            message_flags |= libc::MSG_CTRUNC;
        }
        // The entry's header fields as for recvmsg, then its msg_len, as
        // do_recvmmsg writes it after each message.
        let length_at =
            message_address.checked_add(std::mem::offset_of!(libc::mmsghdr, msg_len) as u64);
        if !write_back_received_header(
            memory,
            message_address,
            &message.msg_hdr,
            host_header.msg_namelen,
            message_flags,
            control_bytes.len(),
        ) || length_at
            .is_none_or(|at| write_struct(memory, at, &(received as libc::c_uint)) != 0)
        {
            rollback_received_rights(state, &installed);
            return if delivered == 0 {
                negative_errno(libc::EFAULT)
            } else {
                delivered as i64
            };
        }
        delivered += 1;
    }
    delivered as i64
}

// General FIONREAD support was withdrawn in 345681e44bf9d07f8c9f52138ce2682633adfffe:
// SCM_RIGHTS does not retain synthetic proc-file semantics. Only an actual host
// pipe/FIFO can use this operation without that missing descriptor metadata, and
// an actual host inotify instance, which ioctl serves with inotify_fionread.
pub(super) fn pipe_fionread<
    M: GuestMemoryAccess<Error: crate::RunMemoryError>,
    S: reverie::provider::AddressSpaceOwner,
>(
    memory: &M,
    state: &LoadedStaticElf<S>,
    guest_fd: libc::c_int,
    host_fd: libc::c_int,
    address: u64,
    capture_output: bool,
) -> i64 {
    if capture_output && output_alias(state, guest_fd).is_some() {
        return negative_errno(libc::ENOTTY);
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: stat has writable storage and host_fd belongs to this file table.
    if unsafe { libc::fstat(host_fd, stat.as_mut_ptr()) } != 0 {
        return io_error(std::io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the complete structure.
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return negative_errno(libc::ENOTTY);
    }
    if capture_output {
        // Received rights lose OutputAlias metadata. Compare actual objects so
        // a transferred capture backing pipe cannot expose supervisor bytes.
        // Guest close/dup/exec never close or replace host stdio; those retained
        // host references keep the identity live even after queued sender close.
        // As elsewhere in inherited-stdio handling, concurrent external host
        // replacement of these descriptors is outside the supported lifetime.
        for standard in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            let mut backing = std::mem::MaybeUninit::<libc::stat>::zeroed();
            // SAFETY: backing has writable storage; fstat checks the descriptor.
            if unsafe { libc::fstat(standard, backing.as_mut_ptr()) } != 0 {
                return negative_errno(libc::ENOTTY);
            }
            // SAFETY: successful fstat initialized the complete structure.
            let backing = unsafe { backing.assume_init() };
            if (stat.st_dev, stat.st_ino) == (backing.st_dev, backing.st_ino) {
                return negative_errno(libc::ENOTTY);
            }
        }
    }
    // R2 slice 3: the readable count comes through the pipe description
    // (a dup sharing the pipe; FIONREAD consumes nothing).
    let count = match host_description(state, guest_fd) {
        Some(host) => {
            let pipe = super::vfs_file::PipeDescription::new(host.into_file());
            match super::vfs_file::FileDescription::available(&pipe) {
                Ok(count) => count,
                Err(error) => return io_error(error),
            }
        }
        None => {
            let mut count: libc::c_int = 0;
            // SAFETY: count is supervisor storage for one int. The kernel
            // observes the actual pipe under its own mutex without
            // consuming any queued bytes.
            if unsafe { libc::ioctl(host_fd, libc::FIONREAD, &mut count) } != 0 {
                return io_error(std::io::Error::last_os_error());
            }
            count
        }
    };
    if memory.put_user_i32(address, count).is_err() {
        return negative_errno(libc::EFAULT);
    }
    0
}
