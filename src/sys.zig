//! Thin syscall wrappers, kept as the library's single syscall seam: every
//! call into the OS goes through here, so a port is a matter of this file.
//! We only claim to work where we actually test. Currently: Linux, macOS,
//! FreeBSD and Windows.
//!
//! POSIX targets call `std.c` directly. Windows lives in `sys/windows.zig`:
//! Winsock for sockets, `std.Io` for files, clocks and randomness. Each
//! function here hands Windows off on its first line, so what follows is the
//! POSIX version.
//!
//! These helpers did not disappear in Zig 0.16, they moved onto the `Io`
//! interface: sockets to `std.Io.net`, files to `std.Io.Dir`, randomness to
//! `std.Io.random`, time to `std.Io.Clock`, sleep to `std.Io.sleep`. What
//! `std.posix` still exposes is `setsockopt`, `poll` and `read`.
//!
//! We keep this seam because `Io` is viral: adopting it means threading an
//! `io: Io` argument through ~170 call sites across the library, and `Io`
//! is new enough in 0.16 that its shape will still move. The seam lets the
//! internals here migrate to `std.Io.net` later — worth doing for
//! `Socket.sendMany` (`sendmmsg` on Linux) — without touching callers.
//!
//! Naming mirrors the pre-0.16 `std.posix.X`. Constants (`AF`, `SOCK`,
//! `SOL`, `SO`) still live on `std.posix`.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const c = std.c;
const windows = @import("sys/windows.zig");

const is_windows = builtin.target.os.tag == .windows;

comptime {
    switch (builtin.target.os.tag) {
        .linux, .macos, .ios, .watchos, .tvos, .visionos, .freebsd, .netbsd, .openbsd, .dragonfly, .windows => {},
        else => @compileError("sys: unsupported OS"),
    }
}

// BSD/Darwin-only. 0.16 std.c drops the declaration; declare locally.
extern "c" fn arc4random_buf(buf: [*]u8, nbytes: usize) void;
const c_arc4random_buf = arc4random_buf;

pub const socket_t = posix.socket_t;
pub const fd_t = posix.fd_t;
pub const sockaddr = posix.sockaddr;
pub const socklen_t = posix.socklen_t;
pub const timespec = posix.timespec;

// Not on every target's `std.posix` — Winsock's `IPPROTO` has no IPv6 entry.
pub const IPPROTO_IPV6: i32 = 41;
const IPV6_V6ONLY: u32 = if (builtin.target.os.tag == .linux) 26 else 27;

// --- errors ---

pub const SocketError = error{
    AddressFamilyNotSupported,
    ProtocolFamilyNotSupported,
    ProtocolNotSupported,
    SystemFdQuotaExceeded,
    ProcessFdQuotaExceeded,
    SystemResources,
    PermissionDenied,
    Unexpected,
};

pub const BindError = error{
    AccessDenied,
    AddressInUse,
    AddressNotAvailable,
    AddressFamilyNotSupported,
    SymLinkLoop,
    NameTooLong,
    FileNotFound,
    SystemResources,
    NotDir,
    ReadOnlyFileSystem,
    NetworkSubsystemFailed,
    FileDescriptorNotASocket,
    AlreadyBound,
    Unexpected,
};

pub const SendToError = error{
    WouldBlock,
    ConnectionResetByPeer,
    MessageTooBig,
    SystemResources,
    BrokenPipe,
    NetworkUnreachable,
    HostUnreachable,
    AccessDenied,
    NetworkSubsystemFailed,
    FileDescriptorNotASocket,
    AddressFamilyNotSupported,
    Unexpected,
};

pub const RecvFromError = error{
    WouldBlock,
    SystemResources,
    ConnectionRefused,
    ConnectionResetByPeer,
    NetworkSubsystemFailed,
    SocketNotConnected,
    Unexpected,
};

pub const GetSockNameError = error{
    SystemResources,
    NetworkSubsystemFailed,
    NotSocket,
    SocketNotBound,
    Unexpected,
};

pub const SetSockOptError = posix.SetSockOptError;

pub const ClockGetTimeError = error{
    UnsupportedClock,
    Unexpected,
};

pub const GetRandomError = error{
    Unexpected,
};

// --- functions ---

pub fn socket(domain: u32, sock_type: u32, protocol: u32) SocketError!socket_t {
    if (is_windows) return windows.socket(domain, sock_type, protocol);
    // On Darwin, SOCK.NONBLOCK / SOCK.CLOEXEC are not accepted by socket(2)
    // and must be applied via fcntl after creation.
    const darwin_family = switch (builtin.target.os.tag) {
        .macos, .ios, .watchos, .tvos, .visionos => true,
        else => false,
    };
    const filtered_type: u32 = if (darwin_family)
        sock_type & ~@as(u32, posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC)
    else
        sock_type;
    const rc = c.socket(@intCast(domain), @intCast(filtered_type), @intCast(protocol));
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        .ACCES => return error.PermissionDenied,
        .AFNOSUPPORT => return error.AddressFamilyNotSupported,
        .INVAL => return error.ProtocolFamilyNotSupported,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        .NOBUFS => return error.SystemResources,
        .NOMEM => return error.SystemResources,
        .PROTONOSUPPORT => return error.ProtocolNotSupported,
        else => |err| return unexpected(err),
    }
    const fd: socket_t = @intCast(rc);
    if (darwin_family and (sock_type & posix.SOCK.NONBLOCK) != 0) {
        const nonblock: c_int = @bitCast(posix.O{ .NONBLOCK = true });
        _ = c.fcntl(fd, posix.F.SETFL, nonblock);
    }
    if (darwin_family and (sock_type & posix.SOCK.CLOEXEC) != 0) {
        const cloexec: c_int = posix.FD_CLOEXEC;
        _ = c.fcntl(fd, posix.F.SETFD, cloexec);
    }
    return fd;
}

pub const UdpSocketOptions = struct {
    /// IPv6 sockets only: carry IPv4 too, as v4-mapped addresses.
    dual_stack: bool = true,
};

/// A nonblocking UDP socket for `family`, ready to bind.
///
/// On Windows it also stops ICMP errors from failing the socket's next
/// receive. By default Winsock reports a port-unreachable as WSAECONNRESET,
/// so on a server socket one departed client would break the receive loop
/// for every other connection.
pub fn udpSocket(family: u32, options: UdpSocketOptions) SocketError!socket_t {
    const fd = if (is_windows)
        try windows.udpSocket(family)
    else
        try socket(family, posix.SOCK.DGRAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0);
    errdefer close(fd);
    if (family == posix.AF.INET6) {
        const v6only: c_int = @intFromBool(!options.dual_stack);
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, std.mem.asBytes(&v6only)) catch {};
    }
    return fd;
}

/// A nonblocking TCP socket for `family`, ready to bind or connect.
pub fn tcpSocket(family: u32) SocketError!socket_t {
    if (is_windows) return windows.tcpSocket(family);
    return socket(family, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0);
}

/// What a closed socket's variable holds: sockets are handles on Windows.
pub const invalid_socket: socket_t = if (is_windows) windows.INVALID_SOCKET else -1;

pub fn setsockopt(sock: socket_t, level: i32, optname: u32, opt: []const u8) SetSockOptError!void {
    if (is_windows) return windows.setsockopt(sock, level, optname, opt);
    const rc = c.setsockopt(sock, level, optname, opt.ptr, @intCast(opt.len));
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .BADF => unreachable, // always a race condition
        .FAULT => unreachable,
        // Also what macOS says of a connection that has ended, which
        // accept() may still hand out: the peer's doing, not a bug.
        .INVAL => return error.Unexpected,
        .NOTSOCK => return error.FileDescriptorNotASocket,
        .DOM => return error.TimeoutTooBig,
        .ISCONN => return error.AlreadyConnected,
        .NOPROTOOPT => return error.InvalidProtocolOption,
        .NOMEM, .NOBUFS => return error.SystemResources,
        .PERM => return error.PermissionDenied,
        .NODEV => return error.NoDevice,
        .OPNOTSUPP => return error.OperationUnsupported,
        else => |err| return unexpected(err),
    }
}

/// Let a restarted TCP server bind its port straight away. Not for UDP,
/// which needs no such thing: on Linux any other process could then bind the
/// port too, and take what comes. A no-op on Windows, where it means that
/// for TCP as well.
pub fn setReuseAddr(sock: socket_t) void {
    if (is_windows) return;
    setsockopt(sock, posix.SOL.SOCKET, posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1))) catch {};
}

/// Share a port with sibling sockets, the kernel spreading traffic across
/// them. Windows has no such thing, so asking for it there is an error.
pub fn setReusePort(sock: socket_t) SetSockOptError!void {
    if (is_windows) return error.InvalidProtocolOption;
    try setsockopt(sock, posix.SOL.SOCKET, posix.SO.REUSEPORT, &std.mem.toBytes(@as(c_int, 1)));
}

/// Let an IPv6 socket carry IPv4 too, as v4-mapped addresses.
pub fn setDualStack(sock: socket_t) void {
    setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &std.mem.toBytes(@as(c_int, 0))) catch {};
}

pub fn setNonBlocking(sock: socket_t) void {
    if (is_windows) return windows.setNonBlocking(sock);
    const nonblock: u32 = @bitCast(c.O{ .NONBLOCK = true });
    const flags = c.fcntl(sock, c.F.GETFL, @as(c_int, 0));
    _ = c.fcntl(sock, c.F.SETFL, flags | @as(c_int, @bitCast(nonblock)));
}

/// The most a write to a TCP socket gives the kernel at a time. Winsock
/// takes each whole, however little room is left: what the peer doesn't read
/// would fill the system's memory, and nobody could tell whether it reads.
pub const max_send = if (is_windows) windows.max_send else std.math.maxInt(usize);

/// `send`, for a nonblocking TCP socket. Negative on failure, would-block
/// included, as callers fall back to a queued write either way.
pub fn send(sock: socket_t, bytes: []const u8, flags: c_int) isize {
    if (is_windows) return windows.send(sock, bytes);
    return c.send(sock, bytes.ptr, bytes.len, @intCast(flags));
}

/// `send` for up to four pieces in one call. See `send`.
pub fn sendVec(sock: socket_t, parts: []const []const u8, flags: c_int) isize {
    if (is_windows) return windows.sendVec(sock, parts);
    var iov: [4]posix.iovec_const = undefined;
    std.debug.assert(parts.len <= iov.len);
    for (parts, 0..) |part, i| iov[i] = .{ .base = part.ptr, .len = part.len };
    const msg: c.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = @intCast(parts.len),
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    return c.sendmsg(sock, &msg, @intCast(flags));
}

/// After `send` came back negative, or a `recv`: whether the socket was only
/// full or empty.
pub fn wouldBlock() bool {
    if (is_windows) return windows.wouldBlock();
    return posix.errno(@as(isize, -1)) == .AGAIN;
}

/// After a call that opens a descriptor gave none: whether the process or
/// the system has no more, or no memory for one.
pub fn outOfDescriptors() bool {
    if (is_windows) return windows.outOfDescriptors();
    return switch (posix.errno(@as(isize, -1))) {
        .MFILE, .NFILE, .NOBUFS, .NOMEM => true,
        else => false,
    };
}

/// Starts connecting a nonblocking TCP socket. False when that's failed
/// already; `connectState` says how it gets on.
pub fn connect(sock: socket_t, addr: *const sockaddr, len: socklen_t) bool {
    if (is_windows) return windows.connect(sock, addr, len);
    return c.connect(sock, addr, len) == 0 or posix.errno(@as(isize, -1)) == .INPROGRESS;
}

/// Dissolves a UDP socket's `connect`: it sends to and hears any address
/// again, from the port it had. macOS reports EAFNOSUPPORT and does it all
/// the same; Linux gives back a port it chose itself, so it is bound again.
pub fn disconnect(sock: socket_t) void {
    if (is_windows) return;
    var was: sockaddr.storage = undefined;
    var was_len: socklen_t = @sizeOf(sockaddr.storage);
    const known = c.getsockname(sock, @ptrCast(&was), &was_len) == 0;

    var unspec: sockaddr = std.mem.zeroes(sockaddr);
    unspec.family = posix.AF.UNSPEC;
    _ = c.connect(sock, &unspec, @sizeOf(sockaddr));
    if (!known) return;

    var now: sockaddr.storage = undefined;
    var now_len: socklen_t = @sizeOf(sockaddr.storage);
    if (c.getsockname(sock, @ptrCast(&now), &now_len) != 0) return;
    switch (was.family) {
        posix.AF.INET => {
            const kept: *const sockaddr.in = @ptrCast(@alignCast(&now));
            if (kept.port != 0) return;
            const old: *const sockaddr.in = @ptrCast(@alignCast(&was));
            var any: sockaddr.in = std.mem.zeroes(sockaddr.in);
            any.family = posix.AF.INET;
            any.port = old.port;
            _ = c.bind(sock, @ptrCast(&any), @sizeOf(sockaddr.in));
        },
        posix.AF.INET6 => {
            const kept: *const sockaddr.in6 = @ptrCast(@alignCast(&now));
            if (kept.port != 0) return;
            const old: *const sockaddr.in6 = @ptrCast(@alignCast(&was));
            var any: sockaddr.in6 = std.mem.zeroes(sockaddr.in6);
            any.family = posix.AF.INET6;
            any.port = old.port;
            _ = c.bind(sock, @ptrCast(&any), @sizeOf(sockaddr.in6));
        },
        else => {},
    }
}

pub const ConnectState = enum { pending, connected, failed };

/// How a `connect` is getting on. Never blocks. A failure is reported once,
/// as asking clears it.
pub fn connectState(sock: socket_t) ConnectState {
    if (is_windows) return windows.connectState(sock);
    // Not `poll`: on macOS, finding nothing ready costs 15-30x this.
    var peer: posix.sockaddr.storage = undefined;
    var peer_len: socklen_t = @sizeOf(posix.sockaddr.storage);
    if (c.getpeername(sock, @ptrCast(&peer), &peer_len) == 0) return .connected;
    var err: c_int = 0;
    var len: socklen_t = @sizeOf(c_int);
    _ = c.getsockopt(sock, posix.SOL.SOCKET, posix.SO.ERROR, &err, &len);
    return if (err == 0) .pending else .failed;
}

pub const ShutdownHow = enum { send, receive, both };

/// Shut a TCP socket down. `.both` also wakes reads and writes in flight on
/// the socket's event loop.
pub fn shutdown(sock: socket_t, how: ShutdownHow) void {
    if (is_windows) return windows.shutdown(sock, how);
    _ = c.shutdown(sock, switch (how) {
        .send => posix.SHUT.WR,
        .receive => posix.SHUT.RD,
        .both => posix.SHUT.RDWR,
    });
}

pub fn getpeername(sock: socket_t, addr: *sockaddr, addrlen: *socklen_t) GetSockNameError!void {
    if (is_windows) return windows.getpeername(sock, addr, addrlen);
    if (c.getpeername(sock, addr, addrlen) != 0) return error.Unexpected;
}

pub fn close(fd: fd_t) void {
    if (is_windows) return windows.close(fd);
    // close(2) failures are unrecoverable from userspace (EINTR/EIO on some systems),
    // and retrying EINTR close is itself an anti-pattern on Linux — follow libc practice.
    _ = c.close(fd);
}

pub fn bind(sock: socket_t, addr: *const sockaddr, len: socklen_t) BindError!void {
    if (is_windows) return windows.bind(sock, addr, len);
    const rc = c.bind(sock, addr, len);
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.AccessDenied,
        .ADDRINUSE => return error.AddressInUse,
        .ADDRNOTAVAIL => return error.AddressNotAvailable,
        .AFNOSUPPORT => return error.AddressFamilyNotSupported,
        .BADF => unreachable, // always a race condition
        .INVAL => return error.AlreadyBound,
        .NOTSOCK => return error.FileDescriptorNotASocket,
        .FAULT => unreachable,
        .LOOP => return error.SymLinkLoop,
        .NAMETOOLONG => return error.NameTooLong,
        .NOENT => return error.FileNotFound,
        .NOMEM => return error.SystemResources,
        .NOTDIR => return error.NotDir,
        .ROFS => return error.ReadOnlyFileSystem,
        else => |err| return unexpected(err),
    }
}

/// Windows' names for the don't-fragment bit, which std doesn't have.
pub const IP_DONTFRAGMENT = 14;
pub const IPV6_DONTFRAG = 14;

/// Windows only: elsewhere a stretch leaves in `ecn_socket`'s `sendmmsg`.
pub const splitsSegments = windows.splitsSegments;
pub const sendSegments = windows.sendSegments;

pub fn sendto(
    sock: socket_t,
    buf: []const u8,
    flags: u32,
    dest_addr: ?*const sockaddr,
    addrlen: socklen_t,
) SendToError!usize {
    if (is_windows) return windows.sendto(sock, buf, flags, dest_addr, addrlen);
    const rc = c.sendto(sock, buf.ptr, buf.len, flags, dest_addr, addrlen);
    switch (posix.errno(rc)) {
        .SUCCESS => return @intCast(rc),
        .ACCES => return error.AccessDenied,
        .AGAIN => return error.WouldBlock,
        .ALREADY => return error.WouldBlock,
        .BADF => unreachable, // always a race condition
        .CONNRESET => return error.ConnectionResetByPeer,
        .FAULT => unreachable,
        .INTR => return error.Unexpected,
        // Nothing can be sent there, as to port 0. A peer picks the port it
        // is answered on, so this is about one datagram and not a bug.
        .INVAL, .ADDRNOTAVAIL => return error.Unexpected,
        .MSGSIZE => return error.MessageTooBig,
        .NOBUFS => return error.SystemResources,
        .NOMEM => return error.SystemResources,
        .NOTSOCK => return error.FileDescriptorNotASocket,
        .PIPE => return error.BrokenPipe,
        .AFNOSUPPORT => return error.AddressFamilyNotSupported,
        .LOOP => return error.Unexpected,
        .NAMETOOLONG => return error.Unexpected,
        .NOENT => return error.Unexpected,
        .NOTDIR => return error.Unexpected,
        .HOSTUNREACH => return error.HostUnreachable,
        .NETUNREACH => return error.NetworkUnreachable,
        .NOTCONN => return error.Unexpected,
        .NETDOWN => return error.NetworkSubsystemFailed,
        else => |err| return unexpected(err),
    }
}

pub fn recvfrom(
    sock: socket_t,
    buf: []u8,
    flags: u32,
    src_addr: ?*sockaddr,
    addrlen: ?*socklen_t,
) RecvFromError!usize {
    if (is_windows) return windows.recvfrom(sock, buf, flags, src_addr, addrlen);
    const rc = c.recvfrom(sock, buf.ptr, buf.len, flags, src_addr, addrlen);
    switch (posix.errno(rc)) {
        .SUCCESS => return @intCast(rc),
        .AGAIN => return error.WouldBlock,
        .BADF => unreachable, // always a race condition
        .CONNREFUSED => return error.ConnectionRefused,
        .CONNRESET => return error.ConnectionResetByPeer,
        .FAULT => unreachable,
        .INTR => return error.Unexpected,
        .INVAL => unreachable,
        .NOMEM => return error.SystemResources,
        .NOTCONN => return error.SocketNotConnected,
        .NOTSOCK => unreachable,
        .NETDOWN => return error.NetworkSubsystemFailed,
        else => |err| return unexpected(err),
    }
}

/// Raw write(2) — replaces `posix.write` for TCP streams etc.
pub fn write(fd: fd_t, bytes: []const u8) WriteError!usize {
    if (is_windows) return windows.write(fd, bytes);
    while (true) {
        const rc = c.write(fd, bytes.ptr, bytes.len);
        if (rc < 0) switch (posix.errno(rc)) {
            .INTR => continue,
            .AGAIN => return 0,
            .DQUOT => return error.DiskQuota,
            .NOSPC => return error.NoSpaceLeft,
            .PIPE => return error.BrokenPipe,
            .IO => return error.InputOutput,
            .CONNRESET => return error.ConnectionResetByPeer,
            .ACCES, .PERM => return error.AccessDenied,
            else => |err| return unexpected(err),
        };
        return @intCast(rc);
    }
}

/// Raw read(2) — replaces `posix.read` for TCP streams etc.
pub fn read(fd: fd_t, dest: []u8) ReadError!usize {
    if (is_windows) return windows.read(fd, dest);
    while (true) {
        const rc = c.read(fd, dest.ptr, dest.len);
        if (rc < 0) switch (posix.errno(rc)) {
            .INTR => continue,
            .AGAIN => return 0,
            .IO => return error.InputOutput,
            .ISDIR => return error.IsDir,
            .ACCES, .PERM => return error.AccessDenied,
            else => |err| return unexpected(err),
        };
        return @intCast(rc);
    }
}

/// Whether `path` is a Unix socket. statx on Linux, where `std.c.Stat` is
/// void; stat elsewhere.
pub fn isSocketFile(path: [*:0]const u8) bool {
    const mode: u32 = if (builtin.target.os.tag == .linux) blk: {
        const linux = std.os.linux;
        var stx: linux.Statx = undefined;
        if (linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .TYPE = true }, &stx)) != .SUCCESS) return false;
        break :blk stx.mode;
    } else blk: {
        var st: c.Stat = undefined;
        if (c.stat(path, &st) != 0) return false;
        break :blk @intCast(st.mode);
    };
    return c.S.ISSOCK(mode);
}

pub const ListenError = error{
    AddressInUse,
    FileDescriptorNotASocket,
    SystemResources,
    OperationNotSupported,
    Unexpected,
};

pub fn listen(sock: socket_t, backlog: u31) ListenError!void {
    if (is_windows) return windows.listen(sock, backlog);
    const rc = c.listen(sock, @intCast(backlog));
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .ADDRINUSE => return error.AddressInUse,
        .BADF => unreachable,
        .NOTSOCK => return error.FileDescriptorNotASocket,
        .OPNOTSUPP => return error.OperationNotSupported,
        else => |err| return unexpected(err),
    }
}

pub const ResolveError = error{
    UnknownHostName,
    PathTooLong,
    Unexpected,
};

/// getaddrinfo, however the target spells it.
pub const netdb = if (is_windows) windows else struct {
    pub const addrinfo = c.addrinfo;
    pub const freeaddrinfo = c.freeaddrinfo;
    pub fn getaddrinfo(node: ?[*:0]const u8, service: ?[*:0]const u8, hints: ?*const addrinfo, result: *?*addrinfo) i32 {
        return @backingInt(c.getaddrinfo(node, service, hints, result));
    }
};

/// Resolve `host` (numeric IP or hostname) to an IPv4/IPv6 sockaddr via
/// getaddrinfo. Replaces 0.15 `std.net.getAddressList` which is gone in
/// 0.16. The returned address carries `port` in network byte order ready
/// for `sys.bind`/`sys.sendto`.
pub fn resolveHost(host: []const u8, port: u16) ResolveError!posix.sockaddr.storage {
    // Null-terminate host on the stack.
    var host_buf: [256]u8 = undefined;
    if (host.len >= host_buf.len) return error.PathTooLong;
    @memcpy(host_buf[0..host.len], host);
    host_buf[host.len] = 0;
    const host_z: [*:0]const u8 = @ptrCast(&host_buf);

    var port_buf: [8]u8 = undefined;
    const port_str = std.fmt.bufPrint(&port_buf, "{d}", .{port}) catch return error.Unexpected;
    if (port_str.len >= port_buf.len) return error.Unexpected;
    port_buf[port_str.len] = 0;
    const service_z: [*:0]const u8 = @ptrCast(&port_buf);

    var hints: netdb.addrinfo = std.mem.zeroes(netdb.addrinfo);
    hints.family = posix.AF.UNSPEC;
    hints.socktype = posix.SOCK.DGRAM;

    var res: ?*netdb.addrinfo = null;
    if (netdb.getaddrinfo(host_z, service_z, &hints, &res) != 0) return error.UnknownHostName;
    defer if (res) |r| netdb.freeaddrinfo(r);

    const first = res orelse return error.UnknownHostName;
    const addr_ptr = first.addr orelse return error.UnknownHostName;

    var storage: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    const copy_len = @min(@as(usize, first.addrlen), @sizeOf(posix.sockaddr.storage));
    @memcpy(
        @as([*]u8, @ptrCast(&storage))[0..copy_len],
        @as([*]const u8, @ptrCast(addr_ptr))[0..copy_len],
    );
    return storage;
}

pub const AcceptError = error{
    WouldBlock,
    ConnectionAborted,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    SystemResources,
    ProtocolFailure,
    Unexpected,
};

pub fn accept(sock: socket_t) AcceptError!socket_t {
    if (is_windows) return windows.accept(sock);
    const rc = c.accept(sock, null, null);
    switch (posix.errno(rc)) {
        .SUCCESS => {
            _ = c.fcntl(@intCast(rc), posix.F.SETFD, @as(c_int, posix.FD_CLOEXEC));
            return @intCast(rc);
        },
        .AGAIN => return error.WouldBlock,
        .BADF => unreachable,
        .CONNABORTED => return error.ConnectionAborted,
        .FAULT => unreachable,
        .INTR => return error.WouldBlock,
        .INVAL => unreachable,
        .NOTSOCK => unreachable,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        .NOBUFS, .NOMEM => return error.SystemResources,
        // Linux may give the new connection's own error, this one too: accept(2).
        .OPNOTSUPP => return error.Unexpected,
        .PROTO => return error.ProtocolFailure,
        else => |err| return unexpected(err),
    }
}

pub fn getsockname(sock: socket_t, addr: *sockaddr, addrlen: *socklen_t) GetSockNameError!void {
    if (is_windows) return windows.getsockname(sock, addr, addrlen);
    const rc = c.getsockname(sock, addr, addrlen);
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .BADF => unreachable,
        .FAULT => unreachable,
        .INVAL => return error.SocketNotBound,
        .NOBUFS => return error.SystemResources,
        .NOTSOCK => return error.NotSocket,
        .NETDOWN => return error.NetworkSubsystemFailed,
        else => |err| return unexpected(err),
    }
}

/// Sleep for the given number of nanoseconds. Replaces `std.Thread.sleep`
/// which was removed in Zig 0.16.
pub fn sleepNs(ns: u64) void {
    if (is_windows) return windows.sleepNs(ns);
    var req: timespec = .{
        .sec = @intCast(ns / std.time.ns_per_s),
        .nsec = @intCast(ns % std.time.ns_per_s),
    };
    var rem: timespec = undefined;
    while (c.nanosleep(&req, &rem) == -1) {
        switch (posix.errno(@as(c_int, -1))) {
            .INTR => {
                req = rem;
                continue;
            },
            else => return,
        }
    }
}

/// Seconds since the Unix epoch, off the realtime clock (replaces
/// `std.time.timestamp`). Use this and not `nanoTimestamp` for anything an
/// absolute date is compared against — certificate validity, a timestamp
/// written into something another host will read back. `nanoTimestamp` is
/// monotonic, so its zero is the last boot.
pub fn realtimeSeconds() i64 {
    if (builtin.is_test) if (test_date) |t| return t;
    if (is_windows) return windows.realtimeSeconds();
    var ts: timespec = undefined;
    if (c.clock_gettime(posix.CLOCK.REALTIME, &ts) != 0) return 0;
    return @intCast(ts.sec);
}

/// Tests set this to what `realtimeSeconds` is to say, for things that expire.
pub var test_date: if (builtin.is_test) ?i64 else void = if (builtin.is_test) null else {};

/// Tests set this to run connections on a virtual clock, so a simulated
/// network is deterministic and seconds of loss recovery take none.
pub var test_clock: if (builtin.is_test) ?i64 else void = if (builtin.is_test) null else {};

/// How many more TCP listeners find their port taken.
pub var test_ports_taken: if (builtin.is_test) u32 else void = if (builtin.is_test) 0 else {};

/// Wall-clock nanoseconds, to compare with what the kernel stamped on that
/// clock, such as SO_TIMESTAMPNS, or what another host or an earlier run did.
/// It can step, so it is never the clock for a deadline.
pub fn realtimeNs() i64 {
    if (is_windows) return windows.realtimeNs();
    var ts: timespec = undefined;
    if (c.clock_gettime(posix.CLOCK.REALTIME, &ts) != 0) return 0;
    return @as(i64, ts.sec) * std.time.ns_per_s + @as(i64, ts.nsec);
}

/// Monotonic clock timestamp in nanoseconds (replaces `std.time.nanoTimestamp`).
pub fn nanoTimestamp() i64 {
    if (builtin.is_test) if (test_clock) |t| return t;
    if (is_windows) return windows.nanoTimestamp();
    var ts: timespec = undefined;
    const rc = c.clock_gettime(posix.CLOCK.MONOTONIC, &ts);
    if (rc != 0) return 0; // monotonic clock should never fail; fall back to 0.
    return @as(i64, ts.sec) * std.time.ns_per_s + @as(i64, ts.nsec);
}

/// Whether this CPU has what `std.crypto.core.aes.has_hardware_support`
/// asks of the build target, checked at run time: a build for a generic
/// CPU goes without AES instructions even where the hardware has them.
pub fn cpuHasAes() bool {
    switch (builtin.cpu.arch) {
        .x86_64 => {
            var eax: u32 = undefined;
            var ebx: u32 = undefined;
            var ecx: u32 = undefined;
            var edx: u32 = undefined;
            asm volatile ("cpuid"
                : [_] "={eax}" (eax),
                  [_] "={ebx}" (ebx),
                  [_] "={ecx}" (ecx),
                  [_] "={edx}" (edx),
                : [_] "{eax}" (@as(u32, 1)),
                  [_] "{ecx}" (@as(u32, 0)),
            );
            const aesni = 1 << 25;
            const avx = 1 << 28;
            return ecx & (aesni | avx) == aesni | avx;
        },
        .aarch64 => return switch (builtin.os.tag) {
            .linux => hwcap() & std.os.linux.HWCAP.AES != 0,
            .macos, .ios, .tvos, .watchos, .visionos => true, // every Apple silicon CPU
            else => false,
        },
        else => return false,
    }
}

/// AT_HWCAP. Under libc it has to come from libc: Zig 0.17's
/// `std.os.linux.getauxval` reads a vector only Zig's own `_start` records,
/// so there it answers 0 for every key (master makes it a compile error).
fn hwcap() usize {
    const getauxval = if (builtin.link_libc) std.c.getauxval else std.os.linux.getauxval;
    return getauxval(std.elf.AT.HWCAP);
}

/// Return a single random integer of the given type (replaces
/// `std.crypto.random.int(T)` for small integer types).
pub fn randomInt(comptime T: type) T {
    var bytes: [@sizeOf(T)]u8 = undefined;
    randomBytes(&bytes);
    return std.mem.readInt(T, &bytes, .little);
}

/// Read cryptographic randomness into buf (replaces `std.crypto.random.bytes`).
/// Uses arc4random_buf on macOS/BSD, getrandom on Linux and the CNG device on
/// Windows.
pub fn randomBytes(buf: []u8) void {
    switch (builtin.target.os.tag) {
        .linux => fillRandom(std.os.linux.getrandom, buf) catch @panic("getrandom failed"),
        .macos, .ios, .watchos, .tvos, .visionos, .freebsd, .openbsd => {
            // arc4random_buf is always available and never fails on BSD/Darwin.
            c_arc4random_buf(buf.ptr, buf.len);
        },
        .windows => windows.randomBytes(buf),
        else => @compileError("sys.randomBytes: unsupported OS"),
    }
}

/// `getrandom` is the raw system call, or a test's stand-in.
fn fillRandom(getrandom: *const fn ([*]u8, usize, u32) usize, buf: []u8) error{GetrandomFailed}!void {
    var off: usize = 0;
    while (off < buf.len) {
        const rc = getrandom(buf[off..].ptr, buf.len - off, 0);
        // `posix.errno` reads libc's results, where a failure is -1.
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => continue,
            else => return error.GetrandomFailed,
        }
    }
}

/// getenv: look up an environment variable. Returns null if not set.
/// On POSIX this is a direct libc getenv() call; the returned slice
/// points into libc-managed static storage and must not be freed.
pub fn getenv(name: [*:0]const u8) ?[:0]const u8 {
    if (is_windows) return windows.getenv(name);
    const raw = c.getenv(name) orelse return null;
    return std.mem.span(raw);
}

/// The command line, one argument at a time. Windows has to decode it into an
/// allocation first; like the arguments themselves, that lives as long as the
/// process.
pub fn argsIterator(args: std.process.Args) std.process.Args.Iterator {
    if (is_windows) {
        return args.iterateAllocator(std.heap.page_allocator) catch @panic("sys.argsIterator: out of memory");
    }
    return args.iterate();
}

fn unexpected(err: posix.E) error{Unexpected} {
    if (builtin.mode == .debug) {
        // Not by name: std has none for some, as macOS's EOPNOTSUPP.
        std.log.warn("sys: unexpected errno: {d}", .{@backingInt(err)});
    }
    return error.Unexpected;
}

// --- file I/O ---

pub const OpenError = error{
    FileNotFound,
    AccessDenied,
    IsDir,
    NameTooLong,
    SystemResources,
    NoSpaceLeft,
    PathAlreadyExists,
    SystemFdQuotaExceeded,
    ProcessFdQuotaExceeded,
    PathTooLong,
    Unexpected,
};

pub const WriteError = error{
    DiskQuota,
    NoSpaceLeft,
    BrokenPipe,
    InputOutput,
    ConnectionResetByPeer,
    AccessDenied,
    Unexpected,
};

pub const ReadError = error{
    InputOutput,
    AccessDenied,
    IsDir,
    Unexpected,
};

/// A minimal file handle with close/writeAll/readAll, replacing the
/// 0.15 `std.fs.File` for the narrow ways we use it.
pub const File = struct {
    fd: fd_t,

    pub fn close(self: File) void {
        closeFd(self.fd);
    }

    pub fn writeAll(self: File, bytes: []const u8) WriteError!void {
        if (is_windows) return windows.writeAll(self.fd, bytes);
        var written: usize = 0;
        while (written < bytes.len) {
            const rc = c.write(self.fd, bytes[written..].ptr, bytes.len - written);
            if (rc < 0) {
                switch (posix.errno(rc)) {
                    .INTR => continue,
                    .AGAIN => continue,
                    .DQUOT => return error.DiskQuota,
                    .NOSPC => return error.NoSpaceLeft,
                    .PIPE => return error.BrokenPipe,
                    .IO => return error.InputOutput,
                    .CONNRESET => return error.ConnectionResetByPeer,
                    .ACCES, .PERM => return error.AccessDenied,
                    else => |err| return unexpected(err),
                }
            }
            written += @intCast(rc);
        }
    }

    pub fn read(self: File, dest: []u8) ReadError!usize {
        if (is_windows) return windows.readFile(self.fd, dest);
        while (true) {
            const rc = c.read(self.fd, dest.ptr, dest.len);
            if (rc < 0) {
                switch (posix.errno(rc)) {
                    .INTR => continue,
                    .AGAIN => return 0,
                    .IO => return error.InputOutput,
                    .ISDIR => return error.IsDir,
                    .ACCES, .PERM => return error.AccessDenied,
                    else => |err| return unexpected(err),
                }
            }
            return @intCast(rc);
        }
    }

    /// `read` from `offset` on, leaving the file's own position alone.
    pub fn readAt(self: File, dest: []u8, offset: u64) ReadError!usize {
        if (is_windows) return windows.readFileAt(self.fd, dest, offset);
        while (true) {
            const rc = c.pread(self.fd, dest.ptr, dest.len, @intCast(offset));
            if (rc >= 0) return @intCast(rc);
            switch (posix.errno(rc)) {
                .INTR => continue,
                .IO => return error.InputOutput,
                .ISDIR => return error.IsDir,
                .ACCES, .PERM => return error.AccessDenied,
                else => |err| return unexpected(err),
            }
        }
    }

    pub const Stat = struct { size: u64 };

    /// Returns file size via lseek (portable across Linux/Darwin/BSD without
    /// needing the platform-specific fstat struct layout). Preserves file
    /// position so sequential read()s still work.
    pub fn stat(self: File) !Stat {
        if (is_windows) return .{ .size = try windows.fileSize(self.fd) };
        const cur = c.lseek(self.fd, 0, std.c.SEEK.CUR);
        if (cur < 0) switch (posix.errno(cur)) {
            else => |err| return unexpected(err),
        };
        const end = c.lseek(self.fd, 0, std.c.SEEK.END);
        if (end < 0) switch (posix.errno(end)) {
            else => |err| return unexpected(err),
        };
        // Restore original position.
        _ = c.lseek(self.fd, cur, std.c.SEEK.SET);
        return .{ .size = @intCast(end) };
    }

    pub const Kind = enum { file, directory, other };

    /// What the descriptor refers to: a regular file, a directory, or
    /// anything else. statx on Linux, where 0.16's `std.c.fstat` is void;
    /// fstat elsewhere.
    pub fn kind(self: File) !Kind {
        if (is_windows) return windows.fileKind(self.fd);
        const mode: u32 = if (builtin.target.os.tag == .linux) blk: {
            const linux = std.os.linux;
            var stx: linux.Statx = undefined;
            const rc = linux.statx(self.fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &stx);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                else => |err| return unexpected(err),
            }
            break :blk stx.mode;
        } else blk: {
            var st: c.Stat = undefined;
            if (c.fstat(self.fd, &st) != 0) return unexpected(posix.errno(-1));
            break :blk @intCast(st.mode);
        };
        if (c.S.ISREG(mode)) return .file;
        if (c.S.ISDIR(mode)) return .directory;
        return .other;
    }
};

/// The process's standard output.
pub fn stdout() File {
    return .{ .fd = if (is_windows) windows.stdout() else posix.STDOUT_FILENO };
}

/// The process's standard error.
pub fn stderr() File {
    return .{ .fd = if (is_windows) windows.stderr() else posix.STDERR_FILENO };
}

fn closeFd(fd: fd_t) void {
    if (is_windows) return windows.closeFile(fd);
    _ = c.close(fd);
}

/// Null-terminate a path onto a stack buffer. Errors if the path would
/// overflow PATH_MAX.
fn pathZ(path: []const u8, buf: *[std.fs.max_path_bytes]u8) OpenError![:0]const u8 {
    if (path.len >= buf.len) return error.PathTooLong;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return buf[0..path.len :0];
}

/// Open an existing file for reading. Replaces `std.fs.cwd().openFile`.
pub fn openFileRead(path: []const u8) OpenError!File {
    if (is_windows) return .{ .fd = try windows.openFileRead(path) };
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = try pathZ(path, &path_buf);
    const flags: posix.O = .{ .ACCMODE = .RDONLY, .CLOEXEC = true };
    const rc = c.open(z.ptr, flags, @as(posix.mode_t, 0));
    switch (posix.errno(rc)) {
        .SUCCESS => return .{ .fd = @intCast(rc) },
        .ACCES, .PERM => return error.AccessDenied,
        .NOENT => return error.FileNotFound,
        .ISDIR => return error.IsDir,
        .NAMETOOLONG => return error.NameTooLong,
        .NOMEM => return error.SystemResources,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        else => |err| return unexpected(err),
    }
}

/// Create/truncate a file for writing (mode 0644 on POSIX). Replaces
/// the `std.fs.cwd().createFile(path, .{})` pattern.
pub fn createFile(path: []const u8) OpenError!File {
    if (is_windows) return .{ .fd = try windows.createFile(path) };
    return openForWrite(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o644);
}

/// `createFile` for what other users of the machine must not read, such as a
/// TLS key log: mode 0600 on POSIX; on Windows its folder's rights apply.
pub fn createPrivateFile(path: []const u8) OpenError!File {
    if (is_windows) return createFile(path);
    return openForWrite(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
}

/// Create a file that must not exist yet: `error.PathAlreadyExists` if
/// anything is there, a symlink included (O_EXCL does not follow one).
pub fn createFileNew(path: []const u8) OpenError!File {
    if (is_windows) return .{ .fd = try windows.createFileNew(path) };
    return openForWrite(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o644);
}

fn openForWrite(path: []const u8, flags: posix.O, mode: posix.mode_t) OpenError!File {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = try pathZ(path, &path_buf);
    const rc = c.open(z.ptr, flags, mode);
    switch (posix.errno(rc)) {
        .SUCCESS => return .{ .fd = @intCast(rc) },
        .ACCES, .PERM => return error.AccessDenied,
        .NOENT => return error.FileNotFound,
        .ISDIR => return error.IsDir,
        .NAMETOOLONG => return error.NameTooLong,
        .NOMEM => return error.SystemResources,
        .NOSPC => return error.NoSpaceLeft,
        .EXIST => return error.PathAlreadyExists,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        else => |err| return unexpected(err),
    }
}

pub const MakeDirError = error{
    PathAlreadyExists,
    AccessDenied,
    FileNotFound,
    NoSpaceLeft,
    NotDir,
    PathTooLong,
    Unexpected,
};

/// Create a directory (mode 0755). Returns `PathAlreadyExists` if it
/// already exists — callers can catch that and treat as success.
pub fn makeDir(path: []const u8) MakeDirError!void {
    if (is_windows) return windows.makeDir(path);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = try pathZBad(path, &path_buf);
    const rc = c.mkdir(z.ptr, @as(posix.mode_t, 0o755));
    switch (posix.errno(rc)) {
        .SUCCESS => return,
        .EXIST => return error.PathAlreadyExists,
        .ACCES, .PERM => return error.AccessDenied,
        .NOENT => return error.FileNotFound,
        .NOSPC => return error.NoSpaceLeft,
        .NOTDIR => return error.NotDir,
        .NAMETOOLONG => return error.PathTooLong,
        else => |err| return unexpected(err),
    }
}

fn pathZBad(path: []const u8, buf: *[std.fs.max_path_bytes]u8) MakeDirError![:0]const u8 {
    if (path.len >= buf.len) return error.PathTooLong;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return buf[0..path.len :0];
}

/// Read the entire contents of `path` into a newly-allocated buffer.
/// Replaces the `std.fs.cwd().readFileAlloc(gpa, path, max)` pattern.
pub fn readFileAlloc(
    gpa: std.mem.Allocator,
    path: []const u8,
    max_bytes: usize,
) ![]u8 {
    if (is_windows) return windows.readFileAlloc(gpa, path, max_bytes);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = try pathZ(path, &path_buf);
    const flags: posix.O = .{ .ACCMODE = .RDONLY, .CLOEXEC = true };
    const fd_rc = c.open(z.ptr, flags, @as(posix.mode_t, 0));
    if (fd_rc < 0) switch (posix.errno(fd_rc)) {
        .ACCES, .PERM => return error.AccessDenied,
        .NOENT => return error.FileNotFound,
        .ISDIR => return error.IsDir,
        .NAMETOOLONG => return error.NameTooLong,
        .NOMEM => return error.SystemResources,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        else => |err| return unexpected(err),
    };
    const fd: fd_t = @intCast(fd_rc);
    defer closeFd(fd);

    // Stat first so we can size the buffer exactly. Falls back to streaming
    // if stat fails (e.g. file is on a pipe/procfs and has no size).
    var initial_size: usize = 4096;
    {
        const cur = c.lseek(fd, 0, std.c.SEEK.CUR);
        const end = c.lseek(fd, 0, std.c.SEEK.END);
        if (cur >= 0 and end >= 0) {
            _ = c.lseek(fd, cur, std.c.SEEK.SET);
            const size: usize = @intCast(end);
            if (size > max_bytes) return error.StreamTooLong;
            if (size > 0) initial_size = size;
        }
    }

    var buf = try gpa.alloc(u8, initial_size);
    errdefer gpa.free(buf);
    var len: usize = 0;
    while (true) {
        // Grow if the buffer is full. Read one extra byte past `max_bytes`
        // on the final grow so we can distinguish "file is exactly
        // max_bytes" (OK — read returns 0 next) from "file is bigger
        // than max_bytes" (overflow — read returns > 0).
        if (len == buf.len) {
            if (buf.len > max_bytes) return error.StreamTooLong;
            const new_size = if (buf.len >= max_bytes) max_bytes + 1 else @min(buf.len * 2, max_bytes);
            buf = try gpa.realloc(buf, new_size);
        }
        const rc = c.read(fd, buf[len..].ptr, buf.len - len);
        if (rc < 0) switch (posix.errno(rc)) {
            .INTR => continue,
            .AGAIN => continue,
            .IO => return error.InputOutput,
            .ISDIR => return error.IsDir,
            .ACCES, .PERM => return error.AccessDenied,
            else => |err| return unexpected(err),
        };
        if (rc == 0) break; // EOF
        len += @intCast(rc);
        if (len > max_bytes) return error.StreamTooLong;
    }
    return gpa.realloc(buf, len);
}

test "realtimeSeconds is wall clock, not uptime" {
    // Certificate validity is compared against this. nanoTimestamp() is
    // monotonic — its zero is the last boot — and checking a notBefore
    // against that made every real certificate "not yet valid", which is why
    // nothing could verify a chain until this existed.
    const now = realtimeSeconds();
    try std.testing.expect(now > 1_767_225_600); // 2026-01-01
    try std.testing.expect(now < 4_102_444_800); // 2100-01-01
    try std.testing.expect(now > @divTrunc(nanoTimestamp(), std.time.ns_per_s));
}

test "cpuHasAes sees the AES this CPU has" {
    // A build that uses the instructions only runs where they exist.
    if (std.crypto.core.aes.has_hardware_support) try std.testing.expect(cpuHasAes());
    if (builtin.os.tag != .linux or builtin.cpu.arch != .aarch64) return;
    // The kernel's answer, read without getauxval.
    const auxv = try readFileAlloc(std.testing.allocator, "/proc/self/auxv", 4096);
    defer std.testing.allocator.free(auxv);
    var i: usize = 0;
    while (i + 16 <= auxv.len) : (i += 16) {
        if (std.mem.readInt(u64, auxv[i..][0..8], .little) != std.elf.AT.HWCAP) continue;
        const aes = std.mem.readInt(u64, auxv[i + 8 ..][0..8], .little) & std.os.linux.HWCAP.AES != 0;
        return std.testing.expectEqual(aes, cpuHasAes());
    }
    return error.TestUnexpectedResult;
}

test "udpSocket round-trips a datagram over loopback" {
    const net = @import("sockaddr.zig");
    const rx = try udpSocket(posix.AF.INET, .{});
    defer close(rx);
    const any = try net.Address.parseIp4("127.0.0.1", 0);
    try bind(rx, &any.any, any.getOsSockLen());

    var bound: posix.sockaddr.storage = undefined;
    var bound_len: socklen_t = @sizeOf(posix.sockaddr.storage);
    try getsockname(rx, @ptrCast(&bound), &bound_len);

    var buf: [16]u8 = undefined;
    try std.testing.expectError(error.WouldBlock, recvfrom(rx, &buf, 0, null, null));

    const tx = try udpSocket(posix.AF.INET, .{});
    defer close(tx);
    _ = try sendto(tx, "ping", 0, @ptrCast(&bound), bound_len);

    // Loopback delivery is not synchronous everywhere; give it a moment.
    var n: usize = 0;
    for (0..100) |_| {
        n = recvfrom(rx, &buf, 0, null, null) catch |err| switch (err) {
            error.WouldBlock => {
                sleepNs(std.time.ns_per_ms);
                continue;
            },
            else => return err,
        };
        break;
    }
    try std.testing.expectEqualStrings("ping", buf[0..n]);
}

test "an answer to port 0 is an error, not the end of the process" {
    const tx = try udpSocket(posix.AF.INET, .{});
    defer close(tx);
    const to: posix.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    const sent = sendto(tx, "x", 0, @ptrCast(&to), @sizeOf(posix.sockaddr.in));
    if (is_windows) return; // which may take it, and drop it unsaid
    try std.testing.expectError(error.Unexpected, sent);
}

test "a TCP send takes what there is room for, however much it is given" {
    const net = @import("sockaddr.zig");
    const small = std.mem.toBytes(@as(c_int, 16 * 1024));
    const listener = try socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    defer close(listener);
    try setsockopt(listener, posix.SOL.SOCKET, posix.SO.RCVBUF, &small);
    var at = try net.Address.parseIp4("127.0.0.1", 0);
    try bind(listener, &at.any, at.getOsSockLen());
    try listen(listener, 2);
    var len: socklen_t = @sizeOf(net.Address);
    try getsockname(listener, &at.any, &len);

    const alloc = std.testing.allocator;
    const much = try alloc.alloc(u8, 8 << 20);
    defer alloc.free(much);
    for (much, 0..) |*b, i| b.* = @truncate(i % 251);
    for ([_][]const []const u8{ &.{much}, &.{ much[0..3], much[3..70_000], much[70_000..] } }) |parts| {
        const tx = try socket(posix.AF.INET, posix.SOCK.STREAM, 0);
        defer close(tx);
        try setsockopt(tx, posix.SOL.SOCKET, posix.SO.SNDBUF, &small);
        try std.testing.expect(connect(tx, &at.any, at.getOsSockLen()));
        setNonBlocking(tx);
        const rx = try accept(listener);
        defer close(rx);

        const rc = if (parts.len == 1) send(tx, much, 0) else sendVec(tx, parts, 0);
        try std.testing.expect(rc > 0 and rc < 1 << 20);
        const got = try alloc.alloc(u8, @intCast(rc));
        defer alloc.free(got);
        var n: usize = 0;
        while (n < got.len) {
            const more = try recvfrom(rx, got[n..], 0, null, null);
            try std.testing.expect(more > 0);
            n += more;
        }
        try std.testing.expectEqualSlices(u8, much[0..n], got);
    }
}

test "outOfDescriptors tells a lack of them from nobody to accept" {
    const cases: [3]struct { posix.E, i32, bool } = .{
        .{ .MFILE, 10024, true },
        .{ .NOBUFS, 10055, true },
        .{ .AGAIN, 10035, false },
    };
    for (cases) |case| {
        const errno, const winsock, const refused = case;
        if (comptime is_windows) {
            const ws2 = struct {
                extern "ws2_32" fn WSASetLastError(err: i32) callconv(.winapi) void;
            };
            ws2.WSASetLastError(winsock);
        } else c._errno().* = @backingInt(errno);
        try std.testing.expectEqual(refused, outOfDescriptors());
    }
}

test "an option macOS won't set is an error, not the end of the process" {
    if (comptime is_windows) return error.SkipZigTest;
    const refuses = comptime builtin.target.os.tag.isDarwin();
    const net = @import("sockaddr.zig");
    const listener = try socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    defer close(listener);
    var at = try net.Address.parseIp4("127.0.0.1", 0);
    try bind(listener, &at.any, at.getOsSockLen());
    try listen(listener, 1);
    var len: socklen_t = @sizeOf(net.Address);
    try getsockname(listener, &at.any, &len);

    // A client that left with a reset. accept() has the connection all the
    // same, and macOS sets nothing on one that has ended.
    const client = try socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    const connected = connect(client, &at.any, at.getOsSockLen());
    const linger: c.linger = .{ .onoff = 1, .linger = 0 };
    const lingers = setsockopt(client, posix.SOL.SOCKET, posix.SO.LINGER, std.mem.asBytes(&linger));
    close(client);
    try std.testing.expect(connected);
    try lingers;
    const conn = try accept(listener);
    defer close(conn);
    var buf: [1]u8 = undefined;
    try std.testing.expectError(error.ConnectionResetByPeer, recvfrom(conn, &buf, 0, null, null));
    const late = setsockopt(conn, posix.IPPROTO.TCP, posix.TCP.NODELAY, &std.mem.toBytes(@as(c_int, 1)));
    if (refuses) try std.testing.expectError(error.Unexpected, late) else try late;

    // Nor a buffer of no size, which a config may ask for.
    const none = setsockopt(listener, posix.SOL.SOCKET, posix.SO.RCVBUF, &std.mem.toBytes(@as(c_int, 0)));
    if (refuses) try std.testing.expectError(error.Unexpected, none) else try none;
}

test "a UDP socket on Windows queues more than the 64 KB it would by default" {
    if (!is_windows) return error.SkipZigTest;
    const rx = try udpSocket(posix.AF.INET, .{});
    defer close(rx);
    const tx = try udpSocket(posix.AF.INET, .{});
    defer close(tx);
    var addr: posix.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    var len: socklen_t = @sizeOf(posix.sockaddr.in);
    try bind(rx, @ptrCast(&addr), len);
    try getsockname(rx, @ptrCast(&addr), &len);

    const packet: [1200]u8 = @splat(7);
    const count = 512; // 600 KB
    for (0..count) |_| _ = try sendto(tx, &packet, 0, @ptrCast(&addr), len);
    var buf: [1500]u8 = undefined;
    var got: usize = 0;
    while (recvfrom(rx, &buf, 0, null, null)) |n| : (got += 1) {
        try std.testing.expectEqual(packet.len, n);
    } else |err| try std.testing.expectEqual(error.WouldBlock, err);
    try std.testing.expectEqual(count, got);
}

test "a nonblocking connect gets through to a listener, and recvfrom tells nothing yet from the end" {
    const net = @import("sockaddr.zig");
    const listener = try socket(posix.AF.INET, posix.SOCK.STREAM, 0); // blocking, so accept waits
    const any = try net.Address.parseIp4("127.0.0.1", 0);
    try bind(listener, &any.any, any.getOsSockLen());
    try listen(listener, 1);
    var bound: posix.sockaddr.storage = undefined;
    var bound_len: socklen_t = @sizeOf(posix.sockaddr.storage);
    try getsockname(listener, @ptrCast(&bound), &bound_len);

    const client = try tcpSocket(posix.AF.INET);
    defer close(client);
    try std.testing.expect(connect(client, @ptrCast(&bound), bound_len));
    try std.testing.expectEqual(ConnectState.connected, try settled(client));

    const conn = try accept(listener);

    var buf: [8]u8 = undefined;
    try std.testing.expectError(error.WouldBlock, recvfrom(client, &buf, 0, null, null));
    try std.testing.expectEqual(2, send(conn, "hi", 0));
    close(conn);
    var got: usize = 0;
    for (0..1000) |_| {
        const n = recvfrom(client, &buf, 0, null, null) catch {
            sleepNs(std.time.ns_per_ms);
            continue;
        };
        if (n == 0) break;
        got += n;
    } else return error.Timeout;
    try std.testing.expectEqual(2, got);

    // Nobody's on that port now.
    close(listener);
    const refused = try tcpSocket(posix.AF.INET);
    defer close(refused);
    if (connect(refused, @ptrCast(&bound), bound_len)) try std.testing.expectEqual(ConnectState.failed, try settled(refused));
}

fn settled(sock: socket_t) !ConnectState {
    for (0..1000) |_| {
        const state = connectState(sock);
        if (state != .pending) return state;
        sleepNs(std.time.ns_per_ms);
    }
    return error.Timeout;
}

test "randomBytes: a getrandom that fails is no success" {
    // The system call's own result: libc's -1 and errno aren't in it.
    const Fake = struct {
        var results: []const std.os.linux.E = &.{};

        fn getrandom(buf: [*]u8, len: usize, _: u32) usize {
            const e = results[0];
            results = results[1..];
            if (e != .SUCCESS) return @bitCast(-@as(isize, @backingInt(e)));
            const n = @min(len, 3);
            @memset(buf[0..n], 'r');
            return n;
        }
    };
    var buf: [5]u8 = undefined;
    Fake.results = &.{ .INTR, .SUCCESS, .INTR, .SUCCESS };
    try fillRandom(Fake.getrandom, &buf);
    try std.testing.expectEqualStrings("rrrrr", &buf);
    for ([_]std.os.linux.E{ .NOSYS, .PERM }) |e| {
        Fake.results = &.{e};
        try std.testing.expectError(error.GetrandomFailed, fillRandom(Fake.getrandom, &buf));
    }
}

/// Whether a child process would get `fd` too.
fn inherited(fd: fd_t) bool {
    if (is_windows) return windows.inherited(fd);
    return c.fcntl(fd, posix.F.GETFD, @as(c_int, 0)) & posix.FD_CLOEXEC == 0;
}

test "a child process inherits none of our sockets and files" {
    const udp = try udpSocket(posix.AF.INET, .{});
    defer close(udp);
    const listener = try tcpSocket(posix.AF.INET);
    defer close(listener);
    const loopback: posix.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    try bind(listener, @ptrCast(&loopback), @sizeOf(posix.sockaddr.in));
    try listen(listener, 1);
    var at: posix.sockaddr.in = undefined;
    var at_len: socklen_t = @sizeOf(posix.sockaddr.in);
    try getsockname(listener, @ptrCast(&at), &at_len);
    const client = try tcpSocket(posix.AF.INET);
    defer close(client);
    _ = connect(client, @ptrCast(&at), at_len);
    const accepted = while (true) break accept(listener) catch |e| if (e == error.WouldBlock) continue else return e;
    defer close(accepted);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/f", .{tmp.sub_path});
    const out = try createFile(path);
    defer out.close();
    const in = try openFileRead(path);
    defer in.close();

    for ([_]fd_t{ udp, listener, client, accepted, out.fd, in.fd }) |fd| {
        try std.testing.expect(!inherited(fd));
    }
}

test "createPrivateFile: nobody else may read it" {
    if (is_windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const f = try createPrivateFile(try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/keys", .{tmp.sub_path}));
    defer f.close();
    const stat = try tmp.dir.statFile(std.testing.io, "keys", .{});
    try std.testing.expectEqual(0, stat.permissions.toMode() & 0o077);
}
