//! The Linux kernel's QUIC sockets (`IPPROTO_QUIC`): the userspace ABI of
//! `include/uapi/linux/quic.h`, and the syscalls that use it.
//!
//! The kernel runs the whole transport and leaves two things to userspace:
//! the TLS handshake messages, exchanged with `sendmsg`/`recvmsg` under a
//! `HANDSHAKE_INFO` control message, and the traffic secrets, installed with
//! `CRYPTO_SECRET`. `quic/kernel.zig` drives both from our TLS 1.3.
//!
//! Layouts and numbers follow net-next 02e8a63b4685 (30 Nov 2026), which
//! merged the header but not yet the socket calls: until that second half
//! lands, `open` succeeds only with the out-of-tree module
//! (github.com/lxin/quic), whose header is the same. See
//! SPEC/LINUX_KERNEL_QUIC.md.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const c = std.c;
const linux = std.os.linux;
const sys = @import("../sys.zig");

pub const is_linux = builtin.target.os.tag == .linux;

pub const IPPROTO_QUIC = 261;
pub const SOL_QUIC = 288;

pub const CmsgType = enum(i32) {
    stream_info = 0,
    handshake_info = 1,
};

/// `enum quic_crypto_level`. Not our `EncryptionLevel`'s order.
pub const CryptoLevel = enum(u8) {
    app = 0,
    initial = 1,
    handshake = 2,
    early = 3,
};

/// `enum quic_msg_flags`: QUIC meanings given to existing `MSG_*` bits.
pub const MSG = struct {
    // In `StreamInfo.stream_flags`.
    pub const STREAM_NEW: u32 = 0x400; // MSG_SYN
    pub const STREAM_FIN: u32 = 0x200; // MSG_FIN
    pub const STREAM_UNI: u32 = 0x800; // MSG_CONFIRM
    pub const STREAM_DONTWAIT: u32 = 0x80; // MSG_EOR
    pub const STREAM_SNDBLOCK: u32 = 0x2000; // MSG_ERRQUEUE
    // In `msg_flags`.
    pub const DATAGRAM: u32 = 0x1000; // MSG_RST
    pub const NOTIFICATION: u32 = 0x8000; // MSG_MORE

    pub const DONTWAIT: u32 = 0x40;
    pub const NOSIGNAL: u32 = 0x4000;
    pub const CTRUNC: u32 = 0x8;
    pub const TRUNC: u32 = 0x20;
};

pub const stream_type_server_mask = 0x01;
pub const stream_type_uni_mask = 0x02;

pub const Sockopt = enum(u32) {
    event = 0,
    stream_open = 1,
    stream_reset = 2,
    stream_stop_sending = 3,
    connection_id = 4,
    connection_close = 5,
    connection_migration = 6,
    key_update = 7,
    transport_param = 8,
    config = 9,
    token = 10,
    alpn = 11,
    session_ticket = 12,
    crypto_secret = 13,
    transport_param_ext = 14,
};

/// `TLS_CIPHER_*` from `linux/tls.h`, as `CryptoSecret.type` wants them.
pub const TlsCipher = enum(u32) {
    aes_gcm_128 = 51,
    aes_gcm_256 = 52,
    aes_ccm_128 = 53,
    chacha20_poly1305 = 54,
};

pub const HandshakeInfo = extern struct {
    crypto_level: u8,
};

pub const StreamInfo = extern struct {
    /// -1 on send picks the next stream of the kind the flags name.
    stream_id: i64,
    stream_flags: u32,
    reserved: u32 = 0,
};

pub const TransportParam = extern struct {
    remote: u8 = 0,
    disable_active_migration: u8 = 0,
    grease_quic_bit: u8 = 0,
    stateless_reset: u8 = 0,
    disable_1rtt_encryption: u8 = 0,
    disable_compatible_version: u8 = 0,
    active_connection_id_limit: u8 = 0,
    ack_delay_exponent: u8 = 0,
    max_datagram_frame_size: u16 = 0,
    max_udp_payload_size: u16 = 0,
    max_idle_timeout: u32 = 0,
    max_ack_delay: u32 = 0,
    max_streams_bidi: u16 = 0,
    max_streams_uni: u16 = 0,
    max_data: u64 = 0,
    max_stream_data_bidi_local: u64 = 0,
    max_stream_data_bidi_remote: u64 = 0,
    max_stream_data_uni: u64 = 0,
};

pub const Config = extern struct {
    version: u32 = 0,
    plpmtud_probe_interval: u32 = 0,
    initial_smoothed_rtt: u32 = 0,
    payload_cipher_type: u32 = 0,
    congestion_control_algo: u8 = 0,
    validate_peer_address: u8 = 0,
    stream_data_nodelay: u8 = 0,
    receive_session_ticket: u8 = 0,
    certificate_request: u8 = 0,
    reserved: [3]u8 = @splat(0),
    keepalive_probe_interval: u32 = 0,
};

pub const secret_buffer_size = 48;

pub const CryptoSecret = extern struct {
    send: u8,
    level: u8,
    reserved: u16 = 0,
    type: u32,
    secret: [secret_buffer_size]u8 = @splat(0),
};

pub const ErrInfo = extern struct {
    stream_id: i64,
    errcode: u32,
    reserved: u32 = 0,
};

pub const ConnectionIdInfo = extern struct {
    dest: u8,
    reserved: [3]u8 = @splat(0),
    active: u32,
    prior_to: u32,
};

pub const EventOption = extern struct {
    type: u8,
    on: u8,
};

pub const EventType = enum(u8) {
    none = 0,
    stream_update,
    stream_max_data,
    stream_max_stream,
    connection_id,
    connection_close,
    connection_migration,
    key_update,
    new_token,
    new_session_ticket,
    _,
};

pub const StreamState = enum(u8) {
    send_ready = 0,
    send_send,
    send_sent,
    send_recvd,
    send_reset_sent,
    send_reset_recvd,
    recv_recv,
    recv_size_known,
    recv_recvd,
    recv_read,
    recv_reset_recvd,
    recv_reset_read,
    _,
};

pub const StreamUpdate = extern struct {
    id: i64,
    state: u8,
    reserved: [3]u8 = @splat(0),
    errcode: u32,
    finalsz: u64,
};

pub const StreamMaxData = extern struct {
    id: i64,
    max_data: u64,
};

pub const close_phrase_buffer_size = 64;

pub const ConnectionClose = extern struct {
    errcode: u32 = 0,
    frame: u32 = 0,
    phrase: [close_phrase_buffer_size]u8 = @splat(0),
};

comptime {
    // A wrong size here is a silently truncated or rejected sockopt.
    std.debug.assert(@sizeOf(HandshakeInfo) == 1);
    std.debug.assert(@sizeOf(StreamInfo) == 16);
    std.debug.assert(@sizeOf(TransportParam) == 56);
    std.debug.assert(@offsetOf(TransportParam, "max_data") == 24);
    std.debug.assert(@sizeOf(Config) == 28);
    std.debug.assert(@sizeOf(CryptoSecret) == 56);
    std.debug.assert(@offsetOf(CryptoSecret, "secret") == 8);
    std.debug.assert(@sizeOf(ErrInfo) == 16);
    std.debug.assert(@sizeOf(ConnectionIdInfo) == 12);
    std.debug.assert(@sizeOf(EventOption) == 2);
    std.debug.assert(@sizeOf(StreamUpdate) == 24);
    std.debug.assert(@sizeOf(StreamMaxData) == 16);
    std.debug.assert(@sizeOf(ConnectionClose) == 72);
}

// --- syscalls ---

pub const Error = error{
    /// No kernel QUIC here: not Linux, or the module isn't loaded.
    ProtocolNotSupported,
    WouldBlock,
    /// The connection is closed, or was never established.
    ConnectionClosed,
    /// The kernel refused the call in the socket's current state.
    InvalidArgument,
    MessageTooBig,
    SystemResources,
    Unexpected,
};

fn mapErrno(e: posix.E) Error {
    return switch (e) {
        .AGAIN => error.WouldBlock,
        .PIPE, .NOTCONN, .CONNRESET, .CONNABORTED, .CONNREFUSED, .TIMEDOUT => error.ConnectionClosed,
        .INVAL, .NOPROTOOPT, .OPNOTSUPP => error.InvalidArgument,
        .MSGSIZE => error.MessageTooBig,
        .NOMEM, .NOBUFS => error.SystemResources,
        .PROTONOSUPPORT, .SOCKTNOSUPPORT => error.ProtocolNotSupported,
        else => error.Unexpected,
    };
}

/// A QUIC socket: a connection once connected or accepted, a listener after
/// `listen`. Blocking unless `sys.setNonBlocking` is applied.
pub fn open(family: u32) Error!sys.socket_t {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    return sys.socket(family, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, IPPROTO_QUIC) catch |err| switch (err) {
        error.ProtocolNotSupported, error.ProtocolFamilyNotSupported, error.AddressFamilyNotSupported => error.ProtocolNotSupported,
        error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded => error.SystemResources,
        else => error.Unexpected,
    };
}

/// Whether this kernel can open a QUIC socket at all.
pub fn available() bool {
    const fd = open(posix.AF.INET) catch return false;
    sys.close(fd);
    return true;
}

/// A libc return value: the count on success.
fn check(rc: anytype) Error!usize {
    return switch (posix.errno(rc)) {
        .SUCCESS => @intCast(rc),
        else => |e| mapErrno(e),
    };
}

pub fn setOpt(fd: sys.socket_t, opt: Sockopt, value: []const u8) Error!void {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    const rc = c.setsockopt(fd, SOL_QUIC, @backingInt(opt), value.ptr, @intCast(value.len));
    _ = try check(rc);
}

/// Reads an option into `buf`; `buf` also carries the request for the
/// options that take one (`stream_open`).
pub fn getOpt(fd: sys.socket_t, opt: Sockopt, buf: []u8) Error![]u8 {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    var len: posix.socklen_t = @intCast(buf.len);
    const rc = c.getsockopt(fd, SOL_QUIC, @backingInt(opt), buf.ptr, &len);
    _ = try check(rc);
    return buf[0..len];
}

pub fn connect(fd: sys.socket_t, addr: *const posix.sockaddr, len: posix.socklen_t) Error!void {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    _ = try check(c.connect(fd, addr, len));
}

/// The next connection off a listener, its handshake still to be driven.
pub fn accept(fd: sys.socket_t) Error!sys.socket_t {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    const rc = c.accept4(fd, null, null, posix.SOCK.CLOEXEC);
    return @intCast(try check(rc));
}

const cmsg_hdr_len = std.mem.alignForward(usize, @sizeOf(linux.cmsghdr), @alignOf(usize));

fn cmsgSpace(comptime T: type) usize {
    return std.mem.alignForward(usize, cmsg_hdr_len + @sizeOf(T), @alignOf(usize));
}

fn sendWith(fd: sys.socket_t, comptime T: type, kind: CmsgType, info: T, data: []const u8) Error!usize {
    const cmsg_len = cmsg_hdr_len + @sizeOf(T);
    var control: [cmsgSpace(T)]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    const hdr: *linux.cmsghdr = @ptrCast(&control);
    hdr.* = .{ .len = cmsg_len, .level = SOL_QUIC, .type = @backingInt(kind) };
    @memcpy(control[cmsg_hdr_len..][0..@sizeOf(T)], std.mem.asBytes(&info));

    var iov = [1]posix.iovec_const{.{ .base = data.ptr, .len = data.len }};
    const msg: c.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &control,
        .controllen = @intCast(cmsg_len),
        .flags = 0,
    };
    return check(c.sendmsg(fd, &msg, MSG.NOSIGNAL));
}

/// Queue raw TLS handshake messages at `level`. The kernel takes all of
/// `data` or fails.
pub fn sendHandshake(fd: sys.socket_t, level: CryptoLevel, data: []const u8) Error!void {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    const n = try sendWith(fd, HandshakeInfo, .handshake_info, .{ .crypto_level = @backingInt(level) }, data);
    if (n != data.len) return error.Unexpected;
}

/// Write to a stream; `stream_flags` are `MSG.STREAM_*`. Returns the bytes
/// taken, which is short when flow control or the send buffer stops it.
pub fn sendStream(fd: sys.socket_t, stream_id: i64, stream_flags: u32, data: []const u8) Error!usize {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    return sendWith(fd, StreamInfo, .stream_info, .{ .stream_id = stream_id, .stream_flags = stream_flags }, data);
}

/// Send one DATAGRAM frame (RFC 9221).
pub fn sendDatagram(fd: sys.socket_t, data: []const u8) Error!void {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    const rc = c.send(fd, data.ptr, data.len, MSG.DATAGRAM | MSG.NOSIGNAL);
    _ = try check(rc);
}

pub const Received = struct {
    len: usize,
    kind: Kind,

    pub const Kind = union(enum) {
        /// TLS handshake messages read at this level.
        handshake: CryptoLevel,
        stream: struct {
            id: i64,
            fin: bool,
        },
        datagram,
        /// The payload is one `EventType` byte, then that event's struct.
        event,
        /// Nothing to tell them apart: the kernel tags neither stream 0
        /// without a control buffer nor CRYPTO data at the app level.
        untagged,
    };
};

/// One `recvmsg`: a single kind of data per call, never a mix. A zero
/// length with `.untagged` is the peer closing.
pub fn recv(fd: sys.socket_t, buf: []u8, flags: u32) Error!Received {
    if (comptime !is_linux) return error.ProtocolNotSupported;
    var control: [cmsgSpace(StreamInfo)]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
    var iov = [1]posix.iovec{.{ .base = buf.ptr, .len = buf.len }};
    var msg: c.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &control,
        .controllen = @intCast(control.len),
        .flags = 0,
    };
    const len = try check(c.recvmsg(fd, &msg, flags));
    const msg_flags: u32 = @bitCast(msg.flags);
    if (msg_flags & MSG.NOTIFICATION != 0) return .{ .len = len, .kind = .event };

    if (msg.controllen >= cmsg_hdr_len) {
        const hdr: *const linux.cmsghdr = @ptrCast(&control);
        const payload = control[cmsg_hdr_len..@min(hdr.len, control.len)];
        if (hdr.level == SOL_QUIC) {
            if (hdr.type == @backingInt(CmsgType.handshake_info) and payload.len >= @sizeOf(HandshakeInfo)) {
                const level = std.enums.fromInt(CryptoLevel, payload[0]) orelse return error.Unexpected;
                return .{ .len = len, .kind = .{ .handshake = level } };
            }
            if (hdr.type == @backingInt(CmsgType.stream_info) and payload.len >= @sizeOf(StreamInfo)) {
                const info = std.mem.bytesToValue(StreamInfo, payload[0..@sizeOf(StreamInfo)]);
                return .{ .len = len, .kind = .{ .stream = .{
                    .id = info.stream_id,
                    .fin = info.stream_flags & MSG.STREAM_FIN != 0,
                } } };
            }
        }
    }
    if (msg_flags & MSG.DATAGRAM != 0) return .{ .len = len, .kind = .datagram };
    return .{ .len = len, .kind = .untagged };
}

/// Open the next stream of the kind `stream_flags` names (`MSG.STREAM_UNI`
/// or 0 for bidirectional) and return its ID.
pub fn openStream(fd: sys.socket_t, stream_flags: u32) Error!i64 {
    var info: StreamInfo = .{ .stream_id = -1, .stream_flags = stream_flags };
    const out = try getOpt(fd, .stream_open, std.mem.asBytes(&info));
    if (out.len < @sizeOf(StreamInfo)) return error.Unexpected;
    return info.stream_id;
}

test "available: false without the kernel module, never an error" {
    // No assertion on the answer: a CI kernel may or may not have QUIC.
    const have = available();
    if (!is_linux) try std.testing.expect(!have);
}
