//! HTTP/1.1 over TCP, on the same libxev loop as the QUIC server: static
//! files and WebSockets (RFC 6455), with TLS 1.3 from `tls/server.zig` or
//! in plain text.
//!
//! `event_loop.Server` runs one of these when `Config.http1` is set, bound to
//! the QUIC port by default (TCP and UDP don't clash), sharing its
//! certificates and advertising HTTP/3 through Alt-Svc. The handler's
//! `onWsUpgrade` / `onWsMessage` / `onWsClose` run on the loop's thread, like
//! every WebTransport callback, so one handler can serve both transports
//! without locks.
//!
//! Requests: `Upgrade: websocket` goes to `onWsUpgrade` when the handler has
//! it; other GET and HEAD requests to `onHttpRequest`, if it has that. Then
//! any request to `onHttpHead`, if it has that, with its body streamed
//! (`http/exchange.zig`), or, with `onHttpExchange`, whole. What none of
//! them answers, of any method and body included, goes with the rest of
//! its connection to the handler's `onRawOpen` as bytes, if it has that
//! (`RawConn`), for a host to serve with an HTTP/1.1 implementation of its
//! own. Without it, the rest go to `static_dir` (404 without one), methods
//! other than GET and HEAD get 405, and request bodies 400.
//!
//! A WebSocket can move to a listener on another loop and thread
//! (`WsConn.handOver`, `onWsHandover`, `Server.adopt`): servers that share a
//! port under `reuse_port` send each to the one that serves its peer.
//!
//! Every core: `Pool` (`pool.zig`) runs several servers on one port, each on
//! a loop and thread of its own. The kernel spreads connections over their
//! listeners where it can (`reuse_port`, on Linux); elsewhere one server
//! listens and deals what it accepts to the rest (`Server.share`). Or the
//! threads share the connections themselves, each request going to
//! whichever is free (`shared.zig`).

const std = @import("std");
const posix = std.posix;
const builtin = @import("builtin");
const sys = @import("../sys.zig");
const net = @import("../sockaddr.zig");
const tls13 = @import("../quic/tls13.zig");
const SourceFilter = @import("../quic/connection_manager.zig").SourceFilter;
const ja4 = @import("../tls/ja4.zig");
const tls_server = @import("../tls/server.zig");
const xev_backend = @import("../xev_backend.zig");
const xev = xev_backend.xev;
const conn_mod = @import("conn.zig");
const socket = @import("socket.zig");
const timers = @import("timers.zig");
pub const parser = @import("parser.zig");
pub const websocket = @import("websocket.zig");

const log = std.log.scoped(.http1);

pub const Conn = conn_mod.Conn;
pub const Header = parser.Header;
pub const WsConn = conn_mod.WsConn;
pub const WsRequest = conn_mod.WsRequest;
pub const WsAcceptOptions = conn_mod.AcceptOptions;
pub const WsSendError = conn_mod.SendError;
pub const WsHandover = conn_mod.WsHandover;
pub const HttpRequest = conn_mod.HttpRequest;
pub const RawConn = conn_mod.RawConn;
pub const HttpExchange = conn_mod.HttpExchange;
pub const max_exchange_body = conn_mod.max_exchange_body;
pub const sharedReadBuffer = socket.sharedReadBuffer;
pub const RawError = conn_mod.RawError;
pub const WsHandoverError = conn_mod.HandoverError;
pub const WsMessageKind = websocket.MessageKind;
pub const WsCloseCode = websocket.CloseCode;
pub const mimeType = conn_mod.mimeType;
pub const Exchange = @import("../http/exchange.zig").Exchange;
const Mailbox = @import("../mailbox.zig").Mailbox;
pub const Pool = @import("pool.zig").Pool;
pub const Shared = @import("shared.zig").Shared;

pub const Config = struct {
    /// Directory GET and HEAD are served from. Null serves none: requests
    /// that aren't a WebSocket upgrade get 404.
    static_dir: ?[]const u8 = null,
    /// TCP port. Null means the QUIC port.
    port: ?u16 = null,
    /// A Unix socket to listen on instead of `port`, for a proxy on the same
    /// host. Closing removes the file. One left by a process that died is
    /// replaced; anything else at the path is `error.AddressInUse`. Peers
    /// have no address, so `peerAddress` is of no use on these connections.
    unix_path: ?[]const u8 = null,
    /// Send `Alt-Svc: h3=":<quic port>"` to advertise HTTP/3.
    alt_svc: bool = true,
    /// TLS 1.3 with the QUIC server's certificates. False serves plain
    /// http:// and ws://: for localhost development, where a browser can't
    /// be given a certificate hash the way WebTransport can, or behind a
    /// proxy that terminates TLS.
    tls: bool = true,
    /// Open TCP connections past which new ones are closed on accept.
    max_connections: u32 = 4096,
    /// Seals TLS session tickets; keep it apart from the QUIC server's. Null
    /// draws one only this listener holds: listeners on one port
    /// (`reuse_port`) should share a key, or a client the kernel hands to
    /// another of them can't resume its session there.
    ticket_key: ?[16]u8 = null,
    /// See `tls_server.Config.accepted_ticket_keys`.
    accepted_ticket_keys: []const [16]u8 = &.{},
    /// Time for the TLS handshake and the first request head.
    handshake_timeout_ms: u32 = 10_000,
    /// How long an idle connection waits for its next request, from when
    /// its last answer has left.
    keepalive_timeout_ms: u32 = 15_000,
    /// Bytes per second, over each `stall_timeout_ms`, a request body still
    /// arriving must keep up, or its connection is cut off. Zero takes any
    /// byte, for clients that upload slower than this.
    min_body_rate: u32 = 500,
    /// The window `min_body_rate` is held over, and how long an answer waits
    /// for a client that takes none of it. Whatever it takes starts the
    /// wait over.
    stall_timeout_ms: u32 = 30_000,
    websocket: WebSocketConfig = .{},
};

pub const WebSocketConfig = struct {
    /// Largest message accepted, fragments included; a bigger one closes
    /// the connection with 1009.
    max_message_size: usize = 1 << 20,
    /// `WsConn.send` fails with `error.SendBufferFull` rather than queue past
    /// this many bytes for a peer that isn't reading.
    max_send_buffer: usize = 4 << 20,
    /// A connection quiet this long gets a ping; one quiet for two intervals
    /// is dropped (1006). Zero disables both.
    ping_interval_ms: u32 = 30_000,
    /// Bytes per second, over a ping interval, below which a connection
    /// counts as quiet while a message is partly in or while its output
    /// waits on the peer to read. Without it a byte per interval would hold
    /// a message, up to `max_message_size`, in memory for good. Zero takes
    /// any byte as a sign of life, for a client that streams a fragmented
    /// message slower than this.
    min_receive_rate: u32 = 500,
};

/// Where a listener's socket goes and what it shares with the QUIC server.
pub const ListenOptions = struct {
    address: []const u8 = "127.0.0.1",
    /// Dual-stack `::` instead of `address`.
    ipv6: bool = false,
    /// The QUIC port: the TCP port when `Config.port` is null, and what
    /// Alt-Svc advertises.
    quic_port: u16,
    reuse_port: bool = false,
    /// False opens no socket: the server's connections are those another's
    /// listener deals it (`Server.share`).
    listen: bool = true,
    /// Certificates for TLS; required unless `Config.tls` is false. The
    /// slices must outlive the listener.
    certs: ?Certs = null,
    /// Asked for each connection as it is accepted, except on a Unix socket,
    /// whose peers have no address: false closes it at once.
    source_filter: ?SourceFilter = null,
};

pub const Certs = struct {
    /// Chosen by SNI; see `tls_server.Config.certs`. Empty means `single`.
    entries: []const tls13.CertEntry = &.{},
    single: ?tls13.ServerCertificate = null,
    client_auth: ?*const tls13.ClientAuth = null,
    /// See `tls_server.Config.fingerprint_filter`.
    fingerprint_filter: ?ja4.Filter = null,
};

/// The handler, type-erased: see `handlersFor`.
pub const Handlers = struct {
    ctx: *anyopaque,
    /// Null when the handler takes no WebSockets: upgrades are then served
    /// as ordinary requests.
    upgrade: ?*const fn (ctx: *anyopaque, req: *WsRequest, path: []const u8) void,
    message: *const fn (ctx: *anyopaque, ws: *WsConn, data: []const u8, kind: WsMessageKind) void,
    close: *const fn (ctx: *anyopaque, ws: *WsConn, code: u16, reason: []const u8) void,
    /// Null when the handler hands no WebSocket over.
    handover: ?*const fn (ctx: *anyopaque, h: WsHandover) void = null,
    /// Null when the handler answers no plain request.
    request: ?*const fn (ctx: *anyopaque, req: *HttpRequest, target: []const u8) void = null,
    /// Null when the handler serves no connection itself.
    raw: ?RawHandlers = null,
    /// Null when the handler answers no request later.
    exchange: ?ExchangeHandlers = null,
    /// Null when the handler takes no request at its head.
    stream: ?StreamHandlers = null,
    /// The handler's `onLoopTurn`, for whoever runs this server's loop:
    /// `Server.run`, as a `Pool` does.
    turn: ?xev_backend.Turn = null,
};

pub const StreamHandlers = struct {
    head: *const fn (ctx: *anyopaque, ex: *Exchange) void,
    body: *const fn (ctx: *anyopaque, ex: *Exchange, data: []const u8) void,
    end: *const fn (ctx: *anyopaque, ex: *Exchange) void,
    gone: *const fn (ctx: *anyopaque, ex: *Exchange) void,
    writable: ?*const fn (ctx: *anyopaque, ex: *Exchange) void = null,
};

pub const ExchangeHandlers = struct {
    offer: *const fn (ctx: *anyopaque, ex: *HttpExchange) void,
    gone: *const fn (ctx: *anyopaque, ex: *HttpExchange) void,
};

pub const RawHandlers = struct {
    open: *const fn (ctx: *anyopaque, raw: *RawConn) void,
    data: *const fn (ctx: *anyopaque, raw: *RawConn, data: []const u8) void,
    close: *const fn (ctx: *anyopaque, raw: *RawConn) void,
    drain: ?*const fn (ctx: *anyopaque, raw: *RawConn) void = null,
    end: ?*const fn (ctx: *anyopaque, raw: *RawConn) void = null,
};

/// Binds a handler's optional `onWsUpgrade(self, req, path)`,
/// `onWsMessage(self, ws, data[, kind])`, `onWsClose(self, ws, code,
/// reason)`, `onWsHandover(self, handover)`, `onHttpRequest(self, req,
/// target)`, and `onRawOpen(self, raw)` with `onRawData(self, raw, data)`,
/// `onRawClose(self, raw)` and optionally `onRawDrain(self, raw)` and
/// `onRawEnd(self, raw)`, and `onLoopTurn(self)` (`xev_backend.Turn`).
pub fn handlersFor(comptime H: type, handler: *H) Handlers {
    comptime checkHeads(H);
    const S = struct {
        fn upgrade(ctx: *anyopaque, req: *WsRequest, path: []const u8) void {
            H.onWsUpgrade(@ptrCast(@alignCast(ctx)), req, path);
        }
        fn message(ctx: *anyopaque, ws: *WsConn, data: []const u8, kind: WsMessageKind) void {
            if (comptime !@hasDecl(H, "onWsMessage")) return;
            const h: *H = @ptrCast(@alignCast(ctx));
            if (comptime @typeInfo(@TypeOf(H.onWsMessage)).@"fn".param_types.len == 4) {
                h.onWsMessage(ws, data, kind);
            } else {
                h.onWsMessage(ws, data);
            }
        }
        fn close(ctx: *anyopaque, ws: *WsConn, code: u16, reason: []const u8) void {
            if (comptime !@hasDecl(H, "onWsClose")) return;
            H.onWsClose(@ptrCast(@alignCast(ctx)), ws, code, reason);
        }
        fn handover(ctx: *anyopaque, h: WsHandover) void {
            H.onWsHandover(@ptrCast(@alignCast(ctx)), h);
        }
        fn request(ctx: *anyopaque, req: *HttpRequest, target: []const u8) void {
            H.onHttpRequest(@ptrCast(@alignCast(ctx)), req, target);
        }
        fn rawOpen(ctx: *anyopaque, raw: *RawConn) void {
            H.onRawOpen(@ptrCast(@alignCast(ctx)), raw);
        }
        fn rawData(ctx: *anyopaque, raw: *RawConn, data: []const u8) void {
            H.onRawData(@ptrCast(@alignCast(ctx)), raw, data);
        }
        fn rawClose(ctx: *anyopaque, raw: *RawConn) void {
            H.onRawClose(@ptrCast(@alignCast(ctx)), raw);
        }
        fn rawDrain(ctx: *anyopaque, raw: *RawConn) void {
            H.onRawDrain(@ptrCast(@alignCast(ctx)), raw);
        }
        fn rawEnd(ctx: *anyopaque, raw: *RawConn) void {
            H.onRawEnd(@ptrCast(@alignCast(ctx)), raw);
        }
        fn exchangeOffer(ctx: *anyopaque, ex: *HttpExchange) void {
            H.onHttpExchange(@ptrCast(@alignCast(ctx)), ex);
        }
        fn exchangeGone(ctx: *anyopaque, ex: *HttpExchange) void {
            H.onHttpExchangeGone(@ptrCast(@alignCast(ctx)), ex);
        }
        fn httpHead(ctx: *anyopaque, ex: *Exchange) void {
            H.onHttpHead(@ptrCast(@alignCast(ctx)), ex);
        }
        fn httpBody(ctx: *anyopaque, ex: *Exchange, data: []const u8) void {
            H.onHttpBody(@ptrCast(@alignCast(ctx)), ex, data);
        }
        fn httpEnd(ctx: *anyopaque, ex: *Exchange) void {
            H.onHttpEnd(@ptrCast(@alignCast(ctx)), ex);
        }
        fn httpGone(ctx: *anyopaque, ex: *Exchange) void {
            H.onHttpGone(@ptrCast(@alignCast(ctx)), ex);
        }
        fn httpWritable(ctx: *anyopaque, ex: *Exchange) void {
            H.onHttpWritable(@ptrCast(@alignCast(ctx)), ex);
        }
    };
    return .{
        .ctx = handler,
        .upgrade = if (@hasDecl(H, "onWsUpgrade")) S.upgrade else null,
        .message = S.message,
        .close = S.close,
        .handover = if (@hasDecl(H, "onWsHandover")) S.handover else null,
        .request = if (@hasDecl(H, "onHttpRequest")) S.request else null,
        .raw = if (@hasDecl(H, "onRawOpen")) .{
            .open = S.rawOpen,
            .data = S.rawData,
            .close = S.rawClose,
            .drain = if (@hasDecl(H, "onRawDrain")) S.rawDrain else null,
            .end = if (@hasDecl(H, "onRawEnd")) S.rawEnd else null,
        } else null,
        .exchange = if (@hasDecl(H, "onHttpExchange")) .{ .offer = S.exchangeOffer, .gone = S.exchangeGone } else null,
        .stream = if (@hasDecl(H, "onHttpHead")) .{
            .head = S.httpHead,
            .body = S.httpBody,
            .end = S.httpEnd,
            .gone = S.httpGone,
            .writable = if (@hasDecl(H, "onHttpWritable")) S.httpWritable else null,
        } else null,
        .turn = .of(H, handler),
    };
}

/// A handler takes requests at their head with all of `onHttpHead`,
/// `onHttpBody`, `onHttpEnd` and `onHttpGone`, and then takes every one: no
/// other tier may share them.
fn checkHeads(comptime H: type) void {
    const names = [_][]const u8{ "onHttpHead", "onHttpBody", "onHttpEnd", "onHttpGone" };
    var has = 0;
    for (names) |n| if (@hasDecl(H, n)) {
        has += 1;
    };
    if (has == 0 and !@hasDecl(H, "onHttpWritable")) return;
    if (has != names.len) @compileError("a handler that takes requests at their head needs onHttpHead, onHttpBody, onHttpEnd and onHttpGone");
    if (@hasDecl(H, "onHttpExchange") or @hasDecl(H, "onHttpRequest")) {
        @compileError("onHttpHead takes every request: drop onHttpExchange and onHttpRequest");
    }
    for ([_][]const u8{ "onHttpHead", "onHttpEnd", "onHttpGone", "onHttpWritable" }) |n| if (@hasDecl(H, n) and @TypeOf(@field(H, n)) != fn (*H, *Exchange) void) {
        @compileError(n ++ " must be fn (self: *Handler, ex: *Exchange) void");
    };
    if (@TypeOf(H.onHttpBody) != fn (*H, *Exchange, []const u8) void) {
        @compileError("onHttpBody must be fn (self: *Handler, ex: *Exchange, data: []const u8) void");
    }
}

/// Connections a shared queue's workers pass this server, from their
/// threads: a request that needs a loop, still unread (`Conn.arrive`).
const Arrivals = struct {
    /// Newest first, linked by `Conn.next`.
    head: std.atomic.Value(?*Conn) = .init(null),
    /// How many are in it, or about to be.
    waiting: std.atomic.Value(u32) = .init(0),
    wake: xev.Async,
    wake_c: xev.Completion = .{},
    cancel_c: xev.Completion = .{},
};

/// Connections another server's listener accepted for this one, from that
/// server's thread to this one's loop.
const Inbox = struct {
    fds: [256]posix.socket_t = undefined,
    /// Taken up to here, by the loop.
    head: std.atomic.Value(u32) = .init(0),
    /// Given up to here, by the one thread that gives.
    tail: std.atomic.Value(u32) = .init(0),
    wake: xev.Async,
    wake_c: xev.Completion = .{},
    cancel_c: xev.Completion = .{},

    fn push(self: *Inbox, fd: posix.socket_t) bool {
        const t = self.tail.load(.monotonic);
        if (t -% self.head.load(.acquire) == self.fds.len) return false;
        self.fds[t % self.fds.len] = fd;
        self.tail.store(t +% 1, .release);
        self.wake.notify() catch {};
        return true;
    }

    fn pop(self: *Inbox) ?posix.socket_t {
        const h = self.head.load(.monotonic);
        if (h == self.tail.load(.acquire)) return null;
        const fd = self.fds[h % self.fds.len];
        self.head.store(h +% 1, .release);
        return fd;
    }
};

/// How long the listener is left alone after an `accept` the process had
/// no descriptor for.
const accept_pause_ms = 50;

pub const Server = struct {
    alloc: std.mem.Allocator,
    config: Config,
    listen_fd: posix.socket_t,
    listen_file: xev.File,
    /// Set on a Unix socket: what `closeListenFd` removes.
    unix_addr: ?posix.sockaddr.un = null,
    poll_c: xev.Completion = .{},
    /// The listener's watch is off until this fires: `accept` had no descriptor to give.
    accept_pause: timers.Deadline = .{ .callback = onAcceptPause },
    accept_paused: bool = false,
    poll_cancel_c: xev.Completion = .{},

    // Set by start(), once the server has its final address.
    loop: *xev.Loop = undefined,
    timers: timers.Timers = undefined,
    handlers: Handlers = undefined,
    /// Its exchanges' (`Exchange.mailbox`).
    mailbox: Mailbox,
    next_id: *u64 = undefined,
    tls_conf: tls_server.Config = undefined,

    certs: ?Certs,
    source_filter: ?SourceFilter,
    single_entry: [1]tls13.CertEntry = undefined,
    ticket_key: [16]u8,
    own_next_id: u64 = 1,

    /// Set without a listener: what a sharing server deals this one.
    inbox: ?Inbox = null,
    /// Set by `takeArrivals`.
    arrivals: ?Arrivals = null,
    /// Set on a shared queue's worker: its view of the queue, with no
    /// listener and no loop (`initWorker`).
    shared: ?*Shared = null,
    /// The servers this one's listener deals to, itself among them (`share`).
    dealt: []const *Server = &.{},
    deal_next: usize = 0,

    conns: ?*Conn = null,
    conn_count: usize = 0,
    ws_count: usize = 0,

    alt_svc_buf: [48]u8 = undefined,
    alt_svc_len: u8 = 0,
    started: bool = false,
    draining: bool = false,
    stopping: bool = false,
    /// `listen_fd` is open and watched; `drain` closes it.
    listening: bool = true,

    fn checkCerts(config: Config, opts: ListenOptions) !void {
        if (!config.tls) return;
        const certs = opts.certs orelse return error.Http1TlsNeedsCertificate;
        try tls13.checkClientAuth(certs.entries);
    }

    /// Opens and binds the listening socket; nothing runs until `start`.
    pub fn init(alloc: std.mem.Allocator, config: Config, opts: ListenOptions) !Server {
        try checkCerts(config, opts);
        const unix_addr: ?posix.sockaddr.un = if (config.unix_path) |path| try unixAddress(path) else null;
        const fd = if (!opts.listen)
            closed_fd
        else if (unix_addr) |*addr|
            try openUnixListener(addr)
        else
            try openListener(opts, config.port orelse opts.quic_port);
        errdefer if (fd != closed_fd) sys.close(fd);
        var mailbox = try Mailbox.init();
        errdefer mailbox.deinit();

        var self: Server = .{
            .alloc = alloc,
            .config = config,
            .listen_fd = fd,
            .listen_file = xev.File.initFd(fd),
            .unix_addr = unix_addr,
            .mailbox = mailbox,
            .inbox = if (opts.listen) null else .{ .wake = try xev.Async.init() },
            .listening = opts.listen,
            .certs = if (config.tls) opts.certs else null,
            .source_filter = if (config.unix_path == null) opts.source_filter else null,
            // Our own key: a QUIC ticket must not resume a TCP session.
            .ticket_key = config.ticket_key orelse undefined,
        };
        if (config.ticket_key == null) sys.randomBytes(&self.ticket_key);
        self.setAltSvc(opts.quic_port);
        return self;
    }

    /// What one worker of `shared` serves the queue's connections through,
    /// while it has one: the handler it calls, the work it defers, the
    /// settings. Then `startWorker`, on any thread.
    pub fn initWorker(alloc: std.mem.Allocator, config: Config, opts: ListenOptions, shared: *Shared) !Server {
        try checkCerts(config, opts);
        var self: Server = .{
            .alloc = alloc,
            .config = config,
            .listen_fd = closed_fd,
            .listen_file = xev.File.initFd(closed_fd),
            // Its connections each have their own (`mailboxOf`).
            .mailbox = .initHooked(.{ .ctx = shared, .wake = Shared.noWake }),
            .listening = false,
            .certs = if (config.tls) opts.certs else null,
            .source_filter = if (config.unix_path == null) opts.source_filter else null,
            .ticket_key = config.ticket_key orelse return error.Http1SharedNeedsTicketKey,
            .shared = shared,
        };
        self.setAltSvc(opts.quic_port);
        return self;
    }

    pub fn startWorker(self: *Server, handlers: Handlers, queued: timers.Queued) void {
        self.handlers = handlers;
        self.next_id = &self.own_next_id;
        self.timers = .initQueued(queued);
        self.setTls();
        self.started = true;
    }

    fn setAltSvc(self: *Server, quic_port: u16) void {
        if (!self.config.alt_svc) return;
        const v = std.fmt.bufPrint(&self.alt_svc_buf, "h3=\":{d}\"; ma=86400", .{quic_port}) catch "";
        self.alt_svc_len = @intCast(v.len);
    }

    /// In place: `tls_conf` points into the server.
    fn setTls(self: *Server) void {
        const c = self.certs orelse return;
        const entries = if (c.entries.len > 0) c.entries else blk: {
            self.single_entry[0] = .{ .server_names = &.{}, .cert = c.single.?, .client_auth = c.client_auth };
            break :blk self.single_entry[0..];
        };
        self.tls_conf = .{
            .certs = entries,
            .alpn = &.{"http/1.1"},
            .ticket_key = self.ticket_key,
            .accepted_ticket_keys = self.config.accepted_ticket_keys,
            .fingerprint_filter = c.fingerprint_filter,
        };
    }

    /// Before `start`: this server takes what a shared queue's workers
    /// pass it (`give`).
    pub fn takeArrivals(self: *Server) !void {
        std.debug.assert(!self.started and self.arrivals == null);
        const wake = try xev.Async.init(); // not in place: failing there leaves `arrivals` set
        self.arrivals = .{ .wake = wake };
    }

    /// Any thread: `c`, parked and off its queue, is this server's from
    /// here. One that has stopped frees it when it is torn down. No more
    /// wait for the server than it may hold: past that, `c` is closed.
    pub fn give(self: *Server, c: *Conn) void {
        const a = &self.arrivals.?;
        if (a.waiting.fetchAdd(1, .monotonic) >= self.config.max_connections) {
            _ = a.waiting.fetchSub(1, .monotonic);
            return c.discard();
        }
        var head = a.head.load(.monotonic);
        while (true) {
            c.next = head;
            head = a.head.cmpxchgWeak(head, c, .release, .monotonic) orelse break;
        }
        a.wake.notify() catch {};
    }

    fn onArrivals(ud: ?*Server, _: *xev.Loop, _: *xev.Completion, r: xev.Async.WaitError!void) xev.CallbackAction {
        const self = ud orelse return .disarm;
        _ = r catch {};
        if (self.stopping) return .disarm; // `deinit` frees what's left
        var it = self.arrivals.?.head.swap(null, .acquire);
        while (it) |c| {
            it = c.next;
            c.next = null;
            _ = self.arrivals.?.waiting.fetchSub(1, .monotonic);
            // The queue has given its place there to another by now.
            if (self.conn_count >= self.config.max_connections) {
                c.discard();
                continue;
            }
            c.arrive(self) catch {
                c.discard();
                continue;
            };
            self.link(c);
        }
        return .rearm;
    }

    /// Starts accepting on `loop`. `id_counter` is where WebSocket ids come
    /// from (the QUIC connection counter, under `event_loop.Server`); null
    /// uses our own.
    pub fn start(self: *Server, loop: *xev.Loop, handlers: Handlers, id_counter: ?*u64) !void {
        self.loop = loop;
        self.handlers = handlers;
        self.next_id = id_counter orelse &self.own_next_id;
        self.mailbox.loop = loop;
        self.timers = try timers.Timers.init(loop);
        self.setTls();
        if (self.listening) self.listen_file.poll(loop, &self.poll_c, .read, Server, self, onListenReadable);
        if (self.inbox) |*in| in.wake.wait(loop, &in.wake_c, Server, self, onInbox);
        if (self.arrivals) |*a| a.wake.wait(loop, &a.wake_c, Server, self, onArrivals);
        self.started = true;
    }

    /// Deal the connections this server's listener accepts over itself and
    /// `peers` in turn, each served on its own loop and thread from then
    /// on: an even spread where the kernel gives one listener of a
    /// `reuse_port` group every connection (macOS). Before any of them
    /// starts; `peers` were opened with `ListenOptions.listen` false, and
    /// outlive this server's loop. A peer that can take no more just now is
    /// passed over.
    pub fn share(self: *Server, peers: []const *Server) !void {
        std.debug.assert(!self.started and self.dealt.len == 0);
        const all = try self.alloc.alloc(*Server, peers.len + 1);
        all[0] = self;
        @memcpy(all[1..], peers);
        self.dealt = all;
    }

    /// Stop taking new work, closing nothing in use. The listening socket
    /// closes, so new connections are refused by the kernel, or under
    /// `reuse_port` go to another listener on the port, rather than being
    /// accepted only to be closed. Requests in flight finish, answered with
    /// `Connection: close`; idle keep-alive connections close now, as
    /// RFC 9112 §9.6 lets a server; WebSockets and raw connections stay open
    /// until the handler or the peer closes them, as WebTransport sessions do
    /// under drain.
    pub fn drain(self: *Server) void {
        if (self.draining or self.stopping) return;
        self.draining = true;
        self.closeListener();
        var it = self.conns;
        while (it) |c| {
            it = c.next;
            if (c.isIdle() and c.phase == .head) c.shutdown();
        }
    }

    /// True once no HTTP request is in flight, every answer has left, and
    /// no WebSocket or raw connection is open.
    pub fn isDrained(self: *const Server) bool {
        // One given and not yet taken in brings a request with it.
        if (self.arrivals) |*a| if (a.head.load(.acquire) != null) return false;
        var it = self.conns;
        while (it) |c| : (it = c.next) {
            if (!c.isIdle() or c.phase == .ws_open or c.phase == .ws_closing or c.phase == .raw) return false;
        }
        return true;
    }

    /// Take the listening socket's watch off the loop, and close the socket
    /// once it is off: epoll would find it gone otherwise.
    fn closeListener(self: *Server) void {
        if (!self.listening) return;
        self.listening = false;
        if (self.accept_paused) {
            // No watch to take off.
            self.accept_paused = false;
            self.timers.clear(&self.accept_pause);
            return self.closeListenFd();
        }
        if (!self.started or !xev_backend.cancelCompletionThen(self.loop, &self.poll_c, &self.poll_cancel_c, self, onListenerCancelled)) self.closeListenFd();
    }

    fn onListenerCancelled(ud: ?*anyopaque, _: *xev.Loop, _: *xev.Completion, _: xev.Result) xev.CallbackAction {
        const self: *Server = @ptrCast(@alignCast(ud.?));
        self.closeListenFd();
        return .disarm;
    }

    fn closeListenFd(self: *Server) void {
        if (self.listen_fd == closed_fd) return;
        // Before the close: past it, the path may be a new server's.
        if (comptime builtin.target.os.tag != .windows) {
            if (self.unix_addr) |*addr| _ = std.c.unlink(@ptrCast(&addr.path));
        }
        sys.close(self.listen_fd);
        self.listen_fd = closed_fd;
    }

    const closed_fd = sys.invalid_socket;

    /// Stop accepting and end every connection: each open WebSocket gets a
    /// Close with 1001 (sent if the socket takes it at once) and
    /// `onWsClose(1001)`, each raw connection `onRawClose`. On a loop the caller keeps running, `isStopped`
    /// turns true once every socket is closed.
    pub fn stop(self: *Server) void {
        if (self.stopping) return;
        self.stopping = true;
        if (!self.started) return;
        // After a drain, its own cancel took the watch.
        if (self.listening) xev_backend.cancelCompletion(self.loop, &self.poll_c, &self.poll_cancel_c);
        if (self.inbox) |*in| xev_backend.cancelCompletion(self.loop, &in.wake_c, &in.cancel_c);
        if (self.arrivals) |*a| xev_backend.cancelCompletion(self.loop, &a.wake_c, &a.cancel_c);
        var it = self.conns;
        while (it) |c| {
            it = c.next;
            c.shutdown();
        }
        self.timers.stop();
    }

    /// Runs its loop until `isStopped`, the handler's `onLoopTurn`
    /// between the loop's turns (`xev_backend.Turn`): for a loop that is
    /// this server's, started.
    pub fn run(self: *Server) !void {
        const turn = self.handlers.turn;
        if (turn) |t| t.call();
        while (!self.isStopped()) {
            try self.loop.run(.once);
            if (turn) |t| t.call();
        }
    }

    pub fn isStopped(self: *const Server) bool {
        if (!self.started) return true;
        return self.stopping and self.conn_count == 0 and self.timers.isIdle() and
            self.poll_c.state() == .dead and self.poll_cancel_c.state() == .dead and !self.mailbox.watching and
            (if (self.inbox) |*in| in.wake_c.state() == .dead and in.cancel_c.state() == .dead else true) and
            (if (self.arrivals) |*a| a.wake_c.state() == .dead and a.cancel_c.state() == .dead else true);
    }

    /// Frees everything. On a loop that will run again, `isStopped` must be
    /// true first; on one that won't, whatever is left is closed here, and
    /// each open WebSocket's handler hears `onWsClose(1001)`.
    pub fn deinit(self: *Server) void {
        // A worker's: its queue holds the connections and frees them.
        if (self.shared != null) return;
        if (self.started) {
            // A WebSocket on its way out stays, and closes with the rest.
            self.stopping = true;
            // Deferred closes that will not get another loop iteration.
            self.timers.runDeferred();
            while (self.conns) |c| {
                self.removeConn(c);
                c.teardown();
            }
            self.timers.deinit();
        }
        self.mailbox.deinit();
        self.closeListenFd();
        if (self.inbox) |*in| {
            while (in.pop()) |fd| sys.close(fd);
            in.wake.deinit();
        }
        if (self.arrivals) |*a| {
            var it = a.head.swap(null, .acquire);
            while (it) |c| {
                it = c.next;
                c.discard();
            }
            a.wake.deinit();
        }
        if (self.dealt.len > 0) self.alloc.free(self.dealt);
    }

    /// Take in a WebSocket another server let go of (`WsConn.handOver`) and
    /// serve it from here on: messages it sent behind the one that moved
    /// it, and every later one, go to this server's handler, from a later
    /// loop iteration than this call. On this server's loop thread.
    /// `max_connections` doesn't apply: it was admitted where it began. Nor
    /// does this server's allocator: it keeps to the first one's, which has
    /// to be safe to use from both threads and outlive both servers. A
    /// stopping server discards it (`WsHandover.discard`) and errors.
    pub fn adopt(self: *Server, h: WsHandover) error{Stopping}!*WsConn {
        if (!self.started or self.stopping) {
            h.discard();
            return error.Stopping;
        }
        const c = h.conn;
        c.moveTo(self);
        self.link(c);
        self.ws_count += 1;
        return &c.ws;
    }

    /// The TCP port the listener is bound to; 0 on a Unix socket.
    pub fn port(self: *const Server) u16 {
        if (self.listen_fd == closed_fd or self.unix_addr != null) return 0;
        return boundPort(self.listen_fd);
    }

    // ─── For connections ─────────────────────────────────────────────

    pub fn tlsConfig(self: *const Server) ?*const tls_server.Config {
        return if (self.certs != null) &self.tls_conf else null;
    }

    pub fn altSvc(self: *const Server) ?[]const u8 {
        return if (self.alt_svc_len > 0) self.alt_svc_buf[0..self.alt_svc_len] else null;
    }

    pub fn xevTcp(_: *const Server, fd: posix.socket_t) xev.TCP {
        return xev.TCP.initFd(fd);
    }

    /// Where an exchange's work on other threads posts back to: the
    /// loop's, or on a shared queue the connection's own.
    pub fn mailboxOf(self: *Server, c: *Conn) *Mailbox {
        if (self.shared != null) return Shared.mailboxOf(c.sock.cell.?);
        return &self.mailbox;
    }

    pub fn nextId(self: *Server) u64 {
        if (self.shared) |s| return s.next_id.fetchAdd(1, .monotonic);
        const id = self.next_id.*;
        self.next_id.* += 1;
        return id;
    }

    pub fn removeConn(self: *Server, c: *Conn) void {
        if (self.shared) |s| return s.unlink(c);
        if (c.prev) |p| p.next = c.next else self.conns = c.next;
        if (c.next) |n| n.prev = c.prev;
        c.prev = null;
        c.next = null;
        self.conn_count -= 1;
    }

    // ─── Accepting ───────────────────────────────────────────────────

    fn onListenReadable(ud: ?*Server, _: *xev.Loop, c: *xev.Completion, _: xev.File, r: xev.PollError!xev.PollEvent) xev.CallbackAction {
        xev_backend.forgetPollResult(c);
        const self = ud orelse return .disarm;
        // Before the result: a cancelled watch gets its error, and rearming
        // it would put the listener back.
        if (self.stopping or !self.listening) return .disarm;
        _ = r catch return .rearm;
        // Several per wakeup, capped so a storm can't starve the loop.
        var n: usize = 0;
        while (n < 64) : (n += 1) {
            const fd = socket.acceptNow(self.listen_fd) orelse {
                if (!socket.acceptRefused()) break;
                // Out of descriptors: the backlog stays readable, and the
                // watch would spin on it. Looked at again in a while.
                self.accept_paused = true;
                self.timers.set(&self.accept_pause, accept_pause_ms);
                return .disarm;
            };
            self.deal(fd);
        }
        return .rearm;
    }

    fn onAcceptPause(d: *timers.Deadline) void {
        const self: *Server = @alignCast(@fieldParentPtr("accept_pause", d));
        self.accept_paused = false;
        if (self.stopping or !self.listening) return;
        self.listen_file.poll(self.loop, &self.poll_c, .read, Server, self, onListenReadable);
    }

    /// To whose turn it is, or the next with room; to this server past them all.
    fn deal(self: *Server, fd: posix.socket_t) void {
        for (0..self.dealt.len) |_| {
            const to = self.dealt[self.deal_next];
            self.deal_next = (self.deal_next + 1) % self.dealt.len;
            if (to == self) break;
            if (to.inbox.?.push(fd)) return;
        }
        self.serve(fd);
    }

    fn onInbox(ud: ?*Server, _: *xev.Loop, _: *xev.Completion, r: xev.Async.WaitError!void) xev.CallbackAction {
        const self = ud orelse return .disarm;
        _ = r catch {};
        if (self.stopping) return .disarm; // `deinit` closes what's left
        const in = &self.inbox.?;
        while (in.pop()) |fd| self.serve(fd);
        return .rearm;
    }

    fn serve(self: *Server, fd: posix.socket_t) void {
        if (self.draining or self.conn_count >= self.config.max_connections) {
            sys.close(fd);
            return;
        }
        const c = Conn.create(self, fd, null) catch {
            sys.close(fd);
            return;
        };
        self.link(c);
    }

    fn link(self: *Server, c: *Conn) void {
        c.next = self.conns;
        if (self.conns) |h| h.prev = c;
        self.conns = c;
        self.conn_count += 1;
    }
};

/// The port `fd` is bound to; 0 when it can't be told.
pub fn boundPort(fd: posix.socket_t) u16 {
    var addr: net.Address = undefined;
    var len: posix.socklen_t = @sizeOf(net.Address);
    sys.getsockname(fd, &addr.any, &len) catch return 0;
    return addr.getPort();
}

pub fn openListener(opts: ListenOptions, tcp_port: u16) !posix.socket_t {
    const addr = if (opts.ipv6)
        try net.Address.parseIp6("::", tcp_port)
    else
        try net.Address.parseIp4(opts.address, tcp_port);
    const family: u32 = if (opts.ipv6) posix.AF.INET6 else posix.AF.INET;
    const fd = try sys.tcpSocket(family);
    errdefer sys.close(fd);
    if (opts.ipv6) sys.setDualStack(fd); // also accept IPv4 peers
    sys.setReuseAddr(fd);
    if (opts.reuse_port) try sys.setReusePort(fd);
    socket.setNoSigpipe(fd);
    if (builtin.is_test and sys.test_ports_taken > 0) {
        sys.test_ports_taken -= 1;
        return error.AddressInUse;
    }
    try sys.bind(fd, &addr.any, addr.getOsSockLen());
    try sys.listen(fd, 1024);
    return fd;
}

pub fn unixAddress(path: []const u8) !posix.sockaddr.un {
    var addr: posix.sockaddr.un = .{ .path = @splat(0) };
    // Linux would bind an all-NUL path as an abstract socket, no file at all.
    if (path.len == 0) return error.FileNotFound;
    // Past this `path` wouldn't end in the NUL `unlink` relies on.
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    return addr;
}

pub fn openUnixListener(addr: *const posix.sockaddr.un) !posix.socket_t {
    if (comptime builtin.target.os.tag == .windows) return error.UnixSocketsUnsupported;
    const fd = try sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0);
    errdefer sys.close(fd);
    sys.bind(fd, @ptrCast(addr), @sizeOf(posix.sockaddr.un)) catch |err| {
        if (err != error.AddressInUse or !isDeadSocket(addr)) return err;
        _ = std.c.unlink(@ptrCast(&addr.path));
        try sys.bind(fd, @ptrCast(addr), @sizeOf(posix.sockaddr.un));
    };
    socket.setNoSigpipe(fd);
    try sys.listen(fd, 1024);
    return fd;
}

/// A socket file nothing listens on, which outlives a process that died:
/// connecting is refused. Linux refuses a regular file too, hence the mode.
fn isDeadSocket(addr: *const posix.sockaddr.un) bool {
    if (!sys.isSocketFile(@ptrCast(&addr.path))) return false;
    // Nonblocking: a live server's full backlog mustn't hang us.
    const probe = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0) catch return false;
    defer sys.close(probe);
    return posix.errno(std.c.connect(probe, @ptrCast(addr), @sizeOf(posix.sockaddr.un))) == .CONNREFUSED;
}

test {
    _ = parser;
    _ = websocket;
    _ = conn_mod;
    _ = @import("queue.zig");
}
