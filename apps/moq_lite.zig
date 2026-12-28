// moq-lite client — draft-lcurley-moq-lite-05.
//
//   moq-lite publish   --url <URL> --broadcast <path> [--track <name>]
//   moq-lite subscribe --url <URL> --broadcast <path> [--track <name>]
//   moq-lite announce  --url <URL> [--prefix <path>]
//   moq-lite serve     --port <N>  --broadcast <path> [--track <name>]
//
// `serve` is an origin, not a relay: it publishes one synthetic track to
// whoever subscribes. It exists so a subscriber has something to talk to
// without a relay in the middle, ours or moq-rs's.
//
// The URL scheme picks the transport: https:// is WebTransport, moqt:// is
// native QUIC. Shaped to cross directly with moq-rs's `moq-clock`, which
// publishes one group per minute whose frames are the seconds.

const std = @import("std");
const fmtString = std.zig.fmtString;
const quic = @import("quic");
const io_compat = quic.io_compat;
const sys = quic.sys;
const event_loop = quic.event_loop;
const qpack = quic.qpack;
const wt_protocol = quic.webtransport_protocol;

const lite = quic.moq.lite;
const lite_msg = lite.message;
const lite_session = lite.session;
const lite_version = lite.version;
const moq_url = quic.moq.url;
const resolve = @import("resolve.zig").resolve;
const Numeric = @import("resolve.zig").Numeric;
const limits = @import("relay_limits.zig");
const relay_test = @import("relay_test.zig");

pub const std_options: std.Options = .{ .log_level = .err };

const Mode = enum { publish, subscribe, announce, serve };

fn nowMs() i64 {
    return @intCast(@divFloor(sys.nanoTimestamp(), 1_000_000));
}

fn print(comptime fmt: []const u8, args: anytype) void {
    std.debug.print(fmt, args);
}

/// The groups made up for one subscriber, a frame at a time.
const Groups = struct {
    stream: ?u64 = null,
    /// The next group's.
    seq: u64 = 0,
    frames: u64 = 0,

    /// Sends one frame, in a new group once this one has `per_group`.
    fn send(self: *Groups, sess: anytype, sub_id: u64, per_group: u64, tick_ms: i64, payload: []const u8) !void {
        if (self.stream == null or self.frames >= per_group) {
            self.end(sess);
            self.stream = try sess.openGroup(.{ .subscribe_id = sub_id, .sequence = self.seq });
            self.seq += 1;
            self.frames = 0;
        }
        // A subscriber that stopped this group may want the next, and half a
        // frame may have gone out.
        errdefer {
            sess.resetStream(self.stream.?, lite_session.ResetCode.INTERNAL);
            self.stream = null;
        }
        try sess.sendFrame(self.stream.?, .{
            .timestamp_delta = if (self.frames == 0) 0 else tick_ms,
            .payload = payload,
        });
        self.frames += 1;
    }

    fn end(self: *Groups, sess: anytype) void {
        if (self.stream) |g| sess.finishGroup(g);
        self.stream = null;
    }
};

// ─────────────────────────────────────────────────────────────────────
// Peer — event_loop handler and moq-lite transport in one type, so the
// session does not need a back-pointer fixed up on every callback.
// ─────────────────────────────────────────────────────────────────────

fn Peer(comptime proto: event_loop.Protocol) type {
    return struct {
        const Self = @This();
        pub const protocol: event_loop.Protocol = proto;
        /// Publishers have their own tick to keep; the loop otherwise only
        /// wakes on peer traffic.
        pub const poll_interval_ms: u64 = 100;
        const Sess = lite_session.Session(*Self);
        const is_wt = proto == .webtransport;

        sess: Sess = undefined,
        mode: Mode = .subscribe,
        broadcast: []const u8 = "",
        track: []const u8 = "clock",
        prefix: []const u8 = "",

        cur: ?*event_loop.ClientSession = null,
        wt_session_id: u64 = 0,
        started: bool = false,

        // Subscriber state.
        subscribe_stream: ?u64 = null,
        subscribe_id: u64 = 0,
        frames: lite_session.FrameReader = undefined,
        frame_buf: [256 * 1024]u8 = undefined,
        groups_seen: u64 = 0,
        frames_seen: u64 = 0,

        // Publisher state: one group per tick, frames within it.
        announce_stream: ?u64 = null,
        subscriber_stream: ?u64 = null,
        subscriber_id: u64 = 0,
        groups: Groups = .{},
        last_tick_ms: i64 = 0,

        // --- transport seam ------------------------------------------

        pub fn openUni(self: *Self) !u64 {
            const cs = self.cur orelse return error.NotConnected;
            return if (is_wt) cs.openUniStream(self.wt_session_id, null) else cs.openQuicUniStream();
        }
        pub fn openBidi(self: *Self) !u64 {
            const cs = self.cur orelse return error.NotConnected;
            return if (is_wt) cs.openBidiStream(self.wt_session_id, null) else cs.openStream();
        }
        pub fn write(self: *Self, stream_id: u64, data: []const u8) !void {
            const cs = self.cur orelse return error.NotConnected;
            return if (is_wt) cs.sendStreamData(stream_id, data) else cs.writeStream(stream_id, data);
        }
        pub fn finish(self: *Self, stream_id: u64) void {
            const cs = self.cur orelse return;
            if (is_wt) cs.closeStream(stream_id) else cs.closeQuicStream(stream_id);
        }
        pub fn reset(self: *Self, stream_id: u64, code: u64) void {
            const cs = self.cur orelse return;
            if (is_wt) return cs.resetStream(stream_id, @truncate(code));
            cs.resetQuicStream(stream_id, code);
            cs.stopSendingQuicStream(stream_id, code);
        }

        // --- lifecycle -----------------------------------------------

        pub fn prepare(self: *Self, path: ?[]const u8) void {
            self.sess = Sess.init(self);
            // §7.2.1: PATH is for bindings with no request URI. Over
            // WebTransport the CONNECT already carried it.
            self.sess.path = if (is_wt) null else path;
            self.frames = lite_session.FrameReader.init(&self.frame_buf);
        }

        pub fn onConnected(self: *Self, cs: *event_loop.ClientSession) void {
            if (is_wt) return;
            self.cur = cs;
            defer self.cur = null;
            self.begin();
        }

        pub fn onSessionReady(
            self: *Self,
            cs: *event_loop.ClientSession,
            session_id: u64,
            headers: []const qpack.Header,
        ) void {
            if (!is_wt) return;
            self.cur = cs;
            defer self.cur = null;
            self.wt_session_id = session_id;
            if (wt_protocol.findHeader(headers, wt_protocol.HEADER_SELECTED)) |raw| {
                var scratch: [64]u8 = undefined;
                if (wt_protocol.decodeItem(raw, &scratch)) |v| {
                    print("negotiated: {s}\n", .{v});
                } else |_| {}
            }
            self.begin();
        }

        fn begin(self: *Self) void {
            if (self.started) return;
            self.started = true;
            self.sess.sendSetup() catch |e| {
                print("SETUP failed: {t}\n", .{e});
                return;
            };
            switch (self.mode) {
                .subscribe => {
                    const opened = self.sess.openSubscribe(.{
                        .broadcast = self.broadcast,
                        .track = self.track,
                        .ordered = true,
                    }) catch |e| {
                        print("SUBSCRIBE failed: {t}\n", .{e});
                        return;
                    };
                    self.subscribe_stream = opened.stream_id;
                    self.subscribe_id = opened.id;
                    print("subscribed to {s}/{s} (id {d})\n", .{ self.broadcast, self.track, opened.id });
                },
                .announce => {
                    self.announce_stream = self.sess.openAnnounce(.{ .prefix = self.prefix }) catch |e| {
                        print("ANNOUNCE_REQUEST failed: {t}\n", .{e});
                        return;
                    };
                    print("watching for broadcasts under \"{s}\"\n", .{self.prefix});
                },
                .publish => {
                    // A publisher waits to be asked: it answers the peer's
                    // announce stream, then serves the subscribe it brings.
                    print("publishing {s}/{s}\n", .{ self.broadcast, self.track });
                },
                .serve => unreachable, // serve runs the Server handler, not this
            }
        }

        pub fn onBidiStream(self: *Self, _: *event_loop.ClientSession, _: u64, stream_id: u64) void {
            self.sess.onPeerStream(stream_id, true) catch {};
        }

        pub fn onUniStream(self: *Self, _: *event_loop.ClientSession, _: u64, stream_id: u64) void {
            self.sess.onPeerStream(stream_id, false) catch {};
        }

        pub fn onStreamData(
            self: *Self,
            cs: *event_loop.ClientSession,
            stream_id: u64,
            data: []const u8,
            fin: bool,
        ) void {
            self.cur = cs;
            defer self.cur = null;

            self.feed(stream_id, data, fin) catch |e| {
                print("stream {d}: {t}\n", .{ stream_id, e });
                self.sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
                self.handle(.{ .stream_finished = .{ .stream_id = stream_id } });
            };
        }

        fn feed(self: *Self, stream_id: u64, data: []const u8, fin: bool) !void {
            var events: [16]lite_session.Event = undefined;
            var n = try self.sess.onStreamData(stream_id, data, fin, &events);
            while (n > 0) : (n = try self.sess.onStreamData(stream_id, "", false, &events)) {
                for (events[0..n]) |ev| self.handle(ev);
            }
        }

        fn handle(self: *Self, ev: lite_session.Event) void {
            switch (ev) {
                .peer_setup => |p| {
                    print("peer SETUP (probe={?})\n", .{p.setup.probe});
                },
                .announce_ok => |a| print("announce stream open (hop {d}, {d} active)\n", .{
                    a.ok.hop_id, a.ok.active_count,
                }),
                .announce_broadcast => |a| print("{s}: {f}\n", .{
                    if (a.broadcast.status == .active) "broadcast" else "gone     ",
                    fmtString(a.broadcast.suffix),
                }),
                .subscribe_response => |r| switch (r.response) {
                    .ok => |v| print("SUBSCRIBE_OK, starting at group {d}\n", .{v.group}),
                    .end => |v| print("SUBSCRIBE_END before group {d}\n", .{v.group}),
                    .drop => |v| print("groups {d}..{d} dropped (error {d})\n", .{
                        v.group_start, v.group_end, v.error_code,
                    }),
                },
                .announce_request => |a| self.serveAnnounce(a.stream_id, a.request),
                .subscribe_request => |sr| self.serveSubscribe(sr.stream_id, sr.subscribe),
                .track_request => |tr| {
                    self.sess.sendTrackInfo(tr.stream_id, .{ .timescale = 1000 }) catch {};
                },
                .group_start => |g| {
                    self.groups_seen += 1;
                    self.frames = lite_session.FrameReader.init(&self.frame_buf);
                    print("group {d}\n", .{g.group.sequence});
                },
                .group_data => |g| {
                    self.frames.push(g.data) catch {
                        print("frame buffer overflow\n", .{});
                        return;
                    };
                    while (self.frames.next() catch null) |item| {
                        self.frames_seen += 1;
                        // Absolute, not a delta, and in the track's
                        // timescale — which TRACK_INFO carries and we do
                        // not ask for, so it is printed raw.
                        print("  ts={d} {f}\n", .{ item.timestamp, fmtString(item.payload) });
                    }
                },
                .group_end => {},
                .stream_finished => |f| {
                    self.sess.finishStream(f.stream_id); // §4.3: or it stays open for good
                    if (self.subscriber_stream == f.stream_id) {
                        print("unsubscribed\n", .{});
                        self.subscriber_stream = null;
                        self.groups.end(&self.sess);
                    }
                },
                .probe => |p| print("probe: {d} bps, {d} ms rtt\n", .{ p.probe.bitrate, p.probe.rtt_ms }),
                .goaway => |g| print("GOAWAY: {f}\n", .{fmtString(g.goaway.uri)}),
                else => {},
            }
        }

        fn serveAnnounce(self: *Self, stream_id: u64, req: lite_msg.AnnounceRequest) void {
            // A relay asks everyone, including subscribers. Only a
            // publisher has anything to say.
            const active: u64 = if (self.mode == .publish) 1 else 0;
            self.sess.sendAnnounceOk(stream_id, .{ .hop_id = 1, .active_count = active }) catch return;
            if (self.mode != .publish) return;
            const suffix = lite.wire.stripPathPrefix(self.broadcast, req.prefix) orelse {
                // Nothing under this prefix; the stream stays open in case
                // something appears later.
                return;
            };
            self.sess.sendAnnounceBroadcast(stream_id, .{
                .status = .active,
                .suffix = suffix,
            }) catch {};
            print("announced \"{s}\" to a subscriber\n", .{self.broadcast});
        }

        fn serveSubscribe(self: *Self, stream_id: u64, sub: lite_msg.Subscribe) void {
            if (self.mode != .publish or
                !std.mem.eql(u8, sub.broadcast, self.broadcast) or
                !std.mem.eql(u8, sub.track, self.track))
            {
                // §5.1.2: a refusal is a stream reset, not a message.
                self.sess.resetStream(stream_id, lite_session.ResetCode.NOT_FOUND);
                print("rejected {f}/{f}\n", .{ fmtString(sub.broadcast), fmtString(sub.track) });
                return;
            }
            self.subscriber_stream = stream_id;
            self.subscriber_id = sub.id;
            self.sess.sendSubscribeResponse(stream_id, .{ .ok = .{ .group = self.groups.seq } }) catch {};
            print("serving subscription {d}\n", .{sub.id});
        }

        pub fn onPollComplete(self: *Self, cs: *event_loop.ClientSession) void {
            if (self.mode != .publish or self.subscriber_stream == null) return;
            const now = nowMs();
            if (now - self.last_tick_ms < 1000) return;
            self.last_tick_ms = now;

            self.cur = cs;
            defer self.cur = null;

            var buf: [64]u8 = undefined;
            const payload = std.fmt.bufPrint(&buf, "tick {d}", .{self.frames_seen}) catch return;
            self.frames_seen += 1;
            // One group per ten ticks, mirroring moq-clock's group-per-minute
            // shape without the wait.
            self.groups.send(&self.sess, self.subscriber_id, 10, 1000, payload) catch |e| {
                print("{s} not sent: {t}\n", .{ payload, e });
                return;
            };
            print("sent {s} in group {d}\n", .{ payload, self.groups.seq - 1 });
        }
    };
}

// ─────────────────────────────────────────────────────────────────────
// serve — a moq-lite origin
//
// One synthetic track, published to whoever subscribes. The handler is
// also the transport for every client's session; `cur` is the connection
// whose callback is running, which is the only one a callback ever writes
// to, so no cross-connection plumbing is needed.
// ─────────────────────────────────────────────────────────────────────

const MAX_CLIENTS: usize = 8;

const TICK_MS: i64 = 200;
const FRAMES_PER_GROUP: u64 = 5;

fn Server(comptime proto: event_loop.Protocol) type {
    return struct {
        const Self = @This();
        pub const protocol: event_loop.Protocol = proto;
        pub const poll_interval_ms: u64 = 50;
        const is_wt = proto == .webtransport;
        const Sess = lite_session.Session(*Ref);

        /// What a session writes through. Every write happens inside a
        /// callback for one connection, which `owner.cur` names.
        const Ref = struct {
            owner: *Self,
            idx: usize,

            pub fn openUni(self: *Ref) !u64 {
                const s = self.owner.cur orelse return error.NotConnected;
                return if (is_wt) s.openUniStream(self.owner.clients[self.idx].wt_session_id, null) else s.openStream();
            }
            pub fn openBidi(self: *Ref) !u64 {
                const s = self.owner.cur orelse return error.NotConnected;
                return if (is_wt) s.openBidiStream(self.owner.clients[self.idx].wt_session_id, null) else s.openStream();
            }
            pub fn write(self: *Ref, stream_id: u64, data: []const u8) !void {
                const s = self.owner.cur orelse return error.NotConnected;
                return if (is_wt) s.sendStreamData(stream_id, data) else s.writeStream(stream_id, data);
            }
            pub fn finish(self: *Ref, stream_id: u64) void {
                const s = self.owner.cur orelse return;
                if (is_wt) s.closeStream(stream_id) else s.closeQuicStream(stream_id);
            }
            pub fn reset(self: *Ref, stream_id: u64, code: u64) void {
                const s = self.owner.cur orelse return;
                s.resetStream(stream_id, @truncate(code));
            }
        };

        const ClientState = struct {
            active: bool = false,
            conn: ?*anyopaque = null,
            wt_session_id: u64 = 0,
            ref: Ref = undefined,
            sess: Sess = undefined,
            setup_sent: bool = false,
            // The subscription we are serving, if any.
            sub_stream: ?u64 = null,
            sub_id: u64 = 0,
            groups: Groups = .{},
            last_tick_ms: i64 = 0,
        };

        broadcast: []const u8 = "clock",
        track: []const u8 = "clock",
        clients: [MAX_CLIENTS]ClientState = @splat(.{}),
        cur: ?*event_loop.Session = null,
        cur_idx: usize = 0,

        fn key(session: *event_loop.Session) *anyopaque {
            return @ptrCast(session.entry.conn);
        }

        fn find(self: *Self, session: *event_loop.Session) ?usize {
            const k = key(session);
            for (&self.clients, 0..) |*c, i| if (c.active and c.conn == k) return i;
            return null;
        }

        fn admit(self: *Self, session: *event_loop.Session) ?usize {
            if (self.find(session)) |i| return i;
            for (&self.clients, 0..) |*c, i| {
                if (c.active) continue;
                c.* = .{ .active = true, .conn = key(session) };
                c.ref = .{ .owner = self, .idx = i };
                c.sess = Sess.init(&self.clients[i].ref);
                return i;
            }
            return null;
        }

        fn enter(self: *Self, session: *event_loop.Session) ?usize {
            const i = self.admit(session) orelse return null;
            self.cur = session;
            self.cur_idx = i;
            return i;
        }

        fn greet(self: *Self, i: usize) void {
            const c = &self.clients[i];
            if (c.setup_sent) return;
            c.sess.sendSetup() catch |e| {
                print("client {d}: SETUP failed: {t}\n", .{ i, e });
                return;
            };
            c.setup_sent = true;
        }

        pub fn onConnectRequest(
            self: *Self,
            session: *event_loop.Session,
            session_id: u64,
            _: []const u8,
            headers: []const qpack.Header,
        ) void {
            if (!is_wt) return;
            if (self.find(session)) |i| {
                if (limits.refuseSecond(session, session_id, self.clients[i].wt_session_id)) return;
                self.clients[i] = .{}; // its session is over, the end not reported yet
            }

            var alpn_buf: [4][]const u8 = undefined;
            const supported = lite_version.alpnOffer(lite_version.PREFERRED, &alpn_buf);

            var scratch: [256]u8 = undefined;
            var value_buf: [64]u8 = undefined;
            if (wt_protocol.findHeader(headers, wt_protocol.HEADER_AVAILABLE)) |offer| {
                if (wt_protocol.selectFromOffer(offer, supported, &scratch)) |name| {
                    print("negotiated {s}\n", .{name});
                    if (wt_protocol.encodeItem(name, &value_buf)) |encoded| {
                        const extra = [_]qpack.Header{
                            .{ .name = wt_protocol.HEADER_SELECTED, .value = encoded },
                        };
                        session.acceptSessionWithHeaders(session_id, &extra) catch return;
                        return self.start(session, session_id);
                    } else |_| {}
                }
                // §3.1: the version rides the ALPN, so no overlap means no
                // shared protocol. Better to refuse than to guess.
                print("no shared moq-lite version; rejecting\n", .{});
                session.closeSession(session_id);
                return;
            }
            session.acceptSession(session_id) catch return;
            self.start(session, session_id);
        }

        /// Only a client is told that its session is ready.
        fn start(self: *Self, session: *event_loop.Session, session_id: u64) void {
            const i = self.enter(session) orelse return session.closeSession(session_id);
            defer self.cur = null;
            self.clients[i].wt_session_id = session_id;
            self.greet(i);
        }

        pub fn onBidiStream(self: *Self, session: *event_loop.Session, _: u64, stream_id: u64) void {
            const i = self.enter(session) orelse return;
            defer self.cur = null;
            self.clients[i].sess.onPeerStream(stream_id, true) catch {};
        }

        pub fn onUniStream(self: *Self, session: *event_loop.Session, _: u64, stream_id: u64) void {
            const i = self.enter(session) orelse return;
            defer self.cur = null;
            self.clients[i].sess.onPeerStream(stream_id, false) catch {};
        }

        pub fn onStreamData(
            self: *Self,
            session: *event_loop.Session,
            stream_id: u64,
            data: []const u8,
            fin: bool,
        ) void {
            const i = self.enter(session) orelse return;
            defer self.cur = null;
            // Raw QUIC has no session-ready callback, so this is where a
            // connection first announces itself.
            if (!is_wt) self.greet(i);

            self.feed(i, stream_id, data, fin) catch |e| {
                print("client {d} stream {d}: {t}\n", .{ i, stream_id, e });
                self.clients[i].sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
                self.handle(i, .{ .stream_finished = .{ .stream_id = stream_id } });
            };
        }

        fn feed(self: *Self, i: usize, stream_id: u64, data: []const u8, fin: bool) !void {
            const sess = &self.clients[i].sess;
            var events: [16]lite_session.Event = undefined;
            var n = try sess.onStreamData(stream_id, data, fin, &events);
            while (n > 0) : (n = try sess.onStreamData(stream_id, "", false, &events)) {
                for (events[0..n]) |ev| self.handle(i, ev);
            }
        }

        pub fn onSessionClosed(self: *Self, session: *event_loop.Session, session_id: u64, _: u32, _: []const u8) void {
            const i = self.find(session) orelse return;
            if (self.clients[i].wt_session_id != session_id) return;
            print("client {d} gone\n", .{i});
            self.clients[i] = .{};
        }

        fn handle(self: *Self, i: usize, ev: lite_session.Event) void {
            const c = &self.clients[i];
            switch (ev) {
                .peer_setup => print("client {d}: SETUP\n", .{i}),
                .announce_request => |a| {
                    c.sess.sendAnnounceOk(a.stream_id, .{ .hop_id = 1, .active_count = 1 }) catch return;
                    if (lite.wire.stripPathPrefix(self.broadcast, a.request.prefix)) |suffix| {
                        c.sess.sendAnnounceBroadcast(a.stream_id, .{
                            .status = .active,
                            .suffix = suffix,
                        }) catch {};
                        print("client {d}: announced \"{s}\"\n", .{ i, self.broadcast });
                    }
                },
                .track_request => |t| {
                    c.sess.sendTrackInfo(t.stream_id, .{ .timescale = 1000 }) catch {};
                },
                .subscribe_request => |sr| {
                    const sub = sr.subscribe;
                    if (!std.mem.eql(u8, sub.broadcast, self.broadcast) or
                        !std.mem.eql(u8, sub.track, self.track))
                    {
                        c.sess.resetStream(sr.stream_id, lite_session.ResetCode.NOT_FOUND);
                        print("client {d}: no such track {f}/{f}\n", .{ i, fmtString(sub.broadcast), fmtString(sub.track) });
                        return;
                    }
                    c.sub_stream = sr.stream_id;
                    c.sub_id = sub.id;
                    c.sess.sendSubscribeResponse(sr.stream_id, .{ .ok = .{ .group = c.groups.seq } }) catch {};
                    print("client {d}: serving {s}/{s} as subscription {d}\n", .{
                        i, sub.broadcast, sub.track, sub.id,
                    });
                },
                .fetch_request => |f| {
                    // §5.1.3 has no error message: refusing is a reset.
                    c.sess.resetStream(f.stream_id, lite_session.ResetCode.NOT_FOUND);
                },
                .stream_finished => |f| {
                    c.sess.finishStream(f.stream_id); // §4.3: or it stays open for good
                    if (c.sub_stream == f.stream_id) {
                        print("client {d}: unsubscribed\n", .{i});
                        c.sub_stream = null;
                        c.groups.end(&c.sess);
                    }
                },
                else => {},
            }
        }

        pub fn onPollComplete(self: *Self, session: *event_loop.Session) void {
            const i = self.find(session) orelse return;
            const c = &self.clients[i];
            if (c.sub_stream == null) return;

            const now = nowMs();
            if (now - c.last_tick_ms < TICK_MS) return;
            c.last_tick_ms = now;

            self.cur = session;
            self.cur_idx = i;
            defer self.cur = null;

            var buf: [64]u8 = undefined;
            const payload = std.fmt.bufPrint(&buf, "{d}", .{now}) catch return;
            c.groups.send(&c.sess, c.sub_id, FRAMES_PER_GROUP, TICK_MS, payload) catch return;
        }
    };
}

// ─────────────────────────────────────────────────────────────────────
// main
// ─────────────────────────────────────────────────────────────────────

fn Run(comptime proto: event_loop.Protocol) type {
    return struct {
        fn go(
            alloc: std.mem.Allocator,
            loc: moq_url.Locator,
            addr: *const Numeric,
            handler: *Peer(proto),
            skip_verify: bool,
            seconds: u64,
        ) !void {
            var offer_buf: [128]u8 = undefined;
            var alpn_buf: [4][]const u8 = undefined;
            const alpns = lite_version.alpnOffer(lite_version.PREFERRED, &alpn_buf);
            const offer = try wt_protocol.encodeList(alpns, &offer_buf);
            const connect_headers = [_]qpack.Header{
                .{ .name = wt_protocol.HEADER_AVAILABLE, .value = offer },
            };

            handler.prepare(loc.path);
            var path_buf: [4096]u8 = undefined;

            var client = try event_loop.Client(Peer(proto)).init(alloc, handler, .{
                .address = addr.text(),
                .port = loc.port,
                .server_name = moq_url.bareHost(loc.host),
                .path = try loc.connectPath(&path_buf),
                .ipv6 = addr.ipv6,
                // Native QUIC picks the version with the ALPN; WebTransport
                // keeps "h3" and negotiates it on the CONNECT instead.
                .alpn = if (proto == .quic) lite_version.DEFAULT.alpn() else null,
                .skip_cert_verify = skip_verify,
                .connect_headers = if (proto == .webtransport) &connect_headers else &.{},
            });
            defer client.deinit();

            const deadline = nowMs() + @as(i64, @intCast(seconds)) * 1000;
            while (nowMs() < deadline) {
                try client.tick();
            }
            client.stop();
            for (0..20) |_| client.tick() catch break;
        }
    };
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var mode: ?Mode = null;
    var url: []const u8 = "https://localhost:4443/anon";
    var broadcast: []const u8 = "clock";
    var track: []const u8 = "clock";
    var prefix: []const u8 = "";
    var seconds: u64 = 10;
    var skip_verify = false;
    var port: u16 = 4447;
    var cert_path: []const u8 = "interop/certs/server.crt";
    var key_path: []const u8 = "interop/certs/server.key";

    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "publish")) {
            mode = .publish;
        } else if (std.mem.eql(u8, arg, "subscribe")) {
            mode = .subscribe;
        } else if (std.mem.eql(u8, arg, "announce")) {
            mode = .announce;
        } else if (std.mem.eql(u8, arg, "serve")) {
            mode = .serve;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 4447;
        } else if (std.mem.eql(u8, arg, "--cert")) {
            if (args.next()) |v| cert_path = v;
        } else if (std.mem.eql(u8, arg, "--key")) {
            if (args.next()) |v| key_path = v;
        } else if (std.mem.eql(u8, arg, "--url")) {
            if (args.next()) |v| url = v;
        } else if (std.mem.eql(u8, arg, "--broadcast")) {
            if (args.next()) |v| broadcast = v;
        } else if (std.mem.eql(u8, arg, "--track")) {
            if (args.next()) |v| track = v;
        } else if (std.mem.eql(u8, arg, "--prefix")) {
            if (args.next()) |v| prefix = v;
        } else if (std.mem.eql(u8, arg, "--seconds")) {
            if (args.next()) |v| seconds = std.fmt.parseInt(u64, v, 10) catch 10;
        } else if (std.mem.eql(u8, arg, "--tls-disable-verify")) {
            skip_verify = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            print(
                \\moq-lite <publish|subscribe|announce> [options]
                \\  --url URL                 https:// for WebTransport, moqt:// for QUIC;
                \\                            ?jwt=TOKEN for a relay that asks for one
                \\  --broadcast PATH          broadcast path (default "clock")
                \\  --track NAME              track name (default "clock")
                \\  --prefix PATH             announce: prefix to watch (default "")
                \\  --seconds N               how long to run (default 10)
                \\  --tls-disable-verify
                \\
                \\serve options:
                \\  --port N                  listen port (default 4447)
                \\  --cert PATH --key PATH    TLS material
                \\
            , .{});
            return 0;
        }
    }

    const m = mode orelse {
        print("usage: moq-lite <publish|subscribe|announce> --url URL [...]\n", .{});
        return 2;
    };

    if (m == .serve) return serveMain(alloc, port, cert_path, key_path, broadcast, track);

    const loc = moq_url.parse(url) catch |e| {
        print("bad --url: {t}\n", .{e});
        return 2;
    };

    const addr = resolve(moq_url.bareHost(loc.host), loc.port) catch |e| {
        print("cannot resolve {s}: {t}\n", .{ loc.host, e });
        return 2;
    };

    print("=== moq-lite ({s}) ===\n", .{lite_version.DEFAULT.alpn()});
    // Without the query: a relay's token goes there.
    const path = loc.path[0 .. std.mem.indexOfScalar(u8, loc.path, '?') orelse loc.path.len];
    print("{s} {s}:{d}{s} via {s}\n\n", .{ @tagName(m), loc.host, loc.port, path, @tagName(loc.defaultTransport()) });

    switch (loc.defaultTransport()) {
        .quic => {
            var handler = Peer(.quic){ .mode = m, .broadcast = broadcast, .track = track, .prefix = prefix };
            try Run(.quic).go(alloc, loc, &addr, &handler, skip_verify, seconds);
            print("\n{d} groups, {d} frames\n", .{ handler.groups_seen, handler.frames_seen });
        },
        .webtransport => {
            var handler = Peer(.webtransport){ .mode = m, .broadcast = broadcast, .track = track, .prefix = prefix };
            try Run(.webtransport).go(alloc, loc, &addr, &handler, skip_verify, seconds);
            print("\n{d} groups, {d} frames\n", .{ handler.groups_seen, handler.frames_seen });
        },
    }
    return 0;
}

/// Runs the origin. WebTransport, because that is what a browser and
/// moq-rs both reach for; raw-QUIC moq-lite servers can follow when
/// something needs one.
fn serveMain(
    alloc: std.mem.Allocator,
    port: u16,
    cert_path: []const u8,
    key_path: []const u8,
    broadcast: []const u8,
    track: []const u8,
) !u8 {
    const H = Server(.webtransport);
    // On the heap: one session per client is MAX_STREAMS control buffers,
    // which overflows the stack well before the client limit.
    const handler = try alloc.create(H);
    handler.* = .{ .broadcast = broadcast, .track = track };

    var server = event_loop.Server(H).init(alloc, handler, .{
        .address = "0.0.0.0",
        .port = port,
        .cert_path = cert_path,
        .key_path = key_path,
    }) catch |e| {
        print("cannot listen on {d}: {t}\n", .{ port, e });
        return 1;
    };
    defer server.deinit();

    print("=== moq-lite origin ({s}) ===\n", .{lite_version.DEFAULT.alpn()});
    print("https://0.0.0.0:{d}  serving {s}/{s}\n\n", .{ port, broadcast, track });

    try server.run();
    return 0;
}

test "a stream the origin can't read is reset, and what it served with it" {
    var peer: relay_test.WtClient = undefined;
    try peer.init();
    defer peer.deinit();
    const h = try std.testing.allocator.create(Server(.webtransport));
    defer std.testing.allocator.destroy(h);
    h.* = .{};
    var s = peer.session();
    h.start(&s, 0);

    const st = try peer.conn.streams.getOrCreateStream(4);
    h.onBidiStream(&s, 0, 4);
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try lite_msg.writeStreamType(&fbs, @backingInt(lite_msg.ControlType.subscribe));
    try lite_msg.writeSubscribe(&fbs, .{ .broadcast = "clock", .track = "clock" });
    h.onStreamData(&s, 4, buf[0..fbs.seek], false);
    try std.testing.expectEqual(@as(?u64, 4), h.clients[0].sub_stream);

    h.onStreamData(&s, 4, "\x01\x00", false); // a SUBSCRIBE_UPDATE with nothing in it
    try std.testing.expect(st.send.reset_err != null);
    try std.testing.expectEqual(@as(?u64, null), h.clients[0].sub_stream);
}

test "a group the client can't read is refused over native QUIC too" {
    // Its `reset` knew bidi streams only.
    const c = try relay_test.conn();
    defer relay_test.free(c);
    const rs = try c.streams.getOrCreateRecvStream(2);
    const peer = try std.testing.allocator.create(Peer(.quic));
    defer std.testing.allocator.destroy(peer);
    peer.* = .{};
    peer.prepare(null);
    var cs: event_loop.ClientSession = .{ .conn = c };
    peer.onStreamData(&cs, 2, "\x3f", false);
    try std.testing.expect(rs.stop_sending_err != null);
}

test "the origin greets a connection's session, and serves one at a time" {
    // It waited for `onSessionReady`, which only a client gets, with its
    // SETUP and with the session's ID.
    const h = try std.testing.allocator.create(Server(.webtransport));
    defer std.testing.allocator.destroy(h);
    h.* = .{};
    try relay_test.expectOneSession(h);
}

test "what a peer names, or publishes, can't write to the terminal" {
    const run = struct {
        fn run(client: *Peer(.quic), origin: *Server(.webtransport)) !void {
            const other: lite_msg.Subscribe = .{ .broadcast = "\x1broom", .track = "\x1bvideo" };
            client.prepare(null);
            client.handle(.{ .announce_broadcast = .{ .stream_id = 1, .broadcast = .{ .status = .active, .suffix = "\x1broom" } } });
            client.handle(.{ .goaway = .{ .stream_id = 1, .goaway = .{ .uri = "\x1burl" } } });
            client.handle(.{ .subscribe_request = .{ .stream_id = 1, .subscribe = other } });
            var buf: [32]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try lite_msg.writeFrame(&fbs, .{ .payload = "\x1bframe" });
            client.handle(.{ .group_data = .{ .stream_id = 3, .data = buf[0..fbs.seek] } });

            const c = &origin.clients[0];
            c.ref = .{ .owner = origin, .idx = 0 };
            c.sess = .init(&c.ref);
            origin.handle(0, .{ .subscribe_request = .{ .stream_id = 0, .subscribe = other } });
        }
    }.run;
    const client = try std.testing.allocator.create(Peer(.quic));
    defer std.testing.allocator.destroy(client);
    client.* = .{};
    const origin = try std.testing.allocator.create(Server(.webtransport));
    defer std.testing.allocator.destroy(origin);
    origin.* = .{};
    try relay_test.expectEscaped(7, run, .{ client, origin });
}

test "a group its subscriber stopped doesn't keep the next one from starting" {
    const Transport = struct {
        opened: u64 = 0,
        /// Freed since, as a stream is that its reader stopped.
        gone: ?u64 = null,
        finished: ?u64 = null,

        pub fn openUni(self: *@This()) !u64 {
            defer self.opened += 1;
            return self.opened * 4 + 3;
        }
        pub fn write(self: *@This(), id: u64, _: []const u8) !void {
            if (self.gone == id) return error.StreamNotFound;
        }
        pub fn finish(self: *@This(), id: u64) void {
            self.finished = id;
        }
        pub fn reset(_: *@This(), _: u64, _: u64) void {}
    };
    var t: Transport = .{};
    var sess = lite_session.Session(*Transport).init(&t);
    var groups: Groups = .{};
    for (0..3) |_| try groups.send(&sess, 0, 2, 200, "x");
    try std.testing.expectEqual(@as(?u64, 3), t.finished); // two frames, then the next group
    try std.testing.expectEqual(@as(u64, 2), groups.seq);

    t.gone = groups.stream;
    try std.testing.expectError(error.StreamNotFound, groups.send(&sess, 0, 2, 200, "x"));
    try groups.send(&sess, 0, 2, 200, "x");
    try std.testing.expectEqual(@as(u64, 3), groups.seq);
}
