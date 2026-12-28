// moq-lite relay — draft-lcurley-moq-lite-05.
//
//   moq-lite-relay (--auth FILE | --open) [--port N] [--cert PATH] [--key PATH]
//
// Publishing takes a token, the `?jwt=` of the session's URL, and FILE has
// which may publish what (`relay_auth.zig`). With --open anyone may.
//
// WebTransport, because that is what browsers and the moq-dev tools reach
// for. A session that announces a broadcast becomes its origin; a session
// that subscribes to one gets an upstream subscription opened to that
// origin on its behalf, and the origin's group streams are forwarded with
// the subscribe id rewritten.
//
// Fixed-size throughout, like the other relays here: no allocation on the
// data path, and the limits are the admission control.

const std = @import("std");
const fmtString = std.zig.fmtString;
const quic = @import("quic");
const io_compat = quic.io_compat;
const sys = quic.sys;
const event_loop = quic.event_loop;
const qpack = quic.qpack;
const cm = quic.connection_manager;
const wt = quic.webtransport;
const wt_protocol = quic.webtransport_protocol;

const lite = quic.moq.lite;
const lite_msg = lite.message;
const lite_session = lite.session;
const lite_version = lite.version;
const relay_test = @import("relay_test.zig");
const limits = @import("relay_limits.zig");
const claim = limits.claim;
const relay_auth = @import("relay_auth.zig");
const browser_files = @import("browser_files.zig");

pub const std_options: std.Options = .{ .log_level = .err };

const MAX_CLIENTS: usize = 16;
const MAX_BROADCASTS: usize = 128;
const MAX_SUBSCRIPTIONS: usize = 128;
const MAX_FLOWS: usize = 128;
const MAX_PATH: usize = 128;
const MAX_NAME: usize = 64;
/// Unsent bytes on a group's outbound stream past which its subscriber
/// loses the group rather than have the relay hold it.
const MAX_OUT_BACKLOG: usize = 1024 * 1024;
/// What may wait for one client in all (`limits.backlog`) before it loses
/// groups, however little waits on each.
const MAX_CLIENT_BACKLOG: usize = 8 * 1024 * 1024;
/// And before nothing else is written either, and its stream is reset. Later
/// than groups are: being behind on those shouldn't cost a client its
/// announcements and subscriptions.
const MAX_CONTROL_BACKLOG: usize = MAX_CLIENT_BACKLOG + MAX_OUT_BACKLOG;
const NONE: usize = std.math.maxInt(usize);

fn print(comptime fmt: []const u8, args: anytype) void {
    std.debug.print(fmt, args);
}

/// A broadcast someone has announced, and who to ask for it: one entry for
/// each origin that carries it.
const Broadcast = struct {
    path: [MAX_PATH]u8 = undefined,
    path_len: usize = 0,
    origin: usize = NONE,
    /// Subscriptions go to the last of its origins to announce it.
    seq: u64 = 0,
    active: bool = false,

    fn name(self: *const Broadcast) []const u8 {
        return self.path[0..self.path_len];
    }
};

/// A downstream subscription, paired with the upstream one serving it.
const Subscription = struct {
    active: bool = false,
    down_ci: usize = NONE,
    down_stream: u64 = 0,
    down_id: u64 = 0,
    up_ci: usize = NONE,
    up_stream: u64 = 0,
    up_id: u64 = 0,
    /// Set once the origin has answered, so a late SUBSCRIBE_OK is not
    /// forwarded twice.
    answered: bool = false,
};

/// The streams opened to an origin on behalf of one subscriber. Each counts
/// until it is closed at both ends, which is when the origin allows another in
/// its place.
const Asked = struct {
    streams: [lite_session.MAX_STREAMS]u64 = undefined,
    len: usize = 0,

    fn count(self: *Asked, origin: *quic.connection.Connection) usize {
        var i = self.len;
        while (i > 0) {
            i -= 1;
            if (origin.streams.getStream(self.streams[i]) != null) continue;
            self.len -= 1;
            self.streams[i] = self.streams[self.len];
        }
        return self.len;
    }
};

/// One group stream being copied from an origin to a subscriber.
const Flow = struct {
    active: bool = false,
    in_ci: usize = NONE,
    in_stream: u64 = 0,
    out_ci: usize = NONE,
    out_stream: u64 = 0,
};

/// A session that asked us to announce broadcasts under a prefix.
const AnnounceWatch = struct {
    active: bool = false,
    ci: usize = NONE,
    stream: u64 = 0,
    prefix: [MAX_PATH]u8 = undefined,
    prefix_len: usize = 0,

    fn name(self: *const AnnounceWatch) []const u8 {
        return self.prefix[0..self.prefix_len];
    }
};

const Relay = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    const Self = @This();
    const Sess = lite_session.Session(*Ref);

    /// The seam a session writes through. Unlike a client, a relay writes
    /// to sessions other than the one whose callback is running, so this
    /// makes the event loop's Session from the connection's entry. Not past
    /// it to the transport: Session has the loop send what was written.
    const Ref = struct {
        owner: *Self,
        idx: usize,

        fn session(self: *Ref) ?event_loop.Session {
            const entry = self.owner.clients[self.idx].entry orelse return null;
            if (entry.wt_conn == null) return null;
            return .{ .entry = entry };
        }

        fn roomFor(self: *Ref, n: usize) !event_loop.Session {
            const s = self.session() orelse return error.NotConnected;
            if (limits.backlog(s.entry.conn) + n > MAX_CONTROL_BACKLOG) return error.TooFarBehind;
            return s;
        }

        pub fn openUni(self: *Ref) !u64 {
            var s = try self.roomFor(0);
            return s.openUniStream(self.owner.clients[self.idx].wt_session_id, null);
        }
        pub fn openBidi(self: *Ref) !u64 {
            var s = try self.roomFor(0);
            return s.openBidiStream(self.owner.clients[self.idx].wt_session_id, null);
        }
        pub fn write(self: *Ref, stream_id: u64, data: []const u8) !void {
            var s = try self.roomFor(data.len);
            return s.sendStreamData(stream_id, data);
        }
        pub fn finish(self: *Ref, stream_id: u64) void {
            var s = self.session() orelse return;
            s.closeStream(stream_id);
        }
        pub fn reset(self: *Ref, stream_id: u64, code: u64) void {
            var s = self.session() orelse return;
            s.resetStream(stream_id, @truncate(code));
        }
        /// Resets a group that can't be finished, once the client has what
        /// was written of it: `reset` takes back all it hasn't got yet.
        fn cutShort(self: *Ref, stream_id: u64, code: u64) void {
            const s = self.session() orelse return;
            const ss = s.entry.conn.streams.send_streams.get(stream_id) orelse return;
            ss.resetAt(wt.appErrorCodeToH3(@truncate(code)), ss.write_offset);
            s.entry.wake();
        }
        /// Whether `n` more bytes of the group on `stream_id` may wait.
        fn groupFits(self: *Ref, stream_id: u64, n: usize) bool {
            const s = self.session() orelse return false;
            const conn = s.entry.conn;
            return (conn.streamBufferedBytes(stream_id) orelse 0) + n <= MAX_OUT_BACKLOG and
                limits.backlog(conn) + n <= MAX_CLIENT_BACKLOG;
        }
    };

    const Client = struct {
        active: bool = false,
        entry: ?*cm.ConnEntry = null,
        wt_session_id: u64 = 0,
        ref: Ref = undefined,
        sess: Sess = undefined,
        /// The announce stream we opened to this session to learn what it
        /// publishes. A relay is a subscriber to everyone.
        discover_stream: ?u64 = null,
        /// The token its URL had, where publishing takes one.
        token: ?relay_auth.Holder = null,
        next_sub_id: u64 = 0,
        /// What was opened to it for each of the others.
        asked: [MAX_CLIENTS]Asked = @splat(.{}),
    };

    /// Who may publish what; null is anyone, anything.
    grants: ?*const relay_auth.Grants = null,
    clients: [MAX_CLIENTS]Client = @splat(.{}),
    broadcasts: [MAX_BROADCASTS]Broadcast = @splat(.{}),
    subs: [MAX_SUBSCRIPTIONS]Subscription = @splat(.{}),
    flows: [MAX_FLOWS]Flow = @splat(.{}),
    watches: [MAX_SUBSCRIPTIONS]AnnounceWatch = @splat(.{}),
    announce_seq: u64 = 0,
    hop_id: u64 = 1,

    // --- client table --------------------------------------------------

    fn find(self: *Self, entry: *cm.ConnEntry) ?usize {
        for (&self.clients, 0..) |*c, i| if (c.active and c.entry == entry) return i;
        return null;
    }

    fn admit(self: *Self, entry: *cm.ConnEntry) ?usize {
        if (self.find(entry)) |i| return i;
        for (&self.clients, 0..) |*c, i| {
            if (c.active) continue;
            c.* = .{ .active = true, .entry = entry };
            c.ref = .{ .owner = self, .idx = i };
            c.sess = Sess.init(&self.clients[i].ref);
            return i;
        }
        return null;
    }

    // --- event_loop callbacks -------------------------------------------

    /// A server sees no session_ready — that event is the client learning
    /// its CONNECT was accepted — so the session starts here, right after
    /// the accept.
    pub fn onConnectRequest(
        self: *Self,
        session: *event_loop.Session,
        session_id: u64,
        path: []const u8,
        headers: []const qpack.Header,
    ) void {
        if (self.find(session.entry)) |i| {
            if (limits.refuseSecond(session, session_id, self.clients[i].wt_session_id)) return;
            self.releaseClient(i); // its session is over, the end not reported yet
        }
        const token: ?relay_auth.Holder = if (self.grants) |g| g.holderOf(path) catch {
            print("session refused: a token nobody was given\n", .{});
            session.rejectSession(session_id, 403) catch {};
            return;
        } else null;

        var alpn_buf: [4][]const u8 = undefined;
        const supported = lite_version.alpnOffer(lite_version.PREFERRED, &alpn_buf);
        var scratch: [256]u8 = undefined;
        var value_buf: [64]u8 = undefined;

        if (wt_protocol.findHeader(headers, wt_protocol.HEADER_AVAILABLE)) |offer| {
            if (wt_protocol.selectFromOffer(offer, supported, &scratch)) |name| {
                if (wt_protocol.encodeItem(name, &value_buf)) |encoded| {
                    const extra = [_]qpack.Header{
                        .{ .name = wt_protocol.HEADER_SELECTED, .value = encoded },
                    };
                    session.acceptSessionWithHeaders(session_id, &extra) catch return;
                    self.start(session, session_id, token);
                    return;
                } else |_| {}
            }
            // §3.1: the version rides the ALPN, so no overlap means no
            // shared protocol.
            print("rejecting a session with no shared moq-lite version\n", .{});
            session.closeSession(session_id);
            return;
        }
        session.acceptSession(session_id) catch return;
        self.start(session, session_id, token);
    }

    fn start(self: *Self, session: *event_loop.Session, session_id: u64, token: ?relay_auth.Holder) void {
        const i = self.admit(session.entry) orelse {
            session.closeSession(session_id);
            return;
        };
        const c = &self.clients[i];
        c.wt_session_id = session_id;
        c.token = token;
        c.sess.sendSetup() catch |e| {
            print("client {d}: SETUP failed: {t}\n", .{ i, e });
            return;
        };
        // Ask what this session publishes, if it may. Everything under the
        // root, so one stream covers whatever it announces later.
        if (self.grants == null or token != null) c.discover_stream = c.sess.openAnnounce(.{ .prefix = "" }) catch null;
        // moq-lite can't tell the client, so the log has to.
        const only = if (self.grants != null and token == null) " without a token: it can only watch" else "";
        print("client {d} connected{s}\n", .{ i, only });
    }

    pub fn onBidiStream(self: *Self, session: *event_loop.Session, _: u64, stream_id: u64) void {
        const i = self.find(session.entry) orelse return;
        const sess = &self.clients[i].sess;
        sess.onPeerStream(stream_id, true) catch sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
    }

    pub fn onUniStream(self: *Self, session: *event_loop.Session, _: u64, stream_id: u64) void {
        const i = self.find(session.entry) orelse return;
        const sess = &self.clients[i].sess;
        sess.onPeerStream(stream_id, false) catch sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
    }

    pub fn onStreamData(
        self: *Self,
        session: *event_loop.Session,
        stream_id: u64,
        data: []const u8,
        fin: bool,
    ) void {
        const i = self.find(session.entry) orelse return;
        // Refused, or let go of since: the session would read it as new.
        if (self.clients[i].sess.roleOf(stream_id) == null) return;
        self.feed(i, stream_id, data, fin) catch |e| {
            print("client {d} stream {d}: {t}\n", .{ i, stream_id, e });
            self.clients[i].sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
            self.streamGone(i, stream_id, lite_session.ResetCode.INTERNAL);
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

    /// Ends the stream like a FIN would, passing the reset on to whatever it
    /// fed.
    pub fn onStreamReset(self: *Self, session: *event_loop.Session, _: u64, stream_id: u64, code: u32) void {
        const i = self.find(session.entry) orelse return;
        const sess = &self.clients[i].sess;
        // §4.3: with a control stream, our half ends too.
        if (stream_id & 2 == 0) sess.resetStream(stream_id, lite_session.ResetCode.CANCEL) else sess.release(stream_id);
        self.streamGone(i, stream_id, code);
    }

    pub fn onSessionClosed(self: *Self, session: *event_loop.Session, session_id: u64, _: u32, _: []const u8) void {
        const i = self.find(session.entry) orelse return;
        if (self.clients[i].wt_session_id == session_id) self.releaseClient(i);
    }

    // --- routing ---------------------------------------------------------

    fn handle(self: *Self, ci: usize, ev: lite_session.Event) void {
        switch (ev) {
            .peer_setup => print("client {d}: SETUP\n", .{ci}),

            // Someone wants to know what we carry.
            .announce_request => |a| self.serveAnnounceRequest(ci, a.stream_id, a.request),

            // An origin telling us what it carries, on the stream we opened.
            .announce_broadcast => |a| self.originAnnounced(ci, a.broadcast),

            .subscribe_request => |s| self.serveSubscribe(ci, s.stream_id, s.subscribe),
            .subscribe_response => |r| self.upstreamResponded(ci, r.stream_id, r.response),

            .group_start => |g| self.startFlow(ci, g.stream_id, g.group),
            .group_data => |g| self.forwardFlow(ci, g.stream_id, g.data),
            .group_end => |g| self.endFlow(ci, g.stream_id),

            .track_request => |t| {
                // We do not cache track metadata, so answer with the
                // defaults rather than leaving the stream hanging.
                self.clients[ci].sess.sendTrackInfo(t.stream_id, .{}) catch
                    self.clients[ci].sess.resetStream(t.stream_id, lite_session.ResetCode.INTERNAL);
            },
            .fetch_request => |f| {
                self.clients[ci].sess.resetStream(f.stream_id, lite_session.ResetCode.NOT_FOUND);
            },
            .stream_finished => |f| {
                self.clients[ci].sess.finishStream(f.stream_id); // §4.3: our half ends with the peer's
                self.streamGone(ci, f.stream_id, null);
            },
            else => {},
        }
    }

    fn serveAnnounceRequest(self: *Self, ci: usize, stream_id: u64, req: lite_msg.AnnounceRequest) void {
        const c = &self.clients[ci];
        // The same read can hold more than the request it was refused for.
        if (c.sess.roleOf(stream_id) != .announce_in) return;
        for (&self.watches) |*w| {
            // §7.5: a stream has one ANNOUNCE_OK, so one request.
            if (w.active and w.ci == ci and w.stream == stream_id) return self.endWatch(w);
        }
        // Remembered, so later announcements reach this stream too.
        const w = claim(&self.watches, "ci", ci) orelse {
            print("client {d}: no room to watch \"{f}\"\n", .{ ci, fmtString(req.prefix) });
            return c.sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
        };
        w.* = .{ .active = true, .ci = ci, .stream = stream_id };
        w.prefix_len = @min(req.prefix.len, MAX_PATH);
        @memcpy(w.prefix[0..w.prefix_len], req.prefix[0..w.prefix_len]);

        var active: u64 = 0;
        for (&self.broadcasts) |*b| {
            if (self.isNewest(b) and lite.wire.hasPathPrefix(b.name(), req.prefix)) active += 1;
        }

        c.sess.sendAnnounceOk(stream_id, .{ .hop_id = self.hop_id, .active_count = active }) catch return self.endWatch(w);
        for (&self.broadcasts) |*b| {
            if (!self.isNewest(b)) continue;
            const suffix = lite.wire.stripPathPrefix(b.name(), req.prefix) orelse continue;
            c.sess.sendAnnounceBroadcast(stream_id, .{ .status = .active, .suffix = suffix }) catch return self.endWatch(w);
        }
        print("client {d}: watching \"{f}\" ({d} active)\n", .{ ci, fmtString(req.prefix), active });
    }

    /// §5.1.1: its stream's end tells the watcher that nothing it was told
    /// there holds any more.
    fn endWatch(self: *Self, w: *AnnounceWatch) void {
        w.active = false;
        self.clients[w.ci].sess.resetStream(w.stream, lite_session.ResetCode.INTERNAL);
    }

    fn originAnnounced(self: *Self, ci: usize, b: lite_msg.AnnounceBroadcast) void {
        // The suffix is relative to the prefix we asked for, which is "".
        const own = for (&self.broadcasts) |*e| {
            if (e.active and e.origin == ci and std.mem.eql(u8, e.name(), b.suffix)) break e;
        } else null;
        if (b.status == .ended) {
            self.endBroadcast(own orelse return);
            print("client {d}: unannounced \"{f}\"\n", .{ ci, fmtString(b.suffix) });
            return;
        }

        self.announce_seq += 1;
        if (own) |e| {
            e.seq = self.announce_seq;
            return;
        }
        if (b.suffix.len > MAX_PATH) return;
        if (self.grants) |g| if (!g.allowsPath(self.clients[ci].token.?, b.suffix)) {
            // There is no telling it: only the whole of its stream could end.
            return print("client {d}: no right to announce \"{f}\"\n", .{ ci, fmtString(b.suffix) });
        };
        const is_new = self.newest(b.suffix) == null;
        const e = claim(&self.broadcasts, "origin", ci) orelse {
            print("client {d}: no room for \"{f}\"; dropped\n", .{ ci, fmtString(b.suffix) });
            return;
        };
        e.* = .{ .active = true, .origin = ci, .seq = self.announce_seq, .path_len = b.suffix.len };
        @memcpy(e.path[0..b.suffix.len], b.suffix);
        print("client {d}: announced \"{f}\"\n", .{ ci, fmtString(b.suffix) });
        if (is_new) self.notifyWatchers(b.suffix, .active);
    }

    /// One of its origins no longer carries it, which its watchers needn't
    /// know while another does.
    fn endBroadcast(self: *Self, b: *Broadcast) void {
        b.active = false;
        if (self.newest(b.name()) == null) self.notifyWatchers(b.name(), .ended);
    }

    fn newest(self: *Self, path: []const u8) ?*Broadcast {
        var found: ?*Broadcast = null;
        for (&self.broadcasts) |*b| {
            if (!b.active or !std.mem.eql(u8, b.name(), path)) continue;
            if (found == null or b.seq > found.?.seq) found = b;
        }
        return found;
    }

    /// Whether `b` stands for its broadcast, which is announced once however
    /// many carry it.
    fn isNewest(self: *Self, b: *Broadcast) bool {
        return b.active and self.newest(b.name()) == b;
    }

    fn notifyWatchers(self: *Self, path: []const u8, status: lite_msg.AnnounceStatus) void {
        for (&self.watches) |*w| {
            if (!w.active) continue;
            const suffix = lite.wire.stripPathPrefix(path, w.name()) orelse continue;
            self.clients[w.ci].sess.sendAnnounceBroadcast(w.stream, .{
                .status = status,
                .suffix = suffix,
            }) catch self.endWatch(w);
        }
    }

    fn originOf(self: *Self, path: []const u8) ?usize {
        return (self.newest(path) orelse return null).origin;
    }

    fn serveSubscribe(self: *Self, ci: usize, stream_id: u64, sub: lite_msg.Subscribe) void {
        const origin = self.originOf(sub.broadcast) orelse {
            // §5.1.2: refusing is a stream reset, not a message.
            self.clients[ci].sess.resetStream(stream_id, lite_session.ResetCode.NOT_FOUND);
            print("client {d}: no origin for \"{f}\"\n", .{ ci, fmtString(sub.broadcast) });
            return;
        };
        if (origin == ci) {
            self.clients[ci].sess.resetStream(stream_id, lite_session.ResetCode.NOT_FOUND);
            return;
        }

        const slot = (if (self.maySubscribeAt(origin, ci)) claim(&self.subs, "down_ci", ci) else null) orelse {
            self.clients[ci].sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
            return;
        };

        // A SUBSCRIBE that can't be written has used up its stream all the same.
        const streams = &self.clients[origin].entry.?.conn.streams;
        const next = streams.next_bidi_stream_id;
        defer if (streams.next_bidi_stream_id != next) {
            const asked = &self.clients[origin].asked[ci];
            asked.streams[asked.len] = next;
            asked.len += 1;
        };

        // Subscribe upstream on the downstream subscriber's behalf, keeping
        // its delivery preferences.
        const up = self.clients[origin].sess.openSubscribe(.{
            .broadcast = sub.broadcast,
            .track = sub.track,
            .priority = sub.priority,
            .ordered = sub.ordered,
            .max_latency_ms = sub.max_latency_ms,
            .group_start = sub.group_start,
            .group_end = sub.group_end,
        }) catch {
            self.clients[ci].sess.resetStream(stream_id, lite_session.ResetCode.INTERNAL);
            return;
        };

        slot.* = .{
            .active = true,
            .down_ci = ci,
            .down_stream = stream_id,
            .down_id = sub.id,
            .up_ci = origin,
            .up_stream = up.stream_id,
            .up_id = up.id,
        };
        print("client {d}: subscribed to \"{f}\"/{f} via client {d}\n", .{
            ci, fmtString(sub.broadcast), fmtString(sub.track), origin,
        });
    }

    /// Whether subscriber `ci` may have another slot in the session with
    /// `origin`. Each of its subscriptions takes one there, and so does each
    /// of their groups, from what is left for everyone else's.
    fn hasRoomAt(self: *Self, origin: usize, ci: usize) bool {
        return limits.withinShare(self.slotsAt(origin, ci), self.clients[origin].sess.freeStreams());
    }

    /// The same for a subscription, which takes one of the bidi streams the
    /// origin allows as well, and holds that until it is closed, over or not.
    fn maySubscribeAt(self: *Self, origin: usize, ci: usize) bool {
        const c = &self.clients[origin];
        const entry = c.entry orelse return false;
        const credit = @min(limits.bidiCredit(entry, c.wt_session_id), lite_session.MAX_STREAMS);
        return self.hasRoomAt(origin, ci) and limits.withinShare(c.asked[ci].count(entry.conn), credit);
    }

    fn slotsAt(self: *Self, origin: usize, ci: usize) usize {
        var own: usize = 0;
        for (&self.subs) |*s| own += @intFromBool(s.active and s.up_ci == origin and s.down_ci == ci);
        for (&self.flows) |*f| own += @intFromBool(f.active and f.in_ci == origin and f.out_ci == ci);
        return own;
    }

    fn subByUpstream(self: *Self, up_ci: usize, up_stream: u64) ?*Subscription {
        for (&self.subs) |*s| {
            if (s.active and s.up_ci == up_ci and s.up_stream == up_stream) return s;
        }
        return null;
    }

    fn subByUpstreamId(self: *Self, up_ci: usize, up_id: u64) ?*Subscription {
        for (&self.subs) |*s| {
            if (s.active and s.up_ci == up_ci and s.up_id == up_id) return s;
        }
        return null;
    }

    fn upstreamResponded(self: *Self, ci: usize, stream_id: u64, r: lite_msg.SubscribeResponse) void {
        const s = self.subByUpstream(ci, stream_id) orelse return;
        // Pass it through: OK, END and DROP all mean the same downstream.
        self.clients[s.down_ci].sess.sendSubscribeResponse(s.down_stream, r) catch {
            s.active = false;
            self.clients[s.down_ci].sess.resetStream(s.down_stream, lite_session.ResetCode.INTERNAL);
            return self.endPartner(ci, stream_id, lite_session.ResetCode.CANCEL);
        };
        if (std.meta.activeTag(r) == .ok) s.answered = true;
    }

    fn startFlow(self: *Self, ci: usize, stream_id: u64, g: lite_msg.Group) void {
        const in = &self.clients[ci].sess;
        const s = self.subByUpstreamId(ci, g.subscribe_id) orelse return in.release(stream_id);
        const down = &self.clients[s.down_ci].sess;
        const out = down.openGroup(.{
            .subscribe_id = s.down_id,
            .sequence = g.sequence,
        }) catch return in.release(stream_id);

        // No slot: better to reset the outbound stream than to leave a
        // subscriber waiting on a group that will never arrive.
        const f = (if (self.hasRoomAt(ci, s.down_ci)) claim(&self.flows, "out_ci", s.down_ci) else null) orelse {
            in.release(stream_id);
            return down.resetStream(out, lite_session.ResetCode.INTERNAL);
        };
        f.* = .{
            .active = true,
            .in_ci = ci,
            .in_stream = stream_id,
            .out_ci = s.down_ci,
            .out_stream = out,
        };
    }

    fn flowOf(self: *Self, ci: usize, stream_id: u64) ?*Flow {
        for (&self.flows) |*f| {
            if (f.active and f.in_ci == ci and f.in_stream == stream_id) return f;
        }
        return null;
    }

    fn forwardFlow(self: *Self, ci: usize, stream_id: u64, data: []const u8) void {
        const f = self.flowOf(ci, stream_id) orelse return;
        const out = &self.clients[f.out_ci];
        // Frames pass through untouched: only the GROUP header needed
        // rewriting, and that happened when the flow was opened.
        if (out.ref.groupFits(f.out_stream, data.len)) {
            if (out.ref.write(f.out_stream, data)) return else |_| {}
        }
        out.sess.resetStream(f.out_stream, lite_session.ResetCode.CANCEL);
        self.dropFlow(f);
    }

    /// Nobody takes the rest of the group.
    fn dropFlow(self: *Self, f: *Flow) void {
        f.active = false;
        self.clients[f.in_ci].sess.release(f.in_stream);
    }

    fn endFlow(self: *Self, ci: usize, stream_id: u64) void {
        const f = self.flowOf(ci, stream_id) orelse return;
        self.clients[f.out_ci].sess.finishGroup(f.out_stream);
        f.active = false;
    }

    /// A stream ended, by FIN or, with its code, by reset.
    fn streamGone(self: *Self, ci: usize, stream_id: u64, reset: ?u64) void {
        // A downstream subscriber closing its subscribe stream unsubscribes;
        // tear the upstream one down with it.
        for (&self.subs) |*s| {
            if (!s.active) continue;
            if (s.down_ci == ci and s.down_stream == stream_id) {
                self.endPartner(s.up_ci, s.up_stream, reset);
                s.active = false;
                print("client {d}: unsubscribed\n", .{ci});
            } else if (s.up_ci == ci and s.up_stream == stream_id) {
                self.endPartner(s.down_ci, s.down_stream, reset);
                s.active = false;
            }
        }
        for (&self.watches) |*w| {
            if (w.active and w.ci == ci and w.stream == stream_id) w.active = false;
        }
        // A finished group arrives as group_end; only a reset ends one here.
        const code = reset orelse return;
        for (&self.flows) |*f| {
            if (f.active and f.in_ci == ci and f.in_stream == stream_id) {
                self.clients[f.out_ci].sess.resetStream(f.out_stream, code);
                f.active = false;
            }
        }
    }

    /// The other side of a subscription that is over. Its slot is free
    /// whether or not that peer closes its half, as it must (§4.3).
    fn endPartner(self: *Self, ci: usize, stream_id: u64, reset: ?u64) void {
        const sess = &self.clients[ci].sess;
        if (reset) |code| return sess.resetStream(stream_id, code);
        sess.finishStream(stream_id);
        sess.release(stream_id);
    }

    fn releaseClient(self: *Self, ci: usize) void {
        print("client {d} gone\n", .{ci});

        for (&self.broadcasts) |*b| {
            if (b.active and b.origin == ci) self.endBroadcast(b);
        }
        for (&self.subs) |*s| {
            if (!s.active) continue;
            if (s.down_ci == ci) {
                if (self.clients[s.up_ci].active) self.endPartner(s.up_ci, s.up_stream, null);
                s.active = false;
            } else if (s.up_ci == ci) {
                // The origin left: end the subscription rather than leave
                // the subscriber waiting on a group that cannot come.
                const down = &self.clients[s.down_ci];
                if (down.active) down.sess.sendSubscribeResponse(s.down_stream, .{
                    .end = .{ .group = 0 },
                }) catch down.sess.resetStream(s.down_stream, lite_session.ResetCode.INTERNAL);
                s.active = false;
            }
        }
        for (&self.flows) |*f| {
            if (!f.active) continue;
            if (f.in_ci == ci) {
                // Nothing else will end the group.
                self.clients[f.out_ci].ref.cutShort(f.out_stream, lite_session.ResetCode.CANCEL);
                f.active = false;
            } else if (f.out_ci == ci) self.dropFlow(f);
        }
        for (&self.watches) |*w| {
            if (w.active and w.ci == ci) w.active = false;
        }
        for (&self.clients) |*c| c.asked[ci] = .{};
        self.clients[ci] = .{};
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    const alloc = std.heap.smp_allocator;

    var port: u16 = 4450;
    var cert_path: []const u8 = browser_files.cert_path;
    var key_path: []const u8 = browser_files.key_path;
    var access: relay_auth.Choice = .{};

    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (access.take(arg, &args)) continue;
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 4450;
        } else if (std.mem.eql(u8, arg, "--cert")) {
            if (args.next()) |v| cert_path = v;
        } else if (std.mem.eql(u8, arg, "--key")) {
            if (args.next()) |v| key_path = v;
        }
    }

    const grants = access.grants(alloc) catch std.process.exit(2);
    browser_files.hintIfMissing(cert_path);

    // On the heap: a session is MAX_STREAMS control buffers and there are
    // MAX_CLIENTS of them, which the stack will not hold.
    const handler = try alloc.create(Relay);
    defer alloc.destroy(handler);
    handler.* = .{ .grants = if (grants) |*g| g else null };

    var server = try event_loop.Server(Relay).init(alloc, handler, .{
        .address = "0.0.0.0",
        .port = port,
        .cert_path = cert_path,
        .key_path = key_path,
        // A subscriber waiting for frames has nothing to send.
        .conn_config = .{ .max_datagram_frame_size = 65536, .keep_alive_period = 5000 },
    });
    defer server.deinit();

    print("=== moq-lite relay ({s}) ===\n", .{lite_version.DEFAULT.alpn()});
    print("https://0.0.0.0:{d}\n", .{port});
    access.print();
    print("\n", .{});

    try server.run();
}

test "only a broadcast's origin can end it" {
    // Any client's ANNOUNCE_BROADCAST(ended) took the broadcast down for
    // every watcher.
    var r: Relay = .{};
    r.clients[0].active = true;
    r.clients[1].active = true;
    r.originAnnounced(0, .{ .status = .active, .suffix = "alice" });
    r.originAnnounced(1, .{ .status = .ended, .suffix = "alice" });
    try std.testing.expectEqual(@as(?usize, 0), r.originOf("alice"));
    r.originAnnounced(0, .{ .status = .ended, .suffix = "alice" });
    try std.testing.expectEqual(@as(?usize, null), r.originOf("alice"));
}

test "a stream the peer resets frees what it held" {
    // Only a FIN freed them, so a client that cancelled by reset kept its
    // slots until it left, and the relay-wide 64 ran out for everyone.
    var r: Relay = .{};
    var entries: [2]cm.ConnEntry = .{ .{ .conn = undefined }, .{ .conn = undefined } };
    for (0..2) |i| {
        r.clients[i].active = true;
        r.clients[i].entry = &entries[i];
        r.clients[i].ref = .{ .owner = &r, .idx = i };
        r.clients[i].sess = Relay.Sess.init(&r.clients[i].ref);
    }
    r.subs[0] = .{ .active = true, .down_ci = 1, .down_stream = 4, .up_ci = 0, .up_stream = 1 };
    r.flows[0] = .{ .active = true, .in_ci = 0, .in_stream = 3, .out_ci = 1, .out_stream = 7 };
    r.watches[0] = .{ .active = true, .ci = 1, .stream = 8 };
    var origin: event_loop.Session = .{ .entry = &entries[0] };
    var subscriber: event_loop.Session = .{ .entry = &entries[1] };

    r.onStreamReset(&subscriber, 0, 4, 0);
    try std.testing.expect(!r.subs[0].active);
    r.onStreamReset(&subscriber, 0, 8, 0);
    try std.testing.expect(!r.watches[0].active);
    r.onStreamReset(&origin, 0, 3, 0);
    try std.testing.expect(!r.flows[0].active);
}

test "a subscriber that can't keep up loses the group, not the relay's memory" {
    // Group data went to every subscriber, read or not, so one that granted
    // no flow control grew the relay's send buffers without end.
    var r: Relay = .{};
    const conn = try relay_test.conn();
    defer relay_test.free(conn);
    var h3c: quic.h3.H3Connection = undefined;
    var wtc = wt.WebTransportConnection.init(std.testing.allocator, &h3c, conn, true);
    defer wtc.deinit();
    var entries: [2]cm.ConnEntry = .{ .{ .conn = undefined }, .{ .conn = conn, .wt_conn = &wtc } };
    for (0..2) |i| {
        r.clients[i].active = true;
        r.clients[i].entry = &entries[i];
        r.clients[i].ref = .{ .owner = &r, .idx = i };
        r.clients[i].sess = Relay.Sess.init(&r.clients[i].ref);
    }
    const out = try conn.openUniStream();
    try wtc.wt_uni_streams.put(out.stream_id, 0); // as openUniStream registers it
    r.flows[0] = .{ .active = true, .in_ci = 0, .in_stream = 2, .out_ci = 1, .out_stream = out.stream_id };

    // Nothing is ever sent in a test, so every byte stays queued.
    const chunk: [60 * 1024]u8 = @splat('g');
    for (0..32) |_| r.forwardFlow(0, 2, &chunk);
    try std.testing.expect(!r.flows[0].active);
    try std.testing.expect(out.reset_err != null);
}

test "what the relay writes to a client other than the one it hears from is sent" {
    // It went straight to the transport, which tells the event loop nothing:
    // a pass visits only connections with something new, so a subscriber got
    // its group with its own next packet, if it sent one.
    var r: Relay = .{};
    const conn = try relay_test.conn();
    defer relay_test.free(conn);
    var h3c: quic.h3.H3Connection = undefined;
    var wtc = wt.WebTransportConnection.init(std.testing.allocator, &h3c, conn, true);
    defer wtc.deinit();
    var entry: cm.ConnEntry = .{ .conn = conn, .wt_conn = &wtc };
    r.clients[1] = .{ .active = true, .entry = &entry, .ref = .{ .owner = &r, .idx = 1 } };
    const out = try conn.openUniStream();
    try wtc.wt_uni_streams.put(out.stream_id, 0); // as openUniStream registers it

    const to = &r.clients[1].ref;
    entry.needs_visit = false;
    try to.write(out.stream_id, "frame");
    try std.testing.expect(entry.needs_visit);
    entry.needs_visit = false;
    to.finish(out.stream_id);
    try std.testing.expect(entry.needs_visit);
    entry.needs_visit = false;
    to.reset(out.stream_id, lite_session.ResetCode.CANCEL);
    try std.testing.expect(entry.needs_visit);
}

/// A relay and `n` clients whose sessions are open, with nothing ever sent.
fn TestRelay(comptime n: usize) type {
    return struct {
        const Self = @This();
        const alloc = std.testing.allocator;

        r: *Relay,
        conns: [n]*quic.connection.Connection,
        h3s: [n]quic.h3.H3Connection,
        wts: [n]wt.WebTransportConnection,
        entries: [n]cm.ConnEntry,
        /// Whether client `i` has sent the ANNOUNCE_OK that comes first.
        announces: [n]bool,

        fn init(self: *Self) !void {
            self.r = try alloc.create(Relay);
            self.r.* = .{};
            self.announces = @splat(false);
            for (0..n) |i| {
                self.conns[i] = try relay_test.conn();
                self.h3s[i] = quic.h3.H3Connection.init(alloc, self.conns[i], true);
                self.wts[i] = wt.WebTransportConnection.init(alloc, &self.h3s[i], self.conns[i], true);
                const session0 = &self.wts[i].sessions[0];
                session0.occupied = true;
                session0.session_id = 0;
                session0.state = .active;
                self.entries[i] = .{ .conn = self.conns[i], .wt_conn = &self.wts[i], .h3_conn = &self.h3s[i] };
                var s = self.session(i);
                self.r.start(&s, 0, null);
            }
        }

        fn deinit(self: *Self) void {
            for (0..n) |i| {
                self.wts[i].deinit();
                self.h3s[i].deinit();
                relay_test.free(self.conns[i]);
            }
            alloc.destroy(self.r);
        }

        fn session(self: *Self, i: usize) event_loop.Session {
            return .{ .entry = &self.entries[i] };
        }

        /// Client `i` asks for its session anew, at `path`.
        fn connect(self: *Self, i: usize, path: []const u8) !void {
            _ = try self.conns[i].streams.getOrCreateStream(0);
            self.wts[i].sessions[0].state = .connecting;
            var s = self.session(i);
            self.r.onConnectRequest(&s, 0, path, &.{});
        }

        /// Client `i` sends `bytes` on stream `sid`: one of the relay's, or
        /// its own, which it opens if new.
        fn send(self: *Self, i: usize, sid: u64, bytes: []const u8, fin: bool) !void {
            var s = self.session(i);
            const streams = &self.conns[i].streams;
            if (sid & 1 == 0 and streams.getRecvStream(sid) == null) {
                if (sid & 2 == 0) {
                    _ = try streams.getOrCreateStream(sid);
                    try self.wts[i].wt_bidi_streams.put(sid, 0);
                    self.r.onBidiStream(&s, 0, sid);
                } else {
                    _ = try streams.getOrCreateRecvStream(sid);
                    self.r.onUniStream(&s, 0, sid);
                }
            }
            self.r.onStreamData(&s, sid, bytes, fin);
        }

        /// Client `i` announces `name`, as an origin does.
        fn announce(self: *Self, i: usize, status: lite_msg.AnnounceStatus, name: []const u8) !void {
            var buf: [256]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            if (!self.announces[i]) try lite_msg.writeAnnounceOk(&fbs, .{});
            self.announces[i] = true;
            try lite_msg.writeAnnounceBroadcast(&fbs, .{ .status = status, .suffix = name });
            try self.send(i, self.r.clients[i].discover_stream.?, buf[0..fbs.seek], false);
        }

        /// Client `i` opens control stream `sid` with one message on it.
        fn ask(self: *Self, i: usize, sid: u64, kind: lite_msg.ControlType, comptime write: anytype, m: anytype) !void {
            var buf: [2100]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try lite_msg.writeStreamType(&fbs, @backingInt(kind));
            try write(&fbs, m);
            // The type ahead of the message, which alone can fill the buffer.
            try self.send(i, sid, buf[0..1], false);
            try self.send(i, sid, buf[1..fbs.seek], false);
        }

        fn watch(self: *Self, i: usize, sid: u64) !void {
            return self.ask(i, sid, .announce, lite_msg.writeAnnounceRequest, lite_msg.AnnounceRequest{ .prefix = "" });
        }

        fn subscribe(self: *Self, i: usize, sid: u64, broadcast: []const u8, track: []const u8) !void {
            return self.ask(i, sid, .subscribe, lite_msg.writeSubscribe, lite_msg.Subscribe{ .broadcast = broadcast, .track = track });
        }

        /// Client `i` publishes a group for the relay's subscription `sub`:
        /// a whole one, or with no size its start.
        fn group(self: *Self, i: usize, sid: u64, sub: u64, seq: u64, size: usize) !void {
            var buf: [64]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try lite_msg.writeStreamType(&fbs, @backingInt(lite_msg.DataType.group));
            try lite_msg.writeGroup(&fbs, .{ .subscribe_id = sub, .sequence = seq });
            try self.send(i, sid, buf[0..fbs.seek], false);
            const chunk: [32 * 1024]u8 = @splat('g');
            var left = size;
            while (left > 0) {
                const k = @min(left, chunk.len);
                left -= k;
                try self.send(i, sid, chunk[0..k], left == 0);
            }
        }

        /// Origin `i` starts a group on each of the subscriptions `down` has,
        /// or on the one of its stream `only`; `sid` is its next uni stream.
        fn groupOnEach(self: *Self, i: usize, sid: *u64, down: usize, only: ?u64) !void {
            for (self.r.subs) |sub| {
                if (!sub.active or sub.down_ci != down or sub.down_stream != only orelse sub.down_stream) continue;
                try self.group(i, sid.*, sub.up_id, 0, 0);
                sid.* += 4;
            }
        }

        /// Leaves `size` bytes waiting for client `i` on a stream of its own.
        fn leaveUnsent(self: *Self, i: usize, size: usize) !*@TypeOf(self.conns[i].streams.getStream(0).?.send) {
            const bytes = try alloc.alloc(u8, size);
            defer alloc.free(bytes);
            @memset(bytes, 0);
            const ss = try self.conns[i].streams.openUniStream();
            try ss.writeData(bytes);
            return ss;
        }

        /// What client `i` was told on its announce stream `sid`: each
        /// suffix, after `+` where it is active and `-` where it has ended.
        fn told(self: *Self, i: usize, sid: u64, buf: []u8) ![]const u8 {
            var out = io_compat.fixedBufferStream(buf);
            var hops: [lite_msg.MAX_HOPS]u64 = undefined;
            var data: []const u8 = self.conns[i].streams.getStream(sid).?.send.write_buffer.items;
            const ok = (try lite_msg.frame(data)).?; // ANNOUNCE_OK
            data = data[ok.consumed..];
            while (try lite_msg.frame(data)) |f| : (data = data[f.consumed..]) {
                const b = try lite_msg.decodeAnnounceBroadcast(f.body, &hops);
                try out.writeAll(if (b.status == .active) "+" else "-");
                try out.writeAll(b.suffix);
            }
            return buf[0..out.seek];
        }

        /// The relay reset its half of client `i`'s control stream `sid`.
        fn refused(self: *Self, i: usize, sid: u64) bool {
            return self.conns[i].streams.getStream(sid).?.send.reset_err != null;
        }
    };
}

test "a subscriber that reads nothing loses groups once 8 MiB wait for it, and nothing else" {
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    try t.announce(0, .active, "alice");
    try t.subscribe(1, 4, "alice", "video");
    try t.watch(1, 8);
    // Each is within the limit for one group.
    for (0..12) |g| {
        try t.group(0, 2 + 4 * g, 0, g, 1000 * 1024);
        try std.testing.expect(t.conns[1].sendBufferedBytes() <= MAX_CLIENT_BACKLOG);
    }
    for (t.r.flows) |f| try std.testing.expect(!f.active);
    // As close to the limit as a group in flight gets.
    _ = try t.leaveUnsent(1, MAX_CLIENT_BACKLOG - @as(usize, @intCast(limits.backlog(t.conns[1]))));
    try t.announce(0, .active, "bob");
    try std.testing.expect(!t.refused(1, 8) and !t.refused(1, 4));

    // It gives up on what waits, and has the next group.
    var it = t.conns[1].streams.send_streams.valueIterator();
    while (it.next()) |ss| ss.*.reset(0);
    try std.testing.expect(t.r.subs[0].active);
    const before = t.conns[1].sendBufferedBytes();
    try t.group(0, 2 + 4 * 12, 0, 12, 1000 * 1024);
    try std.testing.expect(t.conns[1].sendBufferedBytes() - before > 1000 * 1024);
}

test "a watcher too far behind for an announcement loses its announce stream" {
    // Its end is what tells it that nothing it was told holds any more.
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    try t.watch(1, 4);
    try t.announce(0, .active, "alice");
    try std.testing.expect(t.r.watches[0].active and !t.refused(1, 4));
    _ = try t.leaveUnsent(1, MAX_CONTROL_BACKLOG);
    try t.announce(0, .ended, "alice");
    try std.testing.expect(!t.r.watches[0].active and t.refused(1, 4));
}

test "a subscriber too far behind to hear of its subscription has it reset" {
    // Whether that is its answer, or that the origin has gone.
    for ([_]bool{ true, false }) |answered| {
        var t: TestRelay(2) = undefined;
        try t.init();
        defer t.deinit();
        try t.announce(0, .active, "alice");
        try t.subscribe(1, 4, "alice", "video");
        const up = t.r.subs[0].up_stream;
        _ = try t.leaveUnsent(1, MAX_CONTROL_BACKLOG);
        if (answered) {
            var buf: [16]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try lite_msg.writeSubscribeResponse(&fbs, .{ .ok = .{ .group = 0 } });
            try t.send(0, up, buf[0..fbs.seek], false);
            try std.testing.expect(t.refused(0, up)); // nor is the origin left publishing to it
        } else {
            var origin = t.session(0);
            t.r.onSessionClosed(&origin, 0, 0, "");
        }
        try std.testing.expect(!t.r.subs[0].active and t.refused(1, 4));
    }
}

test "a second ANNOUNCE_REQUEST on a stream isn't answered" {
    // Each claimed another of the watches and had every broadcast told again.
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    try t.announce(0, .active, "alice");
    try t.watch(1, 4);
    const told = t.conns[1].sendBufferedBytes();
    var buf: [16]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    for (0..2) |_| try lite_msg.writeAnnounceRequest(&fbs, .{ .prefix = "" });
    for (0..2) |_| {
        try t.send(1, 4, buf[0..fbs.seek], false);
        for (t.r.watches) |w| try std.testing.expect(!w.active);
        try std.testing.expect(t.refused(1, 4) and t.conns[1].sendBufferedBytes() < told);
    }
}

test "a watch there is no room for is refused, not left to wait" {
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    for (&t.r.watches) |*w| w.* = .{ .active = true, .ci = 9 };
    try t.watch(1, 4);
    try std.testing.expect(t.refused(1, 4));
}

test "what the relay prints of a client's names can't write to the terminal" {
    // An escape sequence in one reached it as it was, and a newline started a
    // line of the client's own.
    const run = struct {
        fn run(t: *TestRelay(2)) !void {
            try t.announce(0, .active, "\x1broom");
            try t.ask(1, 4, .announce, lite_msg.writeAnnounceRequest, lite_msg.AnnounceRequest{ .prefix = "\x1b" });
            try t.subscribe(1, 8, "\x1broom", "\x1bvideo");
            try t.subscribe(1, 12, "\x1bnone", "video");
            try t.announce(0, .ended, "\x1broom");
            for (&t.r.broadcasts) |*b| b.* = .{ .active = true, .origin = 1 };
            try t.announce(0, .active, "\x1broom");
            for (&t.r.watches) |*w| w.* = .{ .active = true, .ci = 9 };
            try t.ask(1, 16, .announce, lite_msg.writeAnnounceRequest, lite_msg.AnnounceRequest{ .prefix = "\x1b" });
        }
    }.run;
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    try relay_test.expectEscaped(8, run, .{&t});
}

test "a connection has one session at a time" {
    // A second took over the first one's client, and the end of either ended
    // both.
    const r = try std.testing.allocator.create(Relay);
    defer std.testing.allocator.destroy(r);
    r.* = .{};
    try relay_test.expectOneSession(r);
}

test "one client can't fill a table the others need room in" {
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    var name: [12]u8 = undefined;
    for (0..MAX_BROADCASTS) |i| try t.announce(1, .active, try std.fmt.bufPrint(&name, "b{d}", .{i}));
    try t.announce(0, .active, "alice");
    try std.testing.expectEqual(@as(?usize, 0), t.r.originOf("alice"));
    // As if it had opened that many streams, over the connections it takes.
    for (t.r.watches[0 .. t.r.watches.len / 2]) |*w| w.* = .{ .active = true, .ci = 1 };
    for (t.r.subs[0 .. t.r.subs.len / 2]) |*s| s.* = .{ .active = true, .down_ci = 1 };
    try t.watch(1, 4);
    try std.testing.expect(t.refused(1, 4));
    try t.subscribe(1, 8, "alice", "video");
    try std.testing.expect(t.refused(1, 8));
}

test "a broadcast that two origins carry ends when the last of them ends it" {
    // The second to announce it took it over, and could then end it for all.
    for ([_]bool{ true, false }) |leaves| {
        var t: TestRelay(3) = undefined;
        try t.init();
        defer t.deinit();
        var buf: [64]u8 = undefined;
        try t.watch(2, 4);
        try t.announce(0, .active, "alice");
        try t.announce(1, .active, "alice");
        try std.testing.expectEqual(@as(?usize, 1), t.r.originOf("alice")); // the newer
        // It is one broadcast, to those who come later too.
        try t.watch(2, 8);
        try std.testing.expectEqualStrings("+alice", try t.told(2, 8, &buf));

        for ([_]usize{ 1, 0 }, [_]u64{ 12, 16 }) |i, sid| {
            try std.testing.expectEqualStrings("+alice", try t.told(2, 4, &buf));
            try std.testing.expectEqual(@as(?usize, i), t.r.originOf("alice"));
            try t.subscribe(2, sid, "alice", "video");
            const sub = for (&t.r.subs) |*s| {
                if (s.active and s.down_stream == sid) break s;
            } else return error.Refused;
            try std.testing.expectEqual(i, sub.up_ci);
            var origin = t.session(i);
            if (leaves) t.r.onSessionClosed(&origin, 0, 0, "") else try t.announce(i, .ended, "alice");
        }
        try std.testing.expectEqualStrings("+alice-alice", try t.told(2, 4, &buf));
        try std.testing.expectEqual(@as(?usize, null), t.r.originOf("alice"));
    }
}

test "one subscriber can't take the slots that others' groups come through" {
    // Each of its subscriptions had one in the relay's session with their
    // origin, and each of their groups another, until no group found any.
    const Order = enum { group_with_each, groups_last };
    for (std.enums.values(Order)) |order| {
        var t: TestRelay(4) = undefined;
        try t.init();
        defer t.deinit();
        try t.announce(0, .active, "alice");
        try t.subscribe(1, 4, "alice", "video");
        const up_id = t.r.subs[0].up_id;
        var sid: u64 = 2; // the origin's next uni stream
        for ([_]usize{ 2, 3 }) |greedy| {
            for (0..lite_session.MAX_STREAMS) |i| {
                try t.subscribe(greedy, 4 + 4 * i, "alice", "x");
                if (order == .group_with_each) try t.groupOnEach(0, &sid, greedy, 4 + 4 * i);
            }
            if (order == .groups_last) for (0..2) |_| try t.groupOnEach(0, &sid, greedy, null);

            var live: usize = 0;
            for (t.r.flows) |f| live += @intFromBool(f.active and f.out_ci == greedy);
            // No fewer than one alone could have before there was a limit.
            if (order == .group_with_each and greedy == 2) try std.testing.expect(live >= 15);

            const before = t.conns[1].sendBufferedBytes();
            try t.group(0, sid, up_id, greedy, 100);
            sid += 4;
            try std.testing.expect(t.conns[1].sendBufferedBytes() >= before + 100);
        }
    }
}

test "one subscriber leaves the others some of the streams an origin allows" {
    for ([_]enum { quic, webtransport }{ .quic, .webtransport }) |limit| {
        var t: TestRelay(3) = undefined;
        try t.init();
        defer t.deinit();
        try t.announce(0, .active, "alice");
        const streams = &t.conns[0].streams;
        switch (limit) {
            .quic => streams.setMaxStreams(streams.next_bidi_stream_id / 4 + 8, 100),
            .webtransport => {
                t.h3s[0].local_settings.wt_max_sessions_v13 = 2; // draft-13 §5.1: or there is none
                t.h3s[0].peer_settings.wt_max_sessions_v13 = 2;
                t.wts[0].sessions[0].fc.bidi.raiseSendLimit(8);
            },
        }
        for (0..8) |i| try t.subscribe(1, 4 + 4 * i, "alice", "x");
        try t.subscribe(2, 4, "alice", "x");
        var passed_on: [3]usize = @splat(0);
        for (t.r.subs) |s| if (s.active) {
            passed_on[s.down_ci] += 1;
        };
        try std.testing.expectEqual([_]usize{ 0, 4, 1 }, passed_on);
    }
}

test "one subscriber can't use up an origin's streams by ending what it asks for" {
    // A stream is the origin's to give back, once it has closed its side as
    // well. Until then one that was over counted for nobody.
    const How = enum { fin, reset, unsent };
    for (std.enums.values(How)) |how| for ([_]bool{ true, false }) |leaves| {
        var t: TestRelay(3) = undefined;
        try t.init();
        defer t.deinit();
        try t.announce(0, .active, "alice");
        const streams = &t.conns[0].streams;
        const first = streams.next_bidi_stream_id;
        streams.setMaxStreams(first / 4 + 8, 100);
        const fc = &t.wts[0].sessions[0].fc;
        if (how == .unsent) {
            t.h3s[0].local_settings.wt_max_sessions_v13 = 2; // draft-13 §5.1: or there is none
            t.h3s[0].peer_settings.wt_max_sessions_v13 = 2;
            fc.raiseSendDataLimit(0);
        }
        var viewer = t.session(1);
        for (0..16) |i| {
            const sid = 4 + 4 * i;
            try t.subscribe(1, sid, "alice", "x");
            switch (how) {
                .fin => try t.send(1, sid, "", true),
                .reset => t.r.onStreamReset(&viewer, 0, sid, 0),
                .unsent => try std.testing.expect(t.refused(1, sid)),
            }
        }
        fc.raiseSendDataLimit(1 << 20);
        try std.testing.expectEqual(@as(u64, 4), limits.bidiCredit(&t.entries[0], 0));
        try t.subscribe(2, 4, "alice", "x");
        try std.testing.expect(!t.refused(2, 4));

        // It has them back once they are closed, and whoever comes in its
        // place owes nothing.
        if (leaves) {
            t.r.onSessionClosed(&viewer, 0, 0, "");
            t.r.start(&viewer, 0, null);
        } else {
            for (0..4) |i| streams.queueDisposal(first + 4 * i);
            streams.drainDisposalQueue();
        }
        for (0..2) |i| {
            try t.subscribe(1, 100 + 4 * i, "alice", "x");
            try std.testing.expect(!t.refused(1, 100 + 4 * i));
        }
    };
}

test "a subscription that is over gives its slot at the origin back" {
    // It waited for the origin to close its side as well, or, one the relay
    // couldn't pass on, for the origin to leave.
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    try t.announce(0, .active, "alice");
    const origin = &t.r.clients[0].sess;
    const free = origin.freeStreams();
    var ok: [16]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&ok);
    try lite_msg.writeSubscribeResponse(&fbs, .{ .ok = .{ .group = 0 } });
    const How = enum { fin, reset, too_long, leaves };
    for (std.enums.values(How), 1..) |how, i| {
        const down = 4 * i;
        // An id of two bytes makes the longest name that reaches the relay
        // too long to pass on.
        if (how == .too_long) origin.next_subscribe_id = 64;
        const name: [2048 - 2 - 1 - 6 - 2 - 5]u8 = @splat('t');
        try t.subscribe(1, down, "alice", if (how == .too_long) &name else "video");
        const up = t.r.subs[0].up_stream;
        var viewer = t.session(1);
        switch (how) {
            .fin => try t.send(1, down, "", true),
            .reset => t.r.onStreamReset(&viewer, 0, down, 0),
            .too_long => try std.testing.expect(t.refused(1, down)),
            .leaves => t.r.onSessionClosed(&viewer, 0, 0, ""),
        }
        try std.testing.expect(!t.r.subs[0].active);
        try std.testing.expectEqual(free, origin.freeStreams());
        // Nor does an answer that was on its way take another.
        try t.send(0, up, ok[0..fbs.seek], false);
        try std.testing.expectEqual(free, origin.freeStreams());
    }
}

test "a subscription ends with its stream, however much came on it at once" {
    // The FIN was lost behind a read's 16th event, and the subscription kept
    // its place in the table, and its stream at the origin, for good.
    var tr: TestRelay(2) = undefined;
    try tr.init();
    defer tr.deinit();
    try tr.announce(0, .active, "room");

    var buf: [512]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try lite_msg.writeStreamType(&fbs, @backingInt(lite_msg.ControlType.subscribe));
    try lite_msg.writeSubscribe(&fbs, .{ .broadcast = "room", .track = "video" });
    try tr.send(1, 0, buf[0..fbs.seek], false);
    try std.testing.expect(tr.r.subs[0].active);

    fbs.seek = 0;
    for (0..16) |i| try lite_msg.writeSubscribeUpdate(&fbs, .{ .priority = @intCast(i) });
    try tr.send(1, 0, buf[0..fbs.seek], true);
    try std.testing.expect(!tr.r.subs[0].active);
    try std.testing.expect(tr.conns[1].streams.getStream(0).?.send.fin_queued);
}

test "a group that nobody takes gives its slot back" {
    // It was held for as long as the origin made the group last.
    const Why = enum { over, too_far_behind, behind, left };
    for (std.enums.values(Why)) |why| {
        var t: TestRelay(2) = undefined;
        try t.init();
        defer t.deinit();
        try t.announce(0, .active, "alice");
        try t.subscribe(1, 4, "alice", "video");
        const origin = &t.r.clients[0].sess;
        const up_id = t.r.subs[0].up_id;
        var viewer = t.session(1);
        switch (why) {
            .over => try t.send(1, 4, "", true),
            .too_far_behind => _ = try t.leaveUnsent(1, MAX_CONTROL_BACKLOG),
            .behind, .left => try t.group(0, 2, up_id, 0, 0),
        }
        const subscribed = why == .behind or why == .too_far_behind;
        const free = lite_session.MAX_STREAMS - 1 - @as(usize, @intFromBool(subscribed));
        switch (why) {
            .over, .too_far_behind => try t.group(0, 2, up_id, 0, 0),
            .behind => {
                _ = try t.leaveUnsent(1, MAX_CLIENT_BACKLOG);
                try t.send(0, 2, "frame", false);
            },
            .left => t.r.onSessionClosed(&viewer, 0, 0, ""),
        }
        try std.testing.expectEqual(free, origin.freeStreams());
        // The rest of it isn't taken for a stream that starts there.
        try t.send(0, 2, "\x00\x02\x00\x01", false);
        try std.testing.expectEqual(free, origin.freeStreams());
        for (t.r.flows) |f| try std.testing.expect(!f.active);
    }
}

test "a stream past the table is refused, not ignored" {
    // Its sender was never told, and waited or sent on.
    var t: TestRelay(1) = undefined;
    try t.init();
    defer t.deinit();
    var sid: u64 = 2;
    while (t.r.clients[0].sess.freeStreams() > 0) : (sid += 4) try t.send(0, sid, "", false);
    try t.send(0, sid, "\x00", false);
    try std.testing.expect(t.conns[0].streams.getRecvStream(sid).?.stop_sending_err != null);
    try t.send(0, 4, "\x01", false);
    try std.testing.expect(t.refused(0, 4));
    // What still comes on it isn't read once there is a slot again.
    try t.send(0, 2, "", true);
    try t.send(0, sid, "\x00", false);
    try std.testing.expectEqual(@as(usize, 1), t.r.clients[0].sess.freeStreams());
}

test "a stream the relay can't read is reset, with what hung on it" {
    // §7.2 has that for an unknown type. The stream was left open, its place
    // taken, and every read on it was a line in the log.
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    const free = t.r.clients[1].sess.freeStreams();
    try t.send(1, 0, "\x3f", false);
    try std.testing.expect(t.refused(1, 0));
    try t.send(1, 2, "\x3f", false);
    try std.testing.expect(t.conns[1].streams.getRecvStream(2).?.stop_sending_err != null);
    try std.testing.expectEqual(free, t.r.clients[1].sess.freeStreams());

    try t.announce(0, .active, "room");
    try t.subscribe(1, 4, "room", "video");
    const up = t.r.subs[0].up_stream;
    try t.send(1, 4, "\x01\x00", false); // a SUBSCRIBE_UPDATE with nothing in it
    try std.testing.expect(t.refused(1, 4));
    try std.testing.expect(!t.r.subs[0].active);
    try std.testing.expect(t.conns[0].streams.getStream(up).?.send.reset_err != null);
}

test "an origin that leaves in the middle of a group ends its subscriber's stream, after what it sent" {
    // It stayed open for good: nothing was left that would end it.
    var t: TestRelay(2) = undefined;
    try t.init();
    defer t.deinit();
    try t.announce(0, .active, "alice");
    try t.subscribe(1, 4, "alice", "video");
    try t.group(0, 2, 0, 0, 0);
    try t.send(0, 2, "frame", false);
    const out = t.conns[1].streams.send_streams.get(t.r.flows[0].out_stream).?;
    var origin = t.session(0);
    t.r.onSessionClosed(&origin, 0, 0, "");
    const code = wt.appErrorCodeToH3(lite_session.ResetCode.CANCEL);
    try std.testing.expectEqual(@as(?u64, code), out.reset_pending);
    try std.testing.expect(std.mem.endsWith(u8, out.write_buffer.items, "frame"));
    while (out.popStreamFrame(1200)) |f| try out.onAck(f.stream.offset, f.stream.length, f.stream.fin);
    try std.testing.expectEqual(@as(?u64, code), out.reset_err);
    try std.testing.expectEqual(out.write_offset, out.ack_offset);
}

test "the relay's half of a stream ends with the peer's" {
    // Left open, each stream counted for good against those its opener may
    // have: 100 subscriptions, one after another, were a client's last.
    for ([_]bool{ false, true }) |by_reset| {
        var t: TestRelay(2) = undefined;
        try t.init();
        defer t.deinit();
        try t.announce(0, .active, "alice");
        try t.subscribe(1, 4, "alice", "video");
        const up = t.r.subs[0].up_stream;
        try t.subscribe(1, 8, "alice", "audio");
        try t.watch(1, 12);
        // Closed by a subscriber, a watcher, and an origin.
        for ([_]usize{ 1, 1, 0 }, [_]u64{ 8, 12, up }) |i, sid| {
            var peer = t.session(i);
            if (by_reset) t.r.onStreamReset(&peer, 0, sid, 0) else try t.send(i, sid, "", true);
            const half = &t.conns[i].streams.getStream(sid).?.send;
            try std.testing.expect(if (by_reset) half.reset_err != null else half.fin_queued and half.reset_err == null);
        }
    }
}

test "a broadcast is announced only by a session whose token has a right to it" {
    const Case = struct { []const u8, []const u8, bool };
    for ([_]Case{
        .{ "/?jwt=alice", "live/alice", true },
        .{ "/?jwt=alice", "live/alice/cam", true },
        .{ "/room?x=1&jwt=&jwt=%61lice", "live/alice", true },
        .{ "/?jwt=alice", "live/alice2", false },
        .{ "/?jwt=alice", "live", false },
        .{ "/?jwt=bob", "live/alice", false },
    }) |case| {
        const path, const name, const may = case;
        var problem: relay_auth.Problem = .{};
        var g: relay_auth.Grants = try .parse(std.testing.allocator, "alice live/alice\nbob live/bob\n", &problem);
        defer g.deinit();
        var tr: TestRelay(2) = undefined;
        try tr.init();
        defer tr.deinit();
        tr.r.grants = &g;
        try tr.connect(0, path);
        try tr.watch(1, 4);
        try tr.announce(0, .active, name);
        var buf: [64]u8 = undefined;
        var want: [64]u8 = undefined;
        try std.testing.expectEqualStrings(if (may) try std.fmt.bufPrint(&want, "+{s}", .{name}) else "", try tr.told(1, 4, &buf));
        try std.testing.expectEqual(may, tr.r.newest(name) != null);
        try std.testing.expect(tr.wts[0].sessionActive(0));
    }
}

test "a session without a token may watch, and one with a token nobody was given is refused" {
    var problem: relay_auth.Problem = .{};
    var g: relay_auth.Grants = try .parse(std.testing.allocator, "alice live/alice\n", &problem);
    defer g.deinit();
    var long: [5000]u8 = @splat('a');
    long[0..6].* = "/?jwt=".*;
    const Case = struct { []const u8, enum { watches, refused } };
    for ([_]Case{
        .{ "/", .watches },
        .{ "", .watches },
        .{ "/?jwt=", .watches },
        .{ "/?x=alice", .watches },
        .{ "/?jwt=mallory", .refused },
        .{ "/?jwt=alic", .refused },
        .{ "/?jwt=alice%", .refused },
        .{ "/?jwt=mallory&jwt=alice", .refused },
        .{ &long, .refused },
    }) |case| {
        const path, const then = case;
        var tr: TestRelay(2) = undefined;
        try tr.init();
        defer tr.deinit();
        tr.r.grants = &g;
        try tr.connect(0, path);
        try std.testing.expectEqual(then == .watches, tr.wts[0].sessionActive(0));
        try std.testing.expectEqual(then == .watches, tr.r.find(&tr.entries[0]) != null);
        if (then == .refused) {
            try std.testing.expect(tr.conns[0].streams.getStream(0).?.send.fin_queued);
            continue;
        }
        // Nothing of its own is asked for, and it hears of the others'.
        try std.testing.expectEqual(null, tr.r.clients[0].discover_stream);
        try tr.connect(1, "/?jwt=alice");
        try tr.watch(0, 4);
        try tr.announce(1, .active, "live/alice");
        var buf: [64]u8 = undefined;
        try std.testing.expectEqualStrings("+live/alice", try tr.told(0, 4, &buf));
    }
}
