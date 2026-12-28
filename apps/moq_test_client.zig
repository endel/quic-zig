// MoQ interop test client — https://github.com/englishm/moq-interop-runner
//
// Drives the runner's control-plane test cases against a relay and reports
// TAP version 14 on stdout. The runner reads only the TAP; anything else we
// want to say goes to stderr.
//
//   moq-test-client [--relay URL] [--test NAME] [--list]
//                   [--verbose] [--tls-disable-verify]
//
// Env (the runner sets these, flags win):
//   RELAY_URL, TESTCASE, TLS_DISABLE_VERIFY, VERBOSE
//
// Exit: 0 all passed, 1 one or more failed, 127 role/test unsupported.
//
// The scheme picks the transport: https:// is WebTransport, moqt:// is
// native QUIC. See src/moq/url.zig.

const std = @import("std");
const quic = @import("quic");
const relay_test = @import("relay_test.zig");
const resolve = @import("resolve.zig").resolve;
const Numeric = @import("resolve.zig").Numeric;
const io_compat = quic.io_compat;
const sys = quic.sys;
const event_loop = quic.event_loop;
const qpack = quic.qpack;
const wt_protocol = quic.webtransport_protocol;

const moq_msg = quic.moq.message;
const moq_codes = quic.moq.message_codes;
const moq_obj = quic.moq.object;
const moq_track = quic.moq.track;
const moq_wire = quic.moq.wire;
const moq_session = quic.moq.session;
const moq_url = quic.moq.url;
const moq_version = quic.moq.version;

pub const std_options: std.Options = .{ .log_level = .err };

/// Reported to the runner as `implementation_version`. Tracks the version
/// in build.zig.zon, which is what a reader would go looking for.
const VERSION = "0.3.0";

// Fixed by the test spec, not passed in.
const TEST_NAMESPACE = [_][]const u8{ "moq-test", "interop" };
const MISSING_NAMESPACE = [_][]const u8{ "nonexistent", "namespace" };
const RENDEZVOUS_NAMESPACE = [_][]const u8{ "nonexistent", "rendezvous" };
const TEST_TRACK = "test-track";

const TestCase = enum {
    setup_only,
    announce_only,
    publish_namespace_done,
    subscribe_error,
    rendezvous_timeout,
    announce_subscribe,
    subscribe_before_announce,
    subscribe_namespace_lifecycle,
    publish_namespace_multi_publisher_retention,
    data_subgroup_basic,
    data_subgroup_per_group_eog,
    data_subgroup_per_object,
    data_two_subgroups_eog,
    data_datagram,
    data_datagram_eog,
    data_extensions,
    data_increments,
    data_forward_zero,

    fn name(self: TestCase) []const u8 {
        return switch (self) {
            .setup_only => "setup-only",
            .announce_only => "announce-only",
            .publish_namespace_done => "publish-namespace-done",
            .subscribe_error => "subscribe-error",
            .rendezvous_timeout => "rendezvous-timeout",
            .announce_subscribe => "announce-subscribe",
            .subscribe_before_announce => "subscribe-before-announce",
            .subscribe_namespace_lifecycle => "subscribe-namespace-lifecycle",
            .publish_namespace_multi_publisher_retention => "publish-namespace-multi-publisher-retention",
            .data_subgroup_basic => "data-subgroup-basic",
            .data_subgroup_per_group_eog => "data-subgroup-per-group-eog",
            .data_subgroup_per_object => "data-subgroup-per-object",
            .data_two_subgroups_eog => "data-two-subgroups-eog",
            .data_datagram => "data-datagram",
            .data_datagram_eog => "data-datagram-eog",
            .data_extensions => "data-extensions",
            .data_increments => "data-increments",
            .data_forward_zero => "data-forward-zero",
        };
    }

    fn fromName(s: []const u8) ?TestCase {
        inline for (comptime std.enums.values(TestCase)) |c| {
            if (std.mem.eql(u8, s, c.name())) return c;
        }
        return null;
    }

    /// Wall-clock budget from the spec.
    fn timeoutMs(self: TestCase) i64 {
        return switch (self) {
            .announce_subscribe => 3000,
            .subscribe_before_announce => 3500,
            // The specs give no figure; two namespace phases at most.
            .subscribe_namespace_lifecycle => 8000,
            .publish_namespace_multi_publisher_retention => 8000,
            // Two 5 s setup phases, then 10 s to deliver and drain.
            else => if (self.isData()) 20000 else 2000,
        };
    }

    /// A publisher, a subscriber and a MoQT Test tuple between them.
    fn isData(self: TestCase) bool {
        return @backingInt(self) >= @backingInt(TestCase.data_subgroup_basic);
    }

    /// For cases with a prose spec of their own (docs/tests in the runner).
    fn specRevision(self: TestCase) ?u32 {
        return switch (self) {
            .subscribe_namespace_lifecycle, .publish_namespace_multi_publisher_retention => 1,
            .data_subgroup_basic => 2,
            else => null,
        };
    }
};

const ALL_TESTS = std.enums.values(TestCase);

const Outcome = enum { pass, fail, skip };

const Result = struct {
    outcome: Outcome = .fail,
    duration_ms: i64 = 0,
    msg_buf: [192]u8 = undefined,
    msg_len: usize = 0,
    /// The MoQT version each session ended up on, for the YAML block.
    negotiated: [32]u8 = undefined,
    negotiated_len: usize = 0,

    fn setMsg(self: *Result, comptime fmt: []const u8, args: anytype) void {
        self.msg_len = printCut(&self.msg_buf, fmt, args);
    }
    fn message(self: *const Result) []const u8 {
        return self.msg_buf[0..self.msg_len];
    }
    fn setNegotiated(self: *Result, v: []const u8) void {
        self.negotiated_len = @min(v.len, self.negotiated.len);
        @memcpy(self.negotiated[0..self.negotiated_len], v[0..self.negotiated_len]);
    }
    fn negotiatedSlice(self: *const Result) []const u8 {
        return self.negotiated[0..self.negotiated_len];
    }
};

/// Prints what fits in `buf`: a peer's text in it may be of any length.
fn printCut(buf: []u8, comptime fmt: []const u8, args: anytype) usize {
    var w: std.Io.Writer = .fixed(buf);
    w.print(fmt, args) catch {};
    return w.end;
}

const Role = enum { idle, publisher, subscriber, ns_subscriber };

/// A NAMESPACE or NAMESPACE_DONE seen on our SUBSCRIBE_NAMESPACE, with its
/// suffix flattened the way the relay keys namespaces (`a/b/`).
const NsEvent = struct {
    done: bool,
    suffix_buf: [128]u8 = undefined,
    suffix_len: usize = 0,

    fn suffix(self: *const NsEvent) []const u8 {
        return self.suffix_buf[0..self.suffix_len];
    }
};

// ─────────────────────────────────────────────────────────────────────
// Data plane: MoQT Test tuples
//
// A track's namespace ends in a 16-field MoQT Test tuple (draft-afrind-
// moq-test), and the publisher generates from it, so the subscriber knows
// what to expect. Publisher Priority is the runner data-plane suite's 128,
// not MoQT Test's own 200 + group % 2.
// ─────────────────────────────────────────────────────────────────────

const DP_TRACK = "track";
const DP_PRIORITY: u8 = 128;
const DP_ALIAS: u64 = 1;
const DP_PAYLOAD: [64]u8 = @splat('t');
/// After PUBLISH_DONE, datagrams can still trail it, and with Forward
/// State 0 an object arriving now still fails the case.
const DP_GRACE_MS: i64 = 250;
/// PUBLISH_DONE's "unknown" Stream Count: 2^62 - 1 on drafts 17 and 18,
/// 2^64 - 1 on draft-22. No real count reaches either.
const UNKNOWN_STREAM_COUNT: u64 = (1 << 62) - 1;

/// The 15 numbers after "moq-test-00".
const Tuple = struct {
    fp: u2,
    start_group: u64,
    start_object: u64,
    last_group: u64,
    last_object: u64,
    per_group: u64,
    size0: usize,
    size_gt0: usize,
    freq_ms: i64,
    g_inc: u64,
    o_inc: u64,
    markers: bool,
    int_ext: i64,
    var_ext: i64,

    fn parse(f: *const [16][]const u8) Tuple {
        const n = struct {
            fn u(s: []const u8) u64 {
                return std.fmt.parseInt(u64, s, 10) catch 0;
            }
            fn i(s: []const u8) i64 {
                return std.fmt.parseInt(i64, s, 10) catch -1;
            }
        };
        return .{
            .fp = @intCast(@min(n.u(f[1]), 3)),
            .start_group = n.u(f[2]),
            .start_object = n.u(f[3]),
            .last_group = n.u(f[4]),
            .last_object = n.u(f[5]),
            .per_group = n.u(f[6]),
            .size0 = @intCast(@min(n.u(f[7]), DP_PAYLOAD.len)),
            .size_gt0 = @intCast(@min(n.u(f[8]), DP_PAYLOAD.len)),
            .freq_ms = @intCast(n.u(f[9])),
            .g_inc = @max(n.u(f[10]), 1),
            .o_inc = @max(n.u(f[11]), 1),
            .markers = n.u(f[12]) != 0,
            .int_ext = n.i(f[13]),
            .var_ext = n.i(f[14]),
        };
    }

    fn groups(self: Tuple) u64 {
        return (self.last_group - self.start_group) / self.g_inc + 1;
    }
    fn objects(self: Tuple) u64 {
        return (self.last_object - self.start_object) / self.o_inc + 1;
    }
    fn group(self: Tuple, gi: u64) u64 {
        return self.start_group + gi * self.g_inc;
    }
    fn object(self: Tuple, oi: u64) u64 {
        return self.start_object + oi * self.o_inc;
    }
    /// The index of group `g`, or null if the tuple never sends it.
    fn groupIndex(self: Tuple, g: u64) ?u64 {
        if (g < self.start_group or g > self.last_group or (g - self.start_group) % self.g_inc != 0) return null;
        return (g - self.start_group) / self.g_inc;
    }
    fn objectIndex(self: Tuple, o: u64) ?u64 {
        if (o < self.start_object or o > self.last_object or (o - self.start_object) % self.o_inc != 0) return null;
        return (o - self.start_object) / self.o_inc;
    }
    /// With markers on, a group's last object is its End of Group.
    fn isMarker(self: Tuple, o: u64) bool {
        return self.markers and o == self.object(self.objects() - 1);
    }
    fn size(self: Tuple, o: u64) usize {
        return if (o == self.start_object) self.size0 else self.size_gt0;
    }
    /// Null for a datagram.
    fn subgroupOf(self: Tuple, o: u64) ?u64 {
        return switch (self.fp) {
            0 => 0,
            1 => o,
            2 => o % 2,
            3 => null,
        };
    }
    /// Whether forwarding preference 2 uses both subgroups in a group.
    fn bothSubgroups(self: Tuple) bool {
        return self.per_group > 1 and self.o_inc % 2 == 1;
    }
    fn streams(self: Tuple) u64 {
        return switch (self.fp) {
            0 => self.groups(),
            1 => self.groups() * self.objects(),
            2 => self.groups() * @as(u64, if (self.bothSubgroups()) 2 else 1),
            3 => 0,
        };
    }
    /// The test extensions' property types, as the wire carries them.
    fn extKeys(self: Tuple) [2]?u64 {
        return .{
            if (self.int_ext >= 0) @as(u64, @intCast(self.int_ext)) * 2 else null,
            if (self.var_ext >= 0) @as(u64, @intCast(self.var_ext)) * 2 + 1 else null,
        };
    }
};

/// One data-plane case: its tuple, and whether its subscriber asks for
/// Forward State 0.
const Scenario = struct {
    tuple: [15][]const u8,
    forward_zero: bool = false,

    fn of(case: TestCase) Scenario {
        return switch (case) {
            // The runner's, revision 2.
            .data_subgroup_basic => .{ .tuple = .{ "0", "0", "0", "2", "4", "5", "64", "32", "2", "1", "1", "0", "-1", "-1", "0" } },
            // moq-rs-draft-18's moq-test-client scenarios, as aiomoqt runs
            // them, under the runner's publisher-first flow.
            .data_subgroup_per_group_eog => .{ .tuple = .{ "0", "0", "0", "2", "5", "5", "64", "32", "2", "1", "1", "1", "-1", "-1", "0" } },
            .data_subgroup_per_object => .{ .tuple = .{ "1", "0", "0", "1", "3", "4", "64", "32", "2", "1", "1", "0", "-1", "-1", "0" } },
            .data_two_subgroups_eog => .{ .tuple = .{ "2", "0", "0", "2", "6", "6", "64", "32", "2", "1", "1", "1", "-1", "-1", "0" } },
            .data_datagram => .{ .tuple = .{ "3", "0", "0", "2", "4", "5", "64", "32", "20", "1", "1", "0", "-1", "-1", "0" } },
            .data_datagram_eog => .{ .tuple = .{ "3", "0", "0", "2", "5", "5", "64", "32", "20", "1", "1", "1", "-1", "-1", "0" } },
            .data_extensions => .{ .tuple = .{ "0", "0", "0", "2", "5", "5", "64", "32", "2", "1", "1", "1", "1", "2", "0" } },
            .data_increments => .{ .tuple = .{ "0", "10", "3", "24", "7", "3", "40", "24", "2", "7", "2", "0", "-1", "-1", "0" } },
            .data_forward_zero => .{ .tuple = .{ "0", "0", "0", "1", "2", "3", "64", "32", "2", "1", "1", "0", "-1", "-1", "0" }, .forward_zero = true },
            else => unreachable,
        };
    }

    /// The namespace tail: "moq-test-00" and the tuple.
    fn fields(self: *const Scenario) [16][]const u8 {
        return .{"moq-test-00"} ++ self.tuple;
    }
};

/// One subgroup stream as the subscriber reads it.
const DataStream = struct {
    id: u64 = std.math.maxInt(u64),
    buf: [2048]u8 = undefined,
    len: usize = 0,
    header: ?moq_obj.SubgroupHeader = null,
    prev: ?u64 = null,
    first: ?u64 = null,
};

const ReceivedObject = struct {
    alias: u64,
    group: u64,
    /// Null for a datagram.
    subgroup: ?u64,
    id: u64,
    priority: u8,
    status: u64,
    len: usize,
    bytes_ok: bool,
    /// A datagram with the End of Group type bit, which MoQT Test never sets.
    dgram_eog: bool = false,
    /// The first property types it carried.
    ext_keys: [PROPERTY_KEYS]?u64 = @splat(null),
};

/// Shared by both legs of a data-plane case: the publisher's generator
/// state and what the subscriber received.
const DataPlane = struct {
    full_ns: []const []const u8,
    tuple: Tuple,
    forward_zero: bool = false,

    gen_stream: ?u64 = null,
    upstream_ns_ok: bool = false,
    upstream_seen: bool = false,
    gen_start_ms: i64 = 0,
    /// The upstream SUBSCRIBE said FORWARD=0: nothing is generated.
    gen_paused: bool = false,
    next: u64 = 0,
    /// The open stream of each subgroup a group uses (two at most) and
    /// the last object written on it.
    out: [2]?u64 = .{ null, null },
    out_prev: [2]?u64 = .{ null, null },
    out_ids: [32]u64 = undefined,
    streams_opened: u64 = 0,
    last_object_ms: i64 = 0,
    done_sent: bool = false,

    streams: [16]DataStream = @splat(.{}),
    objects: [64]ReceivedObject = undefined,
    objects_len: usize = 0,
    overflow: usize = 0,
    streams_finished: u64 = 0,
    sub_alias: ?u64 = null,
    got_done: bool = false,
    done_status: u64 = 0,
    done_count: u64 = 0,
    done_at_ms: i64 = 0,

    /// The relay's Stream Count is its own, so it says how many streams
    /// to wait for, not how many the publisher opened. With the unknown
    /// count, the whole object set ends the wait, or else the deadline.
    fn drained(self: *const DataPlane) bool {
        if (!self.got_done) return false;
        const unknown = self.countUnknown();
        if (unknown) {
            if (!self.haveAll()) return false;
        } else if (self.streams_finished < self.done_count) return false;
        const grace = unknown or self.tuple.fp == 3 or self.forward_zero;
        return !grace or nowMs() >= self.done_at_ms + DP_GRACE_MS;
    }

    fn countUnknown(self: *const DataPlane) bool {
        return self.done_count >= UNKNOWN_STREAM_COUNT;
    }

    /// Every data object and End of Group marker the tuple generates has
    /// arrived; judgeData decides whether they arrived intact.
    fn haveAll(self: *const DataPlane) bool {
        if (self.forward_zero) return true;
        const t = self.tuple;
        var seen: [8][16]bool = @splat(@splat(false));
        var n: u64 = 0;
        for (self.objects[0..self.objects_len]) |o| {
            const gi = t.groupIndex(o.group) orelse continue;
            const oi = t.objectIndex(o.id) orelse continue;
            if (gi >= seen.len or oi >= seen[0].len or seen[gi][oi]) continue;
            seen[gi][oi] = true;
            n += 1;
        }
        return n >= t.groups() * t.objects();
    }

    fn record(self: *DataPlane, o: ReceivedObject) void {
        if (self.objects_len == self.objects.len) {
            self.overflow += 1;
            return;
        }
        self.objects[self.objects_len] = o;
        self.objects_len += 1;
    }
};

/// How many of an object's property types are kept: room for a relay's own
/// beside the test's two.
const PROPERTY_KEYS = 8;

/// The property types in a KV list, the first PROPERTY_KEYS.
fn propertyKeys(props: []const u8) [PROPERTY_KEYS]?u64 {
    var keys: [PROPERTY_KEYS]?u64 = @splat(null);
    var it = moq_wire.KvIterator.init(props);
    var i: usize = 0;
    while (i < keys.len) : (i += 1) {
        const kv = (it.next() catch break) orelse break;
        keys[i] = kv.key;
    }
    return keys;
}

fn nowMs() i64 {
    return @intCast(@divFloor(sys.nanoTimestamp(), 1_000_000));
}

// ─────────────────────────────────────────────────────────────────────
// Peer
//
// One connection. Doubles as the event_loop handler and as the transport
// the MoQ session writes through — the session is generic over the
// transport, and keeping them one type avoids a back-pointer that would
// have to be fixed up on every callback.
// ─────────────────────────────────────────────────────────────────────

fn Peer(comptime proto: event_loop.Protocol) type {
    return struct {
        const Self = @This();
        pub const protocol: event_loop.Protocol = proto;
        const Sess = moq_session.Session(*Self);
        const is_wt = proto == .webtransport;

        sess: Sess = undefined,
        role: Role = .idle,
        /// Set once the transport says which draft was negotiated.
        draft: moq_version.Draft = moq_version.DEFAULT,
        verbose: bool = false,

        // Valid only inside a callback: event_loop builds the session
        // wrapper on the stack per poll.
        cur: ?*event_loop.ClientSession = null,
        wt_session_id: u64 = 0,
        wt_ready: bool = false,

        /// §9.3.4: how long the relay should hold a subscription waiting
        /// for a publisher. Absent means 0 — answer immediately.
        rendezvous_timeout_ms: ?u64 = null,

        request_sid: ?u64 = null,
        request_sent: bool = false,
        cancel_after_ok: bool = false,
        cancelled: bool = false,

        got_request_ok: bool = false,
        got_request_error: bool = false,
        got_subscribe_ok: bool = false,
        /// Publisher side: we answered a relay's SUBSCRIBE for our track.
        served_subscribe: bool = false,
        error_code: u64 = 0,
        error_reason: [64]u8 = undefined,
        error_reason_len: usize = 0,

        peer_impl: [64]u8 = undefined,
        peer_impl_len: usize = 0,
        negotiated: [32]u8 = undefined,
        negotiated_len: usize = 0,

        failed: bool = false,
        fail_reason: [96]u8 = undefined,
        fail_reason_len: usize = 0,

        /// Which namespace the subscriber asks for — the error cases point
        /// at namespaces the relay is expected not to have.
        subscribe_namespace: []const []const u8 = &TEST_NAMESPACE,
        subscribe_track: []const u8 = TEST_TRACK,
        /// The data-plane stimulus: no FORWARD, SUBSCRIBER_PRIORITY or
        /// SUBSCRIPTION_FILTER, so the subscription is unfiltered.
        bare_subscribe: bool = false,
        /// SUBSCRIBE with FORWARD=0: it wants the subscription, no objects.
        forward_zero: bool = false,

        /// .publisher announces this, and `extra_publish_ns` on a second
        /// request of its own when set.
        publish_ns: []const []const u8 = &TEST_NAMESPACE,
        extra_publish_ns: ?[]const []const u8 = null,
        extra_sid: ?u64 = null,
        got_extra_ok: bool = false,

        /// .ns_subscriber's SUBSCRIBE_NAMESPACE prefix, and what came back.
        ns_prefix: []const []const u8 = &.{},
        ns_events: [16]NsEvent = undefined,
        ns_events_len: usize = 0,

        dp: ?*DataPlane = null,

        fn note(self: *Self, comptime fmt: []const u8, args: anytype) void {
            if (!self.verbose) return;
            std.debug.print("# " ++ fmt ++ "\n", args);
        }

        fn fail(self: *Self, comptime fmt: []const u8, args: anytype) void {
            if (self.failed) return;
            self.failed = true;
            self.fail_reason_len = printCut(&self.fail_reason, fmt, args);
        }

        // --- transport seam for moq_session.Session ---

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
            if (is_wt) cs.resetStream(stream_id, @truncate(code)) else cs.resetQuicStream(stream_id, code);
        }

        pub fn stopSending(self: *Self, stream_id: u64, code: u64) void {
            const cs = self.cur orelse return;
            if (is_wt) cs.stopSending(stream_id, @truncate(code)) else cs.stopSendingQuicStream(stream_id, code);
        }

        // --- event_loop callbacks ---

        pub fn onConnected(self: *Self, cs: *event_loop.ClientSession) void {
            if (is_wt) return; // WebTransport waits for the session to be ready
            self.cur = cs;
            defer self.cur = null;
            self.setNegotiatedFromAlpn();
            self.startSession();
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
            self.wt_ready = true;

            if (wt_protocol.findHeader(headers, wt_protocol.HEADER_SELECTED)) |raw| {
                var scratch: [64]u8 = undefined;
                if (wt_protocol.decodeItem(raw, &scratch)) |v| {
                    self.setNegotiated(v);
                    // The peer's choice decides the wire format from here.
                    if (moq_version.Draft.fromAlpn(v)) |d| self.useDraft(d);
                } else |_| {}
            } else {
                // No WT-Protocol means the server ignored the offer, which
                // in practice means an older peer: fall back to what we
                // asked for first.
                self.setNegotiated(self.draft.alpn());
            }
            self.startSession();
        }

        pub fn onSessionRejected(self: *Self, _: *event_loop.ClientSession, _: u64, status: []const u8) void {
            self.fail("WebTransport CONNECT rejected with {s}", .{status});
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

            if (self.dp) |dp| {
                if (self.role == .subscriber) {
                    if (self.dataStream(dp, stream_id, data)) |ds| return self.onData(dp, ds, data, fin);
                }
            }

            self.feed(stream_id, data, fin) catch |e| self.fail("session error on stream {d}: {t}", .{ stream_id, e });
        }

        fn feed(self: *Self, stream_id: u64, data: []const u8, fin: bool) !void {
            var events: [8]moq_session.Event = undefined;
            var n = try self.sess.onStreamData(stream_id, data, fin, &events);
            while (n > 0) : (n = try self.sess.onStreamData(stream_id, "", false, &events)) {
                for (events[0..n]) |ev| self.handle(ev);
            }
        }

        pub fn onSessionClosed(self: *Self, _: *event_loop.ClientSession, _: u64, code: u32, reason: []const u8) void {
            if (code != 0) self.fail("session closed: code={d} reason={s}", .{ code, reason });
        }

        // --- protocol ---

        fn setNegotiated(self: *Self, v: []const u8) void {
            self.negotiated_len = @min(v.len, self.negotiated.len);
            @memcpy(self.negotiated[0..self.negotiated_len], v[0..self.negotiated_len]);
        }

        /// Raw QUIC negotiates the MoQT version with the QUIC ALPN: the
        /// server picked one of ours, and the wire format follows it.
        fn setNegotiatedFromAlpn(self: *Self) void {
            const cs = self.cur orelse return;
            const alpn = cs.conn.negotiatedAlpn();
            if (moq_version.Draft.fromAlpn(alpn)) |d| self.useDraft(d);
            self.setNegotiated(self.draft.alpn());
        }

        fn useDraft(self: *Self, d: moq_version.Draft) void {
            self.draft = d;
            self.sess.draft = d;
        }

        pub fn negotiatedSlice(self: *const Self) []const u8 {
            return self.negotiated[0..self.negotiated_len];
        }

        /// Must run before the connection is created: a stream event can
        /// reach onStreamData ahead of the ready callback, and the session's
        /// stream table has to be initialised by then.
        pub fn prepare(self: *Self, target: *const Target) void {
            self.sess = Sess.init(self);
            self.sess.implementation = "quic-zig/moq-test-client";
            self.sess.draft = self.draft;
            if (!is_wt) {
                self.sess.path = target.locator.path;
                self.sess.authority = target.authoritySlice();
            }
        }

        fn startSession(self: *Self) void {
            self.sess.sendSetup() catch |e| {
                self.fail("could not send SETUP: {t}", .{e});
                return;
            };
            self.note("SETUP sent", .{});
        }

        fn handle(self: *Self, ev: moq_session.Event) void {
            switch (ev) {
                .peer_setup => |p| {
                    if (p.options.implementation) |impl| {
                        self.peer_impl_len = @min(impl.len, self.peer_impl.len);
                        @memcpy(self.peer_impl[0..self.peer_impl_len], impl[0..self.peer_impl_len]);
                    }
                    self.note("peer SETUP received", .{});
                    self.sendRoleRequest();
                },
                .request_ok => |r| {
                    if (self.extra_sid != null and r.stream_id == self.extra_sid.?) {
                        self.got_extra_ok = true;
                        return;
                    }
                    if (self.request_sid != null and r.stream_id != self.request_sid.?) return;
                    self.got_request_ok = true;
                    self.note("REQUEST_OK", .{});
                    if (self.cancel_after_ok and !self.cancelled) {
                        // draft-18 withdraws a namespace by cancelling the
                        // request stream rather than sending a DONE message.
                        self.sess.cancelRequest(r.stream_id, moq_session.ResetCode.CANCELLED);
                        self.cancelled = true;
                        self.note("request stream cancelled", .{});
                    }
                },
                .request_error => |r| {
                    if (self.extra_sid != null and r.stream_id == self.extra_sid.?) {
                        self.fail("second PUBLISH_NAMESPACE rejected: code={d}", .{r.err.error_code});
                        return;
                    }
                    if (self.request_sid != null and r.stream_id != self.request_sid.?) return;
                    self.got_request_error = true;
                    self.error_code = r.err.error_code;
                    self.error_reason_len = @min(r.err.reason.len, self.error_reason.len);
                    @memcpy(self.error_reason[0..self.error_reason_len], r.err.reason[0..self.error_reason_len]);
                    self.note("REQUEST_ERROR code={d}", .{r.err.error_code});
                },
                .subscribe_ok => |r| {
                    if (self.request_sid != null and r.stream_id != self.request_sid.?) return;
                    self.got_subscribe_ok = true;
                    if (self.dp) |dp| dp.sub_alias = r.ok.track_alias;
                    self.note("SUBSCRIBE_OK alias={d}", .{r.ok.track_alias});
                },
                .subscribe => |r| {
                    // A relay routes a subscription by asking the namespace's
                    // publisher for the track. announce-subscribe only
                    // completes if we answer.
                    const ns = r.subscribe.track_namespace;
                    const ours = self.publish_ns;
                    // aiomoqt's relay also asks for .session/analytics, which §6.5 has us refuse.
                    if (self.role != .publisher or ns.len < ours.len or !nsEql(ns[0..ours.len], ours))
                        return self.refuse(r.stream_id, moq_codes.ERR_DOES_NOT_EXIST);
                    if (self.dp) |dp| return self.serveData(dp, r.stream_id, r.subscribe);
                    // One alias, so one track.
                    if (ns.len != ours.len or !std.mem.eql(u8, r.subscribe.track_name, TEST_TRACK))
                        return self.refuse(r.stream_id, moq_codes.ERR_DOES_NOT_EXIST);
                    var buf: [128]u8 = undefined;
                    var fbs = io_compat.fixedBufferStream(&buf);
                    moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 1 }) catch return;
                    self.sess.transport.write(r.stream_id, buf[0..fbs.seek]) catch return;
                    self.served_subscribe = true;
                    self.note("served a SUBSCRIBE on stream {d}", .{r.stream_id});
                },
                .namespace => |r| if (self.isOurRequest(r.stream_id)) self.recordNs(r.namespace.track_namespace_suffix, false),
                .namespace_done => |r| if (self.isOurRequest(r.stream_id)) self.recordNs(r.namespace.track_namespace_suffix, true),
                .publish_done => |r| if (self.isOurRequest(r.stream_id)) {
                    if (self.dp) |dp| {
                        dp.got_done = true;
                        dp.done_at_ms = nowMs();
                        dp.done_status = r.done.status_code;
                        dp.done_count = r.done.stream_count;
                    }
                    self.note("PUBLISH_DONE status={d} streams={d}", .{ r.done.status_code, r.done.stream_count });
                },
                .goaway => self.note("GOAWAY", .{}),
                // No case wants what a relay offers unasked: moq-net announces
                // every live broadcast and asks for our namespaces.
                .publish => |r| self.refuse(r.stream_id, moq_codes.ERR_UNINTERESTED),
                .other => |o| if (o.type == moq_codes.MSG_PUBLISH_NAMESPACE) {
                    self.refuse(o.stream_id, moq_codes.ERR_UNINTERESTED);
                } else if (opensRequest(self.draft, o.type)) {
                    self.refuse(o.stream_id, moq_codes.ERR_NOT_SUPPORTED);
                } else self.note("message type=0x{x}", .{o.type}),
                else => {},
            }
        }

        /// Every request a peer opens gets exactly one answer, or it holds
        /// one of the session's stream slots until the session ends.
        fn refuse(self: *Self, stream_id: u64, code: u64) void {
            self.note("refused the request on stream {d}: code=0x{x}", .{ stream_id, code });
            self.sess.refuseRequest(stream_id, .{ .error_code = code }) catch |e|
                self.note("could not refuse the request on stream {d}: {t}", .{ stream_id, e });
        }

        fn sendRoleRequest(self: *Self) void {
            if (self.request_sent or self.role == .idle) return;
            self.request_sent = true;

            var buf: [512]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            switch (self.role) {
                .publisher => moq_msg.writePublishNamespace(&fbs, .{
                    .track_namespace = self.publish_ns,
                }, self.draft) catch return,
                .subscriber => moq_msg.writeSubscribe(&fbs, .{
                    .track_namespace = self.subscribe_namespace,
                    .track_name = self.subscribe_track,
                    .rendezvous_timeout_ms = self.rendezvous_timeout_ms,
                    .forward = if (self.forward_zero) false else if (self.bare_subscribe) null else true,
                    .subscriber_priority = if (self.bare_subscribe) null else 128,
                    .filter = if (self.bare_subscribe) null else .{},
                }, self.draft) catch return,
                .ns_subscriber => moq_msg.writeSubscribeNamespace(&fbs, .{
                    .track_namespace_prefix = self.ns_prefix,
                }, self.draft) catch return,
                .idle => unreachable,
            }
            self.request_sid = self.sess.sendRequest(buf[0..fbs.seek]) catch |e| {
                self.fail("could not send request: {t}", .{e});
                return;
            };
            self.note("{s} request on stream {d}", .{ @tagName(self.role), self.request_sid.? });

            const extra = self.extra_publish_ns orelse return;
            fbs = io_compat.fixedBufferStream(&buf);
            // A client's Request IDs are even and step by 2 (§10.1); a repeat
            // is a session-ending INVALID_REQUEST_ID.
            moq_msg.writePublishNamespace(&fbs, .{ .request_id = 2, .track_namespace = extra }, self.draft) catch return;
            self.extra_sid = self.sess.sendRequest(buf[0..fbs.seek]) catch |e| {
                self.fail("could not send request: {t}", .{e});
                return;
            };
        }

        fn isOurRequest(self: *const Self, sid: u64) bool {
            return self.request_sid != null and sid == self.request_sid.?;
        }

        fn recordNs(self: *Self, suffix: []const []const u8, done: bool) void {
            if (self.ns_events_len == self.ns_events.len) return;
            const ev = &self.ns_events[self.ns_events_len];
            ev.* = .{ .done = done };
            ev.suffix_len = moq_wire.flattenNamespace(suffix, &ev.suffix_buf) orelse return;
            self.ns_events_len += 1;
            self.note("{s} \"{f}\"", .{ if (done) "NAMESPACE_DONE" else "NAMESPACE", std.zig.fmtString(ev.suffix()) });
        }

        /// Position of the first NAMESPACE (or, with `done`, NAMESPACE_DONE)
        /// for `suffix`.
        pub fn nsIndex(self: *const Self, done: bool, suffix: []const u8) ?usize {
            for (self.ns_events[0..self.ns_events_len], 0..) |*ev, i| {
                if (ev.done == done and std.mem.eql(u8, ev.suffix(), suffix)) return i;
            }
            return null;
        }

        // --- data plane: publisher ---

        /// The relay's SUBSCRIBE for the tuple under our prefix: accept it
        /// and start generating.
        fn serveData(self: *Self, dp: *DataPlane, sid: u64, sub: moq_msg.Subscribe) void {
            dp.upstream_seen = true;
            const ok = dp.gen_stream == null and std.mem.eql(u8, sub.track_name, DP_TRACK) and nsEql(sub.track_namespace, dp.full_ns);
            if (!ok) return self.refuse(sid, moq_codes.ERR_DOES_NOT_EXIST);
            var buf: [256]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = DP_ALIAS }) catch return;
            self.write(sid, buf[0..fbs.seek]) catch return;
            dp.upstream_ns_ok = true;
            dp.gen_stream = sid;
            dp.gen_paused = !(sub.forward orelse true);
            self.served_subscribe = true;
        }

        /// Sends whatever objects are due, as the tuple's forwarding
        /// preference lays them out, then PUBLISH_DONE with the exact Stream
        /// Count. Paused (FORWARD=0 upstream), it sends nothing.
        pub fn pumpData(self: *Self, cs: *event_loop.ClientSession) void {
            const dp = self.dp orelse return;
            const sid = dp.gen_stream orelse return;
            if (dp.done_sent or self.failed) return;
            self.cur = cs;
            defer self.cur = null;

            const t = dp.tuple;
            const per = t.objects();
            const total: u64 = if (dp.gen_paused) 0 else t.groups() * per;
            const now = nowMs();
            if (dp.gen_start_ms == 0) dp.gen_start_ms = now;
            while (dp.next < total and now >= dp.gen_start_ms + @as(i64, @intCast(dp.next)) * t.freq_ms) {
                const g = t.group(dp.next / per);
                const oi = dp.next % per;
                const o = t.object(oi);
                const last = oi == per - 1;
                if (t.fp == 3) {
                    self.sendTupleDatagram(dp, g, o) catch |e| return self.fail("datagram write failed: {t}", .{e});
                } else {
                    // The streams this object needs, opened as their group,
                    // or object, begins.
                    if (oi == 0 or t.fp == 1) {
                        for (0..2) |k| {
                            const opens = switch (t.fp) {
                                0 => k == 0,
                                1 => k == 0,
                                2 => t.start_object % 2 == k or t.bothSubgroups(),
                                3 => unreachable,
                            };
                            if (!opens) continue;
                            const sg: u64 = if (t.fp == 1) o else k;
                            self.openTupleStream(dp, k, g, sg) catch |e| return self.fail("could not open a data stream: {t}", .{e});
                        }
                    }
                    const k: usize = if (t.fp == 2) @intCast(o % 2) else 0;
                    self.writeTupleObject(dp, k, o) catch |e| return switch (e) {
                        // Our send streams only vanish when the peer stops them.
                        error.StreamNotFound => self.fail("relay stopped the data stream before object ({d}, {d})", .{ g, o }),
                        else => self.fail("data write failed: {t}", .{e}),
                    };
                    // A marker ends its stream; the rest end with the group,
                    // or the object when each has its own.
                    if (t.isMarker(o) or last or t.fp == 1) {
                        for (&dp.out) |*open| if (open.*) |id| {
                            self.finish(id);
                            open.* = null;
                        };
                    }
                }
                dp.next += 1;
                dp.last_object_ms = now;
            }
            if (dp.next < total) return;
            // A relay that ends the subscription on PUBLISH_DONE drops what
            // is still in flight (imquic does), so it waits for the data to
            // be acknowledged, though never long.
            if (!dataAcked(cs, dp) and now - dp.last_object_ms < 2000) return;

            var buf: [128]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            moq_msg.writePublishDone(&fbs, .{
                .status_code = moq_codes.DONE_TRACK_ENDED,
                .stream_count = dp.streams_opened,
                .reason = "",
            }) catch return;
            self.write(sid, buf[0..fbs.seek]) catch return;
            self.finish(sid);
            dp.done_sent = true;
        }

        fn openTupleStream(self: *Self, dp: *DataPlane, k: usize, g: u64, sg: u64) !void {
            const id = try self.openUni();
            if (dp.streams_opened == dp.out_ids.len) return error.TooManyStreams;
            dp.out_ids[@intCast(dp.streams_opened)] = id;
            dp.streams_opened += 1;
            dp.out[k] = id;
            dp.out_prev[k] = null;
            var buf: [64]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_obj.writeSubgroupHeader(&fbs, .{
                .track_alias = DP_ALIAS,
                .group = g,
                .subgroup = sg,
                .publisher_priority = DP_PRIORITY,
                .end_of_group = false,
                .per_object_properties = dp.tuple.int_ext >= 0 or dp.tuple.var_ext >= 0,
                .first_object = true,
            }, self.draft);
            try self.write(id, buf[0..fbs.seek]);
        }

        /// The tuple's object `o`, or its End of Group marker, on stream `k`.
        fn writeTupleObject(self: *Self, dp: *DataPlane, k: usize, o: u64) !void {
            const t = dp.tuple;
            const id = dp.out[k] orelse return error.NoStream;
            var props_buf: [64]u8 = undefined;
            const marker = t.isMarker(o);
            // Extensions on a status object are illegal.
            const props = if (marker) "" else try tupleProperties(t, &props_buf);
            var buf: [160]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_obj.writeSubgroupObject(&fbs, .{
                .id = o,
                .properties = props,
                .status = if (marker) @backingInt(moq_track.ObjectStatus.end_of_group) else 0,
                .payload = if (marker) "" else DP_PAYLOAD[0..t.size(o)],
            }, dp.out_prev[k], t.int_ext >= 0 or t.var_ext >= 0);
            try self.write(id, buf[0..fbs.seek]);
            dp.out_prev[k] = o;
        }

        fn sendTupleDatagram(self: *Self, dp: *DataPlane, g: u64, o: u64) !void {
            const t = dp.tuple;
            var buf: [128]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_obj.writeDatagramObject(&fbs, .{
                .track_alias = DP_ALIAS,
                .group = g,
                .object = o,
                .publisher_priority = DP_PRIORITY,
                .end_of_group = false,
                .body = if (t.isMarker(o)) .{ .status = .end_of_group } else .{ .payload = DP_PAYLOAD[0..t.size(o)] },
            });
            const cs = self.cur orelse return error.NotConnected;
            try cs.sendDatagram(self.wt_session_id, buf[0..fbs.seek]);
        }

        // --- data plane: subscriber ---

        pub fn onDatagram(self: *Self, _: *event_loop.ClientSession, _: u64, data: []const u8) void {
            const dp = self.dp orelse return;
            if (self.role != .subscriber) return;
            const d = moq_obj.readDatagramObject(data) catch |e| return self.fail("bad object datagram: {t}", .{e});
            dp.record(.{
                .alias = d.track_alias,
                .group = d.group,
                .subgroup = null,
                .id = d.object orelse 0,
                .priority = d.publisher_priority orelse DP_PRIORITY,
                .status = switch (d.body) {
                    .status => |st| @backingInt(st),
                    .payload => 0,
                },
                .len = switch (d.body) {
                    .payload => |pl| pl.len,
                    .status => 0,
                },
                .bytes_ok = switch (d.body) {
                    .payload => |pl| std.mem.allEqual(u8, pl, 't'),
                    .status => true,
                },
                .dgram_eog = d.end_of_group,
            });
        }

        /// A peer-opened uni stream that isn't the control stream carries
        /// objects, which the control session must not see.
        fn dataStream(self: *Self, dp: *DataPlane, stream_id: u64, data: []const u8) ?*DataStream {
            for (&dp.streams) |*ds| {
                if (ds.id == stream_id) return ds;
            }
            if (stream_id & 0x2 == 0 or data.len == 0) return null;
            if (self.sess.kindOf(stream_id) != null) return null;
            var peek = io_compat.fixedBufferStream(data);
            const t = moq_wire.readVarInt(&peek) catch return null;
            if (t == moq_codes.MSG_SETUP) return null;
            for (&dp.streams) |*ds| {
                if (ds.id != std.math.maxInt(u64)) continue;
                ds.* = .{ .id = stream_id };
                return ds;
            }
            self.fail("more data streams than the scenario opens", .{});
            return null;
        }

        fn onData(self: *Self, dp: *DataPlane, ds: *DataStream, data: []const u8, fin: bool) void {
            if (ds.len + data.len > ds.buf.len) return self.fail("data stream {d} overran its buffer", .{ds.id});
            @memcpy(ds.buf[ds.len..][0..data.len], data);
            ds.len += data.len;

            var pos: usize = 0;
            if (ds.header == null) {
                var fbs = io_compat.fixedBufferStream(@as([]const u8, ds.buf[0..ds.len]));
                const parsed = moq_obj.readSubgroupHeader(&fbs, self.draft) catch |e| {
                    if (e == moq_wire.Error.BufferTooShort and !fin) return;
                    return self.fail("bad subgroup header: {t} (stream {d} starts {x})", .{ e, ds.id, ds.buf[0..@min(ds.len, 12)] });
                };
                ds.header = parsed.header;
                pos = fbs.seek;
            }
            const h = ds.header.?;
            while (true) {
                const r = moq_obj.readSubgroupObject(ds.buf[pos..ds.len], ds.prev, h.per_object_properties) catch |e|
                    return self.fail("bad object on stream {d}: {t}", .{ ds.id, e });
                const read = r orelse break;
                const o = read.object;
                if (ds.first == null) ds.first = o.id;
                ds.prev = o.id;
                pos += read.consumed;
                dp.record(.{
                    .alias = h.track_alias,
                    .group = h.group,
                    .subgroup = h.subgroup orelse ds.first.?,
                    .id = o.id,
                    .priority = h.publisher_priority orelse DP_PRIORITY,
                    .status = o.status,
                    .len = o.payload.len,
                    .bytes_ok = std.mem.allEqual(u8, o.payload, 't'),
                    .ext_keys = propertyKeys(o.properties),
                });
            }
            std.mem.copyForwards(u8, ds.buf[0 .. ds.len - pos], ds.buf[pos..ds.len]);
            ds.len -= pos;

            if (fin) {
                if (ds.len != 0) self.fail("stream {d} ended mid-object", .{ds.id});
                dp.streams_finished += 1;
            }
        }

        /// Every request it sent has had its answer. A second one refused
        /// fails the leg, so only its REQUEST_OK counts.
        pub fn answered(self: *const Self) bool {
            return (self.got_request_ok or self.got_request_error) and (self.extra_sid == null or self.got_extra_ok);
        }

        /// Cancels a still-open announcement or subscription, so a relay that
        /// is slow to notice the close does not carry it into the next test.
        pub fn withdraw(self: *Self, cs: *event_loop.ClientSession) void {
            const sid = self.request_sid orelse return;
            if (self.cancelled or self.failed) return;
            self.cur = cs;
            defer self.cur = null;
            self.sess.cancelRequest(sid, moq_session.ResetCode.CANCELLED);
            if (self.extra_sid) |x| self.sess.cancelRequest(x, moq_session.ResetCode.CANCELLED);
            self.cancelled = true;
        }
    };
}

/// How a connection ended before SETUP, from its CONNECTION_CLOSE, either
/// side's. A CRYPTO_ERROR names its TLS alert (RFC 9001 §4.8).
fn setCloseMsg(result: *Result, e: *const quic.connection.ConnectionError) void {
    const reason = e.reason();
    const sep: []const u8 = if (reason.len > 0) ": " else "";
    if (!e.is_app and e.code >= 0x100 and e.code <= 0x1ff) {
        const alert: std.crypto.tls.Alert.Description = @enumFromInt(@as(u8, @intCast(e.code - 0x100)));
        const name = std.enums.tagName(std.crypto.tls.Alert.Description, alert) orelse "unknown";
        return result.setMsg("connection closed before SETUP: TLS alert {d} {s}{s}{s}", .{ e.code - 0x100, name, sep, reason });
    }
    const kind = if (e.is_app) "application" else "transport";
    result.setMsg("connection closed before SETUP: {s} error 0x{x}{s}{s}", .{ kind, e.code, sep, reason });
}

/// The test extensions for one object: the integer one a random varint,
/// the variable one 1 to 20 zero bytes, in ascending type order.
fn tupleProperties(t: Tuple, buf: []u8) ![]const u8 {
    var entries: [2]moq_wire.KvEntry = undefined;
    var n: usize = 0;
    var rnd: [5]u8 = undefined;
    sys.randomBytes(&rnd);
    const zeros: [20]u8 = @splat(0);
    const keys = t.extKeys();
    if (keys[0]) |k| {
        entries[n] = .{ .key = k, .value = .{ .varint = std.mem.readInt(u32, rnd[0..4], .little) } };
        n += 1;
    }
    if (keys[1]) |k| {
        entries[n] = .{ .key = k, .value = .{ .bytes = zeros[0 .. 1 + rnd[4] % 20] } };
        n += 1;
    }
    if (n == 2 and entries[0].key > entries[1].key) std.mem.swap(moq_wire.KvEntry, &entries[0], &entries[1]);
    var fbs = io_compat.fixedBufferStream(buf);
    try moq_wire.encodeKvList(&fbs, entries[0..n]);
    return buf[0..fbs.seek];
}

/// Every data stream we opened has had its FIN acknowledged. A fully
/// acknowledged uni stream is freed, so one that is gone counts too.
fn dataAcked(cs: *event_loop.ClientSession, dp: *const DataPlane) bool {
    for (dp.out_ids[0..@intCast(dp.streams_opened)]) |id| {
        if (cs.conn.streams.send_streams.get(id)) |ss| if (!ss.fin_acked) return false;
    }
    // Datagrams have no FIN to wait on: everything sent acknowledged (or
    // lost) instead, or a relay that ends the subscription on PUBLISH_DONE
    // drops the last of them.
    if (dp.tuple.fp == 3) {
        if (cs.conn.datagram_send_queue.count > 0 or cs.conn.pkt_handler.bytes_in_flight > 0) return false;
    }
    return true;
}

fn nsEql(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    return true;
}

// ─────────────────────────────────────────────────────────────────────
// Runner
// ─────────────────────────────────────────────────────────────────────

const Target = struct {
    locator: moq_url.Locator,
    connect_path: []const u8 = "/",
    addr: Numeric = .{},
    tls_disable_verify: bool = false,
    verbose: bool = false,
    /// Offered newest first; the peer picks. `--draft` narrows it to one,
    /// for running a matrix at each.
    drafts: []const moq_version.Draft = moq_version.PREFERRED,
    /// `host:port`, for the raw-QUIC SETUP's AUTHORITY.
    authority: [280]u8 = undefined,
    authority_len: usize = 0,

    fn authoritySlice(self: *const Target) []const u8 {
        return self.authority[0..self.authority_len];
    }
};

/// One test, over one transport. `proto` is fixed at comptime because the
/// event loop's handler protocol is.
fn Runner(comptime proto: event_loop.Protocol) type {
    return struct {
        const P = Peer(proto);
        const C = event_loop.Client(P);
        const MAX_LEGS = 5;

        const Leg = struct {
            peer: P = .{},
            client: ?C = null,
            start_at_ms: i64 = 0,
            started: bool = false,

            fn tick(self: *Leg) void {
                if (self.client) |*c| c.tick() catch {};
            }
            /// Cancels the leg's requests now, mid-test.
            fn withdraw(self: *Leg) void {
                if (self.client) |*c| {
                    var cs = c.clientSession();
                    self.peer.withdraw(&cs);
                }
            }
            fn pump(self: *Leg) void {
                if (self.client) |*c| {
                    var cs = c.clientSession();
                    self.peer.pumpData(&cs);
                }
            }
            fn deinit(self: *Leg) void {
                if (self.client) |*c| {
                    var cs = c.clientSession();
                    self.peer.withdraw(&cs);
                    c.flush(); // the withdrawal goes out ahead of CONNECTION_CLOSE
                    c.stop();
                    for (0..20) |_| c.tick() catch break;
                    c.deinit();
                    self.client = null;
                }
            }
        };

        fn makeConfig(target: *const Target, connect_headers: []const qpack.Header, alpns: []const []const u8) event_loop.ClientConfig {
            return .{
                .address = target.addr.text(),
                .port = target.locator.port,
                .server_name = moq_url.bareHost(target.locator.host),
                .path = target.connect_path,
                .ipv6 = target.addr.ipv6,
                .alpns = if (proto == .quic) alpns else &.{},
                .skip_cert_verify = target.tls_disable_verify,
                .connect_headers = connect_headers,
            };
        }

        fn run(
            alloc: std.mem.Allocator,
            target: *const Target,
            case: TestCase,
            result: *Result,
        ) void {
            // Offered on the CONNECT for WebTransport; for raw QUIC the
            // ALPN carries the same information.
            var offer_buf: [128]u8 = undefined;
            var alpn_buf: [4][]const u8 = undefined;
            const alpns = moq_version.alpnOffer(target.drafts, &alpn_buf);
            const offer = wt_protocol.encodeList(alpns, &offer_buf) catch "";
            const connect_headers = [_]qpack.Header{
                .{ .name = wt_protocol.HEADER_AVAILABLE, .value = offer },
            };
            const cfg_headers: []const qpack.Header =
                if (proto == .webtransport) &connect_headers else &.{};

            // A session is half a megabyte of stream buffers: five legs
            // don't belong on the stack.
            const legs_all = std.heap.page_allocator.alloc(Leg, MAX_LEGS) catch {
                result.setMsg("out of memory", .{});
                return;
            };
            defer std.heap.page_allocator.free(legs_all);
            for (legs_all) |*l| l.* = .{};
            var leg_count: usize = 1;
            const legs = legs_all;
            const start = nowMs();

            // Unique per run, so state another run left at the relay can't
            // satisfy this one (data-plane "Test Identity").
            var run_bytes: [16]u8 = undefined;
            sys.randomBytes(&run_bytes);
            const run_hex = std.fmt.bytesToHex(run_bytes, .lower);
            const run_id: []const u8 = &run_hex;

            const lc_ns = [_][]const u8{ "moq-test", "interop", "subscribe-namespace-lifecycle", run_id };
            const rt_prefix = [_][]const u8{ "moq-test", "multi-publisher-retention", run_id };
            const rt_shared = rt_prefix ++ [_][]const u8{"shared"};
            const rt_sync = rt_prefix ++ [_][]const u8{"sync"};
            const scenario: ?Scenario = if (case.isData()) Scenario.of(case) else null;
            const dp_prefix = [_][]const u8{ "moq-test", case.name(), run_id };
            const dp_fields = if (scenario) |sc| sc.fields() else @as([16][]const u8, @splat(""));
            const dp_full = dp_prefix ++ dp_fields;
            var dp: DataPlane = .{
                .full_ns = &dp_full,
                .tuple = Tuple.parse(&dp_fields),
                .forward_zero = if (scenario) |sc| sc.forward_zero else false,
            };

            switch (case) {
                .setup_only => legs[0].peer.role = .idle,
                .announce_only => legs[0].peer.role = .publisher,
                .publish_namespace_done => {
                    legs[0].peer.role = .publisher;
                    legs[0].peer.cancel_after_ok = true;
                },
                .subscribe_error => {
                    legs[0].peer.role = .subscriber;
                    legs[0].peer.subscribe_namespace = &MISSING_NAMESPACE;
                },
                .rendezvous_timeout => {
                    legs[0].peer.role = .subscriber;
                    legs[0].peer.subscribe_namespace = &RENDEZVOUS_NAMESPACE;
                    legs[0].peer.rendezvous_timeout_ms = 500;
                },
                .announce_subscribe => {
                    legs[0].peer.role = .publisher;
                    legs[1].peer.role = .subscriber;
                    leg_count = 2;
                },
                .subscribe_before_announce => {
                    legs[0].peer.role = .subscriber;
                    legs[1].peer.role = .publisher;
                    legs[1].start_at_ms = 500; // the spec's only hard offset
                    leg_count = 2;
                },
                .subscribe_namespace_lifecycle => {
                    legs[0].peer.role = .ns_subscriber;
                    legs[0].peer.ns_prefix = &lc_ns;
                    legs[1].peer.role = .publisher;
                    legs[1].peer.publish_ns = &lc_ns;
                    leg_count = 2;
                },
                .publish_namespace_multi_publisher_retention => {
                    // observer, first publisher, duplicate publisher, and
                    // the two late subscribers the retention is for.
                    legs[0].peer.role = .ns_subscriber;
                    legs[0].peer.ns_prefix = &rt_prefix;
                    legs[1].peer.role = .publisher;
                    legs[1].peer.publish_ns = &rt_shared;
                    legs[2].peer.role = .publisher;
                    legs[2].peer.publish_ns = &rt_shared;
                    legs[2].peer.extra_publish_ns = &rt_sync;
                    for (legs[3..5]) |*l| {
                        l.peer.role = .ns_subscriber;
                        l.peer.ns_prefix = &rt_prefix;
                    }
                    leg_count = 5;
                },
                .data_subgroup_basic,
                .data_subgroup_per_group_eog,
                .data_subgroup_per_object,
                .data_two_subgroups_eog,
                .data_datagram,
                .data_datagram_eog,
                .data_extensions,
                .data_increments,
                .data_forward_zero,
                => {
                    legs[0].peer.role = .publisher;
                    legs[0].peer.publish_ns = &dp_prefix;
                    legs[0].peer.dp = &dp;
                    legs[1].peer.role = .subscriber;
                    legs[1].peer.subscribe_namespace = &dp_full;
                    legs[1].peer.subscribe_track = DP_TRACK;
                    legs[1].peer.bare_subscribe = true;
                    legs[1].peer.forward_zero = dp.forward_zero;
                    legs[1].peer.dp = &dp;
                    leg_count = 2;
                },
            }

            for (legs[0..leg_count]) |*l| {
                l.peer.verbose = target.verbose;
                l.peer.draft = target.drafts[0];
                l.peer.prepare(target);
            }
            defer for (legs[0..leg_count]) |*l| l.deinit();

            const deadline = start + case.timeoutMs();
            var done = false;

            while (nowMs() < deadline and !done) {
                for (legs[0..leg_count], 0..) |*l, i| {
                    if (!l.started and nowMs() - start >= l.start_at_ms and canStart(case, i, legs)) {
                        l.client = C.init(alloc, &l.peer, makeConfig(target, cfg_headers, alpns)) catch |e| {
                            result.outcome = .fail;
                            result.setMsg("connect failed: {t}", .{e});
                            return;
                        };
                        l.started = true;
                    }
                    l.tick();
                }
                advance(case, legs[0..leg_count]);
                done = complete(case, legs[0..leg_count]);
            }

            result.duration_ms = nowMs() - start;
            result.setNegotiated(legs[0].peer.negotiatedSlice());

            for (legs[0..leg_count]) |*l| {
                if (l.peer.failed) {
                    result.outcome = .fail;
                    result.setMsg("{s}", .{l.peer.fail_reason[0..l.peer.fail_reason_len]});
                    return;
                }
            }
            // A connection that ended before SETUP: say how, not only that
            // nothing came.
            for (legs[0..leg_count]) |*l| {
                if (l.peer.sess.setup_received) continue;
                const c = &(l.client orelse continue);
                const e = &(c.conn.local_err orelse continue);
                result.outcome = .fail;
                setCloseMsg(result, e);
                return;
            }
            judge(case, legs[0..leg_count], result);
        }

        /// Multi-leg cases sequence on what earlier legs have seen, not on
        /// timers.
        fn canStart(case: TestCase, i: usize, legs: []Leg) bool {
            const a = &legs[0].peer;
            return switch (case) {
                // The subscriber only starts once the publisher's
                // announcement has been acknowledged.
                .announce_subscribe, .data_subgroup_basic, .data_subgroup_per_group_eog, .data_subgroup_per_object, .data_two_subgroups_eog, .data_datagram, .data_datagram_eog, .data_extensions, .data_increments, .data_forward_zero => i == 0 or a.got_request_ok,
                .subscribe_namespace_lifecycle => i == 0 or a.got_request_ok,
                .publish_namespace_multi_publisher_retention => switch (i) {
                    0 => true,
                    1 => a.got_request_ok,
                    2 => a.nsIndex(false, "shared/") != null,
                    else => a.nsIndex(true, "sync/") != null,
                },
                else => true,
            };
        }

        /// The withdrawals and data the scenario drives between ticks. A
        /// publisher withdraws only once answered: a relay may tell
        /// subscribers before it acks the publisher.
        fn advance(case: TestCase, legs: []Leg) void {
            const a = &legs[0].peer;
            switch (case) {
                .subscribe_namespace_lifecycle => {
                    const p = &legs[1];
                    if (!p.peer.cancelled and p.peer.answered() and a.nsIndex(false, "") != null) p.withdraw();
                },
                .publish_namespace_multi_publisher_retention => {
                    // The duplicate withdraws once the observer has seen
                    // both of its namespaces; the first publisher once
                    // both late subscribers found what it kept alive.
                    if (!legs[2].peer.cancelled and legs[2].peer.answered() and a.nsIndex(false, "sync/") != null) legs[2].withdraw();
                    if (!legs[1].peer.cancelled and legs[1].peer.answered() and
                        legs[3].peer.nsIndex(false, "shared/") != null and
                        legs[4].peer.nsIndex(false, "shared/") != null) legs[1].withdraw();
                },
                // Generation waits for the subscriber's SUBSCRIBE_OK, as
                // aiomoqt's does: a relay drops datagrams for a downstream
                // subscription it has not finished setting up.
                .data_subgroup_basic, .data_subgroup_per_group_eog, .data_subgroup_per_object, .data_two_subgroups_eog, .data_datagram, .data_datagram_eog, .data_extensions, .data_increments, .data_forward_zero => if (legs[1].peer.got_subscribe_ok) legs[0].pump(),
                else => {},
            }
        }

        /// True once the outcome can no longer change, so a passing test
        /// does not burn its whole timeout.
        fn complete(case: TestCase, legs: []Leg) bool {
            for (legs) |*l| if (l.peer.failed) return true;
            if (refusedPublisher(case, legs) != null) return true;
            const a = &legs[0].peer;
            return switch (case) {
                .setup_only => a.sess.setup_received,
                .announce_only => a.got_request_ok or a.got_request_error,
                .publish_namespace_done => a.cancelled or a.got_request_error,
                .subscribe_error, .rendezvous_timeout => a.got_request_error or a.got_subscribe_ok,
                .announce_subscribe => legs[1].peer.got_subscribe_ok or legs[1].peer.got_request_error,
                .subscribe_before_announce => a.got_subscribe_ok or a.got_request_error,
                .subscribe_namespace_lifecycle => a.got_request_error or a.nsIndex(true, "") != null,
                .publish_namespace_multi_publisher_retention => a.got_request_error or
                    (legs[3].peer.nsIndex(true, "shared/") != null and legs[4].peer.nsIndex(true, "shared/") != null),
                .data_subgroup_basic, .data_subgroup_per_group_eog, .data_subgroup_per_object, .data_two_subgroups_eog, .data_datagram, .data_datagram_eog, .data_extensions, .data_increments, .data_forward_zero => legs[1].peer.got_request_error or legs[1].peer.dp.?.drained(),
            };
        }

        /// The publisher a case routes for, if its announcement was refused:
        /// nothing is left to observe. Other cases judge a refusal
        /// themselves, and retention's duplicate publisher may be refused.
        fn refusedPublisher(case: TestCase, legs: []Leg) ?*const P {
            const i: usize = if (case.isData() or case == .announce_subscribe) 0 else switch (case) {
                .subscribe_namespace_lifecycle, .publish_namespace_multi_publisher_retention => 1,
                else => return null,
            };
            const p = &legs[i].peer;
            return if (p.got_request_error) p else null;
        }

        fn judge(case: TestCase, legs: []Leg, result: *Result) void {
            const a = &legs[0].peer;
            if (refusedPublisher(case, legs)) |p| {
                result.outcome = .fail;
                result.setMsg("PUBLISH_NAMESPACE rejected: code={d} {s}", .{ p.error_code, p.error_reason[0..p.error_reason_len] });
                return;
            }
            switch (case) {
                .setup_only => {
                    if (!a.sess.setup_sent) {
                        result.outcome = .fail;
                        result.setMsg("never sent SETUP (no connection)", .{});
                    } else if (!a.sess.setup_received) {
                        result.outcome = .fail;
                        result.setMsg("no SETUP from peer", .{});
                    } else {
                        result.outcome = .pass;
                    }
                },
                .announce_only, .publish_namespace_done => {
                    if (a.got_request_ok) {
                        result.outcome = .pass;
                    } else if (a.got_request_error) {
                        result.outcome = .fail;
                        result.setMsg("PUBLISH_NAMESPACE rejected: code={d} {s}", .{
                            a.error_code, a.error_reason[0..a.error_reason_len],
                        });
                    } else if (!a.sess.setup_received) {
                        result.outcome = .fail;
                        result.setMsg("no SETUP from peer", .{});
                    } else {
                        result.outcome = .fail;
                        result.setMsg("no REQUEST_OK for PUBLISH_NAMESPACE", .{});
                    }
                },
                .subscribe_error => {
                    if (a.got_request_error) {
                        result.outcome = .pass;
                    } else if (a.got_subscribe_ok) {
                        result.outcome = .fail;
                        result.setMsg("received SUBSCRIBE_OK instead of REQUEST_ERROR", .{});
                    } else if (!a.sess.setup_received) {
                        result.outcome = .fail;
                        result.setMsg("no SETUP from peer", .{});
                    } else {
                        result.outcome = .fail;
                        result.setMsg("no response to SUBSCRIBE", .{});
                    }
                },
                .rendezvous_timeout => {
                    if (a.got_request_error) {
                        if (a.error_code == moq_codes.ERR_TIMEOUT) {
                            result.outcome = .pass;
                        } else {
                            // The relay answered, but not the way §9.3.4 says.
                            result.outcome = .fail;
                            result.setMsg("REQUEST_ERROR code={d}, expected TIMEOUT ({d})", .{
                                a.error_code, moq_codes.ERR_TIMEOUT,
                            });
                        }
                    } else if (a.got_subscribe_ok) {
                        result.outcome = .fail;
                        result.setMsg("received SUBSCRIBE_OK instead of REQUEST_ERROR", .{});
                    } else if (!a.sess.setup_received) {
                        result.outcome = .fail;
                        result.setMsg("no SETUP from peer", .{});
                    } else {
                        result.outcome = .fail;
                        result.setMsg("relay never timed out the rendezvous", .{});
                    }
                },
                .announce_subscribe => {
                    const sub = &legs[1].peer;
                    if (!a.got_request_ok) {
                        result.outcome = .fail;
                        result.setMsg("publisher never got REQUEST_OK", .{});
                    } else if (sub.got_subscribe_ok) {
                        result.outcome = .pass;
                    } else if (sub.got_request_error) {
                        result.outcome = .fail;
                        result.setMsg("relay did not route the subscription: code={d}", .{sub.error_code});
                    } else {
                        result.outcome = .fail;
                        result.setMsg("subscriber got no response", .{});
                    }
                },
                .subscribe_before_announce => {
                    // The spec accepts either: a relay may buffer the
                    // pending subscription or reject it outright.
                    if (a.got_subscribe_ok or a.got_request_error) {
                        result.outcome = .pass;
                        if (a.got_request_error) result.setMsg("rejected pending subscription (allowed)", .{});
                    } else if (!a.sess.setup_received) {
                        result.outcome = .fail;
                        result.setMsg("no SETUP from peer", .{});
                    } else {
                        result.outcome = .fail;
                        result.setMsg("subscriber got no response", .{});
                    }
                },
                .subscribe_namespace_lifecycle => judgeLifecycle(legs, result),
                .publish_namespace_multi_publisher_retention => judgeRetention(legs, result),
                .data_subgroup_basic, .data_subgroup_per_group_eog, .data_subgroup_per_object, .data_two_subgroups_eog, .data_datagram, .data_datagram_eog, .data_extensions, .data_increments, .data_forward_zero => judgeData(legs, result),
            }
        }

        fn judgeLifecycle(legs: []Leg, result: *Result) void {
            const a = &legs[0].peer;
            result.outcome = .fail;
            const seen = a.nsIndex(false, "");
            const gone = a.nsIndex(true, "");
            if (a.got_request_error) {
                result.setMsg("SUBSCRIBE_NAMESPACE rejected: code={d}", .{a.error_code});
            } else if (!a.got_request_ok) {
                result.setMsg("no REQUEST_OK for SUBSCRIBE_NAMESPACE", .{});
            } else if (!legs[1].peer.got_request_ok) {
                result.setMsg("publisher never got REQUEST_OK", .{});
            } else if (seen == null) {
                result.setMsg("no NAMESPACE after the publisher announced", .{});
            } else if (gone == null) {
                result.setMsg("no NAMESPACE_DONE after the publisher withdrew", .{});
            } else if (gone.? < seen.?) {
                result.setMsg("NAMESPACE_DONE arrived before NAMESPACE", .{});
            } else {
                result.outcome = .pass;
            }
        }

        fn judgeRetention(legs: []Leg, result: *Result) void {
            const a = &legs[0].peer;
            result.outcome = .fail;
            if (a.got_request_error) return result.setMsg("observer's SUBSCRIBE_NAMESPACE rejected: code={d}", .{a.error_code});
            if (a.nsIndex(false, "shared/") == null) return result.setMsg("observer never saw the first publisher's NAMESPACE", .{});
            if (a.nsIndex(false, "sync/") == null) return result.setMsg("observer never saw the duplicate publisher's sync NAMESPACE", .{});
            if (a.nsIndex(true, "sync/") == null) return result.setMsg("no NAMESPACE_DONE for sync after the duplicate withdrew", .{});
            for (legs[3..5], 1..) |*l, n| {
                const p = &l.peer;
                if (p.got_request_error) return result.setMsg("subscriber {d}'s SUBSCRIBE_NAMESPACE rejected: code={d}", .{ n, p.error_code });
                if (p.nsIndex(false, "shared/") == null) return result.setMsg("subscriber {d} never discovered the retained namespace", .{n});
                if (p.nsIndex(true, "shared/") == null) return result.setMsg("subscriber {d} saw no NAMESPACE_DONE after the last publisher left", .{n});
            }
            result.outcome = .pass;
        }

        /// What the relay delivered against what the tuple generates: each
        /// object once, on its subgroup or as a datagram, with its size,
        /// payload, priority and extensions; End of Group where markers
        /// are on; PUBLISH_DONE TRACK_ENDED. The relay's Stream Count is
        /// its own (runner data-plane conventions).
        /// Forward State 0: nothing at all, and Stream Count 0 or unknown.
        fn judgeData(legs: []Leg, result: *Result) void {
            const sub = &legs[1].peer;
            const dp = sub.dp.?;
            const t = dp.tuple;
            result.outcome = .fail;
            if (!legs[0].peer.got_request_ok) return result.setMsg("publisher never got REQUEST_OK", .{});
            if (sub.got_request_error) return result.setMsg("SUBSCRIBE rejected: code={d}", .{sub.error_code});
            if (!dp.upstream_seen) return result.setMsg("no upstream SUBSCRIBE reached the publisher", .{});
            if (!dp.upstream_ns_ok) return result.setMsg("upstream SUBSCRIBE did not carry the 19-field namespace", .{});
            if (!sub.got_subscribe_ok) return result.setMsg("no SUBSCRIBE_OK downstream", .{});
            if (dp.overflow > 0) return result.setMsg("{d} more objects than the scenario sends", .{dp.objects_len + dp.overflow});
            if (dp.forward_zero and dp.objects_len > 0) return result.setMsg("{d} object(s) delivered with Forward State 0", .{dp.objects_len});

            var seen: [8][16]bool = @splat(@splat(false));
            var seen_eog: [8]bool = @splat(false);
            var data: usize = 0;
            const want_keys = t.extKeys();
            for (dp.objects[0..dp.objects_len]) |o| {
                // End of Track: nothing exists from its Location on (draft-22
                // §11.1.1), so a relay may put one anywhere past the last object.
                if (o.status == @backingInt(moq_track.ObjectStatus.end_of_track)) {
                    const at: moq_track.Location = .{ .group = o.group, .object = o.id };
                    if (at.order(.{ .group = t.last_group, .object = t.last_object }) != .gt)
                        return result.setMsg("End of Track at ({d}, {d}), before the track's last object", .{ o.group, o.id });
                    continue;
                }
                const gi = t.groupIndex(o.group) orelse return result.setMsg("unexpected object ({d}, {d})", .{ o.group, o.id });
                const last = t.object(t.objects() - 1);
                // Without markers End of Group isn't the case's point, so a
                // relay may signal it, as long as it doesn't cut the group short.
                if (!t.markers and o.status == @backingInt(moq_track.ObjectStatus.end_of_group)) {
                    if (o.id <= last) return result.setMsg("End of Group at ({d}, {d}), before the group's last object", .{ o.group, o.id });
                    continue;
                }
                const oi = t.objectIndex(o.id) orelse return result.setMsg("unexpected object ({d}, {d})", .{ o.group, o.id });
                if (gi >= seen.len or oi >= seen[0].len) return result.setMsg("object ({d}, {d}) outside the scenario", .{ o.group, o.id });
                const want_sg = t.subgroupOf(o.id);
                if (want_sg == null and o.subgroup != null) return result.setMsg("object ({d}, {d}) on a stream, expected a datagram", .{ o.group, o.id });
                if (want_sg != null and o.subgroup == null) return result.setMsg("object ({d}, {d}) as a datagram, expected subgroup {d}", .{ o.group, o.id, want_sg.? });
                if (want_sg) |w| if (o.subgroup.? != w) return result.setMsg("object ({d}, {d}) on subgroup {d}, expected {d}", .{ o.group, o.id, o.subgroup.?, w });
                if (o.priority != DP_PRIORITY) return result.setMsg("object ({d}, {d}) priority {d}", .{ o.group, o.id, o.priority });
                if (o.dgram_eog and (t.markers or o.id != last)) return result.setMsg("datagram ({d}, {d}) sets the End of Group type bit", .{ o.group, o.id });
                if (dp.sub_alias) |al| if (o.alias != al) return result.setMsg("object ({d}, {d}) on alias {d}, SUBSCRIBE_OK said {d}", .{ o.group, o.id, o.alias, al });
                if (o.status == @backingInt(moq_track.ObjectStatus.end_of_group)) {
                    if (!t.isMarker(o.id)) return result.setMsg("unexpected End of Group at ({d}, {d})", .{ o.group, o.id });
                    seen_eog[@intCast(gi)] = true;
                    continue;
                }
                if (o.status != 0) return result.setMsg("object ({d}, {d}) with status {d}", .{ o.group, o.id, o.status });
                if (t.isMarker(o.id)) return result.setMsg("object ({d}, {d}) where End of Group belongs", .{ o.group, o.id });
                const slot = &seen[@intCast(gi)][@intCast(oi)];
                if (slot.*) return result.setMsg("duplicate object ({d}, {d})", .{ o.group, o.id });
                slot.* = true;
                data += 1;
                if (o.len != t.size(o.id)) return result.setMsg("object ({d}, {d}) is {d} bytes, expected {d}", .{ o.group, o.id, o.len, t.size(o.id) });
                if (!o.bytes_ok) return result.setMsg("object ({d}, {d}) payload corrupt", .{ o.group, o.id });
                // A relay may add properties in transit (draft-22 §7.1, §11.2).
                for (want_keys) |want| if (want) |k| if (std.mem.indexOfScalar(?u64, &o.ext_keys, k) == null)
                    return result.setMsg("object ({d}, {d}) lacks property {d}", .{ o.group, o.id, k });
            }
            if (!dp.forward_zero) {
                var missing: usize = 0;
                var first: ?[2]u64 = null;
                for (0..@intCast(t.groups())) |gi| for (0..@intCast(t.objects())) |oi| {
                    const o = t.object(oi);
                    if (t.isMarker(o) or seen[gi][oi]) continue;
                    missing += 1;
                    if (first == null) first = .{ t.group(gi), o };
                };
                if (first) |f| return result.setMsg("missing {d} objects, first ({d}, {d})", .{ missing, f[0], f[1] });
                if (t.markers) for (0..@intCast(t.groups())) |gi| {
                    if (!seen_eog[gi]) return result.setMsg("missing End of Group in group {d}", .{t.group(gi)});
                };
            }
            if (!dp.got_done) return result.setMsg("{d} objects but no PUBLISH_DONE", .{data});
            if (dp.done_status != moq_codes.DONE_TRACK_ENDED) return result.setMsg("PUBLISH_DONE status {d}, expected TRACK_ENDED", .{dp.done_status});
            const unknown = dp.countUnknown();
            if (dp.forward_zero and !unknown and dp.done_count != 0) return result.setMsg("PUBLISH_DONE Stream Count {d}, but nothing was forwarded", .{dp.done_count});
            result.outcome = .pass;
            if (unknown) {
                result.setMsg("{d} objects, PUBLISH_DONE TRACK_ENDED, Stream Count unknown", .{data});
            } else {
                result.setMsg("{d} objects, PUBLISH_DONE TRACK_ENDED, Stream Count {d}", .{ data, dp.done_count });
            }
        }
    };
}

// ─────────────────────────────────────────────────────────────────────
// TAP 14 output and main
// ─────────────────────────────────────────────────────────────────────

// TAP goes to stdout and nothing else does — the runner parses it.
// Diagnostics go through std.debug.print, which is stderr.
fn out(comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    sys.stdout().writeAll(s) catch {};
}

fn reportTap(index: usize, case: TestCase, r: *const Result, relay_url: []const u8) void {
    var buf: [2048]u8 = undefined; // the longest is 1.2 KB, every byte of the relay's escaped
    var w: std.Io.Writer = .fixed(&buf);
    writeTap(&w, index, case, r, relay_url) catch {};
    sys.stdout().writeAll(w.buffered()) catch {};
}

/// The message and the version may be the relay's own words: escaped, they can
/// end neither their string nor their line.
fn writeTap(w: *std.Io.Writer, index: usize, case: TestCase, r: *const Result, relay_url: []const u8) !void {
    switch (r.outcome) {
        .pass => try w.print("ok {d} - {s}\n", .{ index, case.name() }),
        .skip => return w.print("ok {d} - {s} # SKIP {f}\n", .{ index, case.name(), std.zig.fmtString(r.message()) }),
        .fail => try w.print("not ok {d} - {s}\n", .{ index, case.name() }),
    }

    // YAML diagnostics, indented two spaces relative to the test point.
    try w.writeAll("  ---\n");
    try w.print("  duration_ms: {d}\n", .{r.duration_ms});
    if (r.msg_len > 0) try w.print("  message: \"{f}\"\n", .{std.zig.fmtString(r.message())});
    try w.print("  implementation_version: \"quic-zig/{s}\"\n", .{VERSION});
    if (case.specRevision()) |rev| try w.print("  test_spec_revision: {d}\n", .{rev});
    if (r.negotiated_len > 0) {
        try w.writeAll("  sessions:\n    client:\n");
        try w.print("      moqt_version: \"{f}\"\n", .{std.zig.fmtString(r.negotiatedSlice())});
        try w.print("      transport: \"{s}\"\n", .{
            if (std.mem.startsWith(u8, relay_url, "moqt://")) "quic" else "webtransport-h3",
        });
    }
    try w.writeAll("  ...\n");
}

fn envFlag(name: [*:0]const u8) bool {
    const v = sys.getenv(name) orelse return false;
    return std.mem.eql(u8, v, "1") or std.ascii.eqlIgnoreCase(v, "true");
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var relay_url: []const u8 = sys.getenv("RELAY_URL") orelse "https://localhost:4443";
    var only: ?[]const u8 = sys.getenv("TESTCASE");
    var list = false;
    var verbose = envFlag("VERBOSE");
    var tls_disable_verify = envFlag("TLS_DISABLE_VERIFY");
    var only_draft: [1]moq_version.Draft = undefined;
    var drafts: []const moq_version.Draft = moq_version.PREFERRED;

    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--relay") or std.mem.eql(u8, arg, "-r")) {
            if (args.next()) |v| relay_url = v;
        } else if (std.mem.eql(u8, arg, "--test") or std.mem.eql(u8, arg, "-t")) {
            if (args.next()) |v| only = v;
        } else if (std.mem.eql(u8, arg, "--list") or std.mem.eql(u8, arg, "-l")) {
            list = true;
        } else if (std.mem.eql(u8, arg, "--verbose") or std.mem.eql(u8, arg, "-v")) {
            verbose = true;
        } else if (std.mem.eql(u8, arg, "--draft")) {
            if (args.next()) |v| {
                const n = std.fmt.parseInt(u8, v, 10) catch 0;
                only_draft[0] = switch (n) {
                    17 => .draft_17,
                    18 => .draft_18,
                    22 => .draft_22,
                    else => {
                        std.debug.print("unknown draft: {s} (17, 18 or 22)\n", .{v});
                        return 127;
                    },
                };
                drafts = &only_draft;
            }
        } else if (std.mem.eql(u8, arg, "--tls-disable-verify")) {
            tls_disable_verify = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            out("moq-test-client [--relay URL] [--test NAME] [--list] [--verbose]\n" ++
                "                [--tls-disable-verify] [--draft 17|18|22]\n", .{});
            return 0;
        }
    }

    // --list is a plain identifier per line, not TAP.
    if (list) {
        for (ALL_TESTS) |c| out("{s}\n", .{c.name()});
        return 0;
    }

    // An empty TESTCASE from the runner means "all", not a name to match.
    if (only) |o| {
        if (o.len == 0) only = null;
    }

    var selected: [ALL_TESTS.len]TestCase = undefined;
    var selected_len: usize = 0;
    if (only) |name| {
        const c = TestCase.fromName(name) orelse {
            std.debug.print("unknown test case: {s}\n", .{name});
            return 127;
        };
        selected[0] = c;
        selected_len = 1;
    } else {
        for (ALL_TESTS, 0..) |c, i| selected[i] = c;
        selected_len = ALL_TESTS.len;
    }

    var target = Target{
        .locator = moq_url.parse(relay_url) catch |e| {
            out("TAP version 14\n", .{});
            out("Bail out! bad RELAY_URL {s}: {t}\n", .{ relay_url, e });
            return 1;
        },
        .tls_disable_verify = tls_disable_verify,
        .verbose = verbose,
        .drafts = drafts,
    };
    var path_buf: [4096]u8 = undefined;
    target.connect_path = target.locator.connectPath(&path_buf) catch |e| {
        out("TAP version 14\n", .{});
        out("Bail out! bad RELAY_URL {s}: {t}\n", .{ relay_url, e });
        return 1;
    };
    if (std.fmt.bufPrint(&target.authority, "{s}:{d}", .{ target.locator.host, target.locator.port })) |a| {
        target.authority_len = a.len;
    } else |_| {}
    target.addr = resolve(moq_url.bareHost(target.locator.host), target.locator.port) catch |e| {
        out("TAP version 14\n", .{});
        out("Bail out! cannot resolve {s}: {t}\n", .{ target.locator.host, e });
        return 1;
    };

    out("TAP version 14\n", .{});
    out("# moq-test-client v{s}\n", .{VERSION});
    out("# Relay: {s}\n", .{relay_url});
    for (drafts, 0..) |d, i| out("{s}draft-{d}", .{ if (i == 0) "# Offered: " else ", ", d.number() });
    out("\n", .{});
    out("1..{d}\n", .{selected_len});

    var failures: usize = 0;
    for (selected[0..selected_len], 1..) |case, i| {
        var r = Result{};

        switch (target.locator.defaultTransport()) {
            .quic => Runner(.quic).run(alloc, &target, case, &r),
            .webtransport => Runner(.webtransport).run(alloc, &target, case, &r),
        }

        if (r.outcome == .fail) failures += 1;
        reportTap(i, case, &r, relay_url);
    }

    return if (failures == 0) 0 else 1;
}

/// The messages that open a request on a new stream ("Request, First" in
/// draft-22 §9's table) and that the session hands on undecoded.
fn opensRequest(draft: moq_version.Draft, msg_type: u64) bool {
    const rules = moq_version.Rules.of(draft);
    return switch (msg_type) {
        moq_codes.MSG_PUBLISH_NAMESPACE, moq_codes.MSG_FETCH, moq_codes.MSG_TRACK_STATUS => true,
        moq_codes.MSG_SUBSCRIBE_TRACKS => rules.has_subscribe_tracks,
        else => msg_type == rules.subscribe_namespace_code,
    };
}

test "what a relay says stays inside the string that reports it" {
    // A quote and newlines in its reason wrote lines of its own, `ok 1` among
    // them, into what the runner reads.
    const said = "x\"\n  ...\nok 1 - announce-only\n";
    const R = Runner(.quic);
    var results: [3]Result = @splat(.{});
    for (&results) |*r| r.setNegotiated(said);
    var legs: [1]R.Leg = .{.{}};
    legs[0].peer.got_request_error = true;
    legs[0].peer.error_reason_len = said.len;
    @memcpy(legs[0].peer.error_reason[0..said.len], said);
    R.judge(.announce_only, &legs, &results[0]);
    legs[0].peer.onSessionClosed(undefined, 0, 7, said);
    results[1].setMsg("{s}", .{legs[0].peer.fail_reason[0..legs[0].peer.fail_reason_len]});
    setCloseMsg(&results[2], &.init(true, 7, said));

    for (&results) |*r| {
        var buf: [2048]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try writeTap(&w, 1, .announce_only, r, "https://relay.example/");
        try std.testing.expectEqual(@as(usize, 10), std.mem.countScalar(u8, w.buffered(), '\n'));
        const escaped = "x\\\"\\n  ...\\nok 1 - announce-only\\n\"\n";
        try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, w.buffered(), escaped));
    }
}

test "a namespace a relay announces can't write to the terminal" {
    const run = struct {
        fn run() !void {
            var peer: Peer(.quic) = .{ .verbose = true };
            peer.recordNs(&.{"\x1bns"}, false);
        }
    }.run;
    try relay_test.expectEscaped(1, run, .{});
}

test "a relay's long reason is cut short, not lost with the message it is in" {
    const long: [1024]u8 = @splat('r');
    var peer: Peer(.webtransport) = .{};
    peer.onSessionClosed(undefined, 0, 7, &long);
    try std.testing.expect(std.mem.startsWith(u8, peer.fail_reason[0..peer.fail_reason_len], "session closed: code=7 reason=rrr"));

    const unprintable: [64]u8 = @splat(1);
    var r: Result = .{};
    setCloseMsg(&r, &.init(true, 7, &unprintable));
    try std.testing.expect(std.mem.startsWith(u8, r.message(), "connection closed before SETUP: application error 0x7: "));
}

test "the requests a relay can open toward a client" {
    // moq-net and stitcher send SUBSCRIBE_NAMESPACE to every client; left
    // unanswered, each holds a session stream slot.
    for ([_]moq_version.Draft{ .draft_18, .draft_22 }) |d| {
        for ([_]u64{ 0x50, 0x51, 0x16, 0x0D, 0x06 }) |t| try std.testing.expect(opensRequest(d, t));
        for ([_]u64{ 0x11, 0x02, 0x08, 0x0E, 0x0B, 0x10 }) |t| try std.testing.expect(!opensRequest(d, t));
    }
    try std.testing.expect(opensRequest(.draft_17, 0x11));
    try std.testing.expect(!opensRequest(.draft_17, 0x50));
    try std.testing.expect(!opensRequest(.draft_17, 0x51));
}

test "a publisher refuses a SUBSCRIBE for any track but its own" {
    // aiomoqt's relay asks for .session/analytics before routing anything.
    // Served, it took the alias the case's own track then reused, which
    // closes the session with DUPLICATE_TRACK_ALIAS.
    const conn = try relay_test.conn();
    defer relay_test.free(conn);
    var cs: event_loop.ClientSession = .{ .conn = conn };
    var peer: Peer(.quic) = .{ .role = .publisher };
    peer.sess = moq_session.Session(*Peer(.quic)).init(&peer);

    for ([_]struct { sid: u64, ns: []const []const u8, track: []const u8, answer: u64 }{
        .{ .sid = 0, .ns = &.{".session"}, .track = "analytics", .answer = moq_codes.MSG_REQUEST_ERROR },
        .{ .sid = 4, .ns = &TEST_NAMESPACE, .track = "other", .answer = moq_codes.MSG_REQUEST_ERROR },
        .{ .sid = 8, .ns = &TEST_NAMESPACE, .track = TEST_TRACK, .answer = moq_codes.MSG_SUBSCRIBE_OK },
    }) |a| {
        const stream = try conn.streams.getOrCreateStream(a.sid);
        var buf: [256]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeSubscribe(&fbs, .{ .track_namespace = a.ns, .track_name = a.track }, peer.draft);
        peer.onStreamData(&cs, a.sid, buf[0..fbs.seek], false);
        const sent = try moq_msg.parseEnvelope(stream.send.write_buffer.items);
        try std.testing.expectEqual(a.answer, sent.env.type);
        try std.testing.expectEqual(a.answer == moq_codes.MSG_SUBSCRIBE_OK, peer.served_subscribe);
    }
}

test "a refused announcement ends a case that needs it, and says why" {
    // A relay that refused PUBLISH_NAMESPACE left each routing and data case
    // to wait out its deadline, up to 20 s apiece: against oracle-relay the
    // runner killed the client after 13 cases. And the report said only
    // "publisher never got REQUEST_OK".
    const R = Runner(.quic);
    var legs: [2]R.Leg = .{ .{}, .{} };
    var dp: DataPlane = .{ .full_ns = &.{}, .tuple = Tuple.parse(&Scenario.of(.data_subgroup_basic).fields()) };
    legs[0].peer.role = .publisher;
    legs[0].peer.got_request_error = true;
    legs[0].peer.error_code = 1;
    legs[1].peer.role = .subscriber;
    legs[1].peer.dp = &dp;
    for ([_]TestCase{ .announce_subscribe, .data_subgroup_basic }) |case| {
        try std.testing.expect(R.complete(case, &legs));
        var r: Result = .{};
        R.judge(case, &legs, &r);
        try std.testing.expectEqual(.fail, r.outcome);
        try std.testing.expectEqualStrings("PUBLISH_NAMESPACE rejected: code=1 ", r.message());
    }
    // Where the subscriber's answer is the whole point, it still decides.
    var sba: [2]R.Leg = .{ .{}, .{} };
    sba[0].peer.role = .subscriber;
    sba[1].peer.role = .publisher;
    sba[1].peer.got_request_error = true;
    try std.testing.expect(!R.complete(.subscribe_before_announce, &sba));

    // Retention's duplicate publisher may be refused (imquic and moq-rs do):
    // the first publisher still carries the case. Its refusal ends it.
    var rt: [5]R.Leg = @splat(.{});
    for (rt[1..3]) |*l| l.peer.role = .publisher;
    rt[2].peer.got_request_error = true;
    try std.testing.expect(!R.complete(.publish_namespace_multi_publisher_retention, &rt));
    rt[1].peer.got_request_error = true;
    try std.testing.expect(R.complete(.publish_namespace_multi_publisher_retention, &rt));
}

/// A data case whose relay delivered the tuple's whole object set and ended
/// it with TRACK_ENDED, as the runner's data-plane conventions describe it.
fn testDelivered(case: TestCase, dp: *DataPlane, legs: *[2]Runner(.quic).Leg) void {
    const sc = Scenario.of(case);
    dp.* = .{ .full_ns = &.{}, .tuple = Tuple.parse(&sc.fields()), .forward_zero = sc.forward_zero };
    dp.upstream_seen = true;
    dp.upstream_ns_ok = true;
    dp.got_done = true;
    dp.done_status = moq_codes.DONE_TRACK_ENDED;
    const t = dp.tuple;
    if (!dp.forward_zero) for (0..@intCast(t.groups())) |gi| for (0..@intCast(t.objects())) |oi| {
        const o = t.object(oi);
        dp.record(.{
            .alias = 0,
            .group = t.group(gi),
            .subgroup = t.subgroupOf(o),
            .id = o,
            .priority = DP_PRIORITY,
            .status = if (t.isMarker(o)) @backingInt(moq_track.ObjectStatus.end_of_group) else 0,
            .len = if (t.isMarker(o)) 0 else t.size(o),
            .bytes_ok = true,
            .ext_keys = if (t.isMarker(o)) @splat(null) else t.extKeys() ++ @as([PROPERTY_KEYS - 2]?u64, @splat(null)),
        });
    };
    dp.streams_finished = if (dp.forward_zero) 0 else t.streams();
    dp.done_count = dp.streams_finished;
    legs.* = .{ .{}, .{} };
    legs[0].peer.got_request_ok = true;
    legs[1].peer.got_subscribe_ok = true;
    legs[1].peer.dp = dp;
}

fn testVerdict(case: TestCase, legs: *[2]Runner(.quic).Leg) Result {
    var r: Result = .{};
    Runner(.quic).judge(case, legs, &r);
    return r;
}

test "data cases: a relay may report its own Stream Count, or the unknown one" {
    // Runner data-plane conventions: the relay may count its own streams
    // after legal representation changes, or send the sentinel; the object
    // set decides.
    var dp: DataPlane = undefined;
    var legs: [2]Runner(.quic).Leg = undefined;

    testDelivered(.data_subgroup_basic, &dp, &legs);
    dp.done_count = 1;
    try std.testing.expect(dp.drained());
    try std.testing.expectEqual(.pass, testVerdict(.data_subgroup_basic, &legs).outcome);

    for ([_]u64{ UNKNOWN_STREAM_COUNT, std.math.maxInt(u64) }) |unknown| {
        testDelivered(.data_subgroup_basic, &dp, &legs);
        dp.done_count = unknown;
        dp.done_at_ms = nowMs() - DP_GRACE_MS;
        try std.testing.expect(dp.drained());
        try std.testing.expectEqual(.pass, testVerdict(.data_subgroup_basic, &legs).outcome);

        // Set incomplete: keep draining until the deadline.
        dp.objects_len -= 1;
        try std.testing.expect(!dp.drained());
        try std.testing.expectEqual(.fail, testVerdict(.data_subgroup_basic, &legs).outcome);
    }

    // Forward State 0: nothing forwarded, so 0 or unknown, never a count.
    testDelivered(.data_forward_zero, &dp, &legs);
    try std.testing.expectEqual(.pass, testVerdict(.data_forward_zero, &legs).outcome);
    dp.done_count = UNKNOWN_STREAM_COUNT;
    try std.testing.expectEqual(.pass, testVerdict(.data_forward_zero, &legs).outcome);
    dp.done_count = 2;
    try std.testing.expectEqual(.fail, testVerdict(.data_forward_zero, &legs).outcome);
}

test "data cases without markers ignore an End of Group that fits the data" {
    var dp: DataPlane = undefined;
    var legs: [2]Runner(.quic).Leg = undefined;
    const eog = @backingInt(moq_track.ObjectStatus.end_of_group);

    // A status object past the group's last object: allowed.
    testDelivered(.data_subgroup_basic, &dp, &legs);
    dp.record(.{ .alias = 0, .group = 1, .subgroup = 0, .id = 5, .priority = DP_PRIORITY, .status = eog, .len = 0, .bytes_ok = true });
    try std.testing.expectEqual(.pass, testVerdict(.data_subgroup_basic, &legs).outcome);

    // One that ends the group before its last object contradicts the data.
    testDelivered(.data_subgroup_basic, &dp, &legs);
    dp.record(.{ .alias = 0, .group = 1, .subgroup = 0, .id = 3, .priority = DP_PRIORITY, .status = eog, .len = 0, .bytes_ok = true });
    try std.testing.expectEqual(.fail, testVerdict(.data_subgroup_basic, &legs).outcome);

    // The datagram End of Group type: on a group's last object it fits;
    // on (0, 0) it ends group 0 four objects early (moq-net does this).
    testDelivered(.data_datagram, &dp, &legs);
    for (dp.objects[0..dp.objects_len]) |*o| o.dgram_eog = o.id == 4;
    try std.testing.expectEqual(.pass, testVerdict(.data_datagram, &legs).outcome);
    dp.objects[0].dgram_eog = true;
    try std.testing.expectEqual(.fail, testVerdict(.data_datagram, &legs).outcome);

    // Where markers are the case's point, the publisher's form is required.
    testDelivered(.data_datagram_eog, &dp, &legs);
    try std.testing.expectEqual(.pass, testVerdict(.data_datagram_eog, &legs).outcome);
    for (dp.objects[0..dp.objects_len]) |*o| o.dgram_eog = o.id == 4;
    try std.testing.expectEqual(.fail, testVerdict(.data_datagram_eog, &legs).outcome);
}

test "data cases accept End of Track past the last object" {
    // moq-dev's relay ends a finished track with one at the next group.
    var dp: DataPlane = undefined;
    var legs: [2]Runner(.quic).Leg = undefined;
    const eot = @backingInt(moq_track.ObjectStatus.end_of_track);

    for ([_]TestCase{ .data_subgroup_basic, .data_subgroup_per_group_eog }) |case| {
        const t = Tuple.parse(&Scenario.of(case).fields());
        // On the final object it denies data that arrived.
        for ([_]struct { group: u64, id: u64, want: Outcome }{
            .{ .group = t.last_group + 1, .id = 0, .want = .pass },
            .{ .group = t.last_group, .id = t.last_object + 1, .want = .pass },
            .{ .group = t.last_group, .id = t.last_object, .want = .fail },
        }) |at| {
            testDelivered(case, &dp, &legs);
            dp.record(.{ .alias = 0, .group = at.group, .subgroup = 0, .id = at.id, .priority = DP_PRIORITY, .status = eot, .len = 0, .bytes_ok = true });
            try std.testing.expectEqual(at.want, testVerdict(case, &legs).outcome);
        }
    }

    // A payload object out there is still extra data.
    testDelivered(.data_subgroup_basic, &dp, &legs);
    dp.record(.{ .alias = 0, .group = dp.tuple.last_group + 1, .subgroup = 0, .id = 0, .priority = DP_PRIORITY, .status = 0, .len = 4, .bytes_ok = true });
    try std.testing.expectEqual(.fail, testVerdict(.data_subgroup_basic, &legs).outcome);
}

test "data cases ignore properties a relay adds, not ones it drops" {
    // moq-net adds TIMESTAMP (0x10) to every object. Draft-22 lets
    // properties be added in transit (§7.1, §11.2); the publisher's own
    // must still arrive.
    var dp: DataPlane = undefined;
    var legs: [2]Runner(.quic).Leg = undefined;

    testDelivered(.data_subgroup_basic, &dp, &legs);
    for (dp.objects[0..dp.objects_len]) |*o| o.ext_keys = .{ 0x10, null } ++ @as([PROPERTY_KEYS - 2]?u64, @splat(null));
    try std.testing.expectEqual(.pass, testVerdict(.data_subgroup_basic, &legs).outcome);

    testDelivered(.data_extensions, &dp, &legs);
    for (dp.objects[0..dp.objects_len]) |*o| if (o.status == 0) {
        o.ext_keys = @splat(null);
        o.ext_keys[0..3].* = .{ 0x10, 2, 5 };
    };
    try std.testing.expectEqual(.pass, testVerdict(.data_extensions, &legs).outcome);

    // moq-net also drops the test's own two.
    for (dp.objects[0..dp.objects_len]) |*o| if (o.status == 0) {
        o.ext_keys = @splat(null);
        o.ext_keys[0] = 0x10;
    };
    try std.testing.expectEqual(.fail, testVerdict(.data_extensions, &legs).outcome);
}
