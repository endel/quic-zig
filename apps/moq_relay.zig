// MoQ Transport relay, drafts 17, 18 and 22, over WebTransport and native
// QUIC on one port: a connection's ALPN picks — `h3` is WebTransport, with
// the MoQT version chosen by WT-Protocol; `moqt-NN` is native QUIC.
//
// Multi-session relay:
//  - Clients connect, exchange MoQ SETUP
//  - Publishers: PUBLISH on bidi + objects on uni streams
//  - Subscribers: SUBSCRIBE on bidi + receive objects on uni streams
//  - Relay forwards publisher uni streams to matching subscribers with alias remap
//
//   moq-relay (--auth FILE | --open) [--port N] [--cert PATH] [--key PATH]
//
// Publishing takes a token, in the client's SETUP or its request, and FILE has
// which may publish what (`relay_auth.zig`). With --open anyone may.

const std = @import("std");
const fmtString = std.zig.fmtString;
const quic = @import("quic");
const io_compat = @import("quic").io_compat;
const sys = quic.sys;
const event_loop = quic.event_loop;
const tls13 = quic.tls13;
const connection_mod = quic.connection;
const cm = quic.connection_manager;
const wt = quic.webtransport;
const wt_protocol = quic.webtransport_protocol;
const qpack = quic.qpack;

const moq_wire = quic.moq.wire;
const moq_msg = quic.moq.message;
const moq_codes = quic.moq.message_codes;
const moq_obj = quic.moq.object;
const moq_version = quic.moq.version;
const moq_track = quic.moq.track;
const moq_auth = quic.moq.auth;
const Location = moq_track.Location;
const relay_test = @import("relay_test.zig");
const limits = @import("relay_limits.zig");
const claim = limits.claim;
const relay_auth = @import("relay_auth.zig");
const browser_files = @import("browser_files.zig");

pub const std_options: std.Options = .{ .log_level = .err };

// The tables hold small fixed records; what grows with traffic is allocated
// on demand. A closed connection holds its slot until QUIC finishes
// draining, so these bound concurrent-plus-draining peers.
const MAX_CLIENTS: usize = cm.ConnectionManager.DEFAULT_MAX_CONNECTIONS;
const MAX_TRACKS: usize = 1024;
const MAX_SUBS_PER_TRACK: usize = 1024;
/// Publications that may wait behind the one a track has (`Track.standby`).
/// Past this the second to come goes: the first is likeliest the track's own.
const MAX_STANDBY: usize = 4;
/// Above the 100 bidi and 100 uni streams a peer may hold open at once.
const MAX_STREAMS_PER_CLIENT: usize = 512;
const MAX_NAMESPACES: usize = 1024;
const MAX_PENDING_SUBS: usize = 256;
const MAX_NAMESPACE_SUBS: usize = 256;
const MAX_STATUS_FWDS: usize = 32;
const MAX_FETCH_FWDS: usize = 32;
/// Longest the relay waits for a publisher: to turn up for a SUBSCRIBE held
/// for it, whatever that asked (§9.3.4), to answer a FETCH or TRACK_STATUS
/// passed on to it, or to send more of a FETCH it has answered.
const PUBLISHER_WAIT_MS: u64 = 60_000;
/// When a client refused for want of room may ask again (§9.4.2).
const RETRY_MS: u64 = 1000;
const DUMP_HEAD_BYTES: usize = 48; // of an undecodable message, for the log
const NO_RANGE_FILTERS = "Range Filters are not supported";
/// What one stream may have waiting: past this it is refused, not cut short.
/// A control message is at most 64 KiB; a data stream waits only while its
/// alias is unknown.
const MAX_STREAM_BUF: usize = 1024 * 1024;
/// A control message with its type and length.
const MAX_MESSAGE: usize = 8 + 2 + moq_msg.MAX_PAYLOAD_LEN;
const N_CACHED_GROUPS: usize = 2; // number of completed groups retained per track
/// A group past this many bytes is forwarded but not cached: a cache cut
/// mid-object would hand late subscribers a broken stream.
const CACHE_GROUP_SIZE: usize = 1024 * 1024;
/// Unsent bytes on one output stream past which its subscriber is too far
/// behind to go on queueing for (§9.3.3): it loses the subscription.
const MAX_OUT_BACKLOG: usize = 1024 * 1024;
/// What may wait for one client (`limits.backlog`): past this its requests get
/// nothing more from the cache, so no replay, no fill and no FETCH.
const MAX_SUB_BACKLOG: usize = 4 * 1024 * 1024;
/// Past this nothing more is forwarded to it either. What one request takes
/// from the cache, and a group in flight, fit between the two.
const MAX_CLIENT_BACKLOG: usize = MAX_SUB_BACKLOG + (N_CACHED_GROUPS + 1) * CACHE_GROUP_SIZE + MAX_OUT_BACKLOG;
/// How long a data stream naming an alias we don't know yet waits for the
/// control message that establishes it (§11.4.2: "a brief period").
const HELD_STREAM_MS: i128 = 2000;
/// Datagrams waiting the same way (§11.3); past its share of them, a
/// client's oldest goes.
const MAX_HELD_DATAGRAMS: usize = 64;
const HELD_DATAGRAM_SIZE: usize = 1500;
/// Something else than the time that passes decides.
const NOT_YET: i128 = std.math.maxInt(i128);
/// How long an output under a delivery timeout may stay listed once it was all
/// acknowledged, which nothing tells the relay.
const ACKED_MS: i128 = 1000;
/// How long a draining relay gives its clients to leave after GOAWAY.
const DRAIN_MS: u64 = 5000;

/// As `claim`, for a request of client `down` that waits for client `up`: one
/// that never answers can't hold them all either.
fn claimForward(table: anytype, up: usize, down: usize) ?*std.meta.Elem(@TypeOf(table)) {
    if (claim(table, "up_ci", up) == null) return null;
    return claim(table, "down_ci", down);
}

/// `upstream`: a SUBSCRIBE the relay sent a namespace's publisher, whose
/// answer comes back on the same stream. `offer`: a PUBLISH the relay sent
/// a SUBSCRIBE_TRACKS subscriber, answered the same way. `answered`: a
/// request the relay has answered in full and closed its half of; the slot
/// goes once the requester closes its own. `status`: a TRACK_STATUS the relay
/// passed on to a namespace's publisher. `fetch_up`: a FETCH the relay
/// passed on to a track's publisher; `fetch_in`: that publisher's answering
/// FETCH stream.
const StreamRole = enum { control, request, upstream, offer, data, answered, status, fetch_up, fetch_in, unknown };

// One completed (or in-progress) group's worth of object payload bytes cached
// at the relay, with the header the publisher opened the stream with — a late
// subscriber is replayed the same stream under its own track alias.
const CachedGroup = struct {
    valid: bool = false,
    hdr: moq_obj.SubgroupHeader = .{
        .track_alias = 0,
        .group = 0,
        .subgroup = 0,
        .publisher_priority = 128,
        .end_of_group = true,
        .per_object_properties = false,
    },
    payload: std.ArrayListUnmanaged(u8) = .empty,
    /// It outgrew CACHE_GROUP_SIZE, or memory ran out: not to be cached.
    overflowed: bool = false,
    /// It came while its publication stood by: no subscriber was sent it.
    unsent: bool = false,
    /// How far its objects have been read, which is as they arrive: up to
    /// 350,000 fit, too many to go through for a request.
    read: ReadPos = .{},
    count: usize = 0,
    /// Where every MARK_EVERY-th object ends, to start reading from.
    marks: std.ArrayListUnmanaged(Mark) = .empty,

    const MARK_EVERY = 256;
    const Mark = struct {
        pos: usize,
        prev: u64,

        fn isBefore(id: u64, m: Mark) bool {
            return m.prev < id;
        }
    };

    fn bytes(self: *const CachedGroup) []const u8 {
        return self.payload.items;
    }

    fn append(self: *CachedGroup, alloc: std.mem.Allocator, data: []const u8) void {
        if (self.overflowed) return;
        if (self.payload.items.len + data.len > CACHE_GROUP_SIZE) {
            self.overflowed = true;
            return;
        }
        self.payload.appendSlice(alloc, data) catch {
            self.overflowed = true;
            return;
        };
        var it: CachedObjects = .{ .g = self, .at = self.read };
        while (it.next()) |o| {
            self.count += 1;
            if (self.count % MARK_EVERY == 0) self.marks.append(alloc, .{ .pos = it.at.pos, .prev = o.id }) catch {};
        }
        self.read = it.at;
    }

    /// Its objects from `start` on, behind at most MARK_EVERY before it.
    fn from(self: *const CachedGroup, start: Location) CachedObjects {
        const end: CachedObjects = .{ .g = self, .at = self.read };
        const last: Location = .{ .group = self.hdr.group, .object = self.read.prev orelse return end };
        if (last.order(start) == .lt) return end;
        const id = if (self.hdr.group == start.group) start.object else 0;
        const n = std.sort.partitionPoint(Mark, self.marks.items, id, Mark.isBefore);
        var at: ReadPos = .{ .first = self.read.first };
        if (n > 0) {
            at.pos = self.marks.items[n - 1].pos;
            at.prev = self.marks.items[n - 1].prev;
        }
        return .{ .g = self, .at = at };
    }

    /// Empties it for the next group, keeping its buffer.
    fn reset(self: *CachedGroup) void {
        self.valid = false;
        self.overflowed = false;
        self.payload.clearRetainingCapacity();
        self.read = .{};
        self.count = 0;
        self.marks.clearRetainingCapacity();
    }

    fn deinit(self: *CachedGroup, alloc: std.mem.Allocator) void {
        self.payload.deinit(alloc);
        self.marks.deinit(alloc);
        self.* = .{};
    }
};

/// A place in a cached group's bytes, between two objects.
const ReadPos = struct {
    pos: usize = 0,
    /// The group's first object, once one has been read, and the one before
    /// `pos`.
    first: ?u64 = null,
    prev: ?u64 = null,
    /// `prev` was a status: every one there is says that nothing follows it.
    ended: bool = false,
};

/// Objects read out of cached groups, for the tests.
var objects_read: usize = 0;

/// The objects of one cached group, in the order they arrived.
const CachedObjects = struct {
    g: *const CachedGroup,
    at: ReadPos = .{},

    /// Null past the last whole object: a group is cut short at
    /// CACHE_GROUP_SIZE, and the live one is still arriving.
    fn next(self: *CachedObjects) ?moq_obj.SubgroupObject {
        const at = &self.at;
        if (at.ended) return null;
        const data = self.g.bytes()[at.pos..];
        const r = (moq_obj.readSubgroupObject(data, at.prev, self.g.hdr.per_object_properties) catch return null) orelse return null;
        if (@import("builtin").is_test) objects_read += 1;
        at.pos += r.consumed;
        at.prev = r.object.id;
        if (at.first == null) at.first = r.object.id;
        at.ended = r.object.status != 0;
        return r.object;
    }

    /// The next one in [start, end].
    fn nextWithin(self: *CachedObjects, start: Location, end: ?Location) ?moq_obj.SubgroupObject {
        while (self.next()) |o| {
            const at: Location = .{ .group = self.g.hdr.group, .object = o.id };
            if (at.order(start) == .lt) continue;
            return if (within(start, end, at)) o else null;
        }
        return null;
    }

    /// A header without one names the subgroup by its first object.
    fn subgroup(self: *const CachedObjects) u64 {
        return self.g.hdr.subgroup orelse self.at.first orelse 0;
    }
};

/// What a SUBSCRIBE asked for, kept until it is answered.
const SubOpts = struct {
    request_id: u64 = 0,
    forward: bool = true,
    filter: ?moq_msg.Filter = null,
    fill: ?moq_msg.Subscribe.Fill = null,
    priority: u8 = 128,
    descending: bool = false,
    object_timeout_ms: u64 = 0,
    subgroup_timeout_ms: u64 = 0,
    new_group_request: ?u64 = null,

    fn of(s: moq_msg.Subscribe) SubOpts {
        return .{
            .request_id = s.request_id,
            .forward = s.forward orelse true,
            .filter = s.filter,
            .fill = s.fill,
            .priority = s.subscriber_priority orelse 128,
            .descending = (s.group_order orelse .ascending) == .descending,
            .object_timeout_ms = s.object_timeout_ms orelse 0,
            .subgroup_timeout_ms = s.subgroup_timeout_ms orelse 0,
            .new_group_request = s.new_group_request,
        };
    }
};

/// One subscriber of a track.
const Sub = struct {
    client_idx: usize = 0,
    /// Its SUBSCRIBE's, which a joining FETCH names.
    request_id: u64 = 0,
    /// Largest Object when it was answered, or last resumed: where a joining
    /// FETCH ends.
    joined_at: ?Location = null,
    /// draft-22 FILL_PARAMETERS, for once SUBSCRIBE_OK has gone out.
    fill: ?moq_msg.Subscribe.Fill = null,
    /// A fill without a range of its own takes this one.
    filter: ?moq_msg.Filter = null,
    /// What it lets through (§3.3.1), fixed when it is answered or updated.
    start: Location = .{ .group = 0, .object = 0 },
    end: ?Location = null,
    /// SUBSCRIBER_PRIORITY and GROUP_ORDER: how its streams are ranked.
    priority: u8 = 128,
    descending: bool = false,
    /// §5.2 delivery timeouts it asked for, in ms; 0 is none.
    object_timeout_ms: u64 = 0,
    subgroup_timeout_ms: u64 = 0,
    alias: u64 = 0,
    /// Its SUBSCRIBE stream — where its PUBLISH_DONE goes.
    stream_id: u64 = 0,
    /// `Track.gen` of the oldest publication it has been sent from.
    gen: u32 = 0,
    /// Data streams opened for it, for PUBLISH_DONE's Stream Count.
    streams: u64 = 0,
    /// False while its SUBSCRIBE waits on the publisher's answer upstream.
    answered: bool = true,
    /// When it may end, a group past its range having come (`rangePassed`).
    ends_ns: ?i128 = null,
    /// FORWARD (§9.3): 0 keeps the subscription but delivers no objects,
    /// until a REQUEST_UPDATE turns it on.
    forward: bool = true,

    /// Fixes the range its filter gives against the Largest Object `l` it is
    /// answered with. No filter passes everything.
    fn setRange(self: *Sub, l: ?Location) void {
        const zero: Location = .{ .group = 0, .object = 0 };
        const f = self.filter orelse return;
        self.end = null;
        switch (f.type) {
            .latest_object => self.start = if (l) |x| .{ .group = x.group, .object = x.object +| 1 } else zero,
            .next_group_start => self.start = if (l) |x| .{ .group = (x.group +| 1) -| f.relative_groups, .object = 0 } else zero,
            .absolute_start => self.start = f.start orelse zero,
            .absolute_range => {
                self.start = f.start orelse zero;
                self.end = .{ .group = self.start.group +| (f.end_group_delta orelse 0), .object = f.end_object orelse moq_msg.WHOLE_GROUP };
            },
        }
    }

    fn wantsGroup(self: *const Sub, g: u64) bool {
        if (g < self.start.group) return false;
        return if (self.end) |e| g <= e.group else true;
    }

    /// It has no use for anything published before now.
    fn wantsOnlyNew(self: *const Sub) bool {
        const f = self.filter orelse return false;
        return switch (f.type) {
            .latest_object => true,
            .next_group_start => f.relative_groups == 0,
            .absolute_start, .absolute_range => false,
        };
    }

    fn passes(self: *const Sub, at: Location) bool {
        return within(self.start, self.end, at);
    }

    fn pastEnd(self: *const Sub, g: u64) bool {
        return if (self.end) |e| g > e.group else false;
    }

    /// §7's order as the scheduler's send order, higher first: subscriber
    /// priority, then publisher priority, then group in its group order,
    /// lower values first. Always below 0, so a stream without a send order
    /// (control, requests, HTTP/3's own) goes ahead of every one of these.
    fn sendOrder(self: *const Sub, publisher_priority: ?u8, group: u64) i64 {
        const mask: u64 = (1 << 40) - 1;
        const g = group & mask;
        const key: u64 = (@as(u64, self.priority) << 48) | (@as(u64, publisher_priority orelse 128) << 40) |
            (if (self.descending) mask - g else g);
        return -@as(i64, @intCast(key)) - 1;
    }

    /// Whether data held `held_ns` is past its OBJECT_DELIVERY_TIMEOUT.
    fn expiredAfter(self: *const Sub, held_ns: i128) bool {
        return self.object_timeout_ms != 0 and held_ns > @as(i128, self.object_timeout_ms) * std.time.ns_per_ms;
    }
};

/// Writes onto one of a client's streams, small pieces gathered: a send costs
/// more than the few bytes of an object's header. The last ones go with `flush`.
const LinkWriter = struct {
    l: *Link,
    sid: u64,
    buf: [1024]u8 = undefined,
    len: usize = 0,

    pub fn writeAll(self: *LinkWriter, bytes: []const u8) !void {
        if (self.len + bytes.len > self.buf.len) try self.flush();
        if (bytes.len > self.buf.len) return self.l.send(self.sid, bytes);
        @memcpy(self.buf[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }
    pub fn writeByte(self: *LinkWriter, b: u8) !void {
        try self.writeAll(&.{b});
    }
    fn flush(self: *LinkWriter) !void {
        const n = self.len;
        self.len = 0;
        if (n > 0) try self.l.send(self.sid, self.buf[0..n]);
    }
};

/// The most of a publisher's reason that is passed on: it has to fit where a
/// message is written, with the rest of it.
const REASON_MAX = 200;

/// What subscribers get of a publisher's reason: the UTF-8 it should be
/// (draft-22 §8.5), as a strict peer ends its session over anything else.
fn passable(reason: []const u8) []const u8 {
    const most = reason[0..@min(reason.len, REASON_MAX)];
    var n: usize = 0;
    while (n < most.len) {
        const len = std.unicode.utf8ByteSequenceLength(most[n]) catch break;
        if (len > most.len - n or !std.unicode.utf8ValidateSlice(most[n..][0..len])) break;
        n += len;
    }
    return most[0..n];
}

const PendingDone = struct {
    status: u64,
    stream_count: u64,
    by_ns: i128,
    reason_buf: [REASON_MAX]u8 = undefined,
    reason_len: usize = 0,
};

const Track = struct {
    namespace_buf: [256]u8 = undefined,
    namespace_len: usize = 0,
    name_buf: [128]u8 = undefined,
    name_len: usize = 0,
    publisher_idx: ?usize = null,
    pub_alias: u64 = 0,
    /// The bidi stream the publisher's PUBLISH arrived on; its PUBLISH_DONE
    /// comes back on the same one.
    pub_stream_id: ?u64 = null,
    /// The namespace publisher the relay subscribed to on its subscribers'
    /// behalf; `pub_stream_id` is that SUBSCRIBE's stream. Null for a track
    /// its publisher pushed with PUBLISH.
    upstream_idx: ?usize = null,
    /// SUBSCRIBE sent upstream, no answer yet; or, while `pub_stream_id` is
    /// null, still to be sent (`askWaiting`).
    upstream_pending: bool = false,
    /// The NEW_GROUP_REQUEST to send with it.
    new_group_request: ?u64 = null,
    /// Its PUBLISH said FORWARD=0 and nothing has resumed it yet.
    pub_paused: bool = false,
    /// LARGEST_OBJECT from its PUBLISH or our SUBSCRIBE's answer: what the
    /// publisher had before the relay saw any of it.
    upstream_largest: ?Location = null,
    active: bool = false,
    /// Tells its publication from every other the slot has had: a data stream
    /// feeds the cache of the one it began in.
    gen: u32 = 0,
    last_gen: u32 = 0,
    /// The publications other clients' newer ones took the track from, the
    /// newest last. Each goes on as a track without subscribers, until the
    /// newer ones are over and it has the track back (`goBack`).
    standby: std.ArrayListUnmanaged(Track) = .empty,
    /// When one of those was taken over.
    since_ns: i64 = 0,
    /// Grown on demand up to MAX_SUBS_PER_TRACK; the first `sub_count` live.
    subs: []Sub = &.{},
    sub_count: usize = 0,
    /// When the next of them may end; NOT_YET while its streams keep it.
    ends_ns: ?i128 = null,

    // Completed groups cached for late subscribers.
    cached: [N_CACHED_GROUPS]CachedGroup = @splat(.{}),
    next_cache_idx: usize = 0,
    // The live group being assembled from the publisher's current stream.
    live: CachedGroup = .{},
    /// The stream feeding `live`. A newer group's stream takes it over; the
    /// one it displaces goes uncached rather than mixed into the newer one.
    live_owner: ?StreamRef = null,
    /// The publisher's PUBLISH_DONE, while data streams it counts are still
    /// on their way (`publicationDone`).
    done: ?PendingDone = null,
    /// This publication's data streams that have closed, FIN or reset: what
    /// PUBLISH_DONE's Stream Count is compared with.
    streams_closed: u64 = 0,

    fn ownsLive(self: *const Track, ci: usize, sid: u64) bool {
        const o = self.live_owner orelse return false;
        return o.ci == ci and o.sid == sid;
    }

    /// Room for one more subscriber; false at MAX_SUBS_PER_TRACK. Moves
    /// `subs`, so no *Sub outlives it.
    fn reserveSub(self: *Track, alloc: std.mem.Allocator) bool {
        if (self.sub_count < self.subs.len) return true;
        if (self.subs.len >= MAX_SUBS_PER_TRACK) return false;
        const n = @min(MAX_SUBS_PER_TRACK, @max(4, self.subs.len * 2));
        self.subs = alloc.realloc(self.subs, n) catch return false;
        return true;
    }

    /// Whether one more subscription by client `ci` is within its share.
    fn hasShareFor(self: *const Track, ci: usize) bool {
        var own: usize = 0;
        for (self.subs[0..self.sub_count]) |sub| own += @intFromBool(sub.client_idx == ci);
        return limits.withinShare(own, MAX_SUBS_PER_TRACK - self.sub_count);
    }

    /// The stream of client `ci`'s PUBLISH for it, standing by included.
    fn publishOf(self: *const Track, ci: usize) ?u64 {
        if (self.publisher_idx == ci and self.upstream_idx == null) return self.pub_stream_id;
        return for (self.standby.items) |*t| {
            if (t.publishOf(ci)) |sid| break sid;
        } else null;
    }

    /// Someone publishes it, or has been or is about to be asked to.
    fn hasPublisher(self: *const Track) bool {
        return self.publisher_idx != null or self.upstream_pending;
    }

    /// The client whose share the slot comes out of: who pushed the track, or
    /// for one the relay asked for, the first still subscribed.
    fn holder(self: *const Track) ?usize {
        if (self.upstream_idx == null) if (self.publisher_idx) |ci| return ci;
        return if (self.sub_count > 0) self.subs[0].client_idx else null;
    }

    fn removeSub(self: *Track, si: usize) void {
        self.sub_count -= 1;
        self.subs[si] = self.subs[self.sub_count];
    }

    /// Nobody publishes it and nobody wants it: the slot goes back.
    fn reapIfIdle(self: *Track) void {
        if (self.publisher_idx == null and self.upstream_idx == null and self.sub_count == 0) self.active = false;
    }

    fn matchesNsName(self: *const Track, ns: []const u8, name: []const u8) bool {
        return std.mem.eql(u8, self.namespace_buf[0..self.namespace_len], ns) and
            std.mem.eql(u8, self.name_buf[0..self.name_len], name);
    }

    // Forget everything the departed publisher left behind. The cache exists
    // so a late subscriber joins mid-broadcast without waiting for the next
    // group — but once the publisher is gone there is no broadcast, and
    // replaying it hands the next subscriber content from a session that has
    // already ended. moq-rs's test client catches this as
    // `publish-track-subscribe` receiving `publish-track-only`'s payload.
    fn dropPublisherState(self: *Track, alloc: std.mem.Allocator) void {
        self.last_gen +%= 1;
        self.gen = self.last_gen;
        self.publisher_idx = null;
        self.pub_alias = 0;
        self.pub_stream_id = null;
        self.pub_paused = false;
        self.upstream_largest = null;
        self.upstream_idx = null;
        self.upstream_pending = false;
        self.new_group_request = null;
        self.dropCache(alloc);
        self.done = null;
        self.streams_closed = 0;
    }

    fn dropCache(self: *Track, alloc: std.mem.Allocator) void {
        for (&self.cached) |*g| g.deinit(alloc);
        self.next_cache_idx = 0;
        self.live.deinit(alloc);
        self.live_owner = null;
    }

    /// Its publication goes to `standby`, where there is room for it. Only the
    /// first there has a cache.
    fn setAside(self: *Track, alloc: std.mem.Allocator) void {
        var was = self.*;
        was.subs = &.{};
        was.sub_count = 0;
        was.ends_ns = null;
        was.standby = .empty;
        was.since_ns = sys.nanoTimestamp();
        self.cached = @splat(.{});
        self.live = .{};
        if (self.standby.items.len > 0) {
            was.upstream_largest = was.largest();
            was.dropCache(alloc);
        }
        self.standby.appendAssumeCapacity(was);
        self.dropPublisherState(alloc);
    }

    /// Its publication is over, and the last of `standby` takes the place.
    fn takeBack(self: *Track, alloc: std.mem.Allocator) void {
        var last = self.standby.pop().?;
        self.dropPublisherState(alloc);
        last.last_gen = self.last_gen;
        last.subs = self.subs;
        last.sub_count = self.sub_count;
        last.standby = self.standby;
        self.* = last;
    }

    fn deinit(self: *Track, alloc: std.mem.Allocator) void {
        for (self.standby.items) |*t| t.deinit(alloc);
        self.standby.deinit(alloc);
        self.standby = .empty;
        self.dropPublisherState(alloc);
        alloc.free(self.subs);
        self.subs = &.{};
        self.sub_count = 0;
    }

    /// The live group, finished, takes the oldest cache entry's place.
    fn cacheLive(self: *Track, alloc: std.mem.Allocator) void {
        const slot = &self.cached[self.next_cache_idx];
        slot.deinit(alloc);
        slot.* = self.live;
        slot.valid = true;
        self.live = .{};
        self.next_cache_idx = (self.next_cache_idx + 1) % N_CACHED_GROUPS;
    }

    /// The cached groups and the one arriving, lowest group first.
    fn heldGroups(self: *const Track, out: *[N_CACHED_GROUPS + 1]*const CachedGroup) []*const CachedGroup {
        var n = self.cachedInOrder(out[0..N_CACHED_GROUPS]);
        if (self.live_owner != null and !self.live.overflowed and self.live.bytes().len > 0) {
            out[n] = &self.live;
            n += 1;
        }
        std.mem.sort(*const CachedGroup, out[0..n], {}, struct {
            fn lt(_: void, a: *const CachedGroup, b: *const CachedGroup) bool {
                return a.hdr.group < b.hdr.group;
            }
        }.lt);
        return out[0..n];
    }

    /// §3.1.4 Largest Object: the larger of what the publisher reported and
    /// what the relay has received (§9.20.17).
    fn largest(self: *const Track) ?Location {
        var held: [N_CACHED_GROUPS + 1]*const CachedGroup = undefined;
        var best: ?Location = self.upstream_largest;
        for (self.heldGroups(&held)) |g| {
            const at: Location = .{ .group = g.hdr.group, .object = g.read.prev orelse continue };
            if (best == null or at.order(best.?) == .gt) best = at;
        }
        return best;
    }

    /// The lowest Location the relay holds.
    fn firstHeld(self: *const Track) ?Location {
        var held: [N_CACHED_GROUPS + 1]*const CachedGroup = undefined;
        for (self.heldGroups(&held)) |g| {
            return .{ .group = g.hdr.group, .object = g.read.first orelse continue };
        }
        return null;
    }

    /// Whether it holds a group of the range `sub` asked for.
    fn holdsAnyFor(self: *const Track, sub: *const Sub) bool {
        var held: [N_CACHED_GROUPS + 1]*const CachedGroup = undefined;
        for (self.heldGroups(&held)) |g| if (sub.wantsGroup(g.hdr.group)) return true;
        return false;
    }

    /// Whether the cache reaches back to `start`; what it holds from there
    /// on is taken as whole.
    fn holdsFrom(self: *const Track, start: Location) bool {
        const h = self.firstHeld() orelse return false;
        return h.order(start) != .gt;
    }

    // Iterate cached groups from oldest to newest.
    fn cachedInOrder(self: *const Track, out: *[N_CACHED_GROUPS]*const CachedGroup) usize {
        var count: usize = 0;
        // Start at next_cache_idx (oldest slot) and walk forward.
        var i: usize = 0;
        while (i < N_CACHED_GROUPS) : (i += 1) {
            const idx = (self.next_cache_idx + i) % N_CACHED_GROUPS;
            if (self.cached[idx].valid) {
                out[count] = &self.cached[idx];
                count += 1;
            }
        }
        return count;
    }
};

/// One client's transport: its WebTransport session's streams, or, for a
/// native-QUIC client, the connection's own.
const Link = struct {
    s: event_loop.Session,
    raw: bool,
    wt_session_id: u64,

    fn backlog(self: *const Link) u64 {
        return limits.backlog(self.s.entry.conn);
    }
    fn send(self: *Link, stream_id: u64, bytes: []const u8) !void {
        return if (self.raw) self.s.writeStream(stream_id, bytes) else self.s.sendStreamData(stream_id, bytes);
    }
    fn openUni(self: *Link) !u64 {
        return self.openUniOrdered(null);
    }
    fn openUniOrdered(self: *Link, send_order: ?i64) !u64 {
        if (!self.raw) return self.s.openUniStream(self.wt_session_id, send_order);
        const sid = try self.s.openQuicUniStream();
        if (self.s.entry.conn.streams.send_streams.get(sid)) |ss| ss.send_order = send_order;
        return sid;
    }
    /// Every byte and the FIN acknowledged: "all data committed" (§5.2). A
    /// stream already reclaimed is.
    fn committed(self: *Link, stream_id: u64) bool {
        const ss = self.s.entry.conn.streams.send_streams.get(stream_id) orelse return true;
        return ss.fin_acked;
    }
    /// The client reset or stopped the request on this stream, whether or not
    /// the relay has been told yet.
    fn cancelled(self: *const Link, stream_id: u64) bool {
        const st = self.s.entry.conn.streams.getStream(stream_id) orelse return true;
        return st.recv.reset_err != null or st.send.peer_stop_sending != null;
    }
    /// As above, or it has sent its last on it.
    fn ended(self: *const Link, stream_id: u64) bool {
        const st = self.s.entry.conn.streams.getStream(stream_id) orelse return true;
        return self.cancelled(stream_id) or st.recv.sorter.fin_offset != null;
    }
    fn openBidi(self: *Link) !u64 {
        return if (self.raw) self.s.openStream() else self.s.openBidiStream(self.wt_session_id, null);
    }
    /// The first bytes on a stream just opened. One that can't have them is
    /// reset, as nothing later would end it.
    fn begin(self: *Link, stream_id: u64, bytes: []const u8) !void {
        self.send(stream_id, bytes) catch |e| {
            self.reset(stream_id, moq_codes.STREAM_RESET_INTERNAL_ERROR);
            self.stopSending(stream_id, moq_codes.STREAM_RESET_INTERNAL_ERROR);
            return e;
        };
    }
    fn finish(self: *Link, stream_id: u64) void {
        if (self.raw) self.s.closeQuicStream(stream_id) else self.s.closeStream(stream_id);
    }
    fn reset(self: *Link, stream_id: u64, code: u64) void {
        if (self.raw) self.s.resetQuicStream(stream_id, code) else self.s.resetStream(stream_id, @truncate(code));
    }
    /// Resets a stream that can't be finished, once the client has what was
    /// written to it: a plain reset takes back all it hasn't got yet.
    fn cutShort(self: *Link, stream_id: u64, code: u64) void {
        const ss = self.s.entry.conn.streams.send_streams.get(stream_id) orelse return;
        ss.resetAt(if (self.raw) code else wt.appErrorCodeToH3(@truncate(code)), ss.write_offset);
        self.s.entry.wake();
    }
    fn stopSending(self: *Link, stream_id: u64, code: u64) void {
        if (self.raw) {
            // A peer's uni stream has only a receive half, not in getStream.
            if (self.s.entry.conn.streams.getRecvStream(stream_id)) |rs| rs.stopSending(code);
            self.s.entry.wake();
        } else self.s.stopSending(stream_id, @truncate(code));
    }
    /// The relay has asked for no more of it.
    fn stopped(self: *const Link, stream_id: u64) bool {
        const rs = self.s.entry.conn.streams.getRecvStream(stream_id) orelse return false;
        return rs.stop_sending_err != null;
    }
    fn datagram(self: *Link, bytes: []const u8) !void {
        return if (self.raw) self.s.sendQuicDatagram(bytes) else self.s.sendDatagram(self.wt_session_id, bytes);
    }
    /// Ends the MoQ session with an application error: the WT session, or
    /// the whole connection for native QUIC, where they are one and the same.
    fn closeWithError(self: *Link, code: u64, reason: []const u8) void {
        if (self.raw) {
            self.s.entry.conn.close(code, reason);
            self.s.entry.wake();
        } else {
            self.s.closeSessionWithError(self.wt_session_id, @intCast(code), reason) catch self.s.closeSession(self.wt_session_id);
        }
    }
};

/// Stream `sid` of client `ci`.
const StreamRef = struct { ci: usize, sid: u64 };

/// What feeds one of a client's streams: a publisher's data stream, for the
/// client's subscription requested on `sub_sid`.
const Feed = struct { from: StreamRef, sub_sid: u64 };

const Client = struct {
    active: bool = false,
    entry: ?*cm.ConnEntry = null,
    /// Tells it from whoever had the slot before.
    serial: u64 = 0,
    /// Native QUIC (`moqt-NN` ALPN) rather than a WebTransport session.
    raw: bool = false,
    /// Negotiated on the CONNECT. A peer that offers nothing gets
    /// draft-17, which is what the demo pages speak.
    draft: moq_version.Draft = .draft_17,
    wt_session_id: u64 = 0,
    control_out: ?u64 = null,
    setup_sent: bool = false,
    setup_received: bool = false,
    /// What its SETUP lets it publish, where that takes a token.
    held_tokens: relay_auth.Held = .{},
    next_alias: u64 = 1,
    /// Requests the relay originates: odd, as the server's are.
    next_request_id: u64 = 1,
    /// Set by findOrCreateClient; a slot nobody set up allocates nothing.
    alloc: std.mem.Allocator = std.mem.Allocator.failing,
    /// The streams the relay keeps state for, up to MAX_STREAMS_PER_CLIENT.
    streams: std.AutoArrayHashMapUnmanaged(u64, *StreamSlot) = .empty,
    /// Those of them whose header waits for its alias, by when they came.
    held: std.DoublyLinkedList = .{},
    /// The outputs of others' data streams it has open, by their stream:
    /// `FwdState.outs` from this end.
    fed: std.AutoArrayHashMapUnmanaged(u64, Feed) = .empty,

    fn slotOf(self: *const Client, sid: u64) ?*StreamSlot {
        return self.streams.get(sid);
    }

    /// Null when the client already has MAX_STREAMS_PER_CLIENT, or memory
    /// ran out: the caller refuses the stream.
    fn findOrAddSlot(self: *Client, sid: u64) ?*StreamSlot {
        if (self.streams.get(sid)) |sl| return sl;
        if (self.streams.count() >= MAX_STREAMS_PER_CLIENT) return null;
        const sl = self.alloc.create(StreamSlot) catch return null;
        sl.* = .{ .sid = sid };
        self.streams.put(self.alloc, sid, sl) catch {
            self.alloc.destroy(sl);
            return null;
        };
        return sl;
    }

    fn setRole(self: *Client, sid: u64, role: StreamRole) void {
        if (self.findOrAddSlot(sid)) |sl| sl.role = role;
    }
    fn getRole(self: *Client, sid: u64) StreamRole {
        return if (self.streams.get(sid)) |sl| sl.role else .unknown;
    }
    fn buffer(self: *Client, sid: u64) ?*StreamBuf {
        return if (self.findOrAddSlot(sid)) |sl| &sl.buf else null;
    }
    /// Drops `n` bytes from the front of a stream's buffer, unless handling
    /// them has emptied it or freed its slot.
    fn consume(self: *Client, sid: u64, n: usize) void {
        if (self.slotOf(sid)) |sl| sl.buf.consume(@min(n, sl.buf.len()));
    }
    fn clearSlot(self: *Client, sid: u64) void {
        const kv = self.streams.fetchSwapRemove(sid) orelse return;
        self.letGo(kv.value);
        kv.value.deinit(self.alloc);
        self.alloc.destroy(kv.value);
    }
    /// Its stream waits for its alias no longer.
    fn letGo(self: *Client, sl: *StreamSlot) void {
        if (sl.fwd.held_since_ns == 0) return;
        self.held.remove(&sl.held);
        sl.fwd.held_since_ns = 0;
    }
    /// What still comes on the stream goes nowhere.
    fn ignore(self: *Client, sl: *StreamSlot) void {
        self.letGo(sl);
        sl.buf.reset();
        sl.role = .answered;
    }

    fn deinit(self: *Client) void {
        for (self.streams.values()) |sl| {
            sl.deinit(self.alloc);
            self.alloc.destroy(sl);
        }
        self.streams.deinit(self.alloc);
        self.fed.deinit(self.alloc);
        self.* = .{};
    }
};

/// What the relay keeps for one of a client's streams.
const StreamSlot = struct {
    sid: u64,
    role: StreamRole = .unknown,
    buf: StreamBuf = .{},
    fwd: FwdState = .{},
    /// The peer has sent its FIN.
    fin_seen: bool = false,
    /// The one request a peer's bidi stream carries has come.
    requested: bool = false,
    /// The track it subscribes to, by either end's request: `findSub`.
    track_idx: ?usize = null,
    /// Of a request the relay passed on: the client it is for, until it is
    /// accepted or its stream has closed.
    asker: ?struct { ci: usize, serial: u64 } = null,
    /// Its place in `Client.held`, while `fwd.held_since_ns` is set.
    held: std.DoublyLinkedList.Node = .{},

    fn ofHeld(node: *std.DoublyLinkedList.Node) *StreamSlot {
        return @alignCast(@fieldParentPtr("held", node));
    }

    fn deinit(self: *StreamSlot, alloc: std.mem.Allocator) void {
        self.buf.deinit(alloc);
        alloc.free(self.fwd.outs);
        self.fwd.resyncs.deinit(alloc);
    }
};

/// A stream's bytes not yet dealt with, growing with them up to
/// MAX_STREAM_BUF.
const StreamBuf = struct {
    data: std.ArrayListUnmanaged(u8) = .empty,

    fn append(self: *StreamBuf, alloc: std.mem.Allocator, bytes: []const u8) error{ StreamTooLarge, OutOfMemory }!void {
        if (self.data.items.len + bytes.len > MAX_STREAM_BUF) return error.StreamTooLarge;
        try self.data.appendSlice(alloc, bytes);
    }
    fn reset(self: *StreamBuf) void {
        self.data.clearRetainingCapacity();
    }
    fn slice(self: *const StreamBuf) []const u8 {
        return self.data.items;
    }
    fn len(self: *const StreamBuf) usize {
        return self.data.items.len;
    }
    /// Drops the first `n` bytes, which have been dealt with.
    fn consume(self: *StreamBuf, n: usize) void {
        const rest = self.data.items[n..];
        std.mem.copyForwards(u8, self.data.items[0..rest.len], rest);
        self.data.items.len = rest.len;
    }
    fn deinit(self: *StreamBuf, alloc: std.mem.Allocator) void {
        self.data.deinit(alloc);
    }
};

// Per-input-stream forwarding state: remembers output streams to subscribers
// so we can forward incrementally as publisher data arrives (no need to wait
// for FIN).
const FwdState = struct {
    active: bool = false,
    header_parsed: bool = false,
    group: u64 = 0,
    forwarded_pos: usize = 0, // byte offset in publisher stream (after subgroup header)
    track_idx: ?usize = null,
    track_gen: u32 = 0,
    /// The subscribers' streams this one feeds, grown on demand; the first
    /// `out_count` are live.
    outs: []Out = &.{},
    out_count: usize = 0,
    /// Set while the header names an alias nothing has established yet.
    held_since_ns: i128 = 0,
    /// The outputs still catching up, kept apart: they are few and brief,
    /// and `outs` is walked for every chunk.
    resyncs: std.ArrayListUnmanaged(Resync) = .empty,

    /// `timeout_ms`: its subscription's SUBGROUP_DELIVERY_TIMEOUT.
    /// `resyncing`: written from its entry in `resyncs`, not sent the
    /// stream's bytes.
    const Out = struct { sid: u64, sub_ci: usize, timeout_ms: u64 = 0, resyncing: bool = false };

    /// An output opened after the group's stream had begun. The bytes that
    /// follow name each object by its distance from the one before, which
    /// this subscriber never saw, so it is written whole objects from the
    /// live cache until it has caught up, and takes the bytes from then on.
    const Resync = struct {
        ci: usize,
        sid: u64,
        /// How far it has read the live cache.
        it: CachedObjects,
        /// The last object written, which the next is written against.
        sent: ?u64 = null,
        hdr_sent: bool = false,
        /// The subscriber's, copied: a track's subscribers move.
        alias: u64,
        start: Location,
        end: ?Location,

        /// The live group's header, naming its subgroup outright unless the
        /// stream starts at the subgroup's first object.
        fn sendHeader(self: *Resync, l: *Link, live: moq_obj.SubgroupHeader, draft: moq_version.Draft, from_start: bool) !void {
            var h = live;
            if (!from_start) {
                h.subgroup = self.it.subgroup();
                h.first_object = false;
            }
            try sendSubgroupHeader(l, self.sid, h, self.alias, draft);
            self.hdr_sent = true;
        }
    };

    fn indexOf(self: *const FwdState, sub_ci: usize, sid: u64) ?usize {
        for (self.outs[0..self.out_count], 0..) |o, i| if (o.sub_ci == sub_ci and o.sid == sid) return i;
        return null;
    }

    fn resyncOf(self: *const FwdState, sub_ci: usize, sid: u64) ?usize {
        for (self.resyncs.items, 0..) |rs, i| if (rs.ci == sub_ci and rs.sid == sid) return i;
        return null;
    }
};

/// A namespace a client advertised with PUBLISH_NAMESPACE. A track under
/// an announced prefix can be subscribed to before its publisher opens it;
/// anything else does not exist here.
const AnnouncedNamespace = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,
    client_idx: usize = 0,
    /// The PUBLISH_NAMESPACE (or PUBLISH) request stream; resetting it
    /// withdraws the namespace (§3.3.3).
    stream_id: u64 = 0,
    /// Registration order: of two announcers, the newer is routed to.
    seq: u64 = 0,
    /// Implied by a PUBLISH rather than announced: its stream's FIN ends a
    /// publication, which PUBLISH_DONE says, not a namespace.
    via_publish: bool = false,
    active: bool = false,

    fn key(self: *const AnnouncedNamespace) []const u8 {
        return self.buf[0..self.len];
    }
};

/// A SUBSCRIBE_NAMESPACE or SUBSCRIBE_TRACKS: this client wants to hear
/// about every namespace (NAMESPACE) or every track (PUBLISH) under a
/// prefix, the ones already here and the ones that arrive later (§6.1).
/// draft-17 asked for either or both in one message.
const NamespaceSub = struct {
    prefix_buf: [256]u8 = undefined,
    prefix_len: usize = 0,
    client_idx: usize = 0,
    stream_id: u64 = 0,
    namespaces: bool = true,
    tracks: bool = false,
    /// FORWARD on the request, copied into each PUBLISH it yields (§10.19).
    forward: bool = true,
    /// Overlap is checked within one space: draft-18's two messages each
    /// have their own (§10.19), draft-17's one message has one.
    space: enum { legacy, namespaces, tracks } = .legacy,
    active: bool = false,

    fn prefix(self: *const NamespaceSub) []const u8 {
        return self.prefix_buf[0..self.prefix_len];
    }
};

/// A SUBSCRIBE for an unannounced namespace, held open because the
/// subscriber sent a non-zero RENDEZVOUS_TIMEOUT (§9.3.4).
const PendingSub = struct {
    ns_buf: [256]u8 = undefined,
    ns_len: usize = 0,
    name_buf: [128]u8 = undefined,
    name_len: usize = 0,
    client_idx: usize = 0,
    stream_id: u64 = 0,
    deadline_ns: i128 = 0,
    opts: SubOpts = .{},
    active: bool = false,
};

/// A FETCH passed to the track's publisher for Locations the relay doesn't
/// hold, and whose it was.
const FetchFwd = struct {
    active: bool = false,
    up_ci: usize = 0,
    /// Our FETCH's stream, and the publisher's FETCH stream answering it.
    up_sid: u64 = 0,
    up_request_id: u64 = 0,
    up_data: ?u64 = null,
    down_ci: usize = 0,
    down_sid: u64 = 0,
    down_request_id: u64 = 0,
    /// Put off by each sign of the publisher.
    deadline_ns: i128 = 0,
    /// Our FETCH stream to the requester, until it is finished.
    out: ?u64 = null,
    /// Every object is passed on: only the answer is still to come.
    delivered: bool = false,
    /// FETCH_OK or REQUEST_ERROR passed down.
    answered: bool = false,
    /// A subscription's fill (§3.4.1): neither answer goes down, and a
    /// failure is the fill stream reset.
    fill: bool = false,
    /// Fetch objects are re-encoded only between drafts that write them
    /// differently.
    up_cursor: moq_obj.FetchCursor = .{ .deltas = true },
    down_cursor: moq_obj.FetchCursor = .{ .deltas = true },
};

/// The server's drain state and stop, without naming its type: it is
/// generic over the handler that holds this.
const ServerCtl = struct {
    ctx: *anyopaque,
    draining: *const fn (*anyopaque) bool,
    drained: *const fn (*anyopaque) bool,
    stop: *const fn (*anyopaque) void,

    fn of(comptime S: type, server: *S) ServerCtl {
        const G = struct {
            fn draining(c: *anyopaque) bool {
                return @as(*S, @ptrCast(@alignCast(c))).draining;
            }
            fn drained(c: *anyopaque) bool {
                return @as(*S, @ptrCast(@alignCast(c))).isDrained();
            }
            fn stop(c: *anyopaque) void {
                @as(*S, @ptrCast(@alignCast(c))).stop();
            }
        };
        return .{ .ctx = server, .draining = G.draining, .drained = G.drained, .stop = G.stop };
    }
};

/// An output stream's SUBGROUP_DELIVERY_TIMEOUT, running.
const Deadline = struct { ci: usize, sid: u64, at_ns: i128 };

/// A TRACK_STATUS passed to the namespace's publisher, and whose it was.
const StatusFwd = struct {
    active: bool = false,
    up_ci: usize = 0,
    up_sid: u64 = 0,
    down_ci: usize = 0,
    down_sid: u64 = 0,
    deadline_ns: i128 = 0,
};

const HeldDatagram = struct {
    active: bool = false,
    client_idx: usize = 0,
    since_ns: i128 = 0,
    len: usize = 0,
    data: [HELD_DATAGRAM_SIZE]u8 = undefined,
};

const RelayHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    /// Also take native-QUIC MoQT on the same port; see the header.
    pub const raw_quic = true;

    /// Everything that grows with traffic: stream buffers, caches,
    /// subscriber lists. Must reuse what it is given back (no arena).
    alloc: std.mem.Allocator = std.mem.Allocator.failing,
    /// Who may publish what; null is anyone, anything.
    grants: ?*const relay_auth.Grants = null,
    clients: [MAX_CLIENTS]Client = @splat(.{}),
    clients_seen: u64 = 0,
    tracks: [MAX_TRACKS]Track = @splat(.{}),
    track_count: usize = 0,
    namespaces: [MAX_NAMESPACES]AnnouncedNamespace = @splat(.{}),
    pending: [MAX_PENDING_SUBS]PendingSub = @splat(.{}),
    ns_subs: [MAX_NAMESPACE_SUBS]NamespaceSub = @splat(.{}),
    ns_seq: u64 = 0,
    held_dgrams: [MAX_HELD_DATAGRAMS]HeldDatagram = @splat(.{}),
    status_fwds: [MAX_STATUS_FWDS]StatusFwd = @splat(.{}),
    fetch_fwds: [MAX_FETCH_FWDS]FetchFwd = @splat(.{}),
    /// Output streams under a SUBGROUP_DELIVERY_TIMEOUT, waiting to be
    /// all acknowledged.
    deadlines: std.ArrayListUnmanaged(Deadline) = .empty,
    /// Some track's SUBSCRIBE waits its turn to go upstream.
    asks_waiting: bool = false,
    /// When the first of all that ends by a time does. A pass before then has
    /// none of it to look at.
    due_ns: ?i64 = null,
    /// Set by main, so a drain can send GOAWAY and stop the server.
    server: ?ServerCtl = null,
    goaway_sent: bool = false,
    drain_deadline_ns: i64 = 0,

    pub fn deinit(self: *RelayHandler) void {
        for (&self.clients) |*c| c.deinit();
        for (&self.tracks) |*t| t.deinit(self.alloc);
        self.deadlines.deinit(self.alloc);
    }

    pub fn onPass(self: *RelayHandler, now_ns: i64) ?i64 {
        if (self.asks_waiting) self.askWaiting();
        if (self.due_ns) |at| if (now_ns >= at) self.endDue(now_ns);
        const drain_ns = self.drain(now_ns) orelse return self.due_ns;
        return @min(drain_ns, self.due_ns orelse drain_ns);
    }

    /// The time `ms` from now. A pass comes then, to end what was to be over.
    fn dueIn(self: *RelayHandler, ms: i128) i128 {
        const at = sys.nanoTimestamp() + ms * std.time.ns_per_ms;
        self.dueBy(at);
        return at;
    }

    fn dueBy(self: *RelayHandler, at_ns: i128) void {
        const at = std.math.cast(i64, at_ns) orelse return; // in 292 years
        self.due_ns = @min(self.due_ns orelse at, at);
    }

    /// Ends whatever has had its time. What hasn't says when it will have.
    fn endDue(self: *RelayHandler, now: i128) void {
        self.due_ns = null;
        self.expireHeld(now);
        self.checkDeadlines(now);
        self.expireForwards(now);
        for (self.tracks[0..self.track_count]) |*t| {
            if (!t.active) continue;
            if (t.done) |p| {
                if (now >= p.by_ns) {
                    std.debug.print("[relay] PUBLISH_DONE: {d} of {d} streams closed in time\n", .{ t.streams_closed, p.stream_count });
                    self.endPending(t);
                    continue;
                }
                self.dueBy(p.by_ns);
            }
            if (t.ends_ns) |at| {
                if (now >= at) self.endRanges(t, now);
                self.dueBy(t.ends_ns orelse continue);
            }
        }
        for (&self.pending) |*p| {
            if (!p.active) continue;
            if (now < p.deadline_ns) {
                self.dueBy(p.deadline_ns);
                continue;
            }
            p.active = false;
            self.failRequest(p.client_idx, p.stream_id, moq_codes.ERR_TIMEOUT, "rendezvous timeout");
        }
    }

    /// A drain (SIGTERM): GOAWAY to every client, once, on its control
    /// stream; then stop when they have all gone, or after DRAIN_MS. A
    /// native-QUIC client hears nothing else: HTTP/3's GOAWAY is not its.
    fn drain(self: *RelayHandler, now_ns: i64) ?i64 {
        const server = self.server orelse return null;
        if (!server.draining(server.ctx)) return null;
        if (!self.goaway_sent) {
            self.goaway_sent = true;
            self.drain_deadline_ns = now_ns + @as(i64, DRAIN_MS) * std.time.ns_per_ms;
            var buf: [32]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            moq_msg.writeGoaway(&fbs, .{ .timeout_ms = DRAIN_MS }) catch return null;
            var n: usize = 0;
            for (&self.clients, 0..) |*c, ci| {
                if (!c.active) continue;
                const ctrl = c.control_out orelse continue;
                self.sendToClient(ci, ctrl, buf[0..fbs.seek]);
                n += 1;
            }
            std.debug.print("[relay] draining: GOAWAY → {d} clients\n", .{n});
        }
        if (server.drained(server.ctx) or now_ns >= self.drain_deadline_ns) {
            server.stop(server.ctx);
            return null;
        }
        return self.drain_deadline_ns;
    }

    /// Resets each output stream whose SUBGROUP_DELIVERY_TIMEOUT ran out
    /// before it was all acknowledged; drops those that made it.
    fn checkDeadlines(self: *RelayHandler, now: i128) void {
        var i: usize = 0;
        while (i < self.deadlines.items.len) {
            const d = self.deadlines.items[i];
            var l = self.link(d.ci) orelse {
                _ = self.deadlines.swapRemove(i);
                continue;
            };
            if (l.committed(d.sid)) {
                _ = self.deadlines.swapRemove(i);
                continue;
            }
            if (now >= d.at_ns) {
                l.reset(d.sid, moq_codes.STREAM_RESET_DELIVERY_TIMEOUT);
                _ = self.deadlines.swapRemove(i);
                continue;
            }
            self.dueBy(@min(d.at_ns, now + ACKED_MS * std.time.ns_per_ms));
            i += 1;
        }
    }

    /// A WebTransport client is its one session.
    pub fn onSessionClosed(self: *RelayHandler, session: *event_loop.Session, session_id: u64, _: u32, _: []const u8) void {
        const ci = self.findClient(session.entry) orelse return;
        if (self.clients[ci].wt_session_id == session_id) self.dropClient(session.entry);
    }

    /// The loop frees the entry right after this, so it stops being a valid
    /// key the moment we return: a native-QUIC client, which has no session
    /// to report, goes here. Without it a relay runs out of client slots.
    pub fn onConnectionClosed(self: *RelayHandler, session: *event_loop.Session) void {
        self.dropClient(session.entry);
    }

    fn dropClient(self: *RelayHandler, entry: *cm.ConnEntry) void {
        const ci = self.findClient(entry) orelse return;
        std.debug.print("[relay] client {d} gone\n", .{ci});

        self.cutForwards(ci); // while its tracks still have the live group
        for (self.tracks[0..self.track_count]) |*t| {
            if (!t.active) continue;
            // What it subscribed to first: nothing goes on for its sake.
            var si: usize = 0;
            while (si < t.sub_count) {
                if (t.subs[si].client_idx != ci) {
                    si += 1;
                    continue;
                }
                t.removeSub(si);
            }
            for (t.standby.items, 0..) |*s, i| if (s.publisher_idx == ci) {
                self.forgetStandby(t, i);
                break;
            };
            if (t.upstream_pending and t.upstream_idx == ci) {
                self.failWaitingSubs(t, requestError(moq_codes.ERR_INTERNAL_ERROR, "publisher gone"));
            }
            if (t.publisher_idx == ci) {
                // §10.11: a subscription state is not destroyed until its
                // publisher says so. The publisher is gone and cannot, so the
                // relay says it on its behalf, or what it had said already.
                if (t.done != null) {
                    self.endPending(t);
                } else {
                    self.endPublication(t, moq_codes.DONE_TRACK_ENDED, "publisher gone");
                }
            }
            self.releaseUpstream(t);
            t.reapIfIdle();
        }
        for (&self.ns_subs) |*n| {
            if (n.active and n.client_idx == ci) n.active = false;
        }
        for (&self.namespaces) |*n| {
            if (!n.active or n.client_idx != ci) continue;
            n.active = false;
            // Nobody else announced it, so as far as this relay is concerned
            // the namespace is gone and its subscribers should hear so.
            if (!self.namespaceHeld(n.key())) self.announceNamespace(n.key(), true);
        }
        for (&self.pending) |*pn| {
            if (pn.active and pn.client_idx == ci) pn.active = false;
        }
        for (&self.status_fwds) |*f| {
            if (!f.active) continue;
            if (f.up_ci == ci) self.statusFailed(f) else if (f.down_ci == ci) self.cancelStatusFwd(f);
        }
        for (&self.fetch_fwds) |*f| {
            if (!f.active) continue;
            if (f.up_ci == ci) self.fetchFailed(f) else if (f.down_ci == ci) self.cancelFetchFwd(f, moq_codes.STREAM_RESET_CANCELLED);
        }
        // The slot's next client would have these read under its aliases.
        for (&self.held_dgrams) |*d| {
            if (d.active and d.client_idx == ci) d.active = false;
        }
        // What the relay was still to do with its streams: the slot is about
        // to be reused, and their ids would name a newcomer's.
        const fed = &self.clients[ci].fed;
        while (fed.count() > 0) {
            const at = self.outputOf(ci, fed.keys()[fed.count() - 1]).?;
            self.removeOut(at.fs, at.i);
        }
        var i = self.deadlines.items.len;
        while (i > 0) {
            i -= 1;
            if (self.deadlines.items[i].ci == ci) _ = self.deadlines.swapRemove(i);
        }
        self.clients[ci].deinit();
    }

    /// Ends what the data streams of a publisher that has gone were feeding,
    /// as nothing else will.
    fn cutForwards(self: *RelayHandler, ci: usize) void {
        const streams = &self.clients[ci].streams;
        for (streams.keys(), streams.values()) |sid, sl| {
            const fs = &sl.fwd;
            if (fs.resyncs.items.len > 0) self.feedResyncs(fs, ci, sid, true);
            for (fs.outs[0..fs.out_count]) |o| {
                var l = self.link(o.sub_ci) orelse continue;
                l.cutShort(o.sid, moq_codes.STREAM_RESET_CANCELLED);
            }
            self.removeOuts(fs);
        }
    }

    fn findClient(self: *RelayHandler, entry: *cm.ConnEntry) ?usize {
        for (&self.clients, 0..) |*c, i| if (c.active and c.entry == entry) return i;
        return null;
    }

    fn findOrCreateClient(self: *RelayHandler, entry: *cm.ConnEntry) ?usize {
        if (self.findClient(entry)) |ci| return ci;
        for (&self.clients, 0..) |*c, i| {
            if (!c.active) {
                self.clients_seen += 1;
                c.* = .{ .active = true, .entry = entry, .serial = self.clients_seen, .alloc = self.alloc };
                return i;
            }
        }
        return null;
    }

    /// The transport to reach client `ci`, whichever connection is being
    /// polled: replies to one peer are often triggered by another.
    fn link(self: *RelayHandler, ci: usize) ?Link {
        const c = &self.clients[ci];
        if (!c.active) return null;
        const entry = c.entry orelse return null;
        if (!c.raw and entry.wt_conn == null) return null;
        return .{ .s = .{ .entry = entry }, .raw = c.raw, .wt_session_id = c.wt_session_id };
    }

    /// A native-QUIC client: the ALPN already chose its draft, and both sides
    /// open a control stream with SETUP on it straight away.
    pub fn onQuicConnected(self: *RelayHandler, session: *event_loop.Session) void {
        const draft = moq_version.Draft.fromAlpn(session.alpn()) orelse {
            session.closeConnection();
            return;
        };
        const ci = self.findOrCreateClient(session.entry) orelse {
            std.debug.print("[relay] client table full; refusing connection\n", .{});
            session.closeConnection();
            return;
        };
        self.clients[ci].raw = true;
        self.clients[ci].draft = draft;
        self.sendSetup(ci) catch return;
        std.debug.print("[relay] client {d} connected (QUIC, {s})\n", .{ ci, draft.alpn() });
    }

    fn sendSetup(self: *RelayHandler, ci: usize) !void {
        var l = self.link(ci) orelse return error.NotConnected;
        const ctrl = l.openUni() catch |e| {
            std.debug.print("[relay] client {d}: no control stream: {t}\n", .{ ci, e });
            return e;
        };
        self.clients[ci].control_out = ctrl;

        var buf: [256]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeSetup(&fbs, .{ .implementation = "quic-zig/moq-relay" });
        l.send(ctrl, buf[0..fbs.seek]) catch |e| {
            std.debug.print("[relay] client {d}: SETUP not sent: {t}\n", .{ ci, e });
            return e;
        };
        self.clients[ci].setup_sent = true;
    }

    fn findTrack(self: *RelayHandler, ns_key: []const u8, name: []const u8) ?usize {
        for (self.tracks[0..self.track_count], 0..) |*t, i| {
            if (t.active and t.matchesNsName(ns_key, name)) return i;
        }
        return null;
    }

    pub fn onConnectRequest(
        self: *RelayHandler,
        session: *event_loop.Session,
        session_id: u64,
        _: []const u8,
        headers: []const qpack.Header,
    ) void {
        if (self.findClient(session.entry)) |ci| {
            if (limits.refuseSecond(session, session_id, self.clients[ci].wt_session_id)) return;
            self.dropClient(session.entry); // its session is over, the end not reported yet
        }

        // draft-ietf-webtrans-http3-13 §3.3 is how a MoQ version is chosen
        // over WebTransport; the QUIC ALPN stays "h3".
        var alpn_buf: [4][]const u8 = undefined;
        const supported = moq_version.alpnOffer(moq_version.PREFERRED, &alpn_buf);
        var scratch: [256]u8 = undefined;
        var value_buf: [64]u8 = undefined;

        var chosen: moq_version.Draft = .draft_17;
        var accepted = false;
        if (wt_protocol.findHeader(headers, wt_protocol.HEADER_AVAILABLE)) |offer| {
            if (wt_protocol.selectFromOffer(offer, supported, &scratch)) |name| {
                chosen = moq_version.Draft.fromAlpn(name) orelse .draft_17;
                if (wt_protocol.encodeItem(name, &value_buf)) |encoded| {
                    const extra = [_]qpack.Header{
                        .{ .name = wt_protocol.HEADER_SELECTED, .value = encoded },
                    };
                    session.acceptSessionWithHeaders(session_id, &extra) catch return;
                    accepted = true;
                } else |_| {}
            }
        }
        if (!accepted) session.acceptSession(session_id) catch return;

        const ci = self.findOrCreateClient(session.entry) orelse {
            var live: usize = 0;
            for (&self.clients) |*c| {
                if (c.active) live += 1;
            }
            std.debug.print("[relay] client table full ({d} active); refusing session\n", .{live});
            session.closeSession(session_id);
            return;
        };
        self.clients[ci].wt_session_id = session_id;
        self.clients[ci].draft = chosen;
        self.sendSetup(ci) catch return;
        std.debug.print("[relay] client {d} connected (WT session {d}, {s})\n", .{
            ci, session_id, self.clients[ci].draft.alpn(),
        });
    }

    pub fn onUniStream(_: *RelayHandler, _: *event_loop.Session, _: u64, _: u64) void {}

    pub fn onBidiStream(self: *RelayHandler, session: *event_loop.Session, _: u64, stream_id: u64) void {
        const ci = self.findOrCreateClient(session.entry) orelse return;
        self.clients[ci].setRole(stream_id, .request);
    }

    pub fn onStreamData(self: *RelayHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        const ci = self.findOrCreateClient(session.entry) orelse return;

        // Forwarding stops short of this: only answers get here, to a client
        // that goes on asking and reads none.
        if (self.link(ci)) |l_| {
            var l = l_;
            if (l.backlog() > MAX_CLIENT_BACKLOG + MAX_OUT_BACKLOG) return l.closeWithError(moq_codes.SESSION_INTERNAL_ERROR, "too far behind");
        }

        // The relay's own bidi streams have a slot until they are over, and
        // what comes after that is no request of the peer's. Nor is what still
        // comes on a stream it gave up a new one.
        if (self.clients[ci].slotOf(stream_id) == null) {
            if (stream_id & 0x3 == 0x1) return;
            if (self.link(ci)) |l| if (l.stopped(stream_id)) return;
        }

        if (data.len > 0) {
            const buf = self.clients[ci].buffer(stream_id) orelse
                return self.refuseStream(ci, stream_id, "stream table full");
            buf.append(self.alloc, data) catch |e| return self.refuseStream(ci, stream_id, @errorName(e));
        }

        // A bidi stream the client opened is a request. Native QUIC has no
        // onBidiStream, and there may have been no slot free when that came.
        if (stream_id & 0x2 == 0 and self.clients[ci].getRole(stream_id) == .unknown) {
            self.clients[ci].setRole(stream_id, .request);
        }

        if (fin) if (self.clients[ci].slotOf(stream_id)) |sl| {
            sl.fin_seen = true;
        };
        const role = self.clients[ci].getRole(stream_id);
        switch (role) {
            .unknown => self.tryParseNewStream(ci, stream_id, fin),
            .control => self.readControl(ci, stream_id),
            .request => self.tryParseRequest(ci, stream_id),
            .upstream => self.tryParseUpstream(ci, stream_id),
            .offer => self.tryParseOffer(ci, stream_id),
            .data => self.tryForwardData(ci, stream_id, fin),
            .status => self.tryParseStatus(ci, stream_id),
            .fetch_up => self.tryParseFetchUp(ci, stream_id),
            .fetch_in => self.tryForwardFetch(ci, stream_id, fin),
            .answered => if (self.clients[ci].buffer(stream_id)) |b| b.reset(),
        }

        // Reclaim slot when stream is done — data streams close after each object.
        if (fin) {
            const c = &self.clients[ci];
            switch (c.getRole(stream_id)) {
                .upstream => self.upstreamFinished(ci, stream_id),
                // Held, it keeps its bytes: what establishes its alias may be
                // right behind it (§11.4.2).
                .data => if (c.slotOf(stream_id).?.fwd.held_since_ns == 0) c.clearSlot(stream_id),
                .unknown, .answered => c.clearSlot(stream_id),
                .status => {
                    if (self.findStatusFwd(ci, stream_id)) |f| self.statusFailed(f);
                    self.endUpstream(ci, stream_id);
                },
                .fetch_up => {
                    if (self.findFetchFwd(ci, stream_id)) |f| if (!f.answered) self.fetchFailed(f);
                    c.clearSlot(stream_id);
                },
                .fetch_in => c.clearSlot(stream_id),
                .request => if (moq_version.Rules.of(c.draft).fin_withdraws_request) self.requestFinished(ci, stream_id),
                .control, .offer => {},
            }
        }
    }

    /// A stream the relay can't keep state for is refused where the peer
    /// can see it, never dropped or cut short. Past a broken control stream
    /// the session can't go on.
    fn refuseStream(self: *RelayHandler, ci: usize, stream_id: u64, why: []const u8) void {
        std.debug.print("[relay] client {d} stream {d} refused: {s}\n", .{ ci, stream_id, why });
        var l = self.link(ci) orelse return;
        const c = &self.clients[ci];
        if (c.getRole(stream_id) == .control) return l.closeWithError(moq_codes.SESSION_INTERNAL_ERROR, "control stream too large");
        self.abandonForward(ci, stream_id, moq_codes.STREAM_RESET_INTERNAL_ERROR);
        self.requestCancelled(ci, stream_id);
        l.stopSending(stream_id, moq_codes.STREAM_RESET_INTERNAL_ERROR);
        // A bidi stream the peer opened has our half too.
        if (stream_id & 0x2 == 0) l.reset(stream_id, moq_codes.STREAM_RESET_INTERNAL_ERROR);
        if (c.slotOf(stream_id)) |sl| c.ignore(sl);
    }

    /// An alias was just established for publisher `ci`: forward whatever
    /// was waiting on it.
    fn retryHeld(self: *RelayHandler, ci: usize) void {
        const c = &self.clients[ci];
        var node = c.held.first;
        while (node) |n| {
            node = n.next;
            const sl = StreamSlot.ofHeld(n);
            self.tryForwardData(ci, sl.sid, sl.fin_seen);
            if (sl.fin_seen and sl.fwd.header_parsed) c.clearSlot(sl.sid);
        }
        for (&self.held_dgrams) |*d| {
            if (!d.active or d.client_idx != ci) continue;
            if (self.forwardDatagram(ci, d.data[0..d.len], sys.nanoTimestamp() - d.since_ns)) d.active = false;
        }
    }

    fn expireHeld(self: *RelayHandler, now: i128) void {
        const held_ns = HELD_STREAM_MS * std.time.ns_per_ms;
        for (&self.held_dgrams) |*d| {
            if (!d.active) continue;
            if (now - d.since_ns >= held_ns) d.active = false else self.dueBy(d.since_ns + held_ns);
        }
        for (&self.clients, 0..) |*c, ci| {
            while (c.held.first) |n| {
                const sl = StreamSlot.ofHeld(n);
                const until = sl.fwd.held_since_ns + held_ns;
                if (now < until) {
                    self.dueBy(until);
                    break;
                }
                if (!sl.fin_seen) if (self.link(ci)) |l_| {
                    var l = l_;
                    l.stopSending(sl.sid, moq_codes.STREAM_RESET_CANCELLED);
                };
                std.debug.print("[relay] client {d} stream {d}: alias never established; dropped\n", .{ ci, sl.sid });
                c.clearSlot(sl.sid);
            }
        }
    }

    /// Drafts 17 and 18: a requester's FIN withdraws what it announced or
    /// subscribed to on that stream. A SUBSCRIBE or PUBLISH is left alone —
    /// their ends are said with PUBLISH_DONE or a reset.
    fn requestFinished(self: *RelayHandler, ci: usize, stream_id: u64) void {
        var ended = false;
        for (&self.namespaces) |*n| {
            if (!n.active or n.via_publish or n.client_idx != ci or n.stream_id != stream_id) continue;
            ended = true;
            self.withdrawNamespace(n);
        }
        for (&self.ns_subs) |*n| {
            if (!n.active or n.client_idx != ci or n.stream_id != stream_id) continue;
            n.active = false;
            ended = true;
        }
        if (ended) self.finishAnswered(ci, stream_id);
    }

    fn tryParseNewStream(self: *RelayHandler, ci: usize, stream_id: u64, fin: bool) void {
        // This only runs for peer-initiated UNI streams (bidi streams get .request
        // set in onBidiStream). Uni streams carry either SETUP (first one) or
        // object data (subgroup streams).
        const buf = self.clients[ci].buffer(stream_id) orelse return;
        var peek = io_compat.fixedBufferStream(@as([]const u8, buf.slice()));
        const first_varint = moq_wire.readVarInt(&peek) catch |e| return self.unread(ci, stream_id, e, "stream type");

        if (first_varint == moq_codes.STREAM_FETCH) {
            self.clients[ci].setRole(stream_id, .fetch_in);
            self.tryForwardFetch(ci, stream_id, fin);
            return;
        }

        if (first_varint == moq_codes.STREAM_PADDING and moq_version.Rules.of(self.clients[ci].draft).padding_streams) {
            return self.ignoreRest(ci, stream_id);
        }

        if (first_varint == moq_codes.MSG_SETUP) {
            if (self.clients[ci].setup_received) return self.protocolViolation(ci, stream_id, "second control stream");
            const parsed = moq_msg.parseEnvelope(buf.slice()) catch |e| return self.unread(ci, stream_id, e, "SETUP");
            self.clients[ci].setRole(stream_id, .control);
            self.clients[ci].setup_received = true;
            std.debug.print("[relay] client {d} SETUP received\n", .{ci});
            if (self.grants) |g| self.holdTokens(ci, g, parsed.env.payload) catch |e| return self.badToken(ci, stream_id, e);
            buf.consume(parsed.consumed);
            self.readControl(ci, stream_id);
            if (self.grants != null) self.answerEarly(ci);
            return;
        }

        // Data stream (subgroup header).
        self.clients[ci].setRole(stream_id, .data);
        self.tryForwardData(ci, stream_id, fin);
    }

    /// What a client says after its SETUP, none of which the relay acts on: one
    /// that sends GOAWAY leaves by itself.
    fn readControl(self: *RelayHandler, ci: usize, stream_id: u64) void {
        const buf = self.clients[ci].buffer(stream_id) orelse return;
        var pos: usize = 0;
        while (moq_msg.parseEnvelope(buf.slice()[pos..])) |parsed| pos += parsed.consumed else |e| {
            buf.consume(pos);
            self.unread(ci, stream_id, e, "message type");
        }
    }

    /// The tokens of a SETUP, which count for the session.
    fn holdTokens(self: *RelayHandler, ci: usize, g: *const relay_auth.Grants, payload: []const u8) !void {
        const setup = try moq_msg.decodeSetupPayload(payload);
        for (setup.auth_tokens.slice()) |raw| {
            const token = try moq_auth.fromSetup(raw);
            if (g.holder(token.value)) |who| self.clients[ci].held_tokens.add(who) else {
                std.debug.print("[relay] client {d} has a token nobody was given\n", .{ci});
            }
        }
    }

    /// The requests that overtook their client's SETUP, in the order of their
    /// streams.
    fn answerEarly(self: *RelayHandler, ci: usize) void {
        const c = &self.clients[ci];
        var from: u64 = 0;
        while (true) {
            // Looked for each time: answering one can end another.
            var next: ?u64 = null;
            for (c.streams.values()) |sl| {
                if (sl.role == .request and sl.sid >= from and (next == null or sl.sid < next.?)) next = sl.sid;
            }
            const sid = next orelse return;
            from = sid + 1;
            self.tryParseRequest(ci, sid);
            // A FIN that has come since had nothing to withdraw yet.
            const fin = if (c.slotOf(sid)) |sl| sl.fin_seen else false;
            if (fin and moq_version.Rules.of(c.draft).fin_withdraws_request) self.requestFinished(ci, sid);
        }
    }

    /// Whether client `ci` may publish in `ns_key`, by a token of its SETUP
    /// or of the request on `stream_id`. That request is refused if not.
    fn mayPublish(self: *RelayHandler, ci: usize, stream_id: u64, ns_key: []const u8, tokens: *const moq_msg.AuthTokens) bool {
        const g = self.grants orelse return true;
        var may = self.clients[ci].held_tokens.allows(g, ns_key);
        for (tokens.slice()) |raw| {
            const token = moq_auth.fromRequest(raw) catch |e| {
                self.badToken(ci, stream_id, e);
                return false;
            };
            if (g.holder(token.value)) |who| may = may or g.allows(who, ns_key);
        }
        if (!may) self.failRequest(ci, stream_id, moq_codes.ERR_UNAUTHORIZED, "no token for this namespace");
        return may;
    }

    /// A token that can't be used ends the session, or fails the request it
    /// came with (draft-22 §8.9, §9.1.4).
    fn badToken(self: *RelayHandler, ci: usize, stream_id: u64, e: anyerror) void {
        const what = "authorization token";
        std.debug.print("[relay] client {d} {s}: {t}\n", .{ ci, what, e });
        const code = switch (e) {
            error.UnknownAlias => return self.failRequest(ci, stream_id, moq_codes.SESSION_UNKNOWN_AUTH_TOKEN_ALIAS, what),
            error.AliasInSetup => moq_codes.SESSION_PROTOCOL_VIOLATION,
            error.CacheOverflow => moq_codes.SESSION_AUTH_TOKEN_CACHE_OVERFLOW,
            else => moq_codes.SESSION_KEY_VALUE_FORMATTING_ERROR,
        };
        self.endSession(ci, stream_id, code, what);
    }

    fn tryParseRequest(self: *RelayHandler, ci: usize, stream_id: u64) void {
        const c = &self.clients[ci];
        // Its rights are in there (and draft-22 §6.3 has any request wait).
        if (self.grants != null and !c.setup_received) {
            const waiting = if (c.slotOf(stream_id)) |sl| sl.buf.len() else 0;
            if (waiting > MAX_MESSAGE) self.refuseStream(ci, stream_id, "too much ahead of its SETUP");
            return;
        }
        // A peer may coalesce a request with the update that follows it.
        // Looked up for each: handling one can free the slot.
        while (c.slotOf(stream_id)) |sl| {
            if (sl.role == .answered) return sl.buf.reset(); // our half is closed
            const parsed = moq_msg.parseEnvelope(sl.buf.slice()) catch |e| return self.unread(ci, stream_id, e, "message type");
            // SUBSCRIBE_OK is the first answer on its stream (draft-22 §9.7).
            if (parsed.env.type == moq_codes.MSG_REQUEST_UPDATE and self.unanswered(ci, stream_id)) return;
            self.handleRequest(ci, stream_id, parsed.env);
            c.consume(stream_id, parsed.consumed);
        }
    }

    /// Whether the request on this stream still waits for its answer.
    fn unanswered(self: *RelayHandler, ci: usize, stream_id: u64) bool {
        if (self.findSub(ci, stream_id)) |f| return !f.sub.answered;
        for (&self.pending) |*p| if (p.active and p.client_idx == ci and p.stream_id == stream_id) return true;
        for (&self.status_fwds) |*f| if (f.active and f.down_ci == ci and f.down_sid == stream_id) return true;
        for (&self.fetch_fwds) |*f| if (f.active and f.down_ci == ci and f.down_sid == stream_id) return true;
        return false;
    }

    fn handleRequest(self: *RelayHandler, ci: usize, stream_id: u64, env: moq_msg.Envelope) void {
        // §3.3 of drafts 17 and 18, §6.3 of 22: a stream begins with a
        // request, and that is the one it carries.
        const sl = self.clients[ci].slotOf(stream_id) orelse return;
        switch (env.type) {
            moq_codes.MSG_SUBSCRIBE,
            moq_codes.MSG_PUBLISH,
            moq_codes.MSG_PUBLISH_NAMESPACE,
            moq_codes.MSG_SUBSCRIBE_NAMESPACE,
            moq_codes.MSG_SUBSCRIBE_NAMESPACE_18,
            moq_codes.MSG_SUBSCRIBE_TRACKS,
            moq_codes.MSG_FETCH,
            moq_codes.MSG_TRACK_STATUS,
            => {
                if (sl.requested) return self.protocolViolation(ci, stream_id, "second request on a stream");
                sl.requested = true;
            },
            moq_codes.MSG_REQUEST_UPDATE,
            moq_codes.MSG_REQUEST_OK,
            moq_codes.MSG_REQUEST_ERROR,
            moq_codes.MSG_PUBLISH_DONE,
            => if (!sl.requested) return self.protocolViolation(ci, stream_id, "stream without a request"),
            else => {},
        }
        switch (env.type) {
            moq_codes.MSG_SUBSCRIBE => self.handleSubscribe(ci, stream_id, env.payload),
            moq_codes.MSG_PUBLISH => self.handlePublish(ci, stream_id, env.payload),
            moq_codes.MSG_PUBLISH_NAMESPACE => self.handlePublishNamespace(ci, stream_id, env.payload),
            moq_codes.MSG_PUBLISH_DONE => if (self.handlePublishDone(ci, stream_id, env.payload)) self.finishAnswered(ci, stream_id),
            moq_codes.MSG_SUBSCRIBE_NAMESPACE,
            moq_codes.MSG_SUBSCRIBE_NAMESPACE_18,
            => self.handleSubscribeNamespace(ci, stream_id, env.type, env.payload),
            moq_codes.MSG_SUBSCRIBE_TRACKS => if (moq_version.Rules.of(self.clients[ci].draft).has_subscribe_tracks) {
                self.handleSubscribeNamespace(ci, stream_id, env.type, env.payload);
            } else {
                self.failRequest(ci, stream_id, moq_codes.ERR_NOT_SUPPORTED, "not supported");
            },
            moq_codes.MSG_REQUEST_UPDATE => self.handleRequestUpdate(ci, stream_id, env.payload),
            moq_codes.MSG_FETCH => self.handleFetch(ci, stream_id, env.payload),
            moq_codes.MSG_TRACK_STATUS => self.handleTrackStatus(ci, stream_id, env.payload),
            // A publisher answering the REQUEST_UPDATE that resumed it.
            moq_codes.MSG_REQUEST_OK, moq_codes.MSG_REQUEST_ERROR => {},
            // A request the relay doesn't serve gets an answer. On a live
            // one's stream, an error would read as that one's.
            else => {
                std.debug.print("[relay] client {d} message type=0x{x}: not supported\n", .{ ci, env.type });
                if (!sl.requested) self.failRequest(ci, stream_id, moq_codes.ERR_NOT_SUPPORTED, "not supported");
            },
        }
    }

    /// Closes the client's session, and reads no more of the stream.
    fn protocolViolation(self: *RelayHandler, ci: usize, stream_id: u64, what: []const u8) void {
        std.debug.print("[relay] PROTOCOL_VIOLATION → client {d}: {s}\n", .{ ci, what });
        self.endSession(ci, stream_id, moq_codes.SESSION_PROTOCOL_VIOLATION, what);
    }

    fn endSession(self: *RelayHandler, ci: usize, stream_id: u64, code: u64, what: []const u8) void {
        self.ignoreRest(ci, stream_id);
        var l = self.link(ci) orelse return;
        l.closeWithError(code, what);
    }

    /// The start of what stream `stream_id` carries wasn't read, for `e`: the
    /// rest is still to come, or no draft defines it, which ends the session
    /// (draft-22 §6.4.1 for a stream, §9 for a message).
    fn unread(self: *RelayHandler, ci: usize, stream_id: u64, e: anyerror, what: []const u8) void {
        if (e != error.BufferTooShort) self.protocolViolation(ci, stream_id, what);
    }

    /// §9.10: an update rides the stream of the request it changes. Each gets
    /// one answer (draft-18 §10.9, draft-22 §9.5): it is done, or it ends what
    /// it was to change.
    fn handleRequestUpdate(self: *RelayHandler, ci: usize, stream_id: u64, payload: []const u8) void {
        const u = moq_msg.decodeRequestUpdate(payload, self.clients[ci].draft) catch |e| {
            std.debug.print("[relay] undecodable REQUEST_UPDATE client={d}: {t}\n", .{ ci, e });
            if (e == error.ProtocolViolation) return self.protocolViolation(ci, stream_id, "request update");
            if (e == error.InvalidFilter) return self.updateFailed(ci, stream_id, moq_codes.ERR_INVALID_FILTER, NO_RANGE_FILTERS);
            return self.updateFailed(ci, stream_id, moq_codes.ERR_MALFORMED_TRACK, "undecodable REQUEST_UPDATE");
        };
        std.debug.print("[relay] REQUEST_UPDATE client={d} forward={?} priority={?d} filter={?t}\n", .{
            ci, u.forward, u.subscriber_priority, if (u.filter) |f| f.type else null,
        });
        if (u.namespace_prefix != null) return self.updateFailed(ci, stream_id, moq_codes.ERR_NOT_SUPPORTED, "a prefix can't be changed");
        if (self.findSub(ci, stream_id)) |f| return self.updateSub(f.track, f.sub, u);
        // A SUBSCRIBE_TRACKS: for the tracks it is offered from here on.
        for (&self.ns_subs) |*n| if (n.active and n.client_idx == ci and n.stream_id == stream_id) {
            n.forward = u.forward orelse n.forward;
        };
        self.sendRequestOk(ci, stream_id, null);
    }

    fn updateSub(self: *RelayHandler, t: *Track, sub: *Sub, u: moq_msg.RequestUpdate) void {
        const largest = t.largest();
        const took_live = sub.forward and sub.wantsGroup(t.live.hdr.group);
        // The streams it has keep the rank and the timeout they opened with.
        if (u.subscriber_priority) |p| sub.priority = p;
        if (u.object_timeout_ms) |ms| sub.object_timeout_ms = ms;
        if (u.subgroup_timeout_ms) |ms| sub.subgroup_timeout_ms = ms;
        if (u.filter) |f| {
            sub.filter = f;
            sub.setRange(largest);
            sub.ends_ns = null;
        }
        if (u.forward) |forward| {
            if (forward and !sub.forward) sub.joined_at = largest;
            sub.forward = forward;
        }
        self.sendRequestOk(sub.client_idx, sub.stream_id, largest);

        if (!sub.answered) return; // a watcher that hasn't taken the track yet
        if (u.fill) |f| self.openFill(t, sub, f, u.request_id, largest);
        if (u.filter == null and u.forward == null) return;
        self.dropUnwanted(sub);
        if (!took_live) {
            // Up to the Largest Object it is the subscriber's to FETCH.
            const next: Location = if (largest) |l| .{ .group = l.group, .object = l.object +| 1 } else sub.start;
            self.joinLiveGroup(t, sub, if (next.order(sub.start) == .gt) next else sub.start);
        }
        if (largest) |l| if (sub.pastEnd(l.group)) self.rangePassed(t, sub);
        self.resumeIfWanted(t);
    }

    /// Resets the streams of groups that `sub` no longer wants (draft-17
    /// §10.4.3), and moves the end of one still catching up.
    fn dropUnwanted(self: *RelayHandler, sub: *const Sub) void {
        const fed = &self.clients[sub.client_idx].fed;
        var k = fed.count();
        while (k > 0) {
            k -= 1;
            if (fed.values()[k].sub_sid != sub.stream_id) continue;
            const sid = fed.keys()[k];
            const at = self.outputOf(sub.client_idx, sid).?;
            if (!sub.forward or !sub.wantsGroup(at.fs.group)) {
                self.resetOut(at.fs, at.i, moq_codes.STREAM_RESET_CANCELLED);
            } else if (at.fs.resyncOf(sub.client_idx, sid)) |r| at.fs.resyncs.items[r].end = sub.end;
        }
    }

    /// REQUEST_ERROR for an update, and the end of what it was for: of a
    /// subscription with PUBLISH_DONE, of any other request with its stream
    /// (draft-18 §10.9.1, draft-22 §9.5.1).
    fn updateFailed(self: *RelayHandler, ci: usize, stream_id: u64, code: u64, reason: []const u8) void {
        std.debug.print("[relay] REQUEST_ERROR → client {d}: code={d} {s}\n", .{ ci, code, reason });
        self.sendRequestError(ci, stream_id, requestError(code, reason));
        const f = self.findSub(ci, stream_id) orelse {
            // A publication is its publisher's to end.
            for (self.tracks[0..self.track_count]) |*t| {
                if (t.active and t.publishOf(ci) == stream_id) return;
            }
            self.requestWithdrawn(ci, stream_id);
            return self.finishAnswered(ci, stream_id);
        };
        self.resetFed(ci, stream_id, moq_codes.STREAM_RESET_CANCELLED);
        self.sendDone(f.sub, moq_codes.DONE_UPDATE_FAILED, reason);
        f.track.removeSub(f.sub - &f.track.subs[0]);
        self.releaseUpstream(f.track);
        f.track.reapIfIdle();
    }

    /// The namespace, or prefix of one, that a request names, flattened into
    /// `buf`. Null when the request has been refused over it: for its length,
    /// or for `.session`, whose names are each session's own and never passed
    /// on (draft-22 §6.5). Draft-17 clients are refused too, or what they
    /// published there would reach the sessions of later drafts.
    fn requestNamespace(self: *RelayHandler, ci: usize, stream_id: u64, fields: []const []const u8, buf: *[256]u8) ?[]const u8 {
        const len = moq_wire.flattenNamespace(fields, buf) orelse {
            self.failRequest(ci, stream_id, moq_codes.ERR_NAMESPACE_TOO_LARGE, "namespace too long");
            return null;
        };
        if (std.mem.startsWith(u8, buf[0..len], ".session/")) {
            self.failRequest(ci, stream_id, moq_codes.ERR_DOES_NOT_EXIST, "no such session-level name");
            return null;
        }
        return buf[0..len];
    }

    fn failRequest(self: *RelayHandler, ci: usize, stream_id: u64, code: u64, reason: []const u8) void {
        std.debug.print("[relay] REQUEST_ERROR → client {d}: code={d} {s}\n", .{ ci, code, reason });
        self.refuse(ci, stream_id, requestError(code, reason));
    }

    /// REQUEST_ERROR, and the stream closed: nothing more comes of it.
    fn refuse(self: *RelayHandler, ci: usize, stream_id: u64, e: moq_msg.RequestError) void {
        self.sendRequestError(ci, stream_id, e);
        self.finishAnswered(ci, stream_id);
    }

    /// Our last word on a request's stream: whatever the peer still says there
    /// gets no answer, and its slot goes with its FIN.
    fn finishAnswered(self: *RelayHandler, ci: usize, stream_id: u64) void {
        var l = self.link(ci) orelse return;
        l.finish(stream_id);
        const c = &self.clients[ci];
        const sl = c.slotOf(stream_id) orelse return;
        if (sl.fin_seen) c.clearSlot(stream_id) else sl.role = .answered;
    }

    /// §9.11 FETCH, answered from the groups the relay holds. Drafts 17 and
    /// 18's joining forms end where their subscription began.
    fn handleFetch(self: *RelayHandler, ci: usize, stream_id: u64, payload: []const u8) void {
        const draft = self.clients[ci].draft;
        var ns_buf: moq_msg.NamespaceBuf = undefined;
        const f = moq_msg.decodeFetch(payload, &ns_buf, draft) catch |e| {
            self.rejectRequest(ci, stream_id, e, "fetch", payload);
            return;
        };
        var t: *const Track = undefined;
        var start: Location = undefined;
        var end: Location = undefined;
        switch (f.body) {
            .standalone => |s| {
                var ns_key: [256]u8 = undefined;
                const ns = self.requestNamespace(ci, stream_id, s.track_namespace, &ns_key) orelse return;
                const ti = self.findTrack(ns, s.track_name) orelse
                    return self.failRequest(ci, stream_id, moq_codes.ERR_DOES_NOT_EXIST, "no such track");
                t = &self.tracks[ti];
                const r = s.range.resolve(t.largest()) orelse
                    return self.failRequest(ci, stream_id, moq_codes.ERR_INVALID_RANGE, "nothing published in that range");
                start = r.start;
                end = r.end;
            },
            .relative_joining, .absolute_joining => |j| {
                const found = self.findSubByRequest(ci, j.joining_request_id) orelse
                    return self.failRequest(ci, stream_id, moq_codes.ERR_INVALID_JOINING_REQUEST_ID, "no such subscription");
                // §10.12.2: only a forwarding subscription with something
                // published before it can be joined.
                const at = (if (found.sub.forward) found.sub.joined_at else null) orelse
                    return self.failRequest(ci, stream_id, moq_codes.ERR_INVALID_RANGE, "nothing to join");
                const g = if (std.meta.activeTag(f.body) == .relative_joining) at.group -| j.joining_start else j.joining_start;
                start = .{ .group = g, .object = 0 };
                end = at;
                if (start.order(end) == .gt) return self.failRequest(ci, stream_id, moq_codes.ERR_INVALID_RANGE, "starts after the subscription");
                t = found.track;
            },
        }

        const descending = (f.group_order orelse .ascending) == .descending;
        var l = self.link(ci) orelse return;
        if (l.backlog() > MAX_SUB_BACKLOG) return self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "too far behind");
        // §10.12.3 (draft-18): what the cache doesn't hold, the relay asks
        // upstream for rather than guess at.
        if (!t.holdsFrom(start) and self.forwardFetch(t, ci, stream_id, f.request_id, start, end, descending, null)) return;

        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeFetchOk(&fbs, .{ .end = end }, draft) catch return;
        l.send(stream_id, buf[0..fbs.seek]) catch return;
        const n = if (openFetchStream(&l, f.request_id)) |out| self.serveFetch(&l, out, draft, t, start, end, descending) else 0;
        std.debug.print("[relay] FETCH client={d} {d}/{d}..{d}/{d}: {!d} objects\n", .{ ci, start.group, start.object, end.group, end.object, n });
        self.finishAnswered(ci, stream_id);
    }

    fn findSubByRequest(self: *RelayHandler, ci: usize, request_id: u64) ?struct { track: *Track, sub: *Sub } {
        for (self.tracks[0..self.track_count]) |*t| {
            if (!t.active) continue;
            for (t.subs[0..t.sub_count]) |*sub| {
                if (sub.client_idx == ci and sub.request_id == request_id) return .{ .track = t, .sub = sub };
            }
        }
        return null;
    }

    /// A FETCH stream to a requester, its header written under their Request ID.
    fn openFetchStream(l: *Link, request_id: u64) ?u64 {
        const out = l.openUni() catch return null;
        var hdr: [16]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&hdr);
        moq_obj.writeFetchStreamHeader(&fbs, request_id) catch {};
        l.begin(out, hdr[0..fbs.seek]) catch return null;
        return out;
    }

    /// The held groups' objects on FETCH stream `out`; returns how many, or
    /// resets it when one can't be sent. In ascending order a FIN'd gap reads
    /// as objects that don't exist (§3.2), so whatever the cache can't vouch
    /// for is said to be unknown instead.
    fn serveFetch(_: *RelayHandler, l: *Link, out: u64, draft: moq_version.Draft, t: *const Track, start: Location, end: Location, descending: bool) !usize {
        errdefer l.reset(out, moq_codes.STREAM_RESET_INTERNAL_ERROR);
        var w: LinkWriter = .{ .l = l, .sid = out };

        var held: [N_CACHED_GROUPS + 1]*const CachedGroup = undefined;
        const groups = t.heldGroups(&held);
        if (descending) std.mem.reverse(*const CachedGroup, groups);
        var c = moq_obj.FetchCursor.init(draft, descending);
        var sent: usize = 0;
        for (groups) |g| {
            if (g.hdr.group < start.group or g.hdr.group > end.group) continue;
            var it = g.from(start);
            while (it.nextWithin(start, end)) |o| {
                if (o.status != 0) continue; // a status, not an object to fetch
                const at: Location = .{ .group = g.hdr.group, .object = o.id };
                if (!descending) if (unknownBefore(c.at, start, at)) |gap| {
                    try moq_obj.writeFetchItem(&w, .{ .end_of_range = .{ .kind = .unknown, .at = gap } }, &c);
                };
                moq_obj.writeFetchItem(&w, .{ .object = .{
                    .group = at.group,
                    .subgroup = it.subgroup(),
                    .id = at.object,
                    .publisher_priority = g.hdr.publisher_priority orelse 128,
                    .properties = if (g.hdr.per_object_properties) o.properties else null,
                    .payload = o.payload,
                } }, &c) catch |e| switch (e) {
                    error.InvalidObjectHeader => continue, // of another subgroup, behind what was sent
                    else => return e,
                };
                sent += 1;
            }
        }
        // Up to the range's end, past the groups held: the publisher's
        // Largest Object can be further on than anything the relay has.
        const tail_unknown = if (c.at) |p| end.group > p.group else true;
        if (!descending and tail_unknown) {
            try moq_obj.writeFetchItem(&w, .{ .end_of_range = .{ .kind = .unknown, .at = end } }, &c);
        }
        try w.flush();
        l.finish(out);
        return sent;
    }

    /// §9.13: what a SUBSCRIBE would learn, without subscribing. A track the
    /// relay has no state for is asked of its namespace's publisher.
    fn handleTrackStatus(self: *RelayHandler, ci: usize, stream_id: u64, payload: []const u8) void {
        const draft = self.clients[ci].draft;
        var ns_buf: moq_msg.NamespaceBuf = undefined;
        const ts = moq_msg.decodeTrackStatus(payload, &ns_buf, draft) catch |e| {
            self.rejectRequest(ci, stream_id, e, "track status", payload);
            return;
        };
        var ns_key: [256]u8 = undefined;
        const ns = self.requestNamespace(ci, stream_id, ts.track_namespace, &ns_key) orelse return;
        if (self.findTrack(ns, ts.track_name)) |ti| {
            const t = &self.tracks[ti];
            const largest = t.largest();
            if (t.publisher_idx != null or largest != null) {
                self.sendRequestOk(ci, stream_id, largest);
                return self.finishAnswered(ci, stream_id);
            }
        }
        if (self.namespaceOwner(ns)) |owner| if (owner != ci and self.forwardStatus(owner, ci, stream_id, ts)) return;
        self.failRequest(ci, stream_id, moq_codes.ERR_DOES_NOT_EXIST, "no such track");
    }

    fn forwardStatus(self: *RelayHandler, owner: usize, ci: usize, stream_id: u64, ts: moq_msg.TrackStatus) bool {
        const slot = (if (self.mayAsk(owner, ci)) claimForward(&self.status_fwds, owner, ci) else null) orelse {
            self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "too many requests waiting");
            return true;
        };
        var buf: [512]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeTrackStatus(&fbs, .{
            .request_id = self.clients[owner].next_request_id,
            .track_namespace = ts.track_namespace,
            .track_name = ts.track_name,
        }, self.clients[owner].draft) catch return false;
        const sid = self.request(owner, .status, ci, buf[0..fbs.seek]) orelse {
            self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "publisher has no stream left");
            return true;
        };
        slot.* = .{
            .active = true,
            .up_ci = owner,
            .up_sid = sid,
            .down_ci = ci,
            .down_sid = stream_id,
            .deadline_ns = self.dueIn(PUBLISHER_WAIT_MS),
        };
        std.debug.print("[relay] TRACK_STATUS client {d} → publisher client {d}\n", .{ ci, owner });
        return true;
    }

    fn findStatusFwd(self: *RelayHandler, ci: usize, stream_id: u64) ?*StatusFwd {
        for (&self.status_fwds) |*f| {
            if (f.active and f.up_ci == ci and f.up_sid == stream_id) return f;
        }
        return null;
    }

    /// The publisher's answer to a TRACK_STATUS we passed on, re-encoded in
    /// the requester's draft.
    fn tryParseStatus(self: *RelayHandler, ci: usize, stream_id: u64) void {
        const buf = self.clients[ci].buffer(stream_id) orelse return;
        const parsed = moq_msg.parseEnvelope(buf.slice()) catch |e| return self.unread(ci, stream_id, e, "message type");
        const f = self.findStatusFwd(ci, stream_id) orelse return buf.reset();
        defer self.endUpstream(ci, stream_id); // it has one answer, whatever that is
        var out: [512]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&out);
        switch (parsed.env.type) {
            moq_codes.MSG_REQUEST_OK => {
                var params: [8]moq_msg.Param = undefined;
                const ok = moq_msg.decodeRequestOk(parsed.env.payload, &params, self.clients[ci].draft) catch return self.statusFailed(f);
                moq_msg.writeRequestOk(&fbs, ok) catch return self.statusFailed(f);
            },
            moq_codes.MSG_REQUEST_ERROR => {
                const e = moq_msg.decodeRequestError(parsed.env.payload) catch return self.statusFailed(f);
                moq_msg.writeRequestError(&fbs, e) catch return self.statusFailed(f);
            },
            else => return self.statusFailed(f),
        }
        self.sendToClient(f.down_ci, f.down_sid, out[0..fbs.seek]);
        self.finishAnswered(f.down_ci, f.down_sid);
        f.active = false;
    }

    /// The publisher closed, reset or garbled a TRACK_STATUS we passed on.
    fn statusFailed(self: *RelayHandler, f: *StatusFwd) void {
        f.active = false;
        self.failRequest(f.down_ci, f.down_sid, moq_codes.ERR_INTERNAL_ERROR, "publisher gave no answer");
    }

    fn cancelStatusFwd(self: *RelayHandler, f: *StatusFwd) void {
        f.active = false;
        self.cancelRequest(f.up_ci, f.up_sid);
    }

    /// Sends client `to` a request of the relay's, on a stream in that `role`,
    /// passed on for client `asker` if any. Null when that client allows no
    /// more streams, or the relay follows no more of them.
    fn request(self: *RelayHandler, to: usize, role: StreamRole, asker: ?usize, message: []const u8) ?u64 {
        const c = &self.clients[to];
        if (c.streams.count() >= MAX_STREAMS_PER_CLIENT) return null;
        var l = self.link(to) orelse return null;
        const sid = l.openBidi() catch return null;
        const sl = c.findOrAddSlot(sid) orelse {
            self.cancelRequest(to, sid);
            return null;
        };
        if (asker) |a| sl.asker = .{ .ci = a, .serial = self.clients[a].serial };
        l.begin(sid, message) catch {
            c.ignore(sl); // it counts until its peer has closed it too
            return null;
        };
        sl.role = role;
        c.next_request_id += 2;
        return sid;
    }

    /// How many streams each client's requests hold at `owner` until it has
    /// accepted them, or they have closed. Those in role `but` don't count.
    fn unaccepted(self: *RelayHandler, owner: usize, but: ?StreamRole) [MAX_CLIENTS]u16 {
        var own: [MAX_CLIENTS]u16 = @splat(0);
        for (self.clients[owner].streams.values()) |sl| {
            const asker = sl.asker orelse continue;
            if (sl.role != but and self.clients[asker.ci].serial == asker.serial) own[asker.ci] += 1;
        }
        return own;
    }

    /// Whether a client that holds `own` streams at `owner` that way may have
    /// another: it leaves as many for the rest. The first it may always try.
    fn hasTurn(self: *RelayHandler, owner: usize, own: usize) bool {
        const c = &self.clients[owner];
        const slots = MAX_STREAMS_PER_CLIENT - c.streams.count();
        const credit = limits.bidiCredit(c.entry orelse return false, if (c.raw) null else c.wt_session_id);
        return own == 0 or limits.withinShare(own, @intCast(@min(slots, credit)));
    }

    /// Whether a FETCH or TRACK_STATUS of client `ci` may go to `owner`. Its
    /// SUBSCRIBEs don't count: their fills follow while others still wait.
    fn mayAsk(self: *RelayHandler, owner: usize, ci: usize) bool {
        return self.hasTurn(owner, self.unaccepted(owner, .upstream)[ci]);
    }

    /// Cancels a request the relay sent client `ci`, or took from it. Both
    /// halves go, or one that is never answered keeps its stream.
    fn cancelRequest(self: *RelayHandler, ci: usize, stream_id: u64) void {
        var l = self.link(ci) orelse return;
        l.reset(stream_id, moq_codes.STREAM_RESET_CANCELLED);
        l.stopSending(stream_id, moq_codes.STREAM_RESET_CANCELLED);
        self.ignoreRest(ci, stream_id);
    }

    /// Requests a publisher has left waiting too long are over.
    fn expireForwards(self: *RelayHandler, now: i128) void {
        for (&self.status_fwds) |*f| {
            if (!f.active) continue;
            if (now < f.deadline_ns) {
                self.dueBy(f.deadline_ns);
                continue;
            }
            std.debug.print("[relay] TRACK_STATUS → client {d}: no answer; cancelled\n", .{f.up_ci});
            self.failRequest(f.down_ci, f.down_sid, moq_codes.ERR_TIMEOUT, "publisher gave no answer");
            self.cancelStatusFwd(f);
        }
        for (&self.fetch_fwds) |*f| {
            if (!f.active) continue;
            if (now < f.deadline_ns) {
                self.dueBy(f.deadline_ns);
                continue;
            }
            std.debug.print("[relay] FETCH → client {d}: no more of it; cancelled\n", .{f.up_ci});
            if (!f.answered and !f.fill) self.failRequest(f.down_ci, f.down_sid, moq_codes.ERR_TIMEOUT, "publisher gave no answer");
            self.cancelFetchFwd(f, moq_codes.STREAM_RESET_DELIVERY_TIMEOUT);
        }
    }

    /// Passes a FETCH the relay can't answer from its cache to the track's
    /// publisher, as an absolute range it can't misread. A `fill` is the
    /// stream, already open, that answers the subscription on `stream_id`;
    /// without one there is a FETCH request there.
    fn forwardFetch(self: *RelayHandler, t: *const Track, ci: usize, stream_id: u64, request_id: u64, start: Location, end: Location, descending: bool, fill: ?u64) bool {
        const owner = t.publisher_idx orelse return false;
        if (owner == ci) return false;
        if (!self.mayAsk(owner, ci)) return false;
        const slot = claimForward(&self.fetch_fwds, owner, ci) orelse return false;

        var range = moq_msg.LocationFilter{
            .type = moq_msg.LocationFilter.ABSOLUTE_RANGE,
            .start_group = start.group,
            .start_object = start.object,
            .end_group_delta = end.group - start.group,
            .end_object = end.object,
        };
        if (end.object == moq_msg.WHOLE_GROUP) range.type = moq_msg.LocationFilter.ABSOLUTE_START_GROUP_END;
        var parts: [moq_wire.MAX_TUPLE_PARTS][]const u8 = undefined;
        var fields: [256]u8 = undefined;
        var buf: [512]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        const up_rid = self.clients[owner].next_request_id;
        moq_msg.writeFetch(&fbs, .{
            .request_id = up_rid,
            .body = .{ .standalone = .{
                .track_namespace = moq_wire.splitNamespace(t.namespace_buf[0..t.namespace_len], &parts, &fields),
                .track_name = t.name_buf[0..t.name_len],
                .range = range,
            } },
            .group_order = if (descending) .descending else null,
        }, self.clients[owner].draft) catch return false;
        const sid = self.request(owner, .fetch_up, ci, buf[0..fbs.seek]) orelse return false;
        slot.* = .{
            .active = true,
            .up_ci = owner,
            .up_sid = sid,
            .up_request_id = up_rid,
            .down_ci = ci,
            .down_sid = stream_id,
            .down_request_id = request_id,
            .deadline_ns = self.dueIn(PUBLISHER_WAIT_MS),
            .out = fill,
            .fill = fill != null,
            .up_cursor = moq_obj.FetchCursor.init(self.clients[owner].draft, descending),
            .down_cursor = moq_obj.FetchCursor.init(self.clients[ci].draft, descending),
        };
        std.debug.print("[relay] FETCH client {d} {d}/{d}..{d}/{d} → publisher client {d}\n", .{ ci, start.group, start.object, end.group, end.object, owner });
        return true;
    }

    fn findFetchFwd(self: *RelayHandler, ci: usize, stream_id: u64) ?*FetchFwd {
        for (&self.fetch_fwds) |*f| {
            if (f.active and f.up_ci == ci and f.up_sid == stream_id) return f;
        }
        return null;
    }

    /// The publisher's FETCH_OK or REQUEST_ERROR, re-encoded for the
    /// requester's draft.
    fn tryParseFetchUp(self: *RelayHandler, ci: usize, stream_id: u64) void {
        const buf = self.clients[ci].buffer(stream_id) orelse return;
        const parsed = moq_msg.parseEnvelope(buf.slice()) catch |e| return self.unread(ci, stream_id, e, "message type");
        const f = self.findFetchFwd(ci, stream_id) orelse return buf.reset();
        if (f.answered) return buf.reset(); // it has one answer, and gave it
        self.passFetchAnswer(f, parsed.env) catch self.fetchFailed(f);
        if (!f.active) return self.endUpstream(ci, stream_id);
        if (f.answered) self.clients[ci].slotOf(stream_id).?.asker = null;
        buf.consume(parsed.consumed);
    }

    fn passFetchAnswer(self: *RelayHandler, f: *FetchFwd, env: moq_msg.Envelope) !void {
        var out: [512]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&out);
        switch (env.type) {
            moq_codes.MSG_FETCH_OK => {
                const ok = try moq_msg.decodeFetchOk(env.payload, self.clients[f.up_ci].draft);
                if (!f.fill) try moq_msg.writeFetchOk(&fbs, ok, self.clients[f.down_ci].draft);
                f.answered = true;
                f.active = !f.delivered;
                f.deadline_ns = self.dueIn(PUBLISHER_WAIT_MS);
            },
            moq_codes.MSG_REQUEST_ERROR => {
                if (f.fill) return error.FillRefused; // it has only its data stream to fail on
                var e = try moq_msg.decodeRequestError(env.payload);
                e.reason = passable(e.reason);
                try moq_msg.writeRequestError(&fbs, e);
                f.active = false;
                if (f.out) |begun| if (self.link(f.down_ci)) |l_| {
                    var l = l_;
                    l.reset(begun, moq_codes.STREAM_RESET_INTERNAL_ERROR);
                };
            },
            else => return,
        }
        if (f.fill) return;
        self.sendToClient(f.down_ci, f.down_sid, out[0..fbs.seek]);
        self.finishAnswered(f.down_ci, f.down_sid);
    }

    /// The publisher's FETCH stream, passed to the requester under its own
    /// Request ID.
    fn tryForwardFetch(self: *RelayHandler, ci: usize, stream_id: u64, fin: bool) void {
        const buf = self.clients[ci].buffer(stream_id) orelse return;
        const f = for (&self.fetch_fwds) |*f| {
            if (f.active and f.up_ci == ci and f.up_data == stream_id) break f;
        } else blk: {
            var fbs = io_compat.fixedBufferStream(@as([]const u8, buf.slice()));
            const rid = moq_obj.readFetchStreamHeader(&fbs) catch |e| {
                if (e == error.BufferTooShort and !fin) return;
                return self.refuseFetchStream(ci, stream_id);
            };
            const f = for (&self.fetch_fwds) |*f| {
                if (f.active and f.up_ci == ci and f.up_request_id == rid and f.up_data == null) break f;
            } else return self.refuseFetchStream(ci, stream_id);
            if (f.out == null) {
                var dl = self.link(f.down_ci) orelse return self.refuseFetchStream(ci, stream_id);
                f.out = openFetchStream(&dl, f.down_request_id) orelse return self.refuseFetchStream(ci, stream_id);
            }
            f.up_data = stream_id;
            buf.consume(fbs.seek);
            break :blk f;
        };
        f.deadline_ns = self.dueIn(PUBLISHER_WAIT_MS);
        var dl = self.link(f.down_ci) orelse return;
        const out = f.out.?;
        // Nothing slows the publisher down to its requester's pace.
        if (dl.backlog() + buf.len() > MAX_CLIENT_BACKLOG) {
            std.debug.print("[relay] FETCH client {d}: too far behind; cut off\n", .{f.down_ci});
            return self.cutFetch(f, moq_codes.STREAM_RESET_EXCESSIVE_LOAD);
        }
        var w: LinkWriter = .{ .l = &dl, .sid = out };
        var pos: usize = 0;
        if (f.up_cursor.deltas == f.down_cursor.deltas) {
            w.writeAll(buf.slice()) catch return self.cutFetch(f, moq_codes.STREAM_RESET_INTERNAL_ERROR);
            pos = buf.len();
        } else while (moq_obj.readFetchItem(buf.slice()[pos..], &f.up_cursor) catch return self.fetchGarbled(f)) |r| {
            moq_obj.writeFetchItem(&w, r.item, &f.down_cursor) catch |e| if (unsentCode(r.item, e)) |code| return self.cutFetch(f, code);
            pos += r.consumed;
        }
        w.flush() catch return self.cutFetch(f, moq_codes.STREAM_RESET_INTERNAL_ERROR);
        buf.consume(pos);
        if (fin) {
            if (buf.len() > 0) return self.fetchGarbled(f); // §11.3: cut short in an object
            dl.finish(out);
            f.out = null;
            f.delivered = true;
            if (!f.answered) return;
            self.endUpstream(ci, f.up_sid);
            f.active = false;
        }
    }

    /// The reset code for a FETCH whose next item wasn't written, for `e`, or
    /// null where a gap says the same.
    fn unsentCode(item: moq_obj.FetchItem, e: anyerror) ?u64 {
        if (e != error.InvalidObjectHeader or item == .object) return moq_codes.STREAM_RESET_INTERNAL_ERROR;
        // Since draft-18 a range can't end in the group of the item before it.
        return if (item.end_of_range.kind == .does_not_exist) null else moq_codes.STREAM_RESET_UNKNOWN_OBJECT_STATUS;
    }

    /// The rest of the publisher's answer can't be passed on: the requester
    /// hears so on each of its streams that is still open, and the publisher
    /// is asked for no more.
    fn cutFetch(self: *RelayHandler, f: *FetchFwd, reset_code: u64) void {
        if (!f.answered and !f.fill) {
            if (reset_code == moq_codes.STREAM_RESET_EXCESSIVE_LOAD)
                self.failRequest(f.down_ci, f.down_sid, moq_codes.ERR_EXCESSIVE_LOAD, "too far behind")
            else
                self.failRequest(f.down_ci, f.down_sid, moq_codes.ERR_INTERNAL_ERROR, "what comes next can't be passed on");
        }
        self.cancelFetchFwd(f, reset_code);
        self.refuseFetchStream(f.up_ci, f.up_data.?);
    }

    fn refuseFetchStream(self: *RelayHandler, ci: usize, stream_id: u64) void {
        if (self.link(ci)) |l_| {
            var l = l_;
            l.stopSending(stream_id, 0x1); // CANCELLED
        }
        if (self.clients[ci].buffer(stream_id)) |b| b.reset();
        self.clients[ci].setRole(stream_id, .answered);
    }

    /// The publisher is gone, or ended our FETCH without an answer: the
    /// requester hears so, on each of its streams that is still open. A fill
    /// has only its data stream (§3.4.1).
    fn fetchFailed(self: *RelayHandler, f: *FetchFwd) void {
        f.active = false;
        self.endUpstream(f.up_ci, f.up_sid);
        if (f.out) |out| if (self.link(f.down_ci)) |l_| {
            var l = l_;
            l.reset(out, moq_codes.STREAM_RESET_INTERNAL_ERROR);
        };
        if (!f.answered and !f.fill) self.failRequest(f.down_ci, f.down_sid, moq_codes.ERR_INTERNAL_ERROR, "publisher gave no answer");
    }

    /// The publisher's FETCH stream can't be read any further.
    fn fetchGarbled(self: *RelayHandler, f: *FetchFwd) void {
        self.fetchFailed(f);
        self.protocolViolation(f.up_ci, f.up_data.?, "fetch object");
    }

    /// The requester went away, cancelled or can't keep up, or the publisher
    /// went silent, as `code` says: our FETCH goes with it.
    fn cancelFetchFwd(self: *RelayHandler, f: *FetchFwd, code: u64) void {
        f.active = false;
        if (f.out) |out| if (self.link(f.down_ci)) |dl_| {
            var dl = dl_;
            dl.reset(out, code);
        };
        self.cancelRequest(f.up_ci, f.up_sid);
        var l = self.link(f.up_ci) orelse return;
        if (f.up_data) |d| l.stopSending(d, 0x1);
    }

    /// The peer can take a stream away at any time, and what was meant for it
    /// goes too. A message for one the relay has finished is the relay's bug.
    fn logUnsent(stream_id: u64, e: anyerror) void {
        if (e == error.StreamFinished) std.debug.print("[relay] bug: a message for stream {d}, already finished\n", .{stream_id});
    }

    /// Sends to a client, whichever one the loop is polling.
    fn sendToClient(self: *RelayHandler, ci: usize, stream_id: u64, bytes: []const u8) void {
        var l = self.link(ci) orelse return;
        l.send(stream_id, bytes) catch |e| logUnsent(stream_id, e);
    }

    fn sendRequestError(self: *RelayHandler, ci: usize, stream_id: u64, e: moq_msg.RequestError) void {
        var buf: [256]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeRequestError(&fbs, e) catch return;
        self.sendToClient(ci, stream_id, buf[0..fbs.seek]);
    }

    /// Only a want of room passes: §9.4.2 has that say when to ask again.
    fn requestError(code: u64, reason: []const u8) moq_msg.RequestError {
        const retry_ms: u64 = if (code == moq_codes.ERR_EXCESSIVE_LOAD) RETRY_MS else 0;
        return .{ .error_code = code, .retry_interval_ms = retry_ms, .reason = reason };
    }

    fn sendRequestOk(self: *RelayHandler, ci: usize, stream_id: u64, largest: ?Location) void {
        const params: []const moq_msg.Param = if (largest) |l| &.{
            .{ .type = moq_msg.ParamType.LARGEST_OBJECT, .value = .{ .location = l } },
        } else &.{};
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeRequestOk(&fbs, .{ .params = params }) catch return;
        self.sendToClient(ci, stream_id, buf[0..fbs.seek]);
    }

    /// What a request we could not decode earns. Values the draft says MUST
    /// close the session with PROTOCOL_VIOLATION — an undefined Subscription
    /// Filter type (§5.1.2), an unknown Message Parameter (§10.2), a
    /// GROUP_ORDER or FORWARD outside its range — are told apart from a
    /// message that is merely malformed by the codec, not by each call site.
    fn rejectRequest(self: *RelayHandler, ci: usize, stream_id: u64, e: anyerror, what: []const u8, payload: []const u8) void {
        // Bounded: the envelope allows 64 KB and a peer can send malformed
        // messages in a loop, so the head is what gets logged. None of it
        // where it may hold a token.
        const head = if (self.grants == null) payload[0..@min(payload.len, DUMP_HEAD_BYTES)] else "";
        std.debug.print("[relay] undecodable {s} client={d}: {t} payload({d}B)={x}\n", .{ what, ci, e, payload.len, head });
        if (e == error.ProtocolViolation) return self.protocolViolation(ci, stream_id, what);
        if (e == error.InvalidFilter) return self.failRequest(ci, stream_id, moq_codes.ERR_INVALID_FILTER, NO_RANGE_FILTERS);
        self.failRequest(ci, stream_id, moq_codes.ERR_MALFORMED_TRACK, what);
    }

    /// §6.1 discovery: answer REQUEST_OK, then NAMESPACE for every namespace
    /// (SUBSCRIBE_NAMESPACE) or PUBLISH for every track (SUBSCRIBE_TRACKS)
    /// already under the prefix. Later arrivals are pushed by
    /// announceNamespace and offerToWatchers.
    fn handleSubscribeNamespace(self: *RelayHandler, ci: usize, stream_id: u64, msg_type: u64, payload: []const u8) void {
        const draft = self.clients[ci].draft;
        var ns_buf: moq_msg.NamespaceBuf = undefined;
        const sn = moq_msg.decodeSubscribeNamespace(payload, &ns_buf, draft) catch |e| {
            self.rejectRequest(ci, stream_id, e, "subscribe_namespace", payload);
            return;
        };

        var req: NamespaceSub = .{ .client_idx = ci, .stream_id = stream_id, .forward = sn.forward orelse true };
        if (moq_version.Rules.of(draft).has_subscribe_tracks) {
            const tracks = msg_type == moq_codes.MSG_SUBSCRIBE_TRACKS;
            req.namespaces = !tracks;
            req.tracks = tracks;
            req.space = if (tracks) .tracks else .namespaces;
        } else {
            req.namespaces = sn.options != .publish;
            req.tracks = sn.options != .namespace;
        }
        req.prefix_len = (self.requestNamespace(ci, stream_id, sn.track_namespace_prefix, &req.prefix_buf) orelse return).len;
        // §10.18/§10.19: nested prefixes in one space, one session.
        for (&self.ns_subs) |*n| {
            if (!n.active or n.client_idx != ci or n.space != req.space) continue;
            if (std.mem.startsWith(u8, n.prefix(), req.prefix()) or std.mem.startsWith(u8, req.prefix(), n.prefix())) {
                self.failRequest(ci, stream_id, moq_codes.ERR_PREFIX_OVERLAP, "prefix overlaps an existing subscription");
                return;
            }
        }
        const l = self.link(ci) orelse return;
        if (l.backlog() > MAX_SUB_BACKLOG) {
            self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "too far behind");
            return;
        }
        const slot = claim(&self.ns_subs, "client_idx", ci) orelse {
            self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "too many namespace subscriptions");
            return;
        };
        slot.* = req;
        slot.active = true;

        self.sendRequestOk(ci, stream_id, null);
        std.debug.print("[relay] {s} client={d} prefix=\"{f}\"\n", .{
            if (msg_type == moq_codes.MSG_SUBSCRIBE_TRACKS) "SUBSCRIBE_TRACKS" else "SUBSCRIBE_NAMESPACE", ci, fmtString(slot.prefix()),
        });

        if (slot.namespaces) {
            var sent: usize = 0;
            for (&self.namespaces) |*n| {
                if (!n.active) continue;
                if (!std.mem.startsWith(u8, n.key(), slot.prefix())) continue;
                self.sendNamespace(slot, n.key(), false);
                sent += 1;
            }
            if (sent > 0) std.debug.print("[relay] → {d} NAMESPACE to client {d}\n", .{ sent, ci });
        }
        if (slot.tracks) {
            for (self.tracks[0..self.track_count]) |*t| {
                if (self.offerable(t, slot)) self.offerPublish(t, slot);
            }
        }
    }

    /// §6.1: a track under the watcher's prefix that someone else publishes
    /// and the watcher doesn't already take.
    fn offerable(self: *RelayHandler, t: *const Track, w: *const NamespaceSub) bool {
        _ = self;
        if (!t.active or !w.active or !w.tracks) return false;
        const publisher = t.publisher_idx orelse return false;
        if (publisher == w.client_idx) return false;
        if (!std.mem.startsWith(u8, t.namespace_buf[0..t.namespace_len], w.prefix())) return false;
        for (t.subs[0..t.sub_count]) |sub| {
            if (sub.client_idx == w.client_idx) return false;
        }
        return true;
    }

    /// Every SUBSCRIBE_TRACKS that matches `t` gets a PUBLISH for it.
    fn offerToWatchers(self: *RelayHandler, t: *Track) void {
        for (&self.ns_subs) |*w| {
            if (self.offerable(t, w)) self.offerPublish(t, w);
        }
    }

    /// The relay publishes `t` to the watcher on a bidi stream of its own,
    /// and forwards nothing until the watcher accepts.
    fn offerPublish(self: *RelayHandler, t: *Track, w: *NamespaceSub) void {
        if (!self.hasRoomFor(w) or !t.reserveSub(self.alloc)) return;
        const ci = w.client_idx;
        const c = &self.clients[ci];
        const alias = c.next_alias;

        var parts: [moq_wire.MAX_TUPLE_PARTS][]const u8 = undefined;
        var fields: [256]u8 = undefined;
        var buf: [512]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writePublish(&fbs, .{
            .request_id = c.next_request_id,
            .track_namespace = moq_wire.splitNamespace(t.namespace_buf[0..t.namespace_len], &parts, &fields),
            .track_name = t.name_buf[0..t.name_len],
            .track_alias = alias,
            .forward = if (w.forward) null else false,
        }, c.draft) catch return;
        const sid = self.request(ci, .offer, null, buf[0..fbs.seek]) orelse return;
        c.next_alias += 1;
        _ = self.addSub(t, .{
            .client_idx = ci,
            .alias = alias,
            .stream_id = sid,
            .answered = false,
            .forward = w.forward,
        });
        std.debug.print("[relay] PUBLISH → client {d} ns=\"{f}\" track=\"{f}\" alias={d}\n", .{
            ci, fmtString(t.namespace_buf[0..t.namespace_len]), fmtString(t.name_buf[0..t.name_len]), alias,
        });
    }

    /// The watcher's answer to a PUBLISH the relay offered it.
    fn tryParseOffer(self: *RelayHandler, ci: usize, stream_id: u64) void {
        const c = &self.clients[ci];
        while (c.slotOf(stream_id)) |sl| { // looked up for each: see tryParseRequest
            const parsed = moq_msg.parseEnvelope(sl.buf.slice()) catch |e| return self.unread(ci, stream_id, e, "message type");
            const ok_type: u64 = if (moq_version.Rules.of(self.clients[ci].draft).publish_ok_is_own_message)
                moq_codes.MSG_PUBLISH_OK
            else
                moq_codes.MSG_REQUEST_OK;
            const found = self.findSub(ci, stream_id);
            if (parsed.env.type == ok_type) {
                if (found) |f| if (!f.sub.answered) {
                    const ok = moq_msg.decodePublishOk(parsed.env.payload, self.clients[ci].draft) catch moq_msg.PublishOk{};
                    f.sub.answered = true;
                    if (ok.forward) |fwd| f.sub.forward = fwd;
                    if (ok.subscriber_priority) |p| f.sub.priority = p;
                    if (ok.filter) |filter| {
                        f.sub.filter = filter;
                        f.sub.setRange(f.track.largest());
                    }
                    f.sub.gen = f.track.gen;
                    std.debug.print("[relay] PUBLISH accepted by client {d} alias={d}\n", .{ ci, f.sub.alias });
                    self.startDelivery(f.track, f.sub);
                    self.resumeIfWanted(f.track);
                };
            } else if (parsed.env.type == moq_codes.MSG_REQUEST_ERROR) {
                std.debug.print("[relay] PUBLISH refused by client {d}\n", .{ci});
                self.requestWithdrawn(ci, stream_id);
                return self.endUpstream(ci, stream_id);
            } else if (parsed.env.type == moq_codes.MSG_REQUEST_UPDATE) {
                self.handleRequestUpdate(ci, stream_id, parsed.env.payload);
            } else {
                std.debug.print("[relay] offer client {d} type=0x{x}\n", .{ ci, parsed.env.type });
            }
            c.consume(stream_id, parsed.consumed);
        }
    }

    fn findSub(self: *RelayHandler, ci: usize, stream_id: u64) ?struct { track: *Track, sub: *Sub } {
        const sl = self.clients[ci].slotOf(stream_id) orelse return null;
        const t = &self.tracks[sl.track_idx orelse return null];
        if (!t.active) return null;
        for (t.subs[0..t.sub_count]) |*sub| {
            if (sub.client_idx == ci and sub.stream_id == stream_id) return .{ .track = t, .sub = sub };
        }
        return null;
    }

    /// Room for it is there: `reserveSub`.
    fn addSub(self: *RelayHandler, t: *Track, sub: Sub) *Sub {
        t.subs[t.sub_count] = sub;
        t.sub_count += 1;
        if (self.clients[sub.client_idx].slotOf(sub.stream_id)) |sl| sl.track_idx = t - &self.tracks[0];
        return &t.subs[t.sub_count - 1];
    }

    /// NAMESPACE / NAMESPACE_DONE carry only what follows the prefix the
    /// subscription asked for (§10.16), so the suffix is cut here rather than
    /// the whole namespace being echoed back.
    fn sendNamespace(self: *RelayHandler, sub: *NamespaceSub, ns_key: []const u8, done: bool) void {
        if (!self.hasRoomFor(sub)) return;
        var parts: [moq_wire.MAX_TUPLE_PARTS][]const u8 = undefined;
        var fields: [256]u8 = undefined;
        var buf: [512]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        const msg = moq_msg.Namespace{
            .track_namespace_suffix = moq_wire.splitNamespace(ns_key[sub.prefix_len..], &parts, &fields),
        };
        if (done) {
            moq_msg.writeNamespaceDone(&fbs, msg) catch return;
        } else {
            moq_msg.writeNamespace(&fbs, msg) catch return;
        }
        self.sendToClient(sub.client_idx, sub.stream_id, buf[0..fbs.seek]);
    }

    /// Whether a namespace subscription can be told more. One whose client has
    /// too much waiting is reset, which ends what it was told too (§4.2.2).
    fn hasRoomFor(self: *RelayHandler, sub: *NamespaceSub) bool {
        if (!sub.active) return false;
        var l = self.link(sub.client_idx) orelse return false;
        if (l.backlog() <= MAX_CLIENT_BACKLOG) return true;
        std.debug.print("[relay] client {d} too far behind; namespace subscription reset\n", .{sub.client_idx});
        sub.active = false;
        l.reset(sub.stream_id, moq_codes.STREAM_RESET_EXCESSIVE_LOAD);
        l.stopSending(sub.stream_id, moq_codes.STREAM_RESET_EXCESSIVE_LOAD);
        self.ignoreRest(sub.client_idx, sub.stream_id);
        return false;
    }

    /// Tell every namespace subscription whose prefix matches that `ns_key`
    /// has appeared (or, with `done`, gone).
    fn announceNamespace(self: *RelayHandler, ns_key: []const u8, done: bool) void {
        for (&self.ns_subs) |*n| {
            if (!n.active) continue;
            if (!std.mem.startsWith(u8, ns_key, n.prefix())) continue;
            self.sendNamespace(n, ns_key, done);
        }
    }

    fn handlePublishNamespace(self: *RelayHandler, ci: usize, stream_id: u64, payload: []const u8) void {
        var ns_buf: moq_msg.NamespaceBuf = undefined;
        const pn = moq_msg.decodePublishNamespace(payload, &ns_buf, self.clients[ci].draft) catch |e| {
            self.rejectRequest(ci, stream_id, e, "publish_namespace", payload);
            return;
        };
        var key: [256]u8 = undefined;
        const ns = self.requestNamespace(ci, stream_id, pn.track_namespace, &key) orelse return;
        std.debug.print("[relay] PUBLISH_NAMESPACE client={d} ns=\"{f}\"\n", .{ ci, fmtString(ns) });
        if (!self.mayPublish(ci, stream_id, ns, &pn.auth_tokens)) return;

        const outcome = self.registerNamespace(ci, stream_id, ns, false);
        if (outcome == .full) {
            self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "namespace table full");
            return;
        }
        self.sendRequestOk(ci, stream_id, null);
        // §6.2: a relay holding a namespace MUST tell anyone subscribed to a
        // prefix of it — once, when it appears, not again per announcer.
        if (outcome == .added) self.announceNamespace(ns, false);
        self.resolvePending(ns);
    }

    const Registered = enum { added, already_held, full };

    /// Answers both questions the caller has: is there room for it, and is
    /// this namespace new here? It is new only if nobody holds it yet, which
    /// is what keeps NAMESPACE to one per namespace rather than one per
    /// announcement.
    fn registerNamespace(self: *RelayHandler, ci: usize, stream_id: u64, key: []const u8, via_publish: bool) Registered {
        if (key.len > 256) return .full;
        var held = false;
        for (&self.namespaces) |*n| {
            if (!n.active or !std.mem.eql(u8, n.key(), key)) continue;
            if (n.client_idx == ci) {
                if (via_publish) return .already_held;
                // Announced outright, it no longer ends with its PUBLISH.
                if (n.via_publish) {
                    n.stream_id = stream_id;
                    n.via_publish = false;
                    return .already_held;
                }
                // Announced once more, it lasts as long as either request.
            }
            held = true;
        }
        const slot = claim(&self.namespaces, "client_idx", ci) orelse return .full;
        @memcpy(slot.buf[0..key.len], key);
        slot.len = key.len;
        slot.client_idx = ci;
        slot.stream_id = stream_id;
        slot.via_publish = via_publish;
        self.ns_seq += 1;
        slot.seq = self.ns_seq;
        slot.active = true;
        return if (held) .already_held else .added;
    }

    /// The stream `n` came with is over. It stays with another live PUBLISH
    /// its client has in it.
    fn withdrawNamespace(self: *RelayHandler, n: *AnnouncedNamespace) void {
        for (self.tracks[0..self.track_count]) |*t| {
            if (!t.active or (t.publisher_idx == n.client_idx and t.done != null)) continue;
            const publish = t.publishOf(n.client_idx) orelse continue;
            if (publish == n.stream_id or !std.mem.eql(u8, t.namespace_buf[0..t.namespace_len], n.key())) continue;
            n.stream_id = publish;
            n.via_publish = true;
            return;
        }
        n.active = false;
        std.debug.print("[relay] namespace \"{f}\" withdrawn by client {d}\n", .{ fmtString(n.key()), n.client_idx });
        if (!self.namespaceHeld(n.key())) self.announceNamespace(n.key(), true);
    }

    /// Someone still announces exactly `key`. NAMESPACE names one namespace,
    /// so a publisher of a shorter prefix doesn't keep it alive.
    fn namespaceHeld(self: *RelayHandler, key: []const u8) bool {
        for (&self.namespaces) |*n| {
            if (n.active and std.mem.eql(u8, n.key(), key)) return true;
        }
        return false;
    }

    fn holdPending(self: *RelayHandler, ci: usize, stream_id: u64, ns: []const u8, name: []const u8, wait_ms: u64, opts: SubOpts) bool {
        if (ns.len > 256 or name.len > 128) return false;
        const p = claim(&self.pending, "client_idx", ci) orelse return false;
        @memcpy(p.ns_buf[0..ns.len], ns);
        p.ns_len = ns.len;
        @memcpy(p.name_buf[0..name.len], name);
        p.name_len = name.len;
        p.client_idx = ci;
        p.stream_id = stream_id;
        p.deadline_ns = self.dueIn(@min(wait_ms, PUBLISHER_WAIT_MS));
        p.opts = opts;
        p.active = true;
        return true;
    }

    /// Answers any held subscription this namespace now satisfies. The
    /// waiting subscriber is a different connection from the publisher
    /// whose PUBLISH_NAMESPACE got us here, so replies go through its own.
    fn resolvePending(self: *RelayHandler, ns_key: []const u8) void {
        for (&self.pending) |*p| {
            if (!p.active) continue;
            if (!std.mem.startsWith(u8, p.ns_buf[0..p.ns_len], ns_key)) continue;
            if (!self.isServed(p.ns_buf[0..p.ns_len], p.name_buf[0..p.name_len])) continue; // already leaving
            p.active = false;
            self.admitSubscriber(p.client_idx, p.stream_id, p.ns_buf[0..p.ns_len], p.name_buf[0..p.name_len], p.opts);
            self.tryParseRequest(p.client_idx, p.stream_id); // what came behind its SUBSCRIBE
        }
    }

    fn handleSubscribe(self: *RelayHandler, ci: usize, stream_id: u64, payload: []const u8) void {
        var ns_buf: moq_msg.NamespaceBuf = undefined;
        // moxygen sends its private LargestGroup filter (250); serving it the
        // latest object beats closing its session over it.
        const sub = moq_msg.decodeSubscribeWith(payload, &ns_buf, self.clients[ci].draft, .{
            .unknown_filter_as = .latest_object,
        }) catch |e| {
            self.rejectRequest(ci, stream_id, e, "subscribe", payload);
            return;
        };

        var ns_key: [256]u8 = undefined;
        const ns = self.requestNamespace(ci, stream_id, sub.track_namespace, &ns_key) orelse return;
        std.debug.print("[relay] SUBSCRIBE client={d} ns=\"{f}\" track=\"{f}\"\n", .{ ci, fmtString(ns), fmtString(sub.track_name) });
        if (moq_version.Rules.of(self.clients[ci].draft).one_subscription_per_track and self.subscribesTo(ci, ns, sub.track_name)) {
            self.failRequest(ci, stream_id, moq_codes.ERR_DUPLICATE_SUBSCRIPTION, "already subscribed to this track");
            return;
        }

        // §9.3.4: with no RENDEZVOUS_TIMEOUT — the default is 0 — a
        // subscriber wants DOES_NOT_EXIST now, not an open subscription.
        if (!self.isServed(ns, sub.track_name)) {
            const wait_ms = sub.rendezvous_timeout_ms orelse 0;
            if (wait_ms == 0) {
                self.failRequest(ci, stream_id, moq_codes.ERR_DOES_NOT_EXIST, "no such namespace");
                return;
            }
            if (!self.holdPending(ci, stream_id, ns, sub.track_name, wait_ms, SubOpts.of(sub))) {
                self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "too many pending subscriptions");
            }
            return;
        }

        self.admitSubscriber(ci, stream_id, ns, sub.track_name, SubOpts.of(sub));
    }

    /// Whether client `ci` has a subscription to the track, or a held one.
    /// Not if it has cancelled it: resubscribing at once can have the new
    /// request read first, as streams are read in no order.
    fn subscribesTo(self: *RelayHandler, ci: usize, ns: []const u8, name: []const u8) bool {
        const l = self.link(ci) orelse return false;
        if (self.findTrack(ns, name)) |ti| {
            const t = &self.tracks[ti];
            for (t.subs[0..t.sub_count]) |*sub| {
                if (sub.client_idx == ci and !l.cancelled(sub.stream_id)) return true;
            }
        }
        for (&self.pending) |*p| {
            if (!p.active or p.client_idx != ci or l.cancelled(p.stream_id)) continue;
            if (std.mem.eql(u8, p.ns_buf[0..p.ns_len], ns) and std.mem.eql(u8, p.name_buf[0..p.name_len], name)) return true;
        }
        return false;
    }

    /// The track, given a slot if it has none and that is within client `ci`'s
    /// share. Joining one that is here, or taking it over, costs nobody any.
    fn findOrAddTrack(self: *RelayHandler, ci: usize, ns_key: []const u8, name: []const u8) ?usize {
        if (self.findTrack(ns_key, name)) |ti| return ti;
        var own: usize = 0;
        var used: usize = 0;
        for (self.tracks[0..self.track_count]) |*t| {
            if (!t.active) continue;
            used += 1;
            if (t.holder() == ci) own += 1;
        }
        return if (limits.withinShare(own, MAX_TRACKS - used)) self.allocTrack(ns_key, name) else null;
    }

    /// A free track slot, reusing one a finished track left behind.
    fn allocTrack(self: *RelayHandler, ns_key: []const u8, name: []const u8) ?usize {
        if (ns_key.len > 256 or name.len > 128) return null;
        const idx = for (self.tracks[0..self.track_count], 0..) |*t, i| {
            if (!t.active) break i;
        } else blk: {
            if (self.track_count >= MAX_TRACKS) return null;
            self.track_count += 1;
            break :blk self.track_count - 1;
        };
        const t = &self.tracks[idx];
        t.deinit(self.alloc);
        const gen = t.gen;
        t.* = .{ .active = true, .gen = gen, .last_gen = gen };
        @memcpy(t.namespace_buf[0..ns_key.len], ns_key);
        t.namespace_len = ns_key.len;
        @memcpy(t.name_buf[0..name.len], name);
        t.name_len = name.len;
        return idx;
    }

    /// Whether a SUBSCRIBE for the track has anyone to get it from.
    fn isServed(self: *RelayHandler, ns: []const u8, name: []const u8) bool {
        if (self.findTrack(ns, name)) |ti| if (self.tracks[ti].hasPublisher()) return true;
        return self.namespaceOwner(ns) != null;
    }

    /// The client that announced the longest prefix of `ns`: the one a
    /// subscription under it is routed to.
    fn namespaceOwner(self: *RelayHandler, ns: []const u8) ?usize {
        var best: ?*const AnnouncedNamespace = null;
        for (&self.namespaces) |*n| {
            if (!n.active or !std.mem.startsWith(u8, ns, n.key())) continue;
            // A closing connection keeps its slot until QUIC finishes
            // draining, but it will never answer a SUBSCRIBE.
            if (!self.clientLive(n.client_idx)) continue;
            if (best == null or n.len > best.?.len or (n.len == best.?.len and n.seq > best.?.seq)) best = n;
        }
        return if (best) |b| b.client_idx else null;
    }

    fn clientLive(self: *RelayHandler, ci: usize) bool {
        const c = &self.clients[ci];
        const entry = c.entry orelse return false;
        if (!c.active) return false;
        return switch (entry.conn.state) {
            .closing, .draining, .terminated => false,
            else => true,
        };
    }

    /// The peer cancelled a request by resetting its stream: an announcement,
    /// a subscription, or a namespace subscription it no longer wants.
    pub fn onStreamReset(self: *RelayHandler, session: *event_loop.Session, _: u64, stream_id: u64, code: u32) void {
        const ci = for (&self.clients, 0..) |*c, i| {
            if (c.active and c.entry == session.entry) break i;
        } else return;
        self.abandonForward(ci, stream_id, code);
        self.requestCancelled(ci, stream_id);
        self.endOurHalf(ci, stream_id);
        self.clients[ci].clearSlot(stream_id);
    }

    /// A peer that resets its half of a request's stream needn't have stopped
    /// ours, and the stream counts as open while either is.
    fn endOurHalf(self: *RelayHandler, ci: usize, stream_id: u64) void {
        var l = self.link(ci) orelse return;
        const st = l.s.entry.conn.streams.getStream(stream_id) orelse return;
        if (!st.send.fin_queued and !st.send.resetRequested()) l.reset(stream_id, moq_codes.STREAM_RESET_CANCELLED);
    }

    /// A peer that stops reading a stream cancels the request on it, as a
    /// reset does: draft-22 §6.4.2.3 leaves only this to a requester that
    /// has already sent its FIN. On a stream the relay feeds it objects
    /// through, it wants no more of them.
    pub fn onStopSending(self: *RelayHandler, session: *event_loop.Session, _: u64, stream_id: u64, _: u32) void {
        const ci = for (&self.clients, 0..) |*c, i| {
            if (c.active and c.entry == session.entry) break i;
        } else return;
        if (self.outputOf(ci, stream_id)) |at| self.removeOut(at.fs, at.i);
        self.requestCancelled(ci, stream_id);
        self.ignoreRest(ci, stream_id);
    }

    /// What the peer still sends on the stream goes nowhere, until its FIN.
    fn ignoreRest(self: *RelayHandler, ci: usize, stream_id: u64) void {
        const c = &self.clients[ci];
        const sl = c.slotOf(stream_id) orelse return;
        if (sl.fin_seen) c.clearSlot(stream_id) else c.ignore(sl);
    }

    fn requestCancelled(self: *RelayHandler, ci: usize, stream_id: u64) void {
        self.requestWithdrawn(ci, stream_id);
        for (&self.status_fwds) |*f| {
            if (!f.active) continue;
            if (f.up_ci == ci and f.up_sid == stream_id) self.statusFailed(f);
            if (f.down_ci == ci and f.down_sid == stream_id) self.cancelStatusFwd(f);
        }
        for (&self.fetch_fwds) |*f| {
            if (!f.active) continue;
            if (f.up_ci == ci and (f.up_sid == stream_id or f.up_data == stream_id)) self.fetchFailed(f);
            if (f.down_ci != ci or (f.down_sid != stream_id and f.out != stream_id)) continue;
            // It stopped the objects of a request that waits for its answer.
            if (f.down_sid != stream_id and !f.answered and !f.fill) self.cancelRequest(ci, f.down_sid);
            self.cancelFetchFwd(f, moq_codes.STREAM_RESET_CANCELLED);
        }
    }

    /// A publisher's data stream reset mid-group: reset what it fed, and
    /// drop the part-built group rather than cache it.
    fn abandonForward(self: *RelayHandler, ci: usize, stream_id: u64, code: u64) void {
        const c = &self.clients[ci];
        const slot = c.slotOf(stream_id) orelse return;
        if (slot.role != .data) return;
        const fs = &slot.fwd;
        while (fs.out_count > 0) self.resetOut(fs, fs.out_count - 1, code);
        if (self.publicationOf(fs)) |t| {
            if (t.ownsLive(ci, stream_id)) {
                t.live.reset();
                t.live_owner = null;
            }
            self.streamClosed(t);
        }
    }

    /// The publication client `ci` sends the data of under `alias`, and its
    /// track: the publication is another `Track` if it stands by.
    fn publicationUnder(self: *RelayHandler, ci: usize, alias: u64) ?struct { usize, *Track } {
        const tracks = self.tracks[0..self.track_count];
        for (tracks, 0..) |*t, ti| if (t.active and t.publisher_idx == ci and t.pub_alias == alias) return .{ ti, t };
        for (tracks, 0..) |*t, ti| for (t.standby.items) |*s| if (s.publisher_idx == ci and s.pub_alias == alias) return .{ ti, s };
        return null;
    }

    /// The track a data stream feeds, while it still carries the publication
    /// the stream began in.
    fn fwdTrack(self: *RelayHandler, fs: *FwdState) ?*Track {
        const p = self.publicationOf(fs) orelse return null;
        const t = &self.tracks[fs.track_idx.?];
        return if (p == t) t else null;
    }

    /// The publication a data stream began in, until that is over: `fwdTrack`,
    /// or one standing by there.
    fn publicationOf(self: *RelayHandler, fs: *FwdState) ?*Track {
        const ti = fs.track_idx orelse return null;
        const t = &self.tracks[ti];
        if (t.active) {
            if (t.gen == fs.track_gen) return t;
            for (t.standby.items) |*s| if (s.gen == fs.track_gen) return s;
        }
        fs.track_idx = null;
        return null;
    }

    fn forgetStandby(self: *RelayHandler, t: *Track, i: usize) void {
        var was = t.standby.orderedRemove(i);
        was.deinit(self.alloc);
    }

    /// The relay ends client `ci`'s PUBLISH on `sid`.
    fn cancelPublish(self: *RelayHandler, ci: usize, sid: u64) void {
        self.cancelRequest(ci, sid);
        for (&self.namespaces) |*n| {
            if (n.active and n.client_idx == ci and n.stream_id == sid) self.withdrawNamespace(n);
        }
    }

    /// The publication standing by on client `ci`'s stream is over. False if
    /// none is.
    fn standbyEnded(self: *RelayHandler, ci: usize, stream_id: u64) bool {
        for (self.tracks[0..self.track_count]) |*t| for (t.standby.items, 0..) |*s, i| {
            if (s.publisher_idx != ci or s.pub_stream_id != stream_id) continue;
            self.forgetStandby(t, i);
            return true;
        };
        return false;
    }

    fn requestWithdrawn(self: *RelayHandler, ci: usize, stream_id: u64) void {
        for (&self.namespaces) |*n| {
            if (n.active and n.client_idx == ci and n.stream_id == stream_id) self.withdrawNamespace(n);
        }
        if (self.findSub(ci, stream_id)) |f| {
            f.track.removeSub(f.sub - &f.track.subs[0]);
            // §3.1.2: a cancelled subscription's open streams are reset. One
            // that ended lets them run to their end.
            self.resetFed(ci, stream_id, moq_codes.STREAM_RESET_CANCELLED);
            self.releaseUpstream(f.track);
            f.track.reapIfIdle();
        } else if (self.standbyEnded(ci, stream_id)) {
            // It served nobody.
        } else for (self.tracks[0..self.track_count]) |*t| {
            // Its PUBLISH, or the publisher's answer to our SUBSCRIBE: the
            // publication is over for everyone it served.
            if (!t.active or t.pub_stream_id != stream_id or (t.publisher_idx != ci and t.upstream_idx != ci)) continue;
            // After PUBLISH_DONE, closing its stream changes nothing.
            if (t.done != null) break;
            if (t.upstream_pending) {
                self.failWaitingSubs(t, requestError(moq_codes.ERR_INTERNAL_ERROR, "publisher gone"));
            } else {
                self.endPublication(t, moq_codes.DONE_TRACK_ENDED, "publisher gone");
            }
            break;
        }
        for (&self.ns_subs) |*n| {
            if (n.active and n.client_idx == ci and n.stream_id == stream_id) n.active = false;
        }
        for (&self.pending) |*p| {
            if (p.active and p.client_idx == ci and p.stream_id == stream_id) p.active = false;
        }
    }

    /// Subscribes to the tracks held back until now, as far as it is one of
    /// their subscribers' turn.
    fn askWaiting(self: *RelayHandler) void {
        self.asks_waiting = false;
        var owner: ?usize = null;
        var own: [MAX_CLIENTS]u16 = undefined;
        for (self.tracks[0..self.track_count]) |*t| {
            if (!t.active or !t.upstream_pending or t.pub_stream_id != null) continue;
            if (owner != t.upstream_idx) {
                owner = t.upstream_idx;
                own = self.unaccepted(owner.?, null);
            }
            const asker = for (t.subs[0..t.sub_count]) |*sub| {
                if (self.hasTurn(owner.?, own[sub.client_idx])) break sub.client_idx;
            } else {
                self.asks_waiting = true;
                continue;
            };
            own[asker] += 1;
            self.askPublisher(t, asker);
        }
    }

    /// Subscribes to a track at the publisher in its `upstream_idx`, on
    /// behalf of client `asker`. Not with its filter: whoever joins later is
    /// served from this subscription too. Largest Object keeps the publisher
    /// from sending what it holds to subscribers with no use for that.
    fn askPublisher(self: *RelayHandler, t: *Track, asker: usize) void {
        const only_new = for (t.subs[0..t.sub_count]) |*sub| {
            if (!sub.wantsOnlyNew()) break false;
        } else true;
        const opts: SubOpts = .{
            .filter = if (only_new) .{ .type = .latest_object } else null,
            .new_group_request = t.new_group_request,
        };
        if (self.subscribeUpstream(t, t.upstream_idx.?, asker, opts)) return;
        self.failWaitingSubs(t, requestError(moq_codes.ERR_EXCESSIVE_LOAD, "publisher has no stream left"));
    }

    /// §5.1: a relay with no publisher for a track asks the namespace's
    /// publisher for it, and answers its own subscribers once that answers.
    /// Carries NEW_GROUP_REQUEST (§9.20.19 says a relay MUST), not their
    /// delivery timeouts, which are their own.
    fn subscribeUpstream(self: *RelayHandler, t: *Track, owner: usize, asker: usize, opts: SubOpts) bool {
        var parts: [moq_wire.MAX_TUPLE_PARTS][]const u8 = undefined;
        var fields: [256]u8 = undefined;
        var buf: [512]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeSubscribe(&fbs, .{
            .request_id = self.clients[owner].next_request_id,
            .track_namespace = moq_wire.splitNamespace(t.namespace_buf[0..t.namespace_len], &parts, &fields),
            .track_name = t.name_buf[0..t.name_len],
            .filter = opts.filter,
            .new_group_request = opts.new_group_request,
        }, self.clients[owner].draft) catch return false;
        const sid = self.request(owner, .upstream, asker, buf[0..fbs.seek]) orelse return false;
        t.upstream_idx = owner;
        t.upstream_pending = true;
        t.pub_stream_id = sid;
        std.debug.print("[relay] SUBSCRIBE → publisher client {d} ns=\"{f}\" track=\"{f}\"\n", .{
            owner, fmtString(t.namespace_buf[0..t.namespace_len]), fmtString(t.name_buf[0..t.name_len]),
        });
        return true;
    }

    /// Cancels the relay's own subscription to a track once nobody
    /// downstream wants it (§3.3.3, a withdrawn request is a reset stream).
    fn releaseUpstream(self: *RelayHandler, t: *Track) void {
        if (t.sub_count > 0) return;
        // The relay asks where nobody publishes, so what it asked for is first.
        if (t.standby.items.len > 0) if (t.standby.items[0].upstream_idx) |owner| {
            self.cancelRequest(owner, t.standby.items[0].pub_stream_id.?);
            self.forgetStandby(t, 0);
        };
        const owner = t.upstream_idx orelse return;
        if (t.pub_stream_id) |sid| self.cancelRequest(owner, sid);
        t.dropPublisherState(self.alloc);
        t.active = false;
    }

    fn failWaitingSubs(self: *RelayHandler, t: *Track, e: moq_msg.RequestError) void {
        var si: usize = 0;
        while (si < t.sub_count) {
            const sub = t.subs[si];
            if (sub.answered) {
                si += 1;
                continue;
            }
            self.refuse(sub.client_idx, sub.stream_id, e);
            t.removeSub(si);
        }
        t.dropPublisherState(self.alloc);
        t.reapIfIdle();
    }

    /// The namespace publisher's answer to a SUBSCRIBE the relay sent it.
    fn tryParseUpstream(self: *RelayHandler, ci: usize, stream_id: u64) void {
        const c = &self.clients[ci];
        while (c.slotOf(stream_id)) |sl| { // looked up for each: see tryParseRequest
            const parsed = moq_msg.parseEnvelope(sl.buf.slice()) catch |e| return self.unread(ci, stream_id, e, "message type");
            const t = for (self.tracks[0..self.track_count]) |*t| {
                if (t.active and t.upstream_idx == ci and t.pub_stream_id == stream_id) break t;
            } else null;

            if (t) |tr| switch (parsed.env.type) {
                moq_codes.MSG_SUBSCRIBE_OK => if (tr.upstream_pending) {
                    if (moq_msg.decodeSubscribeOk(parsed.env.payload, self.clients[ci].draft)) |ok| {
                        sl.asker = null;
                        tr.upstream_pending = false;
                        tr.publisher_idx = ci;
                        tr.pub_alias = ok.track_alias;
                        tr.upstream_largest = ok.largest;
                        std.debug.print("[relay] SUBSCRIBE_OK ← publisher client {d} alias={d}\n", .{ ci, ok.track_alias });
                        self.answerWaiting(tr);
                        self.retryHeld(ci);
                    } else |e| {
                        std.debug.print("[relay] undecodable upstream SUBSCRIBE_OK client={d}: {t}\n", .{ ci, e });
                        self.failWaitingSubs(tr, requestError(moq_codes.ERR_INTERNAL_ERROR, "publisher answer undecodable"));
                        return self.endUpstream(ci, stream_id);
                    }
                },
                moq_codes.MSG_REQUEST_ERROR => {
                    var e = moq_msg.decodeRequestError(parsed.env.payload) catch moq_msg.RequestError{ .error_code = moq_codes.ERR_INTERNAL_ERROR, .reason = "" };
                    e.reason = passable(e.reason);
                    std.debug.print("[relay] REQUEST_ERROR ← publisher client {d} code={d}\n", .{ ci, e.error_code });
                    if (tr.upstream_pending) {
                        self.failWaitingSubs(tr, e);
                    } else {
                        self.endPublication(tr, moq_codes.DONE_INTERNAL_ERROR, e.reason);
                    }
                    return self.endUpstream(ci, stream_id);
                },
                moq_codes.MSG_PUBLISH_DONE => {
                    if (tr.upstream_pending) {
                        self.failWaitingSubs(tr, requestError(moq_codes.ERR_INTERNAL_ERROR, "publisher gave no answer"));
                    } else {
                        _ = self.handlePublishDone(ci, stream_id, parsed.env.payload);
                    }
                    return self.endUpstream(ci, stream_id);
                },
                else => std.debug.print("[relay] upstream client {d} type=0x{x}\n", .{ ci, parsed.env.type }),
            } else switch (parsed.env.type) {
                moq_codes.MSG_PUBLISH_DONE, moq_codes.MSG_REQUEST_ERROR => if (self.standbyEnded(ci, stream_id)) return self.endUpstream(ci, stream_id),
                else => {},
            }

            c.consume(stream_id, parsed.consumed);
        }
    }

    /// The track has its publisher now: the subscribers that waited for one
    /// are answered, and get what it is known to have.
    fn answerWaiting(self: *RelayHandler, t: *Track) void {
        var si: usize = 0;
        while (si < t.sub_count) {
            if (t.subs[si].answered or self.answer(t, &t.subs[si])) si += 1 else t.removeSub(si);
        }
        // What came behind their SUBSCRIBEs, which may end some of them.
        while (si > 0) {
            si -= 1;
            if (si < t.sub_count) self.tryParseRequest(t.subs[si].client_idx, t.subs[si].stream_id);
        }
        self.releaseUpstream(t);
    }

    /// SUBSCRIBE_OK, and what the relay holds of what it asked for. False for
    /// one that is refused instead: its range is over, and none of it held.
    fn answer(self: *RelayHandler, t: *Track, sub: *Sub) bool {
        sub.answered = true;
        sub.joined_at = t.largest();
        sub.setRange(sub.joined_at);
        sub.gen = t.gen;
        if (sub.joined_at) |l| if (sub.pastEnd(l.group) and !t.holdsAnyFor(sub) and
            moq_version.Rules.of(self.clients[sub.client_idx].draft).range_ends_subscription)
        {
            self.failRequest(sub.client_idx, sub.stream_id, moq_codes.ERR_INVALID_RANGE, "the range is over");
            return false;
        };
        self.sendSubscribeOk(sub);
        self.startDelivery(t, sub);
        return true;
    }

    /// The publisher has said its last word on a request of the relay's: both
    /// halves close, its own too if it left that open, and the slot is free.
    fn endUpstream(self: *RelayHandler, ci: usize, stream_id: u64) void {
        if (self.link(ci)) |l_| {
            var l = l_;
            l.finish(stream_id);
            if (self.clients[ci].slotOf(stream_id)) |sl| {
                if (!sl.fin_seen) l.stopSending(stream_id, moq_codes.STREAM_RESET_CANCELLED);
            }
        }
        self.clients[ci].clearSlot(stream_id);
    }

    /// The publisher finished the stream our SUBSCRIBE went out on; if it
    /// never answered, it won't. If it did, its objects still come, and our
    /// half stays, to cancel it with.
    fn upstreamFinished(self: *RelayHandler, ci: usize, stream_id: u64) void {
        for (self.tracks[0..self.track_count]) |*t| {
            if (t.active and t.upstream_pending and t.upstream_idx == ci and t.pub_stream_id == stream_id) {
                self.failWaitingSubs(t, requestError(moq_codes.ERR_INTERNAL_ERROR, "publisher gave no answer"));
                return self.endUpstream(ci, stream_id);
            }
        }
        self.clients[ci].clearSlot(stream_id);
    }

    fn sendSubscribeOk(self: *RelayHandler, sub: *const Sub) void {
        var buf: [256]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = sub.alias, .largest = sub.joined_at }) catch return;
        self.sendToClient(sub.client_idx, sub.stream_id, buf[0..fbs.seek]);
    }

    /// draft-22 §3.4: FILL_PARAMETERS get their fill range as a FETCH response
    /// under the Request ID of the SUBSCRIBE or update they came in, which was
    /// answered with `largest`; an empty range opens no stream, and nor does a
    /// paused subscription. What the cache doesn't reach back to is fetched
    /// upstream (§7.6).
    fn openFill(self: *RelayHandler, t: *const Track, sub: *Sub, fill: moq_msg.Subscribe.Fill, request_id: u64, largest: ?Location) void {
        if (!sub.forward) return;
        const range = fill.range orelse if (sub.filter) |f| f.toLocation() else moq_msg.LocationFilter{};
        const r = range.resolve(largest) orelse return;
        const descending = (fill.group_order orelse .ascending) == .descending;
        // Opened before the publisher answers: PUBLISH_DONE counts it (§9.9)
        // and may not wait for that.
        var l = self.link(sub.client_idx) orelse return;
        const out = openFetchStream(&l, request_id) orelse return;
        sub.streams += 1;
        // §3.4.1: it has only its own stream to fail on.
        if (l.backlog() > MAX_SUB_BACKLOG) return l.reset(out, moq_codes.STREAM_RESET_EXCESSIVE_LOAD);
        if (!t.holdsFrom(r.start) and self.forwardFetch(t, sub.client_idx, sub.stream_id, request_id, r.start, r.end, descending, out)) return;
        const n = self.serveFetch(&l, out, self.clients[sub.client_idx].draft, t, r.start, r.end, descending);
        std.debug.print("[relay] fill client={d} {d}/{d}..{d}/{d}: {!d} objects\n", .{ sub.client_idx, r.start.group, r.start.object, r.end.group, r.end.object, n });
    }

    /// `filter` is the subscriber's, null when it sent none; the first
    /// subscriber's goes upstream as it came (§10.2.9: absent is unfiltered).
    fn admitSubscriber(self: *RelayHandler, ci: usize, stream_id: u64, ns_key: []const u8, track_name: []const u8, opts: SubOpts) void {
        const ti = self.findOrAddTrack(ci, ns_key, track_name) orelse {
            self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "track table full");
            return;
        };

        var t = &self.tracks[ti];
        if (!t.hasShareFor(ci) or !t.reserveSub(self.alloc)) {
            self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "too many subscribers");
            t.reapIfIdle();
        } else {
            if (t.publisher_idx == null and !t.upstream_pending) {
                if (self.namespaceOwner(ns_key)) |owner| if (owner != ci) {
                    t.upstream_idx = owner;
                    t.upstream_pending = true;
                    t.new_group_request = opts.new_group_request;
                };
            }
            const alias = self.clients[ci].next_alias;
            self.clients[ci].next_alias += 1;
            const sub = self.addSub(t, .{
                .client_idx = ci,
                .request_id = opts.request_id,
                .alias = alias,
                .stream_id = stream_id,
                .answered = !t.upstream_pending,
                .forward = opts.forward,
                .fill = opts.fill,
                .filter = opts.filter,
                .priority = opts.priority,
                .descending = opts.descending,
                .object_timeout_ms = opts.object_timeout_ms,
                .subgroup_timeout_ms = opts.subgroup_timeout_ms,
            });
            if (t.upstream_pending) { // answered once the publisher does
                if (t.pub_stream_id != null) return;
                const owner = t.upstream_idx.?;
                if (self.hasTurn(owner, self.unaccepted(owner, null)[ci])) return self.askPublisher(t, ci);
                self.asks_waiting = true;
                return;
            }
            if (!self.answer(t, sub)) {
                t.sub_count -= 1;
                return;
            }
            std.debug.print("[relay] SUBSCRIBE_OK → client {d} alias={d} (track {d}, {d} subs, pub={?d})\n", .{
                ci, alias, ti, t.sub_count, t.publisher_idx,
            });
            self.resumeIfWanted(t);
        }
    }

    /// §9.3.3: a subscriber too slow for the relay to go on queueing for
    /// loses its subscriptions to `t`, rather than have its backlog held.
    fn dropSlowSubscriber(self: *RelayHandler, t: *Track, sub_ci: usize) void {
        const status = moq_version.Rules.of(self.clients[sub_ci].draft).done_too_far_behind;
        var si: usize = 0;
        while (si < t.sub_count) {
            if (t.subs[si].client_idx != sub_ci) {
                si += 1;
                continue;
            }
            self.resetFed(sub_ci, t.subs[si].stream_id, moq_codes.STREAM_RESET_TOO_FAR_BEHIND);
            self.sendDone(&t.subs[si], status, "too far behind");
            t.removeSub(si);
        }
        std.debug.print("[relay] client {d} too far behind; subscription dropped\n", .{sub_ci});
        self.releaseUpstream(t);
        t.reapIfIdle();
    }

    /// Where client `ci`'s stream `sid` is fed from, if it is.
    fn outputOf(self: *RelayHandler, ci: usize, sid: u64) ?struct { fs: *FwdState, i: usize } {
        const from = (self.clients[ci].fed.get(sid) orelse return null).from;
        const fs = &self.clients[from.ci].slotOf(from.sid).?.fwd;
        return .{ .fs = fs, .i = fs.indexOf(ci, sid).? };
    }

    /// Whether a stream is still being fed for client `ci`'s subscription on
    /// `sub_sid`.
    fn isFed(self: *RelayHandler, ci: usize, sub_sid: u64) bool {
        for (self.clients[ci].fed.values()) |f| if (f.sub_sid == sub_sid) return true;
        return false;
    }

    /// Resets what is being fed for client `ci`'s subscription on `sub_sid`.
    fn resetFed(self: *RelayHandler, ci: usize, sub_sid: u64, code: u64) void {
        const fed = &self.clients[ci].fed;
        var k = fed.count();
        while (k > 0) {
            k -= 1;
            if (fed.values()[k].sub_sid != sub_sid) continue;
            const at = self.outputOf(ci, fed.keys()[k]).?;
            self.resetOut(at.fs, at.i, code);
        }
    }

    /// Resets what `fs` feeds client `sub_ci`.
    fn resetOutputs(self: *RelayHandler, fs: *FwdState, sub_ci: usize, code: u64) void {
        var i: usize = 0;
        while (i < fs.out_count) {
            if (fs.outs[i].sub_ci == sub_ci) self.resetOut(fs, i, code) else i += 1;
        }
    }

    fn resetOut(self: *RelayHandler, fs: *FwdState, i: usize, code: u64) void {
        if (self.link(fs.outs[i].sub_ci)) |l_| {
            var l = l_;
            l.reset(fs.outs[i].sid, code);
        }
        self.removeOut(fs, i);
    }

    /// `fs` feeds its output `i` no more, nor does what that still had to
    /// catch up on.
    fn removeOut(self: *RelayHandler, fs: *FwdState, i: usize) void {
        const o = fs.outs[i];
        fs.out_count -= 1;
        fs.outs[i] = fs.outs[fs.out_count];
        _ = self.clients[o.sub_ci].fed.swapRemove(o.sid);
        if (!o.resyncing) return;
        if (fs.resyncOf(o.sub_ci, o.sid)) |k| _ = fs.resyncs.swapRemove(k);
    }

    fn removeOuts(self: *RelayHandler, fs: *FwdState) void {
        while (fs.out_count > 0) self.removeOut(fs, fs.out_count - 1);
    }

    /// What a subscriber is owed once it can take objects: its fill, the
    /// cached groups, so it starts playback without waiting for the next
    /// keyframe, and the rest of the group in flight.
    fn startDelivery(self: *RelayHandler, t: *Track, sub: *Sub) void {
        if (sub.fill) |f| self.openFill(t, sub, f, sub.request_id, sub.joined_at);
        self.replayCachedGroups(t, sub, .all);
        self.joinLiveGroup(t, sub, sub.start);
        if (t.largest()) |l| if (sub.pastEnd(l.group)) self.rangePassed(t, sub);
    }

    fn reserveOut(self: *RelayHandler, fs: *FwdState, sub_ci: usize) !void {
        try self.clients[sub_ci].fed.ensureUnusedCapacity(self.alloc, 1);
        if (fs.out_count == fs.outs.len) fs.outs = try self.alloc.realloc(fs.outs, @max(4, fs.outs.len * 2));
    }

    /// Room for it is there: `reserveOut`.
    fn addOut(self: *RelayHandler, fs: *FwdState, from: StreamRef, sub_sid: u64, out: FwdState.Out) *FwdState.Out {
        self.clients[out.sub_ci].fed.putAssumeCapacity(out.sid, .{ .from = from, .sub_sid = sub_sid });
        fs.outs[fs.out_count] = out;
        fs.out_count += 1;
        return &fs.outs[fs.out_count - 1];
    }

    /// A stream to `sub` for the group `hdr` heads, fed from `from`, which has
    /// `fs`. Counted at the open, not after the header: PUBLISH_DONE's Stream
    /// Count has to cover every stream the subscriber sees.
    fn openOut(self: *RelayHandler, fs: *FwdState, from: StreamRef, l: *Link, sub: *Sub, hdr: moq_obj.SubgroupHeader) ?*FwdState.Out {
        self.reserveOut(fs, sub.client_idx) catch return null;
        const out = l.openUniOrdered(sub.sendOrder(hdr.publisher_priority, hdr.group)) catch |e| {
            std.debug.print("[relay] openUniStream failed for sub {d}: {}\n", .{ sub.client_idx, e });
            return null;
        };
        sub.streams += 1;
        return self.addOut(fs, from, sub.stream_id, .{ .sid = out, .sub_ci = sub.client_idx, .timeout_ms = sub.subgroup_timeout_ms });
    }

    /// A subscriber answered while a group arrives is fed what comes of it
    /// from `start` on, rather than left to wait for the next group's stream:
    /// a Next Object join starts inside the group in flight.
    fn joinLiveGroup(self: *RelayHandler, t: *Track, sub: *Sub, start: Location) void {
        if (!sub.forward) return;
        const owner = t.live_owner orelse return;
        if (t.live.overflowed or !sub.wantsGroup(t.live.hdr.group) or start.group > t.live.hdr.group) return;
        const sl = self.clients[owner.ci].slotOf(owner.sid) orelse return;
        const fs = &sl.fwd;
        if (!fs.header_parsed) return;
        var l = self.link(sub.client_idx) orelse return;
        const o = self.openOut(fs, owner, &l, sub, t.live.hdr) orelse return;
        o.resyncing = true;
        fs.resyncs.append(self.alloc, .{
            .ci = sub.client_idx,
            .sid = o.sid,
            .it = t.live.from(start),
            .alias = sub.alias,
            .start = start,
            .end = sub.end,
        }) catch return self.resetOut(fs, fs.out_count - 1, moq_codes.STREAM_RESET_INTERNAL_ERROR);
        self.feedResyncs(fs, owner.ci, owner.sid, false);
    }

    /// Writes each catching-up output of a stream what the live cache has
    /// completed since it last looked; hands back to plain forwarding those
    /// that have caught up, and resets those the cache stopped covering: a
    /// newer group's stream took it over, or the group outgrew it.
    fn feedResyncs(self: *RelayHandler, fs: *FwdState, ci: usize, stream_id: u64, fin: bool) void {
        const t = self.publicationOf(fs);
        const live: ?*const Track = if (t) |tr| (if (tr.ownsLive(ci, stream_id) and !tr.live.overflowed) tr else null) else null;
        var i: usize = 0;
        while (i < fs.resyncs.items.len) {
            const rs = &fs.resyncs.items[i];
            const oi = fs.indexOf(rs.ci, rs.sid).?; // they leave together: `removeOut`
            var l = self.link(rs.ci) orelse {
                i += 1;
                continue;
            };
            const tr = live orelse {
                self.resetOut(fs, oi, moq_codes.STREAM_RESET_INTERNAL_ERROR);
                continue;
            };
            rs.it.g = &tr.live; // moved, if the track was taken over since
            // Its turn comes with the group's next bytes, if there are any.
            if (l.backlog() + (tr.live.bytes().len - rs.it.at.pos) > MAX_CLIENT_BACKLOG) {
                if (fin) self.resetOut(fs, oi, moq_codes.STREAM_RESET_TOO_FAR_BEHIND) else i += 1;
                continue;
            }
            const caught_up = feedResync(tr, &l, rs, self.clients[rs.ci].draft, fin) catch {
                self.resetOut(fs, oi, moq_codes.STREAM_RESET_INTERNAL_ERROR);
                continue;
            };
            if (caught_up) {
                fs.outs[oi].resyncing = false;
                _ = fs.resyncs.swapRemove(i);
            } else i += 1;
        }
    }

    /// Writes one catching-up output the objects it wants that the live
    /// cache has completed. True once it has caught up, its last object the
    /// stream's last whole one: the bytes from there on name objects from
    /// it, so the output can take them as they come.
    fn feedResync(t: *const Track, l: *Link, rs: *FwdState.Resync, draft: moq_version.Draft, fin: bool) !bool {
        const hdr = t.live.hdr;
        var w: LinkWriter = .{ .l = l, .sid = rs.sid };
        while (rs.it.nextWithin(rs.start, rs.end)) |obj| {
            if (!rs.hdr_sent) try rs.sendHeader(l, hdr, draft, obj.id == rs.it.at.first);
            try moq_obj.writeSubgroupObject(&w, obj, rs.sent, hdr.per_object_properties);
            rs.sent = obj.id;
        }
        try w.flush();
        const next: Location = .{ .group = hdr.group, .object = if (rs.it.at.prev) |p| p +| 1 else 0 };
        const rest_wanted = next.order(rs.start) != .lt and (if (rs.end) |e| e.group > hdr.group else true);
        if (rs.sent == rs.it.at.prev and rest_wanted) {
            if (!rs.hdr_sent) try rs.sendHeader(l, hdr, draft, rs.it.at.first == null);
            try l.send(rs.sid, t.live.bytes()[rs.it.at.pos..]);
            return true;
        }
        if (fin and !rs.hdr_sent) try rs.sendHeader(l, hdr, draft, rs.it.at.first == null);
        return false;
    }

    // Replay every cached complete group to a freshly-subscribed subscriber,
    // or those that no other was sent either.
    // Each cached group is sent as a fresh uni stream on the subscriber's WT
    // session with the subscriber's track alias remapped.
    fn replayCachedGroups(self: *RelayHandler, t: *const Track, sub: *Sub, which: enum { all, unsent }) void {
        if (!sub.forward) return;
        const sub_ci = sub.client_idx;
        var l = self.link(sub_ci) orelse return;
        // Resubscribing in a loop without reading would have us queue a
        // replay per turn.
        if (l.backlog() > MAX_SUB_BACKLOG) return;

        var slots: [N_CACHED_GROUPS]*const CachedGroup = undefined;
        const n = t.cachedInOrder(&slots);
        var replayed: usize = 0;
        for (slots[0..n]) |cg| {
            if (!sub.wantsGroup(cg.hdr.group) or (which == .unsent and !cg.unsent)) continue;
            var objs = cg.from(sub.start);
            const head = objs.nextWithin(sub.start, sub.end) orelse continue;
            const whole = head.id == cg.read.first and sub.passes(.{ .group = cg.hdr.group, .object = cg.read.prev.? });

            const out = l.openUniOrdered(sub.sendOrder(cg.hdr.publisher_priority, cg.hdr.group)) catch continue;
            sub.streams += 1;
            replayed += 1;
            var out_hdr = cg.hdr;
            if (!whole) {
                // Objects drop out of the front: name the subgroup outright.
                out_hdr.subgroup = objs.subgroup();
                out_hdr.first_object = false;
            }
            sendSubgroupHeader(&l, out, out_hdr, sub.alias, self.clients[sub_ci].draft) catch continue;
            (if (whole) l.send(out, cg.bytes()) else replayFrom(&l, out, head, &objs, sub)) catch {
                l.reset(out, moq_codes.STREAM_RESET_INTERNAL_ERROR);
                continue;
            };
            l.finish(out);
        }
        if (replayed > 0) std.debug.print("[relay] Replayed {d} cached groups to client {d}\n", .{ replayed, sub_ci });
    }

    /// The objects of a cached group that `sub` wants, from `head` on, which
    /// has been read from `objs`.
    fn replayFrom(l: *Link, out: u64, head: moq_obj.SubgroupObject, objs: *CachedObjects, sub: *const Sub) !void {
        var w: LinkWriter = .{ .l = l, .sid = out };
        var prev: ?u64 = null;
        var next: ?moq_obj.SubgroupObject = head;
        while (next) |o| : (next = objs.nextWithin(sub.start, sub.end)) {
            try moq_obj.writeSubgroupObject(&w, o, prev, objs.g.hdr.per_object_properties);
            prev = o.id;
        }
        try w.flush();
    }

    fn handlePublish(self: *RelayHandler, ci: usize, stream_id: u64, payload: []const u8) void {
        var ns_buf: moq_msg.NamespaceBuf = undefined;
        const pub_msg = moq_msg.decodePublish(payload, &ns_buf, self.clients[ci].draft) catch |e| {
            self.rejectRequest(ci, stream_id, e, "publish", payload);
            return;
        };

        var ns_key: [256]u8 = undefined;
        const ns = self.requestNamespace(ci, stream_id, pub_msg.track_namespace, &ns_key) orelse return;
        std.debug.print("[relay] PUBLISH client={d} ns=\"{f}\" track=\"{f}\" alias={d}\n", .{
            ci, fmtString(ns), fmtString(pub_msg.track_name), pub_msg.track_alias,
        });
        if (!self.mayPublish(ci, stream_id, ns, &pub_msg.auth_tokens)) return;

        const ti = self.findOrAddTrack(ci, ns, pub_msg.track_name) orelse
            return self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "no room for this track");
        var t = &self.tracks[ti];
        const first = t.publishOf(ci);
        const first_over = if (first) |sid|
            (self.link(ci) orelse return).ended(sid) or (t.publisher_idx == ci and t.done != null)
        else
            true;
        if (!first_over and moq_version.Rules.of(self.clients[ci].draft).one_subscription_per_track)
            return self.failRequest(ci, stream_id, moq_codes.ERR_DUPLICATE_SUBSCRIPTION, "already publishing this track");
        // Another client's publication stands by, if it isn't over: one that
        // only waits for its streams is.
        const taken_over = if (t.publisher_idx) |prev| prev != ci and t.done == null else false;
        if (taken_over) t.standby.ensureUnusedCapacity(self.alloc, 1) catch
            return self.failRequest(ci, stream_id, moq_codes.ERR_EXCESSIVE_LOAD, "no room for this track");
        if (first) |sid| {
            // draft-22 §3.1 allows several; the relay keeps one (§7.3).
            if (first_over) self.finishAnswered(ci, sid) else self.cancelRequest(ci, sid);
            // It goes on under this one, and isn't withdrawn with the first.
            for (&self.namespaces) |*n| {
                if (n.active and n.client_idx == ci and n.stream_id == sid) n.stream_id = stream_id;
            }
            if (!self.standbyEnded(ci, sid)) t.dropPublisherState(self.alloc);
        }
        t.active = true;
        @memcpy(t.namespace_buf[0..ns.len], ns);
        t.namespace_len = ns.len;
        @memcpy(t.name_buf[0..pub_msg.track_name.len], pub_msg.track_name);
        t.name_len = pub_msg.track_name.len;
        // §5.1: a subscription of the relay's own to the same client, or one
        // nobody has answered, has ended by the time the PUBLISH is accepted.
        const waiting = t.upstream_pending;
        for (t.standby.items, 0..) |*s, i| if (s.publisher_idx == ci) {
            self.cancelRequest(ci, s.pub_stream_id.?);
            self.forgetStandby(t, i);
            break;
        };
        if (t.upstream_idx) |owner| if (!taken_over) {
            if (t.pub_stream_id) |sid| self.cancelRequest(owner, sid);
            t.upstream_idx = null;
            t.upstream_pending = false;
        };
        // What the last publisher left behind belongs to a broadcast that is
        // no longer this one: the next subscriber isn't replayed its groups.
        if (taken_over) {
            self.standBy(t);
        } else if (t.publisher_idx) |prev| {
            if (prev != ci or t.done != null) t.dropPublisherState(self.alloc);
        }
        t.publisher_idx = ci;
        t.pub_alias = pub_msg.track_alias;
        t.upstream_largest = pub_msg.largest;
        t.pub_stream_id = stream_id;
        // Our answer resumes it where it can carry FORWARD; otherwise it
        // stays paused until someone wants its objects.
        t.pub_paused = !(pub_msg.forward orelse true) and
            !moq_version.Rules.of(self.clients[ci].draft).publish_ok_sets_forward;
        // A PUBLISH means this namespace exists here, so a later SUBSCRIBE
        // under it is legitimate even if the publisher never announced.
        if (self.registerNamespace(ci, stream_id, ns, true) == .added) self.announceNamespace(ns, false);

        var buf: [256]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writePublishOk(&fbs, .{}, self.clients[ci].draft) catch return;
        self.sendToClient(ci, stream_id, buf[0..fbs.seek]);
        std.debug.print("[relay] PUBLISH_OK → client {d} (track {d}, {d} subs)\n", .{ ci, ti, t.sub_count });
        if (waiting) self.answerWaiting(t);

        // A held subscriber may be waiting on this track (§9.3.4); it takes
        // the SUBSCRIBE it sent, not a PUBLISH as well.
        self.resolvePending(ns);
        self.offerToWatchers(t);
        self.resumeIfWanted(t);
        self.retryHeld(ci);
    }

    /// draft-22 §7.2: with a subscriber that isn't paused, a paused
    /// publication is resumed with REQUEST_UPDATE on its PUBLISH stream.
    fn resumeIfWanted(self: *RelayHandler, t: *Track) void {
        if (!t.pub_paused or t.done != null) return;
        const wanted = for (t.subs[0..t.sub_count]) |sub| {
            if (sub.forward and sub.answered) break true;
        } else false;
        if (!wanted) return;
        const publisher = t.publisher_idx orelse return;
        const sid = t.pub_stream_id orelse return;
        const c = &self.clients[publisher];
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeRequestUpdate(&fbs, .{ .request_id = c.next_request_id, .forward = true }, c.draft) catch return;
        c.next_request_id += 2;
        self.sendToClient(publisher, sid, buf[0..fbs.seek]);
        t.pub_paused = false;
        std.debug.print("[relay] REQUEST_UPDATE forward=1 → publisher client {d}\n", .{publisher});
    }

    /// §10.11: the upstream publication has ended. Each downstream
    /// subscription is a separate one, so each gets its own PUBLISH_DONE with
    /// the number of data streams *we* opened for it — not the count upstream
    /// sent us. Without this a subscriber waits for objects that will never
    /// come; it is the relay, not the original publisher, that has to say so.
    /// False if client `ci` has no publication on that stream.
    fn handlePublishDone(self: *RelayHandler, ci: usize, stream_id: u64, payload: []const u8) bool {
        const done = moq_msg.decodePublishDone(payload) catch |e| {
            std.debug.print("[relay] undecodable PUBLISH_DONE client={d}: {t}\n", .{ ci, e });
            return false;
        };
        return for (self.tracks[0..self.track_count]) |*t| {
            if (!t.active or t.publisher_idx != ci or t.pub_stream_id != stream_id) continue;
            self.publicationDone(t, done);
            break true;
        } else self.standbyEnded(ci, stream_id);
    }

    /// §9.9: the publication ends once the data streams PUBLISH_DONE counts
    /// have closed. Some may still be on their way: PUBLISH_DONE can
    /// overtake them, and the event loop reads request streams first. They
    /// get as long as a stream waiting for its alias.
    fn publicationDone(self: *RelayHandler, t: *Track, done: moq_msg.PublishDone) void {
        const reason = passable(done.reason);
        if (t.streams_closed >= done.stream_count) return self.endPublication(t, done.status_code, reason);
        var p: PendingDone = .{
            .status = done.status_code,
            .stream_count = done.stream_count,
            .by_ns = self.dueIn(HELD_STREAM_MS),
        };
        p.reason_len = reason.len;
        @memcpy(p.reason_buf[0..reason.len], reason);
        t.done = p;
        std.debug.print("[relay] PUBLISH_DONE waits: {d} of {d} streams closed\n", .{ t.streams_closed, done.stream_count });
    }

    /// One of `t`'s data streams has closed, perhaps the last one its
    /// PUBLISH_DONE was waiting for.
    fn streamClosed(self: *RelayHandler, t: *Track) void {
        t.streams_closed += 1;
        if (t.done) |p| {
            if (t.streams_closed >= p.stream_count) self.endPending(t);
        } else if (t.ends_ns != null) self.endRanges(t, sys.nanoTimestamp());
    }

    /// Ends the publication as its PUBLISH_DONE said, whatever came of the
    /// streams it counted.
    fn endPending(self: *RelayHandler, t: *Track) void {
        const p = t.done.?; // a copy: endPublication clears `t.done`
        self.endPublication(t, p.status, p.reason_buf[0..p.reason_len]);
    }

    /// `t`'s publication makes way for another client's. It isn't paused: over
    /// that REQUEST_UPDATE some publishers end it, and others never resume. Nor
    /// are its streams stopped: what they carry may come only once. The PING is
    /// for `goBack`.
    fn standBy(self: *RelayHandler, t: *Track) void {
        if (t.standby.items.len == MAX_STANDBY) {
            const ci = t.standby.items[1].publisher_idx.?;
            const sid = t.standby.items[1].pub_stream_id.?;
            self.forgetStandby(t, 1);
            self.cancelPublish(ci, sid);
        }
        std.debug.print("[relay] client {d}'s publication stands by\n", .{t.publisher_idx.?});
        if (self.link(t.publisher_idx.?)) |l_| {
            var l = l_;
            l.s.sendKeepAlive();
        }
        t.setAside(self.alloc);
    }

    /// Gives `t` to the newest publication standing by that still has its
    /// publisher. False without one.
    fn goBack(self: *RelayHandler, t: *Track) bool {
        while (t.standby.items.len > 0) {
            t.takeBack(self.alloc);
            const ci = t.publisher_idx.?;
            if (!self.clientLive(ci)) continue;
            // A publisher that reconnects takes the track from its own old
            // session, which has yet to time out: nothing more comes of that.
            const conn = self.clients[ci].entry.?.conn;
            if (sys.nanoTimestamp() - t.since_ns >= HELD_STREAM_MS * std.time.ns_per_ms and conn.last_packet_received_time < t.since_ns) {
                self.cancelPublish(ci, t.pub_stream_id.?);
                continue;
            }
            std.debug.print("[relay] track goes back to client {d}\n", .{ci});
            const largest = t.largest();
            const next: Location = .{ .group = if (largest) |l| l.group +| 1 else 0, .object = 0 };
            for (t.subs[0..t.sub_count]) |*sub| {
                if (!sub.answered) continue;
                sub.ends_ns = null; // it was the other's groups that passed its range
                // By the other's numbers it may begin far ahead of what comes now.
                if (sub.start.order(next) == .gt) {
                    sub.joined_at = largest;
                    sub.setRange(largest);
                }
                const is_new = sub.gen > t.gen; // and has had nothing of it
                sub.gen = @min(sub.gen, t.gen);
                self.replayCachedGroups(t, sub, if (is_new) .all else .unsent);
                if (is_new or t.live.unsent) self.joinLiveGroup(t, sub, sub.start);
                if (largest) |l| if (sub.pastEnd(l.group)) self.rangePassed(t, sub);
            }
            for (&t.cached) |*g| g.unsent = false;
            t.live.unsent = false;
            self.resumeIfWanted(t);
            return true;
        }
        return false;
    }

    /// The subscribers of `t` go on with an older publication, if there is one.
    /// If not, each is sent PUBLISH_DONE, then both they and the publisher are
    /// forgotten — a publication cannot end for one and not the other.
    fn endPublication(self: *RelayHandler, t: *Track, status: u64, reason: []const u8) void {
        if (self.goBack(t)) return;
        for (t.subs[0..t.sub_count]) |*sub| self.sendDone(sub, status, reason);
        t.sub_count = 0;
        t.dropPublisherState(self.alloc);
        t.active = false;
    }

    /// PUBLISH_DONE for one subscription, with the FIN the draft asks for
    /// right after.
    fn sendDone(self: *RelayHandler, sub: *const Sub, status: u64, reason: []const u8) void {
        var buf: [256]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writePublishDone(&fbs, .{ .status_code = status, .stream_count = sub.streams, .reason = reason }) catch return;
        self.sendToClient(sub.client_idx, sub.stream_id, buf[0..fbs.seek]);
        self.finishAnswered(sub.client_idx, sub.stream_id);
        std.debug.print("[relay] PUBLISH_DONE → client {d} status={d} streams={d}\n", .{ sub.client_idx, status, sub.streams });
    }

    /// A group past `sub`'s range has come, which ends the subscription on
    /// the drafts that say so. Not at once: a group of the range may have
    /// been overtaken, and gets as long as a stream waiting for its alias.
    fn rangePassed(self: *RelayHandler, t: *Track, sub: *Sub) void {
        if (sub.ends_ns != null or !moq_version.Rules.of(self.clients[sub.client_idx].draft).range_ends_subscription) return;
        const at = self.dueIn(HELD_STREAM_MS);
        sub.ends_ns = at;
        t.ends_ns = @min(t.ends_ns orelse at, at);
    }

    /// Ends the subscriptions whose range is over and has had its time, but
    /// for those still being fed: PUBLISH_DONE MUST NOT come before their
    /// streams have closed (§9.13), nor the relay's own subscription end,
    /// which has the publisher reset what it has open.
    fn endRanges(self: *RelayHandler, t: *Track, now: i128) void {
        t.ends_ns = null;
        var si: usize = 0;
        while (si < t.sub_count) {
            const sub = &t.subs[si];
            var at = sub.ends_ns orelse {
                si += 1;
                continue;
            };
            if (now >= at) {
                if (!self.isFed(sub.client_idx, sub.stream_id)) {
                    self.sendDone(sub, moq_codes.DONE_SUBSCRIPTION_ENDED, "end of range");
                    t.removeSub(si);
                    continue;
                }
                at = NOT_YET;
            }
            t.ends_ns = @min(t.ends_ns orelse at, at);
            si += 1;
        }
        self.releaseUpstream(t);
    }

    fn tryForwardData(self: *RelayHandler, ci: usize, stream_id: u64, fin: bool) void {
        const sl = self.clients[ci].slotOf(stream_id) orelse return;
        const buf = &sl.buf;
        const fs = &sl.fwd;
        var slow: std.bit_set.Static(MAX_CLIENTS) = .empty;

        // First: parse the header and open sub-streams once per input stream.
        if (!fs.header_parsed) {
            if (buf.len() < 3) return; // need more bytes
            var fbs = io_compat.fixedBufferStream(@as([]const u8, buf.slice()));
            const parsed = moq_obj.readSubgroupHeader(&fbs, self.clients[ci].draft) catch |e| return self.unread(ci, stream_id, e, "stream header");
            const h = parsed.header;

            const ti, const t = self.publicationUnder(ci, h.track_alias) orelse {
                if (fs.held_since_ns != 0) return;
                fs.held_since_ns = sys.nanoTimestamp();
                self.clients[ci].held.append(&sl.held);
                _ = self.dueIn(HELD_STREAM_MS);
                return;
            };
            // How long it waited for its alias: §5.2 checks the object
            // timeout when data goes to the transport, which is now.
            const held_ns: i128 = if (fs.held_since_ns != 0) sys.nanoTimestamp() - fs.held_since_ns else 0;
            self.clients[ci].letGo(sl);
            fs.track_idx = ti;
            fs.track_gen = t.gen;
            fs.group = h.group;

            // Initialize the live cache for this group on the track.
            const from: StreamRef = .{ .ci = ci, .sid = stream_id };
            const is_standby = t != &self.tracks[ti];
            if (!is_standby or t == &self.tracks[ti].standby.items[0]) {
                t.live.reset();
                t.live.valid = false;
                t.live.hdr = h;
                t.live.unsent = is_standby;
                t.live_owner = from;
            }

            // Open a subscriber output stream for each subscriber, write rewritten header.
            for (t.subs[0..t.sub_count]) |*sub| {
                if (!sub.forward or !sub.answered) continue;
                // Group by group: a stream already open when a subscriber
                // joins mid-group is not one it is fed.
                if (!sub.wantsGroup(h.group)) {
                    if (sub.pastEnd(h.group)) self.rangePassed(t, sub);
                    continue;
                }
                var l = self.link(sub.client_idx) orelse continue;
                // Waiting for its alias outran the object timeout it asked for.
                if (held_ns > 0 and sub.expiredAfter(held_ns)) continue;
                if (l.backlog() > MAX_CLIENT_BACKLOG) {
                    slow.set(sub.client_idx);
                    continue;
                }
                const o = self.openOut(fs, from, &l, sub, h) orelse continue;
                sendSubgroupHeader(&l, o.sid, h, sub.alias, self.clients[sub.client_idx].draft) catch self.removeOut(fs, fs.out_count - 1);
            }
            std.debug.print("[relay] stream from client {d} → {d} subs (group={d})\n", .{ ci, fs.out_count, h.group });

            fs.header_parsed = true;
            fs.forwarded_pos = fbs.seek;
        }

        // Forward any newly arrived bytes AND append them to the live cache.
        if (fs.forwarded_pos < buf.len()) {
            const chunk = buf.slice()[fs.forwarded_pos..];
            // Append to live cache (so late subscribers can catch up later).
            if (self.publicationOf(fs)) |t| if (t.ownsLive(ci, stream_id)) {
                t.live.append(self.alloc, chunk);
            };
            // Forward to currently-attached subscribers, last to first: one
            // reset on the way gives its place to one already dealt with.
            var i = fs.out_count;
            while (i > 0) {
                i -= 1;
                const sub_ci = fs.outs[i].sub_ci;
                var l = self.link(sub_ci) orelse continue;
                if ((l.s.streamBufferedBytes(fs.outs[i].sid) orelse 0) + chunk.len > MAX_OUT_BACKLOG or
                    l.backlog() + chunk.len > MAX_CLIENT_BACKLOG)
                {
                    slow.set(sub_ci);
                    continue;
                }
                if (fs.outs[i].resyncing) continue;
                l.send(fs.outs[i].sid, chunk) catch |e| {
                    std.debug.print("[relay] group cut off for client {d}: {t}\n", .{ sub_ci, e });
                    self.resetOut(fs, i, moq_codes.STREAM_RESET_INTERNAL_ERROR);
                };
            }
            fs.forwarded_pos = buf.len();
        }
        var it = slow.iterator(.{});
        while (it.next()) |sub_ci| {
            if (self.fwdTrack(fs)) |t| self.dropSlowSubscriber(t, sub_ci) else self.resetOutputs(fs, sub_ci, moq_codes.STREAM_RESET_TOO_FAR_BEHIND);
        }
        if (fs.resyncs.items.len > 0) self.feedResyncs(fs, ci, stream_id, false);

        // On FIN: close all sub-streams and commit the live cache.
        if (fin) {
            const now = sys.nanoTimestamp();
            if (fs.resyncs.items.len > 0) self.feedResyncs(fs, ci, stream_id, true);
            for (fs.outs[0..fs.out_count]) |o| {
                var l = self.link(o.sub_ci) orelse continue;
                l.finish(o.sid);
                // §5.2: the subgroup is all published; it has this long to be
                // all acknowledged.
                if (o.timeout_ms == 0) continue;
                self.deadlines.append(self.alloc, .{
                    .ci = o.sub_ci,
                    .sid = o.sid,
                    .at_ns = now + @as(i128, o.timeout_ms) * std.time.ns_per_ms,
                }) catch continue;
                _ = self.dueIn(@min(o.timeout_ms, ACKED_MS));
            }
            self.removeOuts(fs);
            if (self.publicationOf(fs)) |t| if (t.ownsLive(ci, stream_id)) {
                const group = t.live.hdr.group;
                if (t.live.overflowed) {
                    std.debug.print("[relay] group {d} for track {d} too large to cache\n", .{ group, fs.track_idx.? });
                    t.live.reset();
                } else if (t.live.bytes().len > 0) {
                    const len = t.live.bytes().len;
                    t.cacheLive(self.alloc);
                    std.debug.print("[relay] cached group {d} for track {d} ({d} bytes)\n", .{ group, fs.track_idx.?, len });
                }
                t.live_owner = null;
            };
            if (self.publicationOf(fs)) |t| self.streamClosed(t);
        }

        // Compact the buffer: once we've forwarded bytes, we can drop them.
        if (fs.forwarded_pos > 0) {
            buf.consume(fs.forwarded_pos);
            fs.forwarded_pos = 0;
        }
    }

    /// §10.3.1 object datagrams, forwarded unreliably to each subscriber.
    /// Only the type and alias are rewritten; everything after the alias —
    /// properties included — goes out as it came in.
    pub fn onDatagram(self: *RelayHandler, session: *event_loop.Session, _: u64, data: []const u8) void {
        const ci = for (&self.clients, 0..) |*c, i| {
            if (c.active and c.entry == session.entry) break i;
        } else return;
        if (self.forwardDatagram(ci, data, 0) or data.len > HELD_DATAGRAM_SIZE) return;

        // §11.3: an alias nothing has established yet may be the publisher's
        // answer still on its way; keep the datagram briefly.
        const slot = claim(&self.held_dgrams, "client_idx", ci) orelse own: {
            var oldest: ?*HeldDatagram = null;
            for (&self.held_dgrams) |*d| {
                if (d.active and d.client_idx == ci and (oldest == null or d.since_ns < oldest.?.since_ns)) oldest = d;
            }
            break :own oldest orelse return;
        };
        slot.* = .{ .active = true, .client_idx = ci, .since_ns = sys.nanoTimestamp(), .len = data.len };
        @memcpy(slot.data[0..data.len], data);
        _ = self.dueIn(HELD_STREAM_MS);
    }

    /// Forwards one object datagram from publisher `ci`, held `held_ns`
    /// waiting for its alias. False when its alias names no track of theirs
    /// yet; true when it was dealt with, garbage included.
    fn forwardDatagram(self: *RelayHandler, ci: usize, data: []const u8, held_ns: i128) bool {
        var fbs = io_compat.fixedBufferStream(data);
        const dtype = moq_wire.readVarInt(&fbs) catch return true;
        const alias = moq_wire.readVarInt(&fbs) catch return true;
        if (!moq_codes.isDatagramObjectType(dtype)) return true;
        const rest = data[fbs.seek..];

        _, const t = self.publicationUnder(ci, alias) orelse return false;
        const obj = moq_obj.readDatagramObject(data) catch return true;
        const at: Location = .{ .group = obj.group, .object = obj.object orelse 0 };

        for (t.subs[0..t.sub_count]) |*sub| {
            if (!sub.forward or !sub.answered) continue;
            if (sub.pastEnd(obj.group)) self.rangePassed(t, sub);
            if (!sub.passes(at) or sub.expiredAfter(held_ns)) continue;
            var l = self.link(sub.client_idx) orelse continue;
            var buf: [1600]u8 = undefined;
            var out = io_compat.fixedBufferStream(&buf);
            moq_wire.writeVarInt(&out, dtype) catch continue;
            moq_wire.writeVarInt(&out, sub.alias) catch continue;
            out.writeAll(rest) catch continue;
            l.datagram(buf[0..out.seek]) catch {};
        }
        return true;
    }
};

// h3 first: a browser offers only that, and a MoQ client offering both is
// happy either way.
const ALPNS = [_][]const u8{ "h3", "moqt-22", "moqt-18", "moqt-17" };

var drain_target: ?*event_loop.Server(RelayHandler) = null;
var signals_seen: std.atomic.Value(u8) = .init(0);

/// The first SIGTERM or SIGINT drains, with GOAWAY; a second stops at once.
fn onSignal(_: std.posix.SIG) callconv(.c) void {
    const server = drain_target orelse return;
    if (signals_seen.fetchAdd(1, .monotonic) == 0) server.requestDrain(.{}) else server.requestStop();
}

pub fn main(init: std.process.Init.Minimal) !void {
    // A server outlives its streams, so it needs an allocator that reuses what
    // they give back — an arena would grow for as long as the process runs.
    const alloc = std.heap.smp_allocator;

    var port: u16 = 4433;
    var cert_path: []const u8 = browser_files.cert_path;
    var key_path: []const u8 = browser_files.key_path;

    var access: relay_auth.Choice = .{};

    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (access.take(arg, &args)) continue;
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 4433;
        } else if (std.mem.eql(u8, arg, "--cert")) {
            if (args.next()) |v| cert_path = v;
        } else if (std.mem.eql(u8, arg, "--key")) {
            if (args.next()) |v| key_path = v;
        }
    }

    const grants = access.grants(alloc) catch std.process.exit(2);
    browser_files.hintIfMissing(cert_path);
    const server_cert_pem = try sys.readFileAlloc(alloc, cert_path, 8192);
    var cert_der_buf: [4096]u8 = undefined;
    const cert_der = try tls13.parsePemCert(server_cert_pem, &cert_der_buf);
    var cert_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cert_der, &cert_hash, .{});

    std.debug.print("\n=== MoQ Relay (drafts 17, 18, 22; WebTransport + QUIC) ===\n", .{});
    std.debug.print("Certificate SHA-256: ", .{});
    for (cert_hash) |byte| std.debug.print("{x:0>2}", .{byte});
    std.debug.print("\n\n", .{});

    const handler = try alloc.create(RelayHandler);
    handler.* = .{ .alloc = alloc, .grants = if (grants) |*g| g else null };
    var server = try event_loop.Server(RelayHandler).init(alloc, handler, .{
        .address = "0.0.0.0",
        .port = port,
        .cert_path = cert_path,
        .key_path = key_path,
        // A subscriber waiting for objects has nothing to send: without a PING
        // it times out just when a publisher that died does.
        .conn_config = .{ .max_datagram_frame_size = 65536, .keep_alive_period = 5000 },
        .alpn = &ALPNS,
        .http1 = .{ .static_dir = browser_files.static_dir },
    });
    defer server.deinit();
    handler.server = ServerCtl.of(@TypeOf(server), &server);
    drain_target = &server;
    if (@import("builtin").os.tag != .windows) { // no POSIX signals: Ctrl+C ends it outright
        const act: std.posix.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = std.posix.sigemptyset(), .flags = 0 };
        std.posix.sigaction(.TERM, &act, null);
        std.posix.sigaction(.INT, &act, null);
    }

    std.debug.print("Listening on https://0.0.0.0:{d}\n", .{port});
    access.print();
    std.debug.print("Video demo: https://127.0.0.1:{d}/moq_video.html\n", .{port});
    std.debug.print("Clock demo: https://127.0.0.1:{d}/moq.html\n\n", .{port});
    try server.run();
}

test "a subscriber leaving takes its outputs with it" {
    // Forwarding named subscribers by table index: the next client in the
    // slot got the rest of the group on the leaver's stream ids, which could
    // be its own streams for another track.
    const r = try std.testing.allocator.create(RelayHandler);
    defer std.testing.allocator.destroy(r);
    r.* = .{ .alloc = std.testing.allocator };
    defer r.deinit();
    var entries: [3]cm.ConnEntry = undefined;
    for (0..3) |i| r.clients[i] = .{ .active = true, .entry = &entries[i], .alloc = r.alloc };
    const fs = &r.clients[0].findOrAddSlot(3).?.fwd;
    for ([_]FwdState.Out{ .{ .sid = 7, .sub_ci = 1 }, .{ .sid = 11, .sub_ci = 2 } }) |o| {
        try r.reserveOut(fs, o.sub_ci);
        _ = r.addOut(fs, .{ .ci = 0, .sid = 3 }, 4, o);
    }

    var gone: event_loop.Session = .{ .entry = &entries[1] };
    r.onSessionClosed(&gone, 0, 0, "");
    try std.testing.expectEqual(@as(usize, 1), fs.out_count);
    try std.testing.expectEqual(@as(usize, 2), fs.outs[0].sub_ci);
    try std.testing.expectEqual(@as(u64, 11), fs.outs[0].sid);
}

/// Whether `at` falls in [start, end], an open end reaching on for ever.
fn within(start: Location, end: ?Location, at: Location) bool {
    if (at.order(start) == .lt) return false;
    return if (end) |e| at.order(e) != .gt else true;
}

/// `hdr` on a subscriber's stream, under its alias.
fn sendSubgroupHeader(l: *Link, sid: u64, hdr: moq_obj.SubgroupHeader, alias: u64, draft: moq_version.Draft) !void {
    var h = hdr;
    h.track_alias = alias;
    var buf: [128]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupHeader(&fbs, h, draft);
    try l.begin(sid, buf[0..fbs.seek]);
}

/// The Location just before `at`, when nothing sent so far on a FETCH
/// stream accounts for what lies between `prev`, or the range's start, and
/// it: the relay doesn't hold those Locations, so it can't say they don't
/// exist.
fn unknownBefore(prev: ?Location, start: Location, at: Location) ?Location {
    if (prev) |p| {
        if (at.group == p.group) return null;
        if (at.group == p.group +| 1 and at.object == 0) return null;
    } else if (at.order(start) != .gt) return null;
    if (at.object > 0) return .{ .group = at.group, .object = at.object - 1 };
    return .{ .group = at.group - 1, .object = moq_msg.WHOLE_GROUP };
}

/// Native-QUIC client 0 publishes track 0 under alias 5 from its request
/// stream 0; client 1 subscribes to it from its request stream 4.
/// Makes `t` a fresh track with the one subscriber `sub`.
/// Client `ci` made its request on stream `sid`, whatever it was.
fn requestOn(r: *RelayHandler, ci: usize, sid: u64) void {
    const sl = r.clients[ci].findOrAddSlot(sid).?;
    sl.role = .request;
    sl.requested = true;
}

fn testSub(r: *RelayHandler, t: *Track, sub: Sub) !void {
    if (!t.reserveSub(r.alloc)) return error.OutOfMemory;
    _ = r.addSub(t, sub);
}

fn resetTrack(r: *RelayHandler, t: *Track, sub: Sub) !void {
    t.deinit(r.alloc);
    t.* = .{ .active = true };
    try testSub(r, t, sub);
}

const TestRelay = struct {
    r: *RelayHandler,
    conns: [MAX_STANDBY + 3]*connection_mod.Connection,
    entries: [MAX_STANDBY + 3]cm.ConnEntry,

    /// With clients 0 and 1; `connect(2)` makes a third.
    fn init(self: *TestRelay) !void {
        self.r = try std.testing.allocator.create(RelayHandler);
        self.r.* = .{ .alloc = std.testing.allocator };
        for (&self.conns) |*c| c.* = try relay_test.conn();
        for (0..2) |i| self.connect(i, .draft_17);
        _ = try self.conns[1].streams.getOrCreateStream(4);
        const t = &self.r.tracks[0];
        t.* = .{ .active = true, .publisher_idx = 0, .pub_alias = 5, .pub_stream_id = 0 };
        requestOn(self.r, 0, 0);
        requestOn(self.r, 1, 4);
        try testSub(self.r, t, .{ .client_idx = 1, .alias = 9, .stream_id = 4 });
        self.r.track_count = 1;
    }

    fn deinit(self: *TestRelay) void {
        self.r.deinit();
        for (self.conns) |c| relay_test.free(c);
        std.testing.allocator.destroy(self.r);
    }

    fn connect(self: *TestRelay, i: usize, draft: moq_version.Draft) void {
        self.entries[i] = .{ .conn = self.conns[i], .raw_quic = true };
        self.r.clients_seen += 1;
        self.r.clients[i] = .{
            .active = true,
            .entry = &self.entries[i],
            .serial = self.r.clients_seen,
            .raw = true,
            .draft = draft,
            .alloc = self.r.alloc,
        };
    }

    fn session(self: *TestRelay, i: usize) event_loop.Session {
        return .{ .entry = &self.entries[i] };
    }

    /// Opens a group on the publisher's uni stream `sid`, with one object.
    fn openGroup(self: *TestRelay, sid: u64) !void {
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_obj.writeSubgroupHeader(&fbs, .{
            .track_alias = 5,
            .group = 1,
            .subgroup = 0,
            .publisher_priority = 128,
            .end_of_group = false,
            .per_object_properties = false,
        }, .draft_17);
        try fbs.writeAll("object");
        var s = self.session(0);
        self.r.onStreamData(&s, sid, buf[0..fbs.seek], false);
    }
};

test "a publisher's reset reaches its subscribers" {
    // Its streams were forgotten, not reset, so subscribers waited on a
    // group, or a publication, that would never finish.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    var publisher = tr.session(0);

    try tr.openGroup(2);
    const out = tr.conns[1].streams.send_streams.get(3) orelse return error.NoOutput;
    tr.r.onStreamReset(&publisher, 0, 2, 7);
    try std.testing.expectEqual(@as(?u64, 7), out.reset_err);

    // Withdrawing the PUBLISH ends the publication for its subscribers.
    tr.r.onStreamReset(&publisher, 0, 0, 0);
    try std.testing.expectEqual(@as(usize, 0), tr.r.tracks[0].sub_count);
    try std.testing.expect(tr.conns[1].streams.getStream(4).?.send.fin_queued);
}

/// The PUBLISH_DONE client 1 got on its SUBSCRIBE stream `sid`, if any yet.
fn sentPublishDone(tr: *TestRelay, sid: u64) !?moq_msg.PublishDone {
    const st = tr.conns[1].streams.getStream(sid) orelse return null;
    var data: []const u8 = st.send.write_buffer.items;
    while (data.len > 0) {
        const p = try moq_msg.parseEnvelope(data);
        if (p.env.type == moq_codes.MSG_PUBLISH_DONE) return try moq_msg.decodePublishDone(p.env.payload);
        data = data[p.consumed..];
    }
    return null;
}

test "a PUBLISH_DONE that overtakes its data waits for the streams it counts" {
    // §9.9's Stream Count exists because PUBLISH_DONE can arrive before the
    // data it counts, and the event loop reads request streams before data
    // streams. Ending at once lost aiomoqt's only object one night in seven.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    var publisher = tr.session(0);

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 1, .reason = "bye" });
    tr.r.onStreamData(&publisher, 0, buf[0..fbs.seek], true);
    try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 4));

    try tr.openGroup(2);
    tr.r.onStreamData(&publisher, 2, "", true);
    const out = tr.conns[1].streams.send_streams.get(3) orelse return error.GroupDropped;
    try std.testing.expect(std.mem.endsWith(u8, out.write_buffer.items, "object"));
    try std.testing.expect(out.fin_queued);

    const done = (try sentPublishDone(&tr, 4)) orelse return error.NoPublishDone;
    try std.testing.expectEqual(@as(u64, 1), done.stream_count);
    try std.testing.expectEqualStrings("bye", done.reason);
    try std.testing.expect(tr.conns[1].streams.getStream(4).?.send.fin_queued);
}

test "a PUBLISH_DONE whose streams never come ends when the wait does" {
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    var publisher = tr.session(0);

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 2, .reason = "" });
    tr.r.onStreamData(&publisher, 0, buf[0..fbs.seek], false);
    try tr.openGroup(2);
    tr.r.onStreamData(&publisher, 2, "", true);
    // Cancelling the PUBLISH it has already ended cuts nothing short.
    tr.r.onStreamReset(&publisher, 0, 0, 0);
    _ = tr.r.onPass(sys.nanoTimestamp());
    try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 4));

    waitHeld(&tr);
    const done = (try sentPublishDone(&tr, 4)) orelse return error.NoPublishDone;
    try std.testing.expectEqual(moq_codes.DONE_TRACK_ENDED, done.status_code);
    try std.testing.expectEqual(@as(u64, 1), done.stream_count);
}

test "a track published again while its last end waits goes on" {
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const t = namedTrack(&tr);
    try testSub(tr.r, t, .{ .client_idx = 1, .alias = 9, .stream_id = 4 });
    var publisher = tr.session(0);

    // Overtakes the stream it counts, as the new PUBLISH does.
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 1, .reason = "" });
    tr.r.onStreamData(&publisher, 0, buf[0..fbs.seek], true);
    try std.testing.expect(t.done != null);
    try sendRequest(&tr, 0, 4, moq_msg.writePublish, moq_msg.Publish{
        .request_id = 2,
        .track_namespace = test_ns,
        .track_name = "t",
        .track_alias = 5,
    });

    waitHeld(&tr);
    try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 4));
    try tr.openGroup(6);
    try std.testing.expect(tr.conns[1].streams.send_streams.get(3) != null);
}

test "a client that publishes its own live track again is told which PUBLISH stands" {
    // The second took the first one's place without a word: the first stayed
    // open, and whatever its alias brought was thrown away.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        for ([_]u64{ 4, 8 }) |sid| try sendRequest(&tr, 0, sid, moq_msg.writePublish, moq_msg.Publish{
            .request_id = sid,
            .track_namespace = test_ns,
            .track_name = "live",
            .track_alias = sid,
        });

        const t = &tr.r.tracks[tr.r.findTrack("ns/", "live").?];
        const first = tr.conns[0].streams.getStream(4).?;
        if (d == .draft_22) {
            // Its §3.1 allows both, but the relay keeps one: the last (§7.3).
            try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 0, 8));
            try std.testing.expectEqual(@as(u64, 8), t.pub_alias);
            try std.testing.expect(first.send.reset_err != null and first.recv.stop_sending_err != null);
        } else {
            try std.testing.expectEqual(@as(?u64, moq_codes.ERR_DUPLICATE_SUBSCRIPTION), try sentError(&tr, 0, 8));
            try std.testing.expectEqual(@as(u64, 4), t.pub_alias);
            try std.testing.expect(first.send.reset_err == null);
        }
    }
}

test "a track published again as its first PUBLISH ends goes on, and so does its namespace" {
    // The second can be read before the end of the first. The namespace went
    // with the first one's stream, and our half of that stayed open.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for ([_]enum { finished, reset }{ .finished, .reset }) |end| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        try sendRequest(&tr, 0, 4, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = test_ns, .track_name = "live", .track_alias = 4 });
        const first = tr.conns[0].streams.getStream(4).?;
        switch (end) {
            .finished => first.recv.sorter.fin_offset = 0,
            .reset => first.recv.reset_err = 0,
        }
        try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = test_ns, .track_name = "live", .track_alias = 8 });
        var publisher = tr.session(0);
        switch (end) {
            .finished => tr.r.onStreamData(&publisher, 4, "", true),
            .reset => tr.r.onStreamReset(&publisher, 0, 4, 0),
        }

        try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 0, 8));
        try std.testing.expectEqual(@as(u64, 8), tr.r.tracks[tr.r.findTrack("ns/", "live").?].pub_alias);
        try std.testing.expect(tr.r.namespaceHeld("ns/"));
        try std.testing.expect(first.send.fin_queued and tr.r.clients[0].slotOf(4) == null);
    };
}

test "a publisher that leaves mid-wait ends its publication as it said" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    var publisher = tr.session(0);

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_SUBSCRIPTION_ENDED, .stream_count = 1, .reason = "over" });
    tr.r.onStreamData(&publisher, 0, buf[0..fbs.seek], false);
    tr.r.onConnectionClosed(&publisher);
    const done = (try sentPublishDone(&tr, 4)) orelse return error.NoPublishDone;
    try std.testing.expectEqual(moq_codes.DONE_SUBSCRIPTION_ENDED, done.status_code);
    try std.testing.expectEqualStrings("over", done.reason);
    try std.testing.expectEqual(@as(u64, 0), done.stream_count);
}

test "a publisher's reason reaches its subscribers as text they can take, and never costs them the message" {
    var long: [1001]u8 = undefined;
    for (&long, 0..) |*b, i| b.* = if (i == 0) '!' else "\u{e9}"[(i - 1) % 2];
    const cases = [_]struct { sent: []const u8, passed: []const u8 }{
        .{ .sent = "over", .passed = "over" },
        .{ .sent = &long, .passed = long[0..199] }, // whole characters
        .{ .sent = "over\xff and out", .passed = "over" },
    };
    const Way = enum { done, done_waits, subscribe_refused, fetch_refused };
    for (cases) |case| for (std.enums.values(Way)) |way| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const t = &tr.r.tracks[0];
        var publisher = tr.session(0);
        var buf: [1100]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        const refusal: moq_msg.RequestError = .{ .error_code = moq_codes.ERR_DOES_NOT_EXIST, .reason = case.sent };
        switch (way) {
            .done, .done_waits => {
                try moq_msg.writePublishDone(&fbs, .{
                    .status_code = moq_codes.DONE_TRACK_ENDED,
                    .stream_count = @intFromBool(way == .done_waits),
                    .reason = case.sent,
                });
                tr.r.onStreamData(&publisher, 0, buf[0..fbs.seek], true);
                if (way == .done_waits) {
                    try tr.openGroup(2);
                    tr.r.onStreamData(&publisher, 2, "", true);
                }
                const done = (try sentPublishDone(&tr, 4)) orelse return error.NoPublishDone;
                try std.testing.expectEqualStrings(case.passed, done.reason);
                continue;
            },
            .subscribe_refused => {
                t.dropPublisherState(tr.r.alloc);
                t.subs[0].answered = false;
                try std.testing.expect(tr.r.subscribeUpstream(t, 0, 1, .{}));
                try moq_msg.writeRequestError(&fbs, refusal);
                tr.r.onStreamData(&publisher, t.pub_stream_id.?, buf[0..fbs.seek], false);
            },
            .fetch_refused => {
                namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
                try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{
                    .track_namespace = test_ns,
                    .track_name = "t",
                    .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
                } } });
                try moq_msg.writeRequestError(&fbs, refusal);
                tr.r.onStreamData(&publisher, tr.r.fetch_fwds[0].up_sid, buf[0..fbs.seek], false);
            },
        }
        const answered = tr.conns[1].streams.getStream(if (way == .fetch_refused) 8 else 4).?;
        const p = try moq_msg.parseEnvelope(answered.send.write_buffer.items);
        const e = try moq_msg.decodeRequestError(p.env.payload);
        try std.testing.expectEqual(moq_codes.ERR_DOES_NOT_EXIST, e.error_code);
        try std.testing.expectEqualStrings(case.passed, e.reason);
    };
}

test "an upstream subscription gives its stream slot back when it ends" {
    // Refused, done or finished, the relay's SUBSCRIBE to a namespace's
    // publisher kept its slot, and 64 of them used the publisher up.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    var publisher = tr.session(0);
    const t = &r.tracks[0];
    var buf: [256]u8 = undefined;

    // Refused.
    t.dropPublisherState(r.alloc);
    t.subs[0].answered = false;
    try std.testing.expect(r.subscribeUpstream(t, 0, 1, .{}));
    const refused = t.pub_stream_id.?;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_DOES_NOT_EXIST, .reason = "" });
    r.onStreamData(&publisher, refused, buf[0..fbs.seek], false);
    try std.testing.expect(r.clients[0].slotOf(refused) == null);
    try std.testing.expect(tr.conns[0].streams.getStream(refused).?.send.fin_queued);

    // Answered, then done.
    try resetTrack(r, t, .{ .client_idx = 1, .alias = 9, .stream_id = 4, .answered = false });
    try std.testing.expect(r.subscribeUpstream(t, 0, 1, .{}));
    const done = t.pub_stream_id.?;
    fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 5 });
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 0, .reason = "" });
    r.onStreamData(&publisher, done, buf[0..fbs.seek], false);
    try std.testing.expect(r.clients[0].slotOf(done) == null);
    // The FIN behind it is no request of the publisher's.
    r.onStreamData(&publisher, done, "", true);
    try std.testing.expect(r.clients[0].slotOf(done) == null);

    // Finished by the publisher with nothing more to say.
    try resetTrack(r, t, .{ .client_idx = 1, .alias = 9, .stream_id = 4, .answered = false });
    try std.testing.expect(r.subscribeUpstream(t, 0, 1, .{}));
    const finished = t.pub_stream_id.?;
    r.onStreamData(&publisher, finished, "", true);
    try std.testing.expect(r.clients[0].slotOf(finished) == null);
}

test "a PUBLISH ends the relay's own SUBSCRIBE for its track" {
    // The PUBLISH's stream number was taken for one of that SUBSCRIBE's
    // publisher: dropping the subscription reset whatever they had there.
    for ([_]bool{ false, true }) |answered| for ([_]usize{ 0, 1 }) |by| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const r = tr.r;
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        try sendRequest(&tr, 0, 12, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = test_ns, .track_name = "live", .track_alias = 6 });
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "x" });
        const t = &r.tracks[r.findTrack("ns/", "x").?];
        const ours = t.pub_stream_id.?;
        if (answered) {
            var buf: [64]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 7 });
            var owner = tr.session(0);
            r.onStreamData(&owner, ours, buf[0..fbs.seek], false);
        }

        const pub_sid: u64 = if (by == 0) 16 else 12;
        try sendRequest(&tr, by, pub_sid, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = test_ns, .track_name = "x", .track_alias = 8 });
        const st = tr.conns[0].streams.getStream(ours).?;
        // Answered, it stands by for another client's.
        const over: ?u64 = if (answered and by == 1) null else moq_codes.STREAM_RESET_CANCELLED;
        try std.testing.expectEqual(over, st.send.reset_err);
        try std.testing.expectEqual(over, st.recv.stop_sending_err);
        var types: [4]u64 = undefined;
        try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_SUBSCRIBE_OK}, sentTypes(tr.conns[1], 8, &types));

        // The last subscriber leaves, and both publications stand.
        var subscriber = tr.session(1);
        r.onStreamReset(&subscriber, 0, 8, 0);
        try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_CANCELLED), st.send.reset_err);
        for ([_]usize{ 0, by }, [_]u64{ 12, pub_sid }) |ci, sid| {
            const theirs = tr.conns[ci].streams.getStream(sid).?;
            try std.testing.expectEqual(@as(?u64, null), theirs.send.reset_err);
            try std.testing.expectEqual(@as(?u64, null), theirs.recv.stop_sending_err);
            try std.testing.expect(r.clients[ci].slotOf(sid) != null);
        }
        try std.testing.expectEqual(@as(?usize, by), t.publisher_idx);
    };
}

test "a track published by another client outlives the one the relay had asked for it" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    const r = tr.r;
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "x" });
    try sendRequest(&tr, 1, 12, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = test_ns, .track_name = "x", .track_alias = 1 });

    var gone = tr.session(0);
    r.onConnectionClosed(&gone);
    const t = &r.tracks[r.findTrack("ns/", "x") orelse return error.TrackGone];
    try std.testing.expectEqual(@as(?usize, 1), t.publisher_idx);
    try std.testing.expectEqual(@as(usize, 1), t.sub_count);
}

test "a publisher that fails what it had accepted ends it for its subscribers" {
    // It was forgotten, and they were left to wait.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
        const asked = tr.r.tracks[tr.r.findTrack("ns/", "live").?].pub_stream_id.?;
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 7 });
        try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_INTERNAL_ERROR, .reason = "disk full" });
        var publisher = tr.session(0);
        tr.r.onStreamData(&publisher, asked, buf[0..fbs.seek], true);

        const done = (try sentPublishDone(&tr, 8)) orelse return error.NotTold;
        try std.testing.expectEqual(moq_codes.DONE_INTERNAL_ERROR, done.status_code);
        try std.testing.expectEqualStrings("disk full", done.reason);
        try std.testing.expectEqual(@as(?usize, null), tr.r.findTrack("ns/", "live"));
        try std.testing.expect(tr.r.clients[0].slotOf(asked) == null);
    }
}

/// The alias everyone gives `ns/live`.
const LIVE = 7;

/// Client `ci` publishes `ns/live` on its stream `sid`.
fn publishLive(tr: *TestRelay, ci: usize, sid: u64) !void {
    try sendRequest(tr, ci, sid, moq_msg.writePublish, moq_msg.Publish{ .request_id = sid, .track_namespace = test_ns, .track_name = "live", .track_alias = LIVE });
}

/// A group of it from client `ci`, on its uni stream `sid`.
fn sendLive(tr: *TestRelay, ci: usize, sid: u64, group: u64, objects: []const []const u8, fin: bool) !void {
    return publishGroupAs(tr, ci, LIVE, sid, group, objects, fin);
}

fn liveTrack(tr: *TestRelay) *Track {
    return &tr.r.tracks[tr.r.findTrack("ns/", "live").?];
}

/// Client 1 watches `ns/live`, which client 0 publishes and then client 2 as
/// well, each on its stream 8. With `asked`, client 0 has it as the relay
/// asked for it, on the stream this returns.
fn takeOver(tr: *TestRelay, d: moq_version.Draft, asked: bool) !u64 {
    setDraft(tr, d);
    tr.connect(2, d);
    if (!asked) try publishLive(tr, 0, 8) else try sendRequest(tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try sendRequest(tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
    const first = liveTrack(tr).pub_stream_id.?;
    if (asked) {
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = LIVE });
        var owner = tr.session(0);
        tr.r.onStreamData(&owner, first, buf[0..fbs.seek], false);
    }
    try sendLive(tr, 0, 2, 1, &.{"a"}, true);
    try publishLive(tr, 2, 8);
    return first;
}

const Ending = enum { done, done_before_its_data, reset, stopped, gone };

/// Ends client `ci`'s publication on its stream `sid`.
fn endPublish(tr: *TestRelay, ci: usize, sid: u64, how: Ending) !void {
    var s = tr.session(ci);
    switch (how) {
        .done, .done_before_its_data => {
            var buf: [64]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = if (how == .done) 0 else 9, .reason = "" });
            tr.r.onStreamData(&s, sid, buf[0..fbs.seek], true);
            if (how != .done) waitHeld(tr);
        },
        .reset => tr.r.onStreamReset(&s, 0, sid, 0),
        .stopped => tr.r.onStopSending(&s, 0, sid, 0),
        .gone => tr.r.onConnectionClosed(&s),
    }
}

/// The payloads client 1 got, one stream after the other.
fn watched(tr: *TestRelay, out: []u8) ![]u8 {
    var n: usize = 0;
    var sid: u64 = 3;
    while (tr.conns[1].streams.send_streams.contains(sid)) : (sid += 4) {
        var ids: [8]u64 = undefined;
        var payloads: [8][]const u8 = undefined;
        for (payloads[0..(try relayedObjects(tr, sid, &ids, &payloads)).n]) |p| {
            @memcpy(out[n..][0..p.len], p);
            n += p.len;
        }
    }
    return out[0..n];
}

test "a track goes back to the publisher it had once a newer one is over" {
    // That one was forgotten at the newer one's PUBLISH: any client's, even
    // without an object, ended the track for everybody watching.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for (std.enums.values(Ending)) |how| for ([_]bool{ false, true }) |asked| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const first = try takeOver(&tr, d, asked);
        try sendLive(&tr, 2, 2, 2, &.{"b"}, true);
        try endPublish(&tr, 2, 8, how);

        try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 8));
        try sendLive(&tr, 0, 6, 3, &.{"c"}, true);
        var got: [16]u8 = undefined;
        try std.testing.expectEqualStrings("abc", try watched(&tr, &got));
        try std.testing.expectEqual(@as(?u64, first), liveTrack(&tr).pub_stream_id);
        try std.testing.expectEqual(asked, liveTrack(&tr).upstream_idx != null);

        // Its own end is one.
        try endPublish(&tr, 0, first, .reset);
        try std.testing.expect((try sentPublishDone(&tr, 8)) != null);
    };
}

test "a publication that ends while another has its track is not gone back to" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for (std.enums.values(Ending)) |how| for ([_]bool{ false, true }) |asked| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const first = try takeOver(&tr, d, asked);
        try endPublish(&tr, 0, first, how);
        try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 8));
        // Stopped, it waits for the publisher's FIN.
        if (asked and how != .stopped) try std.testing.expect(tr.r.clients[0].slotOf(first) == null);

        try endPublish(&tr, 2, 8, .reset);
        try std.testing.expect((try sentPublishDone(&tr, 8)) != null);
        try std.testing.expectEqual(@as(?usize, null), tr.r.findTrack("ns/", "live"));
    };
}

test "nor is one that was over but for its streams, or whose client is leaving" {
    for ([_]bool{ true, false }) |over| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        tr.connect(2, .draft_18);
        try publishLive(&tr, 0, 8);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
        if (over) try sendRequest(&tr, 0, 8, writeDone, moq_msg.PublishDone{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 1, .reason = "" });
        try publishLive(&tr, 2, 8);
        if (!over) tr.conns[0].state = .draining;
        try endPublish(&tr, 2, 8, .reset);
        try std.testing.expect((try sentPublishDone(&tr, 8)) != null);
    }
}

/// For `sendRequest`: PUBLISH_DONE is the same in each draft.
fn writeDone(w: anytype, done: moq_msg.PublishDone, _: moq_version.Draft) !void {
    return moq_msg.writePublishDone(w, done);
}

test "what comes of a publication while another has its track goes to nobody" {
    // Nor is it held for two seconds, as if its alias were still to come.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    _ = try takeOver(&tr, .draft_18, false);
    const rs = try tr.conns[0].streams.getOrCreateRecvStream(6);
    try sendLive(&tr, 0, 6, 2, &.{"no"}, false);
    try std.testing.expectEqual(@as(?*std.DoublyLinkedList.Node, null), tr.r.clients[0].held.first);
    // Stopped, it couldn't be begun again.
    try std.testing.expectEqual(@as(?u64, null), rs.stop_sending_err);

    var buf: [32]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeDatagramObject(&fbs, .{ .track_alias = LIVE, .group = 2, .object = 0, .publisher_priority = 128, .end_of_group = false, .body = .{ .payload = "no" } });
    var publisher = tr.session(0);
    tr.conns[1].datagrams_enabled = true;
    tr.r.onDatagram(&publisher, 0, buf[0..fbs.seek]);
    for (&tr.r.held_dgrams) |*h| try std.testing.expect(!h.active);
    try std.testing.expectEqual(@as(usize, 0), tr.conns[1].datagram_send_queue.count);

    var got: [16]u8 = undefined;
    try std.testing.expectEqualStrings("a", try watched(&tr, &got));
}

test "whoever watched on is sent what the older publisher sent meanwhile, once" {
    // A catalog's update comes once.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    tr.connect(2, .draft_18);
    try publishLive(&tr, 0, 8);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live", .filter = null });
    try sendLive(&tr, 0, 2, 1, &.{"a,"}, true);
    try sendLive(&tr, 0, 6, 2, &.{"b"}, false);
    try publishLive(&tr, 2, 8);
    try publishObject(&tr, 6, 1, "c,", true);
    try sendLive(&tr, 2, 2, 900, &.{"theirs,"}, true);
    try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .filter = .{ .type = .absolute_start, .start = .{ .group = 1, .object = 0 } } });
    try sendLive(&tr, 0, 10, 3, &.{"update,"}, true);
    try sendLive(&tr, 0, 14, 4, &.{"d"}, false);
    var got: [64]u8 = undefined;
    try std.testing.expectEqualStrings("a,bc,theirs,", try watched(&tr, &got));

    try endPublish(&tr, 2, 8, .reset);
    try publishObject(&tr, 14, 1, "e", false);
    try std.testing.expectEqualStrings("a,bc,theirs,update,de", try watched(&tr, &got));

    // Two more take it over, one from the other, and leave.
    try publishLive(&tr, 2, 12);
    tr.connect(3, .draft_18);
    try publishLive(&tr, 3, 8);
    try publishObject(&tr, 14, 2, "f,", true);
    try endPublish(&tr, 3, 8, .reset);
    try endPublish(&tr, 2, 12, .reset);
    try sendLive(&tr, 0, 18, 5, &.{"g"}, true);
    try std.testing.expectEqualStrings("a,bc,theirs,update,def,g", try watched(&tr, &got));
}

test "past MAX_STANDBY the second publication to come has to go, and is told" {
    // With all of them kept, one datagram of any could have cost the relay 2.5 ms.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    try publishLive(&tr, 0, 8);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
    for (2..tr.conns.len) |ci| {
        tr.connect(ci, .draft_18);
        try publishLive(&tr, ci, 8);
        const st = tr.conns[2].streams.getStream(8).?;
        try std.testing.expectEqual(ci == tr.conns.len - 1, st.send.reset_err != null and st.recv.stop_sending_err != null);
    }
    for (&tr.r.namespaces) |*n| try std.testing.expect(!n.active or n.client_idx != 2);
    // The rest have it in turn, the first of all last.
    const t = liveTrack(&tr);
    try std.testing.expectEqual(MAX_STANDBY, t.standby.items.len);
    for (0..MAX_STANDBY) |i| {
        const ci = tr.conns.len - 1 - i;
        try std.testing.expectEqual(@as(?usize, ci), t.publisher_idx);
        try endPublish(&tr, ci, 8, .reset);
    }
    try std.testing.expectEqual(@as(?usize, 0), t.publisher_idx);
    try std.testing.expectEqual(@as(usize, 1), t.sub_count);
}

test "a client publishing again what it has standing by is told which PUBLISH stands" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        _ = try takeOver(&tr, d, false);
        try publishLive(&tr, 0, 12);
        const first = tr.conns[0].streams.getStream(8).?;
        const t = liveTrack(&tr);
        if (d == .draft_22) {
            try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 0, 12));
            try std.testing.expect(first.send.reset_err != null and first.recv.stop_sending_err != null);
            try std.testing.expectEqual(@as(?u64, 12), t.pub_stream_id);
            // And the one in between, once that is over.
            try endPublish(&tr, 0, 12, .reset);
        } else {
            try std.testing.expectEqual(@as(?u64, moq_codes.ERR_DUPLICATE_SUBSCRIPTION), try sentError(&tr, 0, 12));
            try std.testing.expect(first.send.reset_err == null);
        }
        try std.testing.expectEqual(@as(?usize, 2), t.publisher_idx);
        try endPublish(&tr, 2, 8, .reset);
        if (d == .draft_22) {
            try std.testing.expect((try sentPublishDone(&tr, 8)) != null);
        } else try std.testing.expectEqual(@as(?u64, 8), t.pub_stream_id);
    }
}

test "what a client publishes is no longer asked of it, standing by or not" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const ours = try takeOver(&tr, .draft_18, true);
    try publishLive(&tr, 0, 12);
    const st = tr.conns[0].streams.getStream(ours).?;
    try std.testing.expect(st.send.reset_err != null and st.recv.stop_sending_err != null);
    try std.testing.expectEqual(@as(?u64, 12), liveTrack(&tr).pub_stream_id);
    try endPublish(&tr, 0, 12, .reset);
    try std.testing.expectEqual(@as(?usize, 2), liveTrack(&tr).publisher_idx);
    try endPublish(&tr, 2, 8, .reset);
    try std.testing.expect((try sentPublishDone(&tr, 8)) != null);
}

test "an update a publisher gets wrong ends nothing, standing by or not" {
    for ([_]usize{ 0, 2 }) |ci| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        _ = try takeOver(&tr, .draft_18, false);
        try sendRequest(&tr, ci, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .namespace_prefix = "\x01\x01b" });
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_NOT_SUPPORTED), try sentError(&tr, ci, 8));
        try std.testing.expectEqual(@as(?u64, 8), liveTrack(&tr).publishOf(ci));
    }
}

test "the relay's own subscription ends with its last subscriber, another client publishing the track or not" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const ours = try takeOver(&tr, .draft_18, true);
    const st = tr.conns[0].streams.getStream(ours).?;
    try std.testing.expect(st.send.reset_err == null and st.recv.stop_sending_err == null);
    var subscriber = tr.session(1);
    tr.r.onStreamReset(&subscriber, 0, 8, 0);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_CANCELLED), st.send.reset_err);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_CANCELLED), st.recv.stop_sending_err);
    try std.testing.expectEqual(@as(?usize, 2), liveTrack(&tr).publisher_idx);
    try endPublish(&tr, 2, 8, .reset);
    try std.testing.expectEqual(@as(?usize, null), tr.r.findTrack("ns/", "live"));
}

test "whoever joined a newer publication goes on where the older one is" {
    // It would have waited for the numbers the newer one had come to.
    for ([_]Location{ .{ .group = 1000, .object = 7 }, .{ .group = 6, .object = 0 } }) |ahead| for ([_]?moq_msg.Filter{
        null,
        .{ .type = .latest_object },
        .{ .type = .next_group_start },
        .{ .type = .absolute_start, .start = .{ .group = 1001, .object = 0 } },
    }, [_][]const u8{ "bc", "bc", "c", "" }) |filter, want| for ([_]bool{ false, true }) |updated| {
        if (updated and filter == null) continue; // an update without one changes none
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        tr.connect(2, .draft_22);
        try publishLive(&tr, 0, 8);
        try sendLive(&tr, 0, 2, 5, &.{"a"}, true);
        if (updated) try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
        try sendRequest(&tr, 2, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = test_ns, .track_name = "live", .track_alias = LIVE, .largest = ahead });
        if (updated)
            try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .filter = filter })
        else
            try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live", .filter = filter });
        try endPublish(&tr, 2, 8, .reset);

        const t = liveTrack(&tr);
        try std.testing.expectEqual(@as(?Location, .{ .group = 5, .object = 0 }), t.largest());
        // Object {5, 1}, and the group after it.
        const next: Location = .{ .group = 5, .object = 1 };
        var got: [4]u8 = undefined;
        var n: usize = 0;
        if (t.subs[0].passes(next)) {
            got[n] = 'b';
            n += 1;
        }
        if (t.subs[0].passes(.{ .group = 6, .object = 0 })) {
            got[n] = 'c';
            n += 1;
        }
        try std.testing.expectEqualStrings(want, got[0..n]);
        // From where a joining FETCH would lead up to it.
        if (filter) |f| if (f.type == .latest_object) try std.testing.expectEqual(t.largest(), t.subs[0].joined_at);
    };
}

test "a paused publication that has its track back is resumed for whoever wants it" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    tr.connect(2, .draft_22);
    try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = test_ns, .track_name = "live", .track_alias = LIVE, .forward = false });
    try publishLive(&tr, 2, 8);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_REQUEST_OK}, sentTypes(tr.conns[0], 8, &types));
    try endPublish(&tr, 2, 8, .reset);
    try std.testing.expectEqualSlices(u64, &.{ moq_codes.MSG_REQUEST_OK, moq_codes.MSG_REQUEST_UPDATE }, sentTypes(tr.conns[0], 8, &types));
}

test "a range is over by the groups of the publication that has the track" {
    // The other's went past it, or this one's did before it was taken over.
    for ([_]bool{ false, true }) |passed| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        tr.connect(2, .draft_18);
        try publishLive(&tr, 0, 8);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .track_namespace = test_ns,
            .track_name = "live",
            .filter = .{ .type = .absolute_range, .start = .{ .group = 5, .object = 0 }, .end_group_delta = 1 },
        });
        try sendLive(&tr, 0, 2, if (passed) 7 else 5, &.{"a"}, true);
        try publishLive(&tr, 2, 8);
        try sendLive(&tr, 2, 2, 900, &.{"b"}, true);
        try endPublish(&tr, 2, 8, .reset);
        waitHeld(&tr);
        const done = try sentPublishDone(&tr, 8);
        try std.testing.expectEqual(passed, done != null);
        if (done) |d| try std.testing.expectEqual(moq_codes.DONE_SUBSCRIPTION_ENDED, d.status_code);
    }
}

test "a fill is answered once, whoever has the track by then" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    tr.connect(2, .draft_22);
    try publishLive(&tr, 0, 8);
    try sendLive(&tr, 0, 2, 3, &.{"a"}, true);
    try publishLive(&tr, 2, 8);
    try sendLive(&tr, 2, 2, 9, &.{"b"}, true);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .track_namespace = test_ns,
        .track_name = "live",
        .fill = .{ .range = .{ .type = moq_msg.LocationFilter.RELATIVE_START, .start_group = 1 } },
    });
    try std.testing.expectEqual(@as(usize, 1), tr.conns[1].streams.send_streams.count());
    try endPublish(&tr, 2, 8, .reset);
    try std.testing.expectEqual(@as(usize, 1), tr.conns[1].streams.send_streams.count());
}

test "what the relay held of a track it holds again once its publisher has it back" {
    // A catalog is sent once: without it nobody who came later could play
    // the rest.
    for ([_]enum { subscribed, offered, later }{ .subscribed, .offered, .later }) |viewer| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        tr.connect(2, .draft_18);
        try publishLive(&tr, 0, 8);
        try sendLive(&tr, 0, 2, 1, &.{"catalog,"}, true);
        try sendLive(&tr, 0, 6, 2, &.{"a"}, false);
        try publishLive(&tr, 2, 8);
        try sendLive(&tr, 2, 2, 900, &.{"theirs,"}, true);
        const sub: moq_msg.Subscribe = .{ .track_namespace = test_ns, .track_name = "live", .filter = null };
        switch (viewer) {
            .subscribed => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub),
            .offered => {
                try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = test_ns });
                try sendRequest(&tr, 1, liveTrack(&tr).subs[0].stream_id, moq_msg.writePublishOk, moq_msg.PublishOk{});
            },
            .later => {},
        }
        try publishObject(&tr, 6, 1, "b", false);
        try endPublish(&tr, 2, 8, .reset);
        if (viewer == .later) try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub);
        try publishObject(&tr, 6, 2, "c", true);
        // Taken over and given back again: there is no more to send.
        try publishLive(&tr, 2, 12);
        try endPublish(&tr, 2, 12, .reset);

        var got: [64]u8 = undefined;
        try std.testing.expectEqualStrings(if (viewer == .later) "catalog,abc" else "theirs,catalog,abc", try watched(&tr, &got));
    }
}

test "a subscriber catching up with a group gets the rest of it, whoever has the track by then" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    tr.connect(2, .draft_18);
    try publishLive(&tr, 0, 8);
    try sendLive(&tr, 0, 2, 5, &.{ "a", "b" }, false);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .track_namespace = test_ns,
        .track_name = "live",
        .filter = .{ .type = .absolute_range, .start = .{ .group = 5, .object = 3 }, .end_group_delta = 0 },
    });
    try publishLive(&tr, 2, 8);
    try sendLive(&tr, 2, 2, 1, &.{ "not", "this", "but", "that" }, false);
    try publishObject(&tr, 2, 2, "c", false);
    try publishObject(&tr, 2, 3, "d", false);
    try publishObject(&tr, 2, 4, "e", true);
    var got: [32]u8 = undefined;
    try std.testing.expectEqualStrings("de", try watched(&tr, &got));
}

test "of the publications standing by, the first keeps what the relay holds of it" {
    // Each keeping its own would multiply what a track may take.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    tr.connect(2, .draft_18);
    for ([_]usize{ 0, 1, 2 }, [_][]const u8{ "a", "b", "c" }) |ci, object| {
        try publishLive(&tr, ci, 8);
        try sendLive(&tr, ci, 2, 7, &.{object}, true);
        try sendLive(&tr, ci, 6, 8, &.{object}, false);
    }
    const t = liveTrack(&tr);
    try std.testing.expectEqualStrings("a", t.standby.items[0].cached[0].bytes()[2..]);
    try std.testing.expectEqualStrings("a", t.standby.items[0].live.bytes()[2..]);
    for (t.standby.items[1].cached) |g| try std.testing.expectEqual(@as(usize, 0), g.payload.capacity);
    try std.testing.expectEqual(@as(usize, 0), t.standby.items[1].live.payload.capacity);
    // What it still sends isn't kept either.
    var second = tr.session(1);
    tr.r.onStreamData(&second, 6, "more", true);
    try sendLive(&tr, 1, 10, 9, &.{"more"}, false);
    try std.testing.expectEqual(@as(usize, 0), t.standby.items[1].live.payload.capacity);

    try endPublish(&tr, 2, 8, .reset);
    try std.testing.expectEqual(@as(?Location, .{ .group = 8, .object = 0 }), t.largest());
    try endPublish(&tr, 1, 8, .reset);
    try std.testing.expectEqualStrings("a", t.cached[0].bytes()[2..]);
}

test "a publisher that has left its old session behind isn't gone back to" {
    // One that reconnects publishes from the new session while the old one has
    // yet to time out. Going back there would keep its subscribers waiting.
    for ([_]bool{ false, true }) |answers| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        tr.conns[0].state = .connected;
        tr.conns[0].handshake_confirmed = true;
        _ = try takeOver(&tr, .draft_18, false);
        try std.testing.expectEqual(.ping, std.meta.activeTag(tr.conns[0].pending_frames.queued()[0]));
        const ms: i64 = if (answers) 20 else -20; // from the takeover
        tr.conns[0].last_packet_received_time = @intCast(sys.nanoTimestamp() + ms * std.time.ns_per_ms);
        sys.test_clock.? += 5 * std.time.ns_per_s;

        try endPublish(&tr, 2, 8, .done);
        try std.testing.expectEqual(answers, (try sentPublishDone(&tr, 8)) == null);
        const old = tr.conns[0].streams.getStream(8).?;
        try std.testing.expectEqual(!answers, old.send.reset_err != null);
        for (&tr.r.namespaces) |*n| if (n.active and n.client_idx == 0) try std.testing.expect(answers);
    }
}

test "a publication's streams are counted while another has its track" {
    // The end of one that had been taken over would have waited two seconds
    // for streams that had closed long since.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    tr.connect(2, .draft_18);
    try publishLive(&tr, 0, 8);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
    try sendLive(&tr, 0, 2, 1, &.{"a"}, true);
    // One closes meanwhile, one after, one is reset, and one comes and goes.
    for ([_]u64{ 6, 10, 14 }, 2..) |sid, group| try sendLive(&tr, 0, sid, group, &.{"a"}, false);
    try publishLive(&tr, 2, 8);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 6, "", true);
    tr.r.onStreamReset(&publisher, 0, 14, 0);
    try sendLive(&tr, 0, 18, 5, &.{"a"}, true);
    try endPublish(&tr, 2, 8, .reset);
    tr.r.onStreamData(&publisher, 10, "", true);
    try sendLive(&tr, 0, 22, 6, &.{"a"}, true);

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 6, .reason = "" });
    tr.r.onStreamData(&publisher, 8, buf[0..fbs.seek], true);
    const done = (try sentPublishDone(&tr, 8)) orelse return error.StillWaiting;
    try std.testing.expectEqual(@as(u64, 6), done.stream_count);
}

test "the relay closes its half of a PUBLISH that is over" {
    // Left open, it still counted as one of the 100 a client may have, so that
    // a session could publish 100 times in all.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for ([_]u64{ 0, 3 }) |streams| for ([_]bool{ false, true }) |standby| for ([_]bool{ true, false }) |fin| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        try publishLive(&tr, 0, 8);
        if (standby) {
            tr.connect(2, d);
            try publishLive(&tr, 2, 8);
        }
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = streams, .reason = "" });
        var publisher = tr.session(0);
        tr.r.onStreamData(&publisher, 8, buf[0..fbs.seek], fin);
        try std.testing.expect(tr.conns[0].streams.getStream(8).?.send.fin_queued);
        if (!fin) tr.r.onStreamData(&publisher, 8, "", true);
        try std.testing.expect(tr.r.clients[0].slotOf(8) == null);
    };
}

test "a request reset by the peer ends in our direction too" {
    // imquic withdraws a namespace with RESET_STREAM and no STOP_SENDING. Our
    // half stayed open, and the stream counted for good.
    const Asked = enum { publish, publish_namespace, subscribe, subscribe_namespace, of_ours };
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for (std.enums.values(Asked)) |asked| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        var sid: u64 = 8;
        switch (asked) {
            .publish => try publishLive(&tr, 0, 8),
            .publish_namespace => try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns }),
            .subscribe => {
                try publishLive(&tr, 1, 8);
                try sendRequest(&tr, 0, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
            },
            .subscribe_namespace => try sendRequest(&tr, 0, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = test_ns, .options = .namespace }),
            .of_ours => {
                try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
                try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" });
                sid = tr.r.tracks[tr.r.findTrack("ns/", "live").?].pub_stream_id.?;
            },
        }
        const st = tr.conns[0].streams.getStream(sid).?;
        try std.testing.expect(!st.send.fin_queued and !st.send.resetRequested());
        st.recv.reset_err = 0;
        var s = tr.session(0);
        tr.r.onStreamReset(&s, 0, sid, 0);
        try std.testing.expect(st.send.resetRequested());
        try std.testing.expect(tr.r.clients[0].slotOf(sid) == null);
    };
}

test "a peer's reset takes back no answer, and resets no stream twice" {
    for ([_]bool{ false, true }) |stopped| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        try publishLive(&tr, 1, 8);
        try sendRequest(&tr, 0, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = if (stopped) test_ns else &.{"none"}, .track_name = "live" });
        const st = tr.conns[0].streams.getStream(8).?;
        try std.testing.expectEqual(!stopped, st.send.fin_queued);
        if (stopped) st.send.peerStopped(7);
        st.recv.reset_err = 0;
        var s = tr.session(0);
        tr.r.onStreamReset(&s, 0, 8, 0);
        try std.testing.expectEqual(if (stopped) @as(?u64, 7) else null, st.send.reset_err);
    }
}

test "a request of the relay's own ends in its direction too once the publisher closes it unanswered" {
    for ([_]enum { subscribe, track_status, fetch }{ .subscribe, .track_status, .fetch }) |asked| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        if (asked == .fetch) {
            namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
        } else try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        switch (asked) {
            .subscribe => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "live" }),
            .track_status => try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = test_ns, .track_name = "live" }),
            .fetch => try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{
                .track_namespace = test_ns,
                .track_name = "t",
                .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
            } } }),
        }
        const ours = switch (asked) {
            .subscribe => tr.r.tracks[tr.r.findTrack("ns/", "live").?].pub_stream_id.?,
            .track_status => tr.r.status_fwds[0].up_sid,
            .fetch => tr.r.fetch_fwds[0].up_sid,
        };
        var publisher = tr.session(0);
        tr.r.onStreamData(&publisher, ours, "", true);

        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_INTERNAL_ERROR), try sentError(&tr, 1, 8));
        try std.testing.expect(tr.conns[0].streams.getStream(ours).?.send.fin_queued);
        try std.testing.expect(tr.r.clients[0].slotOf(ours) == null);
    }
}

test "a stream that outlives its publication isn't counted for the client's next one" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    _ = try takeOver(&tr, .draft_18, false);
    try sendLive(&tr, 2, 2, 2, &.{"b"}, false);
    try endPublish(&tr, 2, 8, .reset);
    try publishLive(&tr, 2, 12);
    var second = tr.session(2);
    tr.r.onStreamData(&second, 2, "", true);
    try std.testing.expectEqual(@as(u64, 0), liveTrack(&tr).streams_closed);
}

test "a namespace stays while its client has a track standing by in it" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    _ = try takeOver(&tr, .draft_18, false);
    try sendRequest(&tr, 0, 12, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    var publisher = tr.session(0);
    tr.r.onStreamReset(&publisher, 0, 12, 0);
    try endPublish(&tr, 2, 8, .gone);
    try std.testing.expectEqual(@as(?usize, 0), tr.r.namespaceOwner("ns/"));
    try endPublish(&tr, 0, 8, .reset);
    try std.testing.expectEqual(@as(?usize, null), tr.r.namespaceOwner("ns/"));
}

test "the newest publication there is has the track, whoever comes and goes" {
    var prng = std.Random.DefaultPrng.init(73);
    const random = prng.random();
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        tr.connect(2, d);
        for (tr.conns) |c| {
            c.streams.setMaxIncomingStreams(10_000, 10_000);
            c.streams.setMaxStreams(10_000, 10_000);
            c.conn_flow_ctrl.base.send_window = 1 << 30;
        }
        // Every live PUBLISH of the track, newest last.
        var live: [3]StreamRef = undefined;
        var n: usize = 0;
        var watching: ?u64 = null;
        for (3..1500) |k| {
            const ci = random.uintLessThan(usize, 3);
            const mine = for (live[0..n], 0..) |p, i| {
                if (p.ci == ci) break i;
            } else null;
            if (random.boolean()) {
                try publishLive(&tr, ci, 4 * k);
                const refused = mine != null and d != .draft_22;
                try std.testing.expectEqual(refused, (try sentError(&tr, ci, 4 * k)) != null);
                if (!refused) {
                    if (mine) |i| {
                        std.mem.copyForwards(StreamRef, live[i .. n - 1], live[i + 1 .. n]);
                        n -= 1;
                    }
                    live[n] = .{ .ci = ci, .sid = 4 * k };
                    n += 1;
                }
            } else if (mine) |i| {
                const how = random.enumValue(Ending);
                try endPublish(&tr, ci, live[i].sid, how);
                if (how == .gone) {
                    tr.connect(ci, d);
                    if (ci == 1) watching = null;
                }
                std.mem.copyForwards(StreamRef, live[i .. n - 1], live[i + 1 .. n]);
                n -= 1;
            }
            for (tr.conns) |c| c.last_packet_received_time = @intCast(sys.nanoTimestamp());

            const ti = tr.r.findTrack("ns/", "live");
            if (n == 0) {
                try std.testing.expectEqual(@as(?usize, null), ti);
                if (watching) |sid| try std.testing.expect((try sentPublishDone(&tr, sid)) != null);
                watching = null;
                continue;
            }
            const t = &tr.r.tracks[ti.?];
            try std.testing.expectEqual(live[n - 1], StreamRef{ .ci = t.publisher_idx.?, .sid = t.pub_stream_id.? });
            if (watching) |sid| {
                try std.testing.expectEqual(@as(usize, 1), t.sub_count);
                try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, sid));
            } else {
                watching = 4 * (2000 + k);
                try sendRequest(&tr, 1, watching.?, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = watching.?, .track_namespace = test_ns, .track_name = "live" });
            }
            // Its objects are the ones that get through.
            const from = random.uintLessThan(usize, 3);
            const before = tr.conns[1].streams.next_uni_stream_id;
            try sendLive(&tr, from, 4 * k + 2, k, &.{"x"}, true);
            try std.testing.expectEqual(from == live[n - 1].ci, tr.conns[1].streams.next_uni_stream_id != before);
        }
    }
}

test "a track with no publisher and no subscribers gives its slot back" {
    // Ended publications and abandoned subscriptions kept their tracks, and
    // the 32 slots filled for good.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    const t = &r.tracks[0];

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 0, .reason = "" });
    var publisher = tr.session(0);
    r.onStreamData(&publisher, 0, buf[0..fbs.seek], false);
    try std.testing.expect(!t.active);

    // Waiting on a publisher that never came, until its subscriber left.
    try resetTrack(r, t, .{ .client_idx = 1, .alias = 9, .stream_id = 4 });
    var subscriber = tr.session(1);
    r.onStreamReset(&subscriber, 0, 4, 0);
    try std.testing.expect(!t.active);
}

test "a group outliving its track caches nothing into the track that took the slot" {
    // A data stream kept the index it resolved at its header, so bytes sent
    // after the publication ended were cached, and replayed, as whichever
    // track reused the slot.
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    var publisher = tr.session(0);

    try tr.openGroup(2);
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 1, .reason = "" });
    r.onStreamData(&publisher, 0, buf[0..fbs.seek], false);
    // The stream it counts isn't closed in time.
    waitHeld(&tr);
    try std.testing.expectEqual(@as(?usize, 0), r.allocTrack("other", "track"));

    r.onStreamData(&publisher, 2, "late bytes", true);
    for (r.tracks[0].cached) |g| try std.testing.expect(!g.valid);
    try std.testing.expectEqual(@as(usize, 0), r.tracks[0].live.bytes().len);
}

test "a subscriber that can't keep up is dropped, not queued for" {
    // Every chunk went to every subscriber, read or not, so one that granted
    // no flow control grew the relay's send buffers without end.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    var publisher = tr.session(0);

    try tr.openGroup(2);
    const out = tr.conns[1].streams.send_streams.get(3).?;
    // Nothing is ever sent in a test, so every byte stays queued.
    const chunk: [60 * 1024]u8 = @splat('v');
    for (0..32) |_| {
        r.onStreamData(&publisher, 2, &chunk, false);
        if (r.tracks[0].sub_count == 0) break;
    }
    try std.testing.expectEqual(@as(usize, 0), r.tracks[0].sub_count);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_TOO_FAR_BEHIND), out.reset_err);
    try std.testing.expect(tr.conns[1].streams.getStream(4).?.send.fin_queued);
}

test "cancelling a subscription resets what it has in flight" {
    // The group went on arriving on a stream nobody wanted, so SUBSCRIBE and
    // cancel in a loop queued the live group once more for every turn.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 1, &.{ "a", "b" }, false);
    const fs = &tr.r.clients[0].slotOf(2).?.fwd;
    var subscriber = tr.session(1);

    for ([_]u64{ 8, 12, 16 }, [_]u64{ 3, 7, 11 }) |sid, out| {
        try sendRequest(&tr, 1, sid, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = sid, .track_namespace = test_ns, .track_name = "t", .filter = null });
        try std.testing.expectEqual(@as(usize, 1), fs.out_count);
        if (sid == 12) tr.r.onStopSending(&subscriber, 0, sid, 0) else tr.r.onStreamReset(&subscriber, 0, sid, 0);
        try std.testing.expectEqual(@as(usize, 0), fs.out_count);
        try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_CANCELLED), tr.conns[1].streams.send_streams.get(out).?.reset_err);
    }

    // Another subscription of the same client's goes on.
    for ([_]u64{ 20, 24 }) |sid| {
        try sendRequest(&tr, 1, sid, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = sid, .track_namespace = test_ns, .track_name = "t", .filter = null });
    }
    tr.r.onStreamReset(&subscriber, 0, 20, 0);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 2, &.{ 0, 1, 'c' }, true);
    var ids: [4]u64 = undefined;
    var payloads: [4][]const u8 = undefined;
    const kept = try relayedObjects(&tr, 19, &ids, &payloads);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1, 2 }, ids[0..kept.n]);
    try std.testing.expect(tr.conns[1].streams.send_streams.get(19).?.fin_queued);
}

test "a subscription that ends still gets the rest of the group in flight" {
    // Over because its range is, or because the track is: neither is a cancel.
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]enum { range, track }{ .range, .track }) |over| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const t = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .request_id = 8,
            .track_namespace = test_ns,
            .track_name = "t",
            .filter = .{ .type = .absolute_range, .start = .{ .group = 1, .object = 0 }, .end_group_delta = 0 },
        });
        try publishGroup(&tr, 2, 1, &.{"a"}, false);
        switch (over) {
            .range => {
                try publishGroup(&tr, 6, 2, &.{"z"}, true);
                waitHeld(&tr);
                // PUBLISH_DONE MUST NOT come before the streams it counts.
                try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 8));
            },
            .track => tr.r.endPublication(t, moq_codes.DONE_TRACK_ENDED, ""),
        }

        var publisher = tr.session(0);
        tr.r.onStreamData(&publisher, 2, &.{ 0, 1, 'b' }, false);
        tr.r.onStreamData(&publisher, 2, &.{ 0, 1, 'c' }, true);
        try std.testing.expectEqual(@as(u64, 1), (try sentPublishDone(&tr, 8)).?.stream_count);
        try std.testing.expectEqual(@as(usize, 0), t.sub_count);
        var ids: [4]u64 = undefined;
        var payloads: [4][]const u8 = undefined;
        const got = try relayedObjects(&tr, 3, &ids, &payloads);
        try std.testing.expectEqualSlices(u64, &.{ 0, 1, 2 }, ids[0..got.n]);
        const out = tr.conns[1].streams.send_streams.get(3).?;
        try std.testing.expect(out.fin_queued and out.reset_err == null);
    }
}

test "a client behind on more outputs than a track has subscribers is dropped once" {
    // Each output took a place in an array of MAX_SUBS_PER_TRACK, on the stack.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    try tr.openGroup(2);
    const fs = &tr.r.clients[0].slotOf(2).?.fwd;
    const chunk: [64 * 1024]u8 = @splat('x');
    var publisher = tr.session(0);
    for (1..MAX_OUT_BACKLOG / chunk.len) |_| tr.r.onStreamData(&publisher, 2, &chunk, false);
    try std.testing.expectEqual(@as(usize, 1), fs.out_count);

    while (fs.out_count <= MAX_SUBS_PER_TRACK) {
        try tr.r.reserveOut(fs, 1);
        // `resyncing`, or the test would queue 1 GiB.
        _ = tr.r.addOut(fs, .{ .ci = 0, .sid = 2 }, 4, .{ .sid = 7 + 4 * fs.out_count, .sub_ci = 1, .resyncing = true });
    }
    tr.r.onStreamData(&publisher, 2, &chunk, false);
    try std.testing.expectEqual(@as(usize, 0), fs.out_count);
    try std.testing.expectEqual(@as(usize, 0), tr.r.tracks[0].sub_count);
}

test "resubscribing can't make the relay queue replays without end" {
    // Each SUBSCRIBE replayed up to two cached groups on fresh streams, so a
    // subscriber that subscribed and reset in a loop without reading grew
    // the relay's send buffers by half a megabyte a turn.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    const t = &r.tracks[0];
    t.sub_count = 0;
    for (&t.cached) |*g| {
        g.valid = true;
        try g.payload.appendNTimes(r.alloc, 'c', CACHE_GROUP_SIZE);
    }
    var subscriber = tr.session(1);
    for (0..20) |i| {
        const sid: u64 = 8 + 4 * i;
        r.admitSubscriber(1, sid, "", "", .{});
        r.onStreamReset(&subscriber, 0, sid, 0);
    }
    try std.testing.expect(tr.conns[1].sendBufferedBytes() <= MAX_SUB_BACKLOG + N_CACHED_GROUPS * CACHE_GROUP_SIZE + 4096);
}

/// Leaves `n` bytes on a stream of client `ci`'s that it takes nothing of.
fn leaveUnsent(tr: *TestRelay, ci: usize, n: usize) !u64 {
    const bytes = try std.testing.allocator.alloc(u8, n);
    defer std.testing.allocator.free(bytes);
    @memset(bytes, 0);
    const ss = try tr.conns[ci].streams.openUniStream();
    try ss.writeData(bytes);
    return ss.stream_id;
}

/// The Error Code of the REQUEST_ERROR on client `ci`'s stream `sid`, if any.
fn sentError(tr: *TestRelay, ci: usize, sid: u64) !?u64 {
    var data: []const u8 = (tr.conns[ci].streams.getStream(sid) orelse return null).send.write_buffer.items;
    while (data.len > 0) {
        const p = try moq_msg.parseEnvelope(data);
        if (p.env.type == moq_codes.MSG_REQUEST_ERROR) return (try moq_msg.decodeRequestError(p.env.payload)).error_code;
        data = data[p.consumed..];
    }
    return null;
}

test "a subscriber with too much waiting in all is dropped, though each group is small" {
    // Only a group's own stream was looked at, so a client that took nothing
    // was queued the whole broadcast, one group after another.
    const Case = enum { bytes, streams };
    for ([_]Case{ .bytes, .streams }) |case| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const t = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
        try publishGroup(&tr, 2, 1, &.{"a"}, false);
        const live = tr.conns[1].streams.send_streams.get(3).?;

        // Groups without an object to them are no bytes to speak of.
        const objects: []const []const u8 = if (case == .bytes) &.{&@as([100]u8, @splat('b'))} else &.{};
        _ = try leaveUnsent(&tr, 1, MAX_CLIENT_BACKLOG - 16 * limits.STREAM_COST);
        var groups: usize = 0;
        while (t.sub_count > 0 and groups < 20) : (groups += 1) {
            try publishGroup(&tr, 6 + 4 * groups, 2 + groups, objects, true);
        }
        try std.testing.expectEqual(@as(usize, 0), t.sub_count);
        try std.testing.expect(groups > 5);
        try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_TOO_FAR_BEHIND), live.reset_err);
        try std.testing.expectEqual(moq_version.Rules.of(.draft_18).done_too_far_behind, (try sentPublishDone(&tr, 8)).?.status_code);
    }
}

test "a client with too much waiting gets no more of what the relay holds, and hears so" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const t = namedTrack(&tr);
    try publishGroup(&tr, 2, 1, &.{"a"}, true);
    _ = try leaveUnsent(&tr, 1, MAX_SUB_BACKLOG);

    // A fill has only its own stream to fail on; its subscription stays.
    const from_1 = moq_msg.LocationFilter{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 1, .start_object = 0 };
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 8,
        .track_namespace = test_ns,
        .track_name = "t",
        .filter = .{ .type = .latest_object },
        .fill = .{ .range = from_1 },
    });
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_EXCESSIVE_LOAD), tr.conns[1].streams.send_streams.get(7).?.reset_err);
    try std.testing.expectEqual(@as(usize, 1), t.sub_count);
    try std.testing.expectEqual(@as(u64, 1), t.subs[0].streams);

    // One the publisher would be asked for as well as one held.
    var from_0 = from_1;
    from_0.start_group = 0;
    for ([_]moq_msg.LocationFilter{ from_1, from_0 }, [_]u64{ 12, 16 }) |range, sid| {
        try sendRequest(&tr, 1, sid, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = sid, .body = .{ .standalone = .{ .track_namespace = test_ns, .track_name = "t", .range = range } } });
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_EXCESSIVE_LOAD), try sentError(&tr, 1, sid));
    }
    try std.testing.expect(!tr.r.fetch_fwds[0].active);

    try sendRequest(&tr, 1, 20, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .request_id = 20, .track_namespace_prefix = test_ns });
    try std.testing.expectEqual(@as(?u64, moq_codes.ERR_EXCESSIVE_LOAD), try sentError(&tr, 1, 20));
}

test "a FETCH passed on is cut off once its requester is too far behind" {
    // The publisher's answer was queued for as long as it went on.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 5, &.{"a"}, true);
    try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 8, .body = .{ .standalone = .{
        .track_namespace = test_ns,
        .track_name = "t",
        .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 0, .start_object = 0 },
    } } });
    const f = &tr.r.fetch_fwds[0];
    try std.testing.expect(f.active);
    _ = try tr.conns[0].streams.getOrCreateRecvStream(6);
    var publisher = tr.session(0);
    var buf: [16]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
    tr.r.onStreamData(&publisher, 6, buf[0..fbs.seek], false);
    const chunk: [1024]u8 = @splat('z');
    tr.r.onStreamData(&publisher, 6, &chunk, false);
    const out = tr.conns[1].streams.send_streams.get(f.out.?).?;
    try std.testing.expect(out.reset_err == null and std.mem.endsWith(u8, out.write_buffer.items, &chunk));

    _ = try leaveUnsent(&tr, 1, MAX_CLIENT_BACKLOG - 4 * 1024);
    for (0..4) |_| tr.r.onStreamData(&publisher, 6, &chunk, false);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_EXCESSIVE_LOAD), out.reset_err);
    try std.testing.expect(!f.active);
    // The publisher had yet to say FETCH_OK, so the request gets its answer.
    try std.testing.expectEqual(@as(?u64, moq_codes.ERR_EXCESSIVE_LOAD), try sentError(&tr, 1, 8));
    // And the publisher needn't send the rest.
    try std.testing.expect(tr.conns[0].streams.getStream(f.up_sid).?.send.reset_err != null);
    try std.testing.expect(tr.conns[0].streams.recv_streams.get(6).?.stop_sending_err != null);
}

test "a namespace subscriber with too much waiting is reset, not told more" {
    // §4.2.2 has the subscriber take the reset for the end of each namespace.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .request_id = 8, .track_namespace_prefix = &.{"n"} });
    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .request_id = 12, .track_namespace_prefix = &.{"n"} });
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .request_id = 8, .track_namespace = &.{ "n", "1" } });
    var types: [8]u64 = undefined;
    try std.testing.expectEqual(moq_codes.MSG_NAMESPACE, sentTypes(tr.conns[1], 8, &types)[1]);
    var watcher = tr.session(1);
    tr.r.onStreamData(&watcher, 8, "", true); // no more to say, which cancels nothing in draft-22

    _ = try leaveUnsent(&tr, 1, MAX_CLIENT_BACKLOG);
    try sendRequest(&tr, 0, 12, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .request_id = 12, .track_namespace = &.{ "n", "2" } });
    try sendRequest(&tr, 0, 16, moq_msg.writePublish, moq_msg.Publish{ .request_id = 16, .track_namespace = &.{ "n", "2" }, .track_name = "t", .track_alias = 6 });
    for ([_]u64{ 8, 12 }) |sid| {
        try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_EXCESSIVE_LOAD), tr.conns[1].streams.getStream(sid).?.send.reset_err);
    }
    for (tr.r.ns_subs) |n| try std.testing.expect(!n.active);
    try std.testing.expect(tr.r.clients[1].slotOf(8) == null);
    try std.testing.expectEqual(StreamRole.answered, tr.r.clients[1].getRole(12));
}

test "a client that asks on without reading the answers loses its session" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    const ask = moq_msg.TrackStatus{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" };
    // As far as what the relay forwards can take it, it is served.
    _ = try leaveUnsent(&tr, 1, MAX_CLIENT_BACKLOG);
    try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, ask);
    var types: [4]u64 = undefined;
    try std.testing.expectEqual(@as(usize, 1), sentTypes(tr.conns[1], 8, &types).len);

    _ = try leaveUnsent(&tr, 1, MAX_OUT_BACKLOG);
    try sendRequest(&tr, 1, 12, moq_msg.writeTrackStatus, ask);
    try std.testing.expectEqual(@as(usize, 0), sentTypes(tr.conns[1], 12, &types).len);
    try std.testing.expect(tr.conns[1].state == .closing);
}

test "a subscriber that joins with too much waiting gets the group once there is room" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 1, &.{ "a", "b" }, false);
    const waiting = try leaveUnsent(&tr, 1, MAX_CLIENT_BACKLOG);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t", .filter = null });
    const out = tr.conns[1].streams.send_streams.get(7).?;
    try std.testing.expectEqual(@as(u64, 0), out.write_offset);

    tr.conns[1].streams.send_streams.get(waiting).?.reset(0); // it went
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 2, &.{ 0, 1, 'c' }, true);
    var ids: [4]u64 = undefined;
    var payloads: [4][]const u8 = undefined;
    const got = try relayedObjects(&tr, 7, &ids, &payloads);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1, 2 }, ids[0..got.n]);
    try std.testing.expect(out.fin_queued and out.reset_err == null);
}

test "a second subscription to a track is refused where the draft has one at most" {
    // Drafts 17 and 18 say it MUST be; draft-19 (#1775) began to allow it.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        const t = namedTrack(&tr);
        for ([_]u64{ 8, 12 }) |sid| {
            try sendRequest(&tr, 1, sid, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = sid, .track_namespace = test_ns, .track_name = "t" });
        }
        if (draft == .draft_22) {
            try std.testing.expectEqual(@as(usize, 2), t.sub_count);
            continue;
        }
        try std.testing.expectEqual(@as(usize, 1), t.sub_count);
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_DUPLICATE_SUBSCRIPTION), try sentError(&tr, 1, 12));

        // One the client has cancelled is none, though its stream is read
        // after the new one's: they are read in no order.
        tr.conns[1].streams.getStream(8).?.send.peer_stop_sending = 1;
        try sendRequest(&tr, 1, 16, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 16, .track_namespace = test_ns, .track_name = "t" });
        try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 1, 16));
        var subscriber = tr.session(1);
        tr.r.onStopSending(&subscriber, 0, 8, 1);
        try std.testing.expectEqual(@as(usize, 1), t.sub_count);
        try std.testing.expectEqual(@as(u64, 16), t.subs[0].stream_id);
        // And its own track is another matter.
        try sendRequest(&tr, 0, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
        try std.testing.expectEqual(@as(usize, 2), t.sub_count);
    }
}

/// The message types queued on stream `sid` of `c`, in order.
fn sentTypes(c: *connection_mod.Connection, sid: u64, out: []u64) []u64 {
    var data: []const u8 = if (c.streams.getStream(sid)) |st|
        st.send.write_buffer.items
    else if (c.streams.send_streams.get(sid)) |ss|
        ss.write_buffer.items
    else
        return out[0..0];
    var n: usize = 0;
    while (n < out.len) {
        const p = moq_msg.parseEnvelope(data) catch break;
        out[n] = p.env.type;
        n += 1;
        data = data[p.consumed..];
    }
    return out[0..n];
}

/// Client `i` sends one request on its bidi stream `sid`.
fn sendRequest(tr: *TestRelay, i: usize, sid: u64, comptime write: anytype, msg: anytype) !void {
    _ = try tr.conns[i].streams.getOrCreateStream(sid);
    var buf: [512]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try write(&fbs, msg, tr.r.clients[i].draft);
    var s = tr.session(i);
    tr.r.onStreamData(&s, sid, buf[0..fbs.seek], false);
}

fn setDraft(tr: *TestRelay, d: moq_version.Draft) void {
    for (tr.r.clients[0..2]) |*c| c.draft = d;
}

const Table = enum { tracks, namespaces, pending, ns_subs, subs };

/// With all but 32 of a table's places taken by client 2, client 1 asks for
/// as many of whatever `make` names, then client 0 for one of its own: that
/// must be answered with `answer` (null for none yet), and client 1 told
/// that it has had its share.
fn expectRoomAfter(table: Table, comptime write: anytype, comptime make: anytype, answer: ?u64) !void {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const r = tr.r;
    const t = namedTrack(&tr);
    try sendRequest(&tr, 0, 4, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    switch (table) {
        .tracks => {
            for (r.tracks[1 .. MAX_TRACKS - 32]) |*x| x.* = .{ .active = true, .publisher_idx = 2 };
            r.track_count = MAX_TRACKS - 32;
        },
        .namespaces => for (r.namespaces[1 .. MAX_NAMESPACES - 32]) |*x| {
            x.* = .{ .active = true, .client_idx = 2, .len = 1 };
            x.buf[0] = 'x';
        },
        .pending => for (r.pending[0 .. MAX_PENDING_SUBS - 32]) |*x| {
            x.* = .{ .active = true, .client_idx = 2 };
        },
        .ns_subs => for (r.ns_subs[0 .. MAX_NAMESPACE_SUBS - 32]) |*x| {
            x.* = .{ .active = true, .client_idx = 2, .prefix_len = 1 };
            x.prefix_buf[0] = 'x';
        },
        .subs => for (0..MAX_SUBS_PER_TRACK - 32) |i| try testSub(r, t, .{ .client_idx = 2, .stream_id = 4 * i }),
    }
    var name: [12]u8 = undefined;
    for (0..32) |i| {
        const nm = try std.fmt.bufPrint(&name, "{x}", .{i});
        try sendRequest(&tr, 1, 8 + 4 * i, write, make(nm, &.{nm}));
    }
    try sendRequest(&tr, 0, 8, write, make("live", &.{"other"}));
    var types: [1]u64 = undefined;
    const got = sentTypes(tr.conns[0], 8, &types);
    try std.testing.expectEqual(answer, if (got.len > 0) got[0] else null);
    try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 1, 8 + 4 * 14));
    try std.testing.expectEqual(@as(?u64, moq_codes.ERR_EXCESSIVE_LOAD), try sentError(&tr, 1, 8 + 4 * 31));
}

test "one client can't fill a table the others need room in" {
    const Ask = struct {
        fn publish(name: []const u8, _: []const []const u8) moq_msg.Publish {
            return .{ .track_namespace = test_ns, .track_name = name, .track_alias = 1 };
        }
        /// One the relay subscribes to itself, on its behalf.
        fn pull(name: []const u8, _: []const []const u8) moq_msg.Subscribe {
            return .{ .track_namespace = test_ns, .track_name = name };
        }
        fn announce(_: []const u8, ns: []const []const u8) moq_msg.PublishNamespace {
            return .{ .track_namespace = ns };
        }
        fn wait(name: []const u8, _: []const []const u8) moq_msg.Subscribe {
            return .{ .track_namespace = &.{"nobody"}, .track_name = name, .rendezvous_timeout_ms = 500 };
        }
        fn watch(_: []const u8, ns: []const []const u8) moq_msg.SubscribeNamespace {
            return .{ .track_namespace_prefix = ns };
        }
        fn subscribe(_: []const u8, _: []const []const u8) moq_msg.Subscribe {
            return .{ .track_namespace = test_ns, .track_name = "t" };
        }
    };
    try expectRoomAfter(.tracks, moq_msg.writePublish, Ask.publish, moq_codes.MSG_REQUEST_OK);
    try expectRoomAfter(.tracks, moq_msg.writeSubscribe, Ask.pull, moq_codes.MSG_SUBSCRIBE_OK);
    try expectRoomAfter(.namespaces, moq_msg.writePublishNamespace, Ask.announce, moq_codes.MSG_REQUEST_OK);
    try expectRoomAfter(.pending, moq_msg.writeSubscribe, Ask.wait, null);
    try expectRoomAfter(.ns_subs, moq_msg.writeSubscribeNamespace, Ask.watch, moq_codes.MSG_REQUEST_OK);
    try expectRoomAfter(.subs, moq_msg.writeSubscribe, Ask.subscribe, moq_codes.MSG_SUBSCRIBE_OK);
}

test "a request for a .session name is refused, and reaches no other session" {
    // A client could announce .session, and was then asked for what other
    // sessions wanted from the relay's own (draft-22 §6.5).
    const Kind = enum { subscribe, subscribe_waiting, fetch, track_status, publish, publish_namespace, subscribe_namespace, subscribe_tracks };
    const Case = struct { ns: []const []const u8, refused: bool };
    const cases = [_]Case{
        .{ .ns = &.{".session"}, .refused = true },
        .{ .ns = &.{ ".session", "x" }, .refused = true },
        // Only the first field counts, and the whole of it.
        .{ .ns = &.{".sessions"}, .refused = false },
        .{ .ns = &.{ "ns", ".session" }, .refused = false },
    };
    for (moq_version.PREFERRED) |draft| for (cases) |case| for (std.enums.values(Kind)) |kind| {
        if (kind == .subscribe_tracks and !moq_version.Rules.of(draft).has_subscribe_tracks) continue;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = case.ns });
        const refused: ?u64 = if (case.refused) moq_codes.ERR_DOES_NOT_EXIST else null;
        try std.testing.expectEqual(refused, try sentError(&tr, 0, 8));
        // Whatever let a route in, a request doesn't take it.
        if (case.refused) {
            var key: [32]u8 = undefined;
            const len = moq_wire.flattenNamespace(case.ns, &key).?;
            _ = tr.r.registerNamespace(0, 8, key[0..len], false);
        }

        const before = openedAt(&tr, 0);
        const name = "analytics";
        switch (kind) {
            .subscribe => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = case.ns, .track_name = name }),
            .subscribe_waiting => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = case.ns, .track_name = name, .rendezvous_timeout_ms = 500 }),
            .fetch => try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{ .track_namespace = case.ns, .track_name = name } } }),
            .track_status => try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = case.ns, .track_name = name }),
            .publish => try sendRequest(&tr, 1, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = case.ns, .track_name = name, .track_alias = 1 }),
            .publish_namespace => try sendRequest(&tr, 1, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = case.ns }),
            .subscribe_namespace => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = case.ns }),
            .subscribe_tracks => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = case.ns }),
        }
        // A FETCH is only ever answered for a track the relay has.
        const answer = if (kind == .fetch) moq_codes.ERR_DOES_NOT_EXIST else refused;
        try std.testing.expectEqual(answer, try sentError(&tr, 1, 8));
        const forwards = !case.refused and (kind == .subscribe or kind == .subscribe_waiting or kind == .track_status);
        try std.testing.expectEqual(before + @intFromBool(forwards), openedAt(&tr, 0));
    };
}

test "a request stream carries one request, and begins with it" {
    // A client put 1024 SUBSCRIBEs on one stream, and each 8-byte
    // REQUEST_UPDATE there was one for all of them.
    const Kind = enum { subscribe, publish, fetch, track_status, publish_namespace, subscribe_namespace, update, ok };
    for (moq_version.PREFERRED) |draft| for ([_]bool{ true, false }) |second| for (std.enums.values(Kind)) |kind| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        const t = namedTrack(&tr);
        if (second) try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
        switch (kind) {
            .subscribe => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 10, .track_namespace = test_ns, .track_name = "other" }),
            .publish => try sendRequest(&tr, 1, 8, moq_msg.writePublish, moq_msg.Publish{ .request_id = 10, .track_namespace = test_ns, .track_name = "other", .track_alias = 1 }),
            .fetch => try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 10, .body = .{ .standalone = .{ .track_namespace = test_ns, .track_name = "t" } } }),
            .track_status => try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .request_id = 10, .track_namespace = test_ns, .track_name = "t" }),
            .publish_namespace => try sendRequest(&tr, 1, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .request_id = 10, .track_namespace = &.{"other"} }),
            .subscribe_namespace => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .request_id = 10, .track_namespace_prefix = &.{"other"} }),
            .update => try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .forward = false }),
            .ok => {
                var buf: [8]u8 = undefined;
                var fbs = io_compat.fixedBufferStream(&buf);
                try moq_msg.writeRequestOk(&fbs, .{});
                var client = tr.session(1);
                tr.r.onStreamData(&client, 8, buf[0..fbs.seek], false);
            },
        }
        const is_request = kind != .update and kind != .ok;
        try std.testing.expectEqual(if (is_request == second) @as(?u64, moq_codes.SESSION_PROTOCOL_VIOLATION) else null, closedWith(&tr, 1));
        try std.testing.expectEqual(@intFromBool(second), t.sub_count);
        if (kind == .update and second) try std.testing.expect(!t.subs[0].forward);
    };
}

test "a refused request is over, and its stream with it" {
    // The error came without a FIN, so both ends kept the stream for whatever
    // might still be said on it.
    const Why = enum { no_namespace, duplicate, overlap, publisher, nobody_came };
    for (std.enums.values(Why)) |why| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        _ = namedTrack(&tr);
        var sub: moq_msg.Subscribe = .{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" };
        switch (why) {
            .duplicate => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub),
            .overlap => for ([_]u64{ 8, 12 }) |sid| {
                try sendRequest(&tr, 1, sid, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = test_ns });
            },
            .publisher => {
                try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
                sub.track_name = "x";
            },
            .no_namespace => sub.track_namespace = &.{"nobody"},
            .nobody_came => {
                sub.track_namespace = &.{"nobody"};
                sub.rendezvous_timeout_ms = 500;
            },
        }
        if (why != .overlap) try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, sub);
        if (why == .publisher) {
            const up = tr.r.tracks[tr.r.findTrack("ns/", "x").?].pub_stream_id.?;
            var buf: [32]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_DOES_NOT_EXIST, .reason = "" });
            var publisher = tr.session(0);
            tr.r.onStreamData(&publisher, up, buf[0..fbs.seek], false);
        }
        var client = tr.session(1);
        sys.test_clock.? += std.time.ns_per_s;
        _ = tr.r.onPass(sys.nanoTimestamp());

        try std.testing.expect((try sentError(&tr, 1, 12)) != null);
        try std.testing.expect(tr.conns[1].streams.getStream(12).?.send.fin_queued);
        tr.r.onStreamData(&client, 12, "", true);
        try std.testing.expect(tr.r.clients[1].slotOf(12) == null);
    }
}

/// The code client `ci`'s session was closed with, if it was.
fn closedWith(tr: *TestRelay, ci: usize) ?u64 {
    return if (tr.conns[ci].local_err) |e| e.code else null;
}

test "one client's unanswered requests leave another's a way to the publisher" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const largest: Location = .{ .group = 9, .object = 4 };
    namedTrack(&tr).upstream_largest = largest;
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try sendRequest(&tr, 1, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = &.{"other"}, .track_name = "t", .track_alias = 1, .largest = largest });

    const Ask = struct {
        fn status(ns: []const []const u8) moq_msg.TrackStatus {
            return .{ .track_namespace = ns, .track_name = "u" };
        }
        fn fetch(ns: []const []const u8) moq_msg.Fetch {
            return .{ .body = .{ .standalone = .{ .track_namespace = ns, .track_name = "t", .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 } } } };
        }
    };
    for (0..MAX_FETCH_FWDS + 1) |i| {
        try sendRequest(&tr, 1, 12 + 8 * i, moq_msg.writeTrackStatus, Ask.status(test_ns));
        try sendRequest(&tr, 1, 16 + 8 * i, moq_msg.writeFetch, Ask.fetch(test_ns));
    }
    try sendRequest(&tr, 0, 12, moq_msg.writeTrackStatus, Ask.status(&.{"other"}));
    try sendRequest(&tr, 0, 16, moq_msg.writeFetch, Ask.fetch(&.{"other"}));
    try std.testing.expect(for (tr.r.status_fwds) |f| {
        if (f.active and f.down_ci == 0) break true;
    } else false);
    try std.testing.expect(for (tr.r.fetch_fwds) |f| {
        if (f.active and f.down_ci == 0) break true;
    } else false);
    // The one it had no room for, which it isn't told doesn't exist.
    try std.testing.expectEqual(@as(?u64, moq_codes.ERR_EXCESSIVE_LOAD), try sentError(&tr, 1, 12 + 8 * MAX_STATUS_FWDS));
}

/// What client `i` has the relay subscribe to: `n` tracks named after their
/// request streams, from `sid` on.
fn pull(tr: *TestRelay, i: usize, sid: u64, n: usize, cancel: bool) !void {
    var s = tr.session(i);
    for (0..n) |k| {
        const id = sid + 4 * k;
        var name: [12]u8 = undefined;
        try sendRequest(tr, i, id, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .track_namespace = test_ns,
            .track_name = try std.fmt.bufPrint(&name, "{d}-{d}", .{ i, id }),
        });
        if (cancel) tr.r.onStreamReset(&s, 0, id, 0);
    }
}

/// How many streams the relay has opened towards client `i`.
fn openedAt(tr: *TestRelay, i: usize) u64 {
    return tr.conns[i].streams.next_bidi_stream_id / 4;
}

test "one viewer's made-up tracks leave another a way to the publisher" {
    // They took each stream the publisher allows the relay, and whoever came
    // next was told SUBSCRIBE_OK for a track nobody had been asked for.
    for ([_]bool{ false, true }) |cancel| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        tr.connect(2, .draft_22);
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        try pull(&tr, 1, 8, 90, cancel);
        try std.testing.expectEqual(@as(u64, 50), openedAt(&tr, 0));

        try pull(&tr, 2, 8, 1, false);
        const t = &tr.r.tracks[tr.r.findTrack("ns/", "2-8").?];
        try std.testing.expect(t.upstream_pending and t.pub_stream_id != null);
        var types: [2]u64 = undefined;
        try std.testing.expectEqual(@as(usize, 0), sentTypes(tr.conns[2], 8, &types).len);

        // It doesn't follow whoever has its slot next.
        try replaceSubscriber(&tr);
        try pull(&tr, 1, 8, 1, false);
        try std.testing.expectEqual(@as(u64, 52), openedAt(&tr, 0));
    }
}

test "a request that can't be written counts against the viewer it was for" {
    // It had used a stream of the publisher's all the same, and one viewer
    // could use them all.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    var wt_client: NoCredit = undefined;
    wt_client.init(&tr, 0);
    defer wt_client.deinit();
    try pull(&tr, 1, 8, 60, false);
    try std.testing.expectEqual(@as(u64, 50), openedAt(&tr, 0));

    var publisher = tr.session(0);
    for (0..50) |i| tr.r.onStreamReset(&publisher, 0, 1 + 4 * i, 0);
    try pull(&tr, 1, 8 + 4 * 60, 1, false);
    try std.testing.expectEqual(@as(u64, 51), openedAt(&tr, 0));
}

test "a viewer that asks for many tracks at once gets each, in turn" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try pull(&tr, 1, 8, 90, false);

    var publisher = tr.session(0);
    var alias: u64 = 100;
    while (alias < 190) {
        const before = alias;
        for (tr.r.tracks[1..tr.r.track_count]) |*t| {
            if (!t.upstream_pending) continue;
            const sid = t.pub_stream_id orelse continue;
            var buf: [64]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = alias });
            tr.r.onStreamData(&publisher, sid, buf[0..fbs.seek], false);
            alias += 1;
        }
        try std.testing.expect(alias > before);
        _ = tr.r.onPass(sys.nanoTimestamp());
    }
    for (0..90) |k| {
        var types: [2]u64 = undefined;
        try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_SUBSCRIBE_OK}, sentTypes(tr.conns[1], 8 + 4 * k, &types));
    }
}

test "a track held back for one viewer is asked for when it's another's turn" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    tr.connect(2, .draft_22);
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try pull(&tr, 1, 8, 51, false);
    const t = &tr.r.tracks[tr.r.findTrack("ns/", "1-208").?];
    try std.testing.expect(t.upstream_pending and t.pub_stream_id == null);
    try sendRequest(&tr, 2, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "1-208", .filter = null });
    _ = tr.r.onPass(sys.nanoTimestamp());
    try std.testing.expect(t.pub_stream_id != null);
    try std.testing.expectEqual(@as(?moq_msg.Filter, null), try askedFilter(&tr, "1-208")); // enough for both
}

test "a viewer's fills are passed on while more of its SUBSCRIBEs wait" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    for (0..50) |k| {
        var name: [4]u8 = undefined;
        try sendRequest(&tr, 1, 8 + 4 * k, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .track_namespace = test_ns,
            .track_name = try std.fmt.bufPrint(&name, "{d}", .{k}),
            .fill = .{ .range = .{ .type = moq_msg.LocationFilter.RELATIVE_START, .start_group = 1 } },
        });
    }
    var publisher = tr.session(0);
    const share = MAX_FETCH_FWDS / 2;
    for (tr.r.tracks[1..][0..share], 100..) |*t, alias| {
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = alias, .largest = .{ .group = 5, .object = 3 } });
        tr.r.onStreamData(&publisher, t.pub_stream_id.?, buf[0..fbs.seek], false);
    }
    var fills: usize = 0;
    for (tr.r.fetch_fwds) |f| fills += @intFromBool(f.active and f.fill);
    try std.testing.expectEqual(share, fills);
}

test "a request its publisher has answered closes, whatever it does with its half" {
    // Each one left open was a stream less for the relay to ask on, and
    // anyone can have it ask for tracks that aren't there.
    for ([_]bool{ false, true }) |fin| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        try pull(&tr, 1, 8, 1, false);
        try sendRequest(&tr, 1, 12, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = test_ns, .track_name = "u" });
        try sendRequest(&tr, 1, 16, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{
            .track_namespace = test_ns,
            .track_name = "t",
            .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
        } } });
        try std.testing.expectEqual(@as(u64, 3), openedAt(&tr, 0));

        var publisher = tr.session(0);
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_DOES_NOT_EXIST });
        for ([_]u64{ 1, 5, 9 }) |sid| {
            tr.r.onStreamData(&publisher, sid, buf[0..fbs.seek], fin);
            const st = tr.conns[0].streams.getStream(sid).?;
            try std.testing.expect(st.send.fin_queued);
            try std.testing.expectEqual(!fin, st.recv.stop_sending_err != null);
            try std.testing.expect(tr.r.clients[0].slotOf(sid) == null);
        }
    }
}

test "a SUBSCRIBE the relay can't pass on is refused, for now" {
    // The answer was SUBSCRIBE_OK, and nothing ever came.
    const Why = enum { no_stream, no_slot, publisher_closing };
    for ([_]Why{ .no_stream, .no_slot, .publisher_closing }) |why| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        switch (why) {
            .no_stream => tr.conns[0].streams.setMaxStreams(0, 100),
            .no_slot => for (1000..1000 + MAX_STREAMS_PER_CLIENT) |sid| tr.r.clients[0].setRole(sid, .data),
            .publisher_closing => tr.conns[0].state = .draining,
        }
        try pull(&tr, 1, 8, 1, false);
        const send = &tr.conns[1].streams.getStream(8).?.send;
        const p = try moq_msg.parseEnvelope(send.write_buffer.items);
        try std.testing.expectEqual(moq_codes.MSG_REQUEST_ERROR, p.env.type);
        const e = try moq_msg.decodeRequestError(p.env.payload);
        const wanted: u64 = if (why == .publisher_closing) moq_codes.ERR_DOES_NOT_EXIST else moq_codes.ERR_EXCESSIVE_LOAD;
        try std.testing.expectEqual(wanted, e.error_code);
        try std.testing.expectEqual(why != .publisher_closing, e.retry_interval_ms > 0);
        try std.testing.expect(tr.r.findTrack("ns/", "1-8") == null);
        try std.testing.expectEqual(@as(u64, 0), openedAt(&tr, 0));
    }
}

test "a SUBSCRIBE held for a publisher isn't handed to one that is leaving" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "u", .rendezvous_timeout_ms = 1000 });
    tr.conns[0].state = .draining;
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try std.testing.expectEqual(@as(usize, 0), tr.conns[1].streams.getStream(8).?.send.write_buffer.items.len);
    // It waits for the next one.
    tr.connect(2, .draft_22);
    try sendRequest(&tr, 2, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try std.testing.expectEqual(@as(u64, 1), openedAt(&tr, 2));
}

test "a publisher that never answers can't hold every request passed on" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    for (0..MAX_STATUS_FWDS) |i| {
        try sendRequest(&tr, 1, 8 + 4 * i, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = test_ns, .track_name = "u" });
        // As if another client had asked each.
        for (&tr.r.status_fwds, 2..) |*f, ci| if (f.active) {
            f.down_ci = ci;
        };
    }
    var waiting: usize = 0;
    for (tr.r.status_fwds) |f| waiting += @intFromBool(f.active);
    try std.testing.expectEqual(@as(usize, MAX_STATUS_FWDS / 2), waiting);
}

test "one client's early datagrams don't push out another's" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeDatagramObject(&fbs, .{
        .track_alias = 77,
        .group = 0,
        .object = 0,
        .publisher_priority = 128,
        .end_of_group = false,
        .body = .{ .payload = "early" },
    });
    var early = tr.session(0);
    tr.r.onDatagram(&early, 0, buf[0..fbs.seek]);
    var other = tr.session(1);
    for (0..MAX_HELD_DATAGRAMS) |_| tr.r.onDatagram(&other, 0, buf[0..fbs.seek]);
    try std.testing.expect(for (tr.r.held_dgrams) |d| {
        if (d.active and d.client_idx == 0) break true;
    } else false);
}

test "a SUBSCRIBE isn't held for as long as it asks" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .track_namespace = &.{"nobody"},
        .track_name = "t",
        .rendezvous_timeout_ms = 1 << 60,
    });
    sys.test_clock.? += 30 * std.time.ns_per_s; // what the demo pages ask for
    _ = tr.r.onPass(sys.nanoTimestamp());
    try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 1, 8));
    sys.test_clock.? += 31 * std.time.ns_per_s;
    _ = tr.r.onPass(sys.nanoTimestamp());
    try std.testing.expectEqual(@as(?u64, moq_codes.ERR_TIMEOUT), try sentError(&tr, 1, 8));
}

test "a publisher that never answers a request passed on to it isn't waited for without end" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = test_ns, .track_name = "u" });
    try sendRequest(&tr, 1, 12, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{
        .track_namespace = test_ns,
        .track_name = "t",
        .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
    } } });
    const asked = [_]u64{ tr.r.status_fwds[0].up_sid, tr.r.fetch_fwds[0].up_sid };
    sys.test_clock.? += 61 * std.time.ns_per_s;
    _ = tr.r.onPass(sys.nanoTimestamp());
    for ([_]u64{ 8, 12 }) |sid| {
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_TIMEOUT), try sentError(&tr, 1, sid));
    }
    try std.testing.expect(!tr.r.status_fwds[0].active and !tr.r.fetch_fwds[0].active);
    // Both halves of what it was asked on, or the streams stay for good.
    for (asked) |sid| {
        const st = tr.conns[0].streams.getStream(sid).?;
        try std.testing.expect(st.send.reset_err != null and st.recv.stop_sending_err != null);
    }
}

test "a FETCH passed on lasts as long as its objects keep coming" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
    try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{
        .track_namespace = test_ns,
        .track_name = "t",
        .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
    } } });
    const f = &tr.r.fetch_fwds[0];
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeFetchOk(&fbs, .{ .end = .{ .group = 9, .object = 4 } }, .draft_22);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], true);
    fbs.seek = 0;
    try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
    tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], false);
    for (0..6) |_| {
        sys.test_clock.? += 20 * std.time.ns_per_s;
        tr.r.onStreamData(&publisher, 2, "slow", false);
        _ = tr.r.onPass(sys.nanoTimestamp());
        try std.testing.expect(f.active);
    }
    const out = f.out.?;
    sys.test_clock.? += 61 * std.time.ns_per_s;
    _ = tr.r.onPass(sys.nanoTimestamp());
    try std.testing.expect(!f.active);
    try std.testing.expect(tr.conns[1].streams.send_streams.get(out).?.reset_err != null);
}

test "a FIN on a draft-18 PUBLISH_NAMESPACE withdraws it" {
    // moq-net withdraws by finishing the stream, the way drafts 17 and 18
    // left it once PUBLISH_NAMESPACE_DONE was gone. Only a reset counted,
    // so the namespace outlived its publisher and its subscribers never
    // heard NAMESPACE_DONE.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    const ns: []const []const u8 = &.{ "moq-test", "lifecycle" };

    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = ns });
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{ moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE }, sentTypes(tr.conns[1], 8, &types));

    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 8, "", true);
    try std.testing.expect(tr.r.namespaceOwner("moq-test/lifecycle/") == null);
    try std.testing.expectEqualSlices(u64, &.{
        moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE, moq_codes.MSG_NAMESPACE_DONE,
    }, sentTypes(tr.conns[1], 8, &types));
}

test "a FIN on a draft-18 SUBSCRIBE_NAMESPACE ends it" {
    // §6.1 lets the subscriber cancel with a FIN as well as a reset.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"a"} });
    var subscriber = tr.session(1);
    tr.r.onStreamData(&subscriber, 8, "", true);
    for (tr.r.ns_subs) |n| try std.testing.expect(!n.active);
}

/// Publisher client 0's track 0, renamed `ns/` + `t`, with no subscribers.
fn namedTrack(tr: *TestRelay) *Track {
    const t = &tr.r.tracks[0];
    t.sub_count = 0;
    @memcpy(t.namespace_buf[0..3], "ns/");
    t.namespace_len = 3;
    t.name_buf[0] = 't';
    t.name_len = 1;
    return t;
}

test "SUBSCRIBE_TRACKS is answered with a PUBLISH per matching track" {
    // 0x51 fell through to "request type=0x51" and got no answer at all, so
    // aiomoqt's namespace-discovery waited out its timeout.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    const t = namedTrack(&tr);

    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"ns"} });
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_REQUEST_OK}, sentTypes(tr.conns[1], 8, &types));

    // The PUBLISH rides a bidi stream of the relay's own.
    try std.testing.expectEqual(@as(usize, 1), t.sub_count);
    const offer = t.subs[0].stream_id;
    try std.testing.expectEqual(@as(u64, 1), offer & 0x3);
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_PUBLISH}, sentTypes(tr.conns[1], offer, &types));
    const st = tr.conns[1].streams.getStream(offer).?;
    const env = (try moq_msg.parseEnvelope(st.send.write_buffer.items)).env;
    var ns_buf: moq_msg.NamespaceBuf = undefined;
    const p = try moq_msg.decodePublish(env.payload, &ns_buf, .draft_18);
    try std.testing.expectEqual(@as(usize, 1), p.track_namespace.len);
    try std.testing.expectEqualStrings("ns", p.track_namespace[0]);
    try std.testing.expectEqualStrings("t", p.track_name);
    try std.testing.expectEqual(t.subs[0].alias, p.track_alias);

    // Nothing is forwarded until the subscriber accepts.
    try std.testing.expect(!t.subs[0].answered);
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishOk(&fbs, .{ .forward = true }, .draft_18);
    var subscriber = tr.session(1);
    tr.r.onStreamData(&subscriber, offer, buf[0..fbs.seek], false);
    try std.testing.expect(t.subs[0].answered);

    try tr.openGroup(2);
    var out_found = false;
    var it = tr.conns[1].streams.send_streams.iterator();
    while (it.next()) |e| {
        if (e.key_ptr.* & 0x3 == 0x3 and std.mem.endsWith(u8, e.value_ptr.*.write_buffer.items, "object")) out_found = true;
    }
    try std.testing.expect(out_found);
}

test "a PUBLISH after SUBSCRIBE_TRACKS is offered to the watcher, not back to its publisher" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    tr.r.tracks[0].sub_count = 0;

    try sendRequest(&tr, 0, 12, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"live"} });
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"live"} });
    try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{
        .track_namespace = &.{ "live", "room" },
        .track_name = "cam",
        .track_alias = 6,
    });

    const ti = tr.r.findTrack("live/room/", "cam").?;
    const t = &tr.r.tracks[ti];
    try std.testing.expectEqual(@as(usize, 1), t.sub_count);
    try std.testing.expectEqual(@as(usize, 1), t.subs[0].client_idx);
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_PUBLISH}, sentTypes(tr.conns[1], t.subs[0].stream_id, &types));
}

test "overlapping SUBSCRIBE_TRACKS in one session is refused" {
    // §10.19: PREFIX_OVERLAP. SUBSCRIBE_NAMESPACE has a space of its own.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"a"} });
    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"a"} });
    try sendRequest(&tr, 1, 16, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{ "a", "b" } });
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_REQUEST_OK}, sentTypes(tr.conns[1], 12, &types));
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_REQUEST_ERROR}, sentTypes(tr.conns[1], 16, &types));
}

test "a group that beats its SUBSCRIBE_OK is held, not dropped" {
    // The publisher answers the relay's SUBSCRIBE and opens a group at once;
    // when the whole group, FIN included, was read before the answer, its
    // alias was unknown and the stream was freed. moq-rs's data-subgroup-
    // basic lost object (0,0) to it.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    const t = &r.tracks[0];
    t.dropPublisherState(r.alloc);
    t.subs[0].answered = false;
    try std.testing.expect(r.subscribeUpstream(t, 0, 1, .{}));
    const upstream = t.pub_stream_id.?;

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupHeader(&fbs, .{
        .track_alias = 5,
        .group = 0,
        .subgroup = 0,
        .publisher_priority = 128,
        .end_of_group = false,
        .per_object_properties = false,
    }, .draft_17);
    try fbs.writeAll("object");
    var publisher = tr.session(0);
    r.onStreamData(&publisher, 2, buf[0..fbs.seek], true);

    fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 5 });
    r.onStreamData(&publisher, upstream, buf[0..fbs.seek], false);

    const out = tr.conns[1].streams.send_streams.get(3) orelse return error.GroupDropped;
    try std.testing.expect(std.mem.endsWith(u8, out.write_buffer.items, "object"));
    try std.testing.expect(out.fin_queued);
    try std.testing.expect(r.clients[0].slotOf(2) == null);
}

test "a pass is asked for when something ends, and else for none" {
    // One came every 50 ms, with something to end or nothing.
    const held_ms: i64 = @intCast(HELD_STREAM_MS);
    const cases = [_]struct { what: enum { nothing, stream, datagram, done, range, rendezvous, status, fetch, delivery }, in_ms: ?i64 }{
        .{ .what = .nothing, .in_ms = null },
        .{ .what = .stream, .in_ms = held_ms },
        .{ .what = .datagram, .in_ms = held_ms },
        .{ .what = .done, .in_ms = held_ms },
        .{ .what = .range, .in_ms = held_ms },
        .{ .what = .rendezvous, .in_ms = 700 },
        .{ .what = .status, .in_ms = PUBLISHER_WAIT_MS },
        .{ .what = .fetch, .in_ms = PUBLISHER_WAIT_MS },
        .{ .what = .delivery, .in_ms = 300 },
    };
    for (cases) |c| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        var publisher = tr.session(0);
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        var sub: moq_msg.Subscribe = .{ .track_namespace = test_ns, .track_name = "t" };
        switch (c.what) {
            .nothing => {},
            .stream => {
                try moq_obj.writeSubgroupHeader(&fbs, .{
                    .track_alias = 77,
                    .group = 0,
                    .subgroup = 0,
                    .publisher_priority = 128,
                    .end_of_group = false,
                    .per_object_properties = false,
                }, .draft_18);
                tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], false);
            },
            .datagram => {
                try moq_obj.writeDatagramObject(&fbs, .{
                    .track_alias = 77,
                    .group = 0,
                    .object = 0,
                    .publisher_priority = 128,
                    .end_of_group = false,
                    .body = .{ .payload = "x" },
                });
                tr.r.onDatagram(&publisher, 0, buf[0..fbs.seek]);
            },
            .done => {
                try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 2, .reason = "" });
                tr.r.onStreamData(&publisher, 0, buf[0..fbs.seek], false);
            },
            .range => {
                sub.filter = .{ .type = .absolute_range, .start = .{ .group = 9, .object = 0 }, .end_group_delta = 1 };
                try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub);
                try publishGroup(&tr, 2, 11, &.{"past"}, true);
            },
            .rendezvous => try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
                .track_namespace = &.{"nobody"},
                .track_name = "t",
                .rendezvous_timeout_ms = 700,
            }),
            .status => try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = test_ns, .track_name = "u" }),
            .fetch => try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{
                .track_namespace = test_ns,
                .track_name = "t",
                .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
            } } }),
            .delivery => {
                sub.subgroup_timeout_ms = 300;
                try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub);
                try publishGroup(&tr, 2, 11, &.{"a"}, true);
            },
        }
        const now = sys.nanoTimestamp();
        const at: ?i64 = if (c.in_ms) |ms| now + ms * std.time.ns_per_ms else null;
        try std.testing.expectEqual(at, tr.r.onPass(now));
        sys.test_clock = (at orelse continue) - 1;
        try std.testing.expectEqual(at, tr.r.onPass(sys.nanoTimestamp()));
        sys.test_clock = at.?;
        try std.testing.expectEqual(@as(?i64, null), tr.r.onPass(sys.nanoTimestamp()));
    }
}

/// The quickest of 20 runs of what one client has the relay do, in ns.
fn quickest(tr: *TestRelay, what: enum { pass, cancel, stop }) !u64 {
    var best: u64 = std.math.maxInt(u64);
    var client = tr.session(1);
    for (0..20) |_| {
        const sid = 4 * (2 + tr.r.clients[1].next_alias);
        try sendRequest(tr, 1, sid, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = sid, .track_namespace = test_ns, .track_name = "t" });
        const began = sys.nanoTimestamp();
        switch (what) {
            // The loop has `onPollComplete` for every connection, every pass.
            .pass => {
                if (@hasDecl(RelayHandler, "onPollComplete")) for (&tr.r.clients) |*c| {
                    if (c.active) tr.r.onPollComplete(&client);
                };
                _ = tr.r.onPass(sys.nanoTimestamp());
            },
            .cancel => tr.r.onStreamReset(&client, 0, sid, 0),
            .stop => tr.r.onStopSending(&client, 0, sid, 0),
        }
        best = @min(best, @as(u64, @intCast(sys.nanoTimestamp() - began)));
        if (what == .pass) tr.r.onStreamReset(&client, 0, sid, 0);
    }
    return best;
}

test "neither a pass nor a cancelled request goes through what streams the others have" {
    // Each connection's turn in a pass went through every client's streams:
    // 35 ms a pass with 256 clients of 200 idle ones.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    const alone = [_]u64{ try quickest(&tr, .pass), try quickest(&tr, .cancel), try quickest(&tr, .stop) };
    for (tr.r.clients[2..130]) |*c| {
        c.* = .{ .active = true, .raw = true, .alloc = tr.r.alloc };
        for (0..MAX_STREAMS_PER_CLIENT) |k| c.setRole(4 * k, .request);
    }
    const crowded = [_]u64{ try quickest(&tr, .pass), try quickest(&tr, .cancel), try quickest(&tr, .stop) };
    for (alone, crowded) |a, c| try std.testing.expect(c < 3 * a + 100 * std.time.ns_per_us);
}

test "a held group whose alias never comes is let go" {
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupHeader(&fbs, .{
        .track_alias = 77,
        .group = 0,
        .subgroup = 0,
        .publisher_priority = 128,
        .end_of_group = false,
        .per_object_properties = false,
    }, .draft_17);
    var publisher = tr.session(0);
    r.onStreamData(&publisher, 2, buf[0..fbs.seek], true);
    try std.testing.expect(r.clients[0].slotOf(2) != null);

    waitHeld(&tr);
    try std.testing.expect(r.clients[0].slotOf(2) == null);
}

test "the upstream SUBSCRIBE asks for what anyone may want, whoever comes first" {
    // Whoever subscribes later is served from it too: one viewer that asked
    // for group 2^60 left the rest a subscription nothing came of. And where
    // there is no filter there must be none, not Largest Object: moq-rs's
    // data-subgroup-basic missed the (0,0) its publisher had already produced.
    const far: Location = .{ .group = 1 << 60, .object = 0 };
    const latest: moq_msg.Filter = .{ .type = .latest_object };
    const cases = [_]struct { asked: ?moq_msg.Filter, upstream: ?moq_msg.Filter }{
        .{ .asked = null, .upstream = null },
        .{ .asked = latest, .upstream = latest },
        .{ .asked = .{ .type = .next_group_start }, .upstream = latest },
        .{ .asked = .{ .type = .absolute_start, .start = far }, .upstream = null },
        .{ .asked = .{ .type = .absolute_range, .start = far, .end_group_delta = 0 }, .upstream = null },
        .{ .asked = .{ .type = .next_group_start, .relative_groups = 2 }, .upstream = null },
    };
    for ([_]moq_version.Draft{ .draft_18, .draft_22 }) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        // Only draft-22 can start groups back.
        const n = if (draft == .draft_22) cases.len else cases.len - 1;
        for (cases[0..n], 0..) |c, i| {
            const name = [_]u8{'a' + @as(u8, @intCast(i))};
            try sendRequest(&tr, 1, 12 + 4 * i, moq_msg.writeSubscribe, moq_msg.Subscribe{
                .track_namespace = test_ns,
                .track_name = &name,
                .filter = c.asked,
            });
            try std.testing.expectEqual(c.upstream, try askedFilter(&tr, &name));
        }
    }
}

/// The filter of the relay's own SUBSCRIBE for track `name`.
fn askedFilter(tr: *TestRelay, name: []const u8) !?moq_msg.Filter {
    const t = &tr.r.tracks[tr.r.findTrack("ns/", name).?];
    const st = tr.conns[0].streams.getStream(t.pub_stream_id.?).?;
    const env = (try moq_msg.parseEnvelope(st.send.write_buffer.items)).env;
    var ns_buf: moq_msg.NamespaceBuf = undefined;
    return (try moq_msg.decodeSubscribe(env.payload, &ns_buf, tr.r.clients[0].draft)).filter;
}

/// Client 1 subscribes to groups `first` to `last` of "ns/t", on stream 8,
/// and the relay to the track, on the stream returned: client 0 announced it
/// and answers with alias 5.
fn subscribeRange(tr: *TestRelay, first: u64, last: u64, largest: ?Location) !u64 {
    try sendRequest(tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    const t = namedTrack(tr);
    t.dropPublisherState(tr.r.alloc);
    try sendRequest(tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 8,
        .track_namespace = test_ns,
        .track_name = "t",
        .filter = .{ .type = .absolute_range, .start = .{ .group = first, .object = 0 }, .end_group_delta = last - first },
    });
    const up = t.pub_stream_id.?;
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 5, .largest = largest });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, up, buf[0..fbs.seek], false);
    return up;
}

test "a range that is over before it is asked for is refused, but on draft-22" {
    // The publisher refused it when it was sent the range.
    for (moq_version.PREFERRED) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        const up = try subscribeRange(&tr, 1, 2, .{ .group = 9, .object = 4 });
        const kept = draft == .draft_22; // §3.3.1: it is always valid
        try std.testing.expectEqual(if (kept) null else @as(?u64, moq_codes.ERR_INVALID_RANGE), try sentError(&tr, 1, 8));
        try std.testing.expectEqual(kept, tr.r.tracks[0].active);
        try std.testing.expectEqual(kept, tr.conns[0].streams.getStream(up).?.send.reset_err == null);
    }
}

test "a subscriber gets the groups of its range that a later one overtook" {
    // Upstream isn't told the range, so what is past it comes as well.
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = try subscribeRange(&tr, 1, 2, null);
    try publishGroup(&tr, 2, 3, &.{"past"}, true);
    try publishGroup(&tr, 6, 2, &.{ "a", "b" }, true);
    _ = tr.r.onPass(sys.nanoTimestamp());
    try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 8));
    var ids: [4]u64 = undefined;
    var payloads: [4][]const u8 = undefined;
    try std.testing.expectEqual(@as(usize, 2), (try relayedObjects(&tr, 3, &ids, &payloads)).n);

    waitHeld(&tr);
    const done = (try sentPublishDone(&tr, 8)) orelse return error.NoPublishDone;
    try std.testing.expectEqual(moq_codes.DONE_SUBSCRIPTION_ENDED, done.status_code);
    try std.testing.expectEqual(@as(u64, 1), done.stream_count);
    try std.testing.expect(!tr.r.tracks[0].active);
}

/// As long as anything is held for passes.
fn waitHeld(tr: *TestRelay) void {
    sys.test_clock.? += HELD_STREAM_MS * std.time.ns_per_ms;
    _ = tr.r.onPass(sys.nanoTimestamp());
}

test "a draft-22 subscription outlives its range" {
    // §3.3.1: "A publisher does not end a subscription solely because the
    // Largest Object advances past the end", and SUBSCRIPTION_ENDED is gone.
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = try subscribeRange(&tr, 1, 1, null);
    try publishGroup(&tr, 2, 1, &.{"a"}, true);
    try publishGroup(&tr, 6, 2, &.{"z"}, true);
    waitHeld(&tr);
    var types: [2]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_SUBSCRIBE_OK}, sentTypes(tr.conns[1], 8, &types));
    try std.testing.expectEqual(@as(usize, 1), tr.conns[1].streams.send_streams.count());
    try std.testing.expectEqual(@as(usize, 1), tr.r.tracks[0].sub_count);
}

test "a subscription whose range is over when it is made, or moved there, ends by itself" {
    // It waited for one more group past its range, which may never come.
    for ([_]bool{ false, true }) |moved| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        _ = namedTrack(&tr);
        for (0..3) |g| try publishGroup(&tr, 4 * g + 2, g, &.{"a"}, true);
        const over: moq_msg.Filter = .{ .type = .absolute_range, .start = .{ .group = 1, .object = 0 }, .end_group_delta = 0 };
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .request_id = 8,
            .track_namespace = test_ns,
            .track_name = "t",
            .filter = if (moved) null else over,
        });
        if (moved) try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .filter = over });
        waitHeld(&tr);
        const done = (try sentPublishDone(&tr, 8)) orelse return error.NoPublishDone;
        try std.testing.expectEqual(moq_codes.DONE_SUBSCRIPTION_ENDED, done.status_code);
        // The groups the relay held: of its range, or as the subscription began.
        try std.testing.expectEqual(@as(u64, if (moved) 2 else 1), done.stream_count);
    }
}

test "a range ends once its last group is there, and the relay's own subscription not before" {
    // That one was cancelled with the last subscription served from it, and
    // a publisher MUST then reset what it has open: the end of the range was
    // lost on the way.
    for ([_]enum { alone, other_cancels, other_leaves, leaves }{ .alone, .other_cancels, .other_leaves, .leaves }) |how| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const up = try subscribeRange(&tr, 1, 1, null);
        if (how == .other_cancels or how == .other_leaves) {
            tr.connect(2, .draft_18);
            try sendRequest(&tr, 2, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "t", .filter = null });
        }
        try publishGroup(&tr, 2, 1, &.{"a"}, false);
        try publishGroup(&tr, 6, 2, &.{"z"}, true);
        waitHeld(&tr);
        var other = tr.session(2);
        switch (how) {
            .alone => {},
            .other_cancels => tr.r.onStreamReset(&other, 0, 8, 0),
            .other_leaves => tr.r.dropClient(&tr.entries[2]),
            .leaves => tr.r.dropClient(&tr.entries[1]),
        }
        const asked = &tr.conns[0].streams.getStream(up).?.send;
        try std.testing.expectEqual(how == .leaves, asked.reset_err != null);
        if (how == .leaves) continue;
        // §10.11: "MUST NOT send PUBLISH_DONE until it has closed all streams".
        try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 8));

        var publisher = tr.session(0);
        tr.r.onStreamData(&publisher, 2, &.{ 0, 1, 'b' }, true);
        var ids: [4]u64 = undefined;
        var payloads: [4][]const u8 = undefined;
        try std.testing.expectEqual(@as(usize, 2), (try relayedObjects(&tr, 3, &ids, &payloads)).n);
        const done = (try sentPublishDone(&tr, 8)) orelse return error.NoPublishDone;
        try std.testing.expectEqual(@as(u64, 1), done.stream_count);
        try std.testing.expect(asked.reset_err != null); // nobody is left to want it
    }
}

test "withdrawing a namespace under someone else's prefix still ends it" {
    // Whether anyone still holds the namespace was asked by prefix, so a
    // publisher of `a` kept `a/b` alive for its subscribers after `a/b`'s
    // own publisher withdrew it.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"a"} });
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = &.{"a"} });
    try sendRequest(&tr, 1, 12, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = &.{ "a", "b" } });
    var types: [6]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{
        moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE, moq_codes.MSG_NAMESPACE,
    }, sentTypes(tr.conns[1], 8, &types));

    var other = tr.session(1);
    tr.r.onStreamReset(&other, 0, 12, 0);
    try std.testing.expectEqualSlices(u64, &.{
        moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE, moq_codes.MSG_NAMESPACE, moq_codes.MSG_NAMESPACE_DONE,
    }, sentTypes(tr.conns[1], 8, &types));
}

test "a watcher hears of a namespace a PUBLISH brings before it hears that it is gone" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"a"}, .options = .namespace });
        try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = &.{ "a", "b" }, .track_name = "one", .track_alias = 1 });
        var publisher = tr.session(0);
        tr.r.onStreamReset(&publisher, 0, 8, 0);
        var types: [6]u64 = undefined;
        try std.testing.expectEqualSlices(u64, &.{
            moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE, moq_codes.MSG_NAMESPACE_DONE,
        }, sentTypes(tr.conns[1], 8, &types));
    }
}

test "a namespace stays while its client has a track in it, or announces it outright" {
    for ([_]enum { reset, finished }{ .reset, .finished }) |end| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const ns: []const []const u8 = &.{ "a", "b" };
        for ([_][]const u8{ "one", "two" }, [_]u64{ 8, 12 }) |name, sid| {
            try sendRequest(&tr, 0, sid, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = ns, .track_name = name, .track_alias = sid });
        }
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"a"}, .options = .namespace });
        var types: [6]u64 = undefined;
        const told = [_]u64{ moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE };
        try std.testing.expectEqualSlices(u64, &told, sentTypes(tr.conns[1], 8, &types));

        var publisher = tr.session(0);
        tr.r.onStreamReset(&publisher, 0, 8, 0);
        try std.testing.expectEqualSlices(u64, &told, sentTypes(tr.conns[1], 8, &types));
        try std.testing.expectEqual(@as(?usize, 0), tr.r.namespaceOwner("a/b/"));

        try sendRequest(&tr, 0, 16, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
        tr.r.onStreamReset(&publisher, 0, 12, 0);
        try std.testing.expectEqualSlices(u64, &told, sentTypes(tr.conns[1], 8, &types));

        switch (end) {
            .reset => tr.r.onStreamReset(&publisher, 0, 16, 0),
            .finished => tr.r.onStreamData(&publisher, 16, "", true),
        }
        try std.testing.expectEqualSlices(u64, &(told ++ .{moq_codes.MSG_NAMESPACE_DONE}), sentTypes(tr.conns[1], 8, &types));
        try std.testing.expectEqual(@as(?usize, null), tr.r.namespaceOwner("a/b/"));
    }
}

test "a namespace its client announced twice stays until both announcements are over" {
    // One announced anew, as with a fresh token, went with the first request.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for ([_][2]u64{ .{ 8, 12 }, .{ 12, 8 } }) |order| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"a"}, .options = .namespace });
        for ([_]u64{ 8, 12 }) |sid| {
            try sendRequest(&tr, 0, sid, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = &.{ "a", "b" } });
        }
        var types: [6]u64 = undefined;
        const told = [_]u64{ moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE };
        var publisher = tr.session(0);
        tr.r.onStreamReset(&publisher, 0, order[0], 0);
        try std.testing.expectEqual(@as(?usize, 0), tr.r.namespaceOwner("a/b/"));
        try std.testing.expectEqualSlices(u64, &told, sentTypes(tr.conns[1], 8, &types));

        tr.r.onStreamReset(&publisher, 0, order[1], 0);
        try std.testing.expectEqual(@as(?usize, null), tr.r.namespaceOwner("a/b/"));
        try std.testing.expectEqualSlices(u64, &(told ++ .{moq_codes.MSG_NAMESPACE_DONE}), sentTypes(tr.conns[1], 8, &types));
    };
}

test "a namespace doesn't stay for a track of another client's, one the relay asked for, or one that is over" {
    const ns: []const []const u8 = &.{ "a", "b" };
    for ([_]enum { others, asked_for, over }{ .others, .asked_for, .over }) |left| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
        const track: moq_msg.Publish = .{ .track_namespace = ns, .track_name = "one", .track_alias = 1 };
        switch (left) {
            .others => try sendRequest(&tr, 1, 12, moq_msg.writePublish, track),
            .asked_for => {
                try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = ns, .track_name = "one" });
                const asked = for (tr.r.tracks[0..tr.r.track_count]) |*t| {
                    if (t.active and t.upstream_idx != null) break t;
                } else return error.NotAskedFor;
                var buf: [64]u8 = undefined;
                var fbs = io_compat.fixedBufferStream(&buf);
                try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 1 });
                var publisher = tr.session(0);
                tr.r.onStreamData(&publisher, asked.pub_stream_id.?, buf[0..fbs.seek], false);
                try std.testing.expectEqual(@as(?usize, 0), asked.publisher_idx);
            },
            .over => {
                try sendRequest(&tr, 0, 12, moq_msg.writePublish, track);
                var buf: [64]u8 = undefined;
                var fbs = io_compat.fixedBufferStream(&buf);
                try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 1, .reason = "" });
                var publisher = tr.session(0);
                tr.r.onStreamData(&publisher, 12, buf[0..fbs.seek], true);
            },
        }
        try std.testing.expect(for (tr.r.tracks[0..tr.r.track_count]) |*t| {
            if (t.active and std.mem.eql(u8, t.namespace_buf[0..t.namespace_len], "a/b/")) break true;
        } else false);

        var publisher = tr.session(0);
        tr.r.onStreamReset(&publisher, 0, 8, 0);
        for (tr.r.namespaces) |n| try std.testing.expect(!n.active or n.client_idx != 0);
    }
}

test "two groups in flight at once don't share a cache entry" {
    // The track had one live cache. A second group's stream opening reset
    // it, the first group's later bytes were appended to the second's, and
    // the first one's FIN cached the mixture as the second group: a late
    // subscriber was replayed bytes from both.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    var publisher = tr.session(0);

    try tr.openGroup(2); // group 1: "object"
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupHeader(&fbs, .{
        .track_alias = 5,
        .group = 2,
        .subgroup = 0,
        .publisher_priority = 128,
        .end_of_group = false,
        .per_object_properties = false,
    }, .draft_17);
    try fbs.writeAll("second");
    r.onStreamData(&publisher, 6, buf[0..fbs.seek], false);
    r.onStreamData(&publisher, 2, "-more", true);
    r.onStreamData(&publisher, 6, "", true);

    for (r.tracks[0].cached) |g| {
        if (!g.valid) continue;
        const want: []const u8 = if (g.hdr.group == 1) "object-more" else "second";
        try std.testing.expectEqualStrings(want, g.bytes());
    }
}

test "a datagram that beats its SUBSCRIBE_OK is held, not dropped" {
    // Datagrams aren't ordered against the publisher's answer on its request
    // stream, so the first object of a datagram track often arrived under an
    // alias nothing had established yet, and was dropped: moq-rs's
    // moq-test-datagram missed (0,0).
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    tr.conns[1].datagrams_enabled = true;
    const t = &r.tracks[0];
    t.dropPublisherState(r.alloc);
    t.subs[0].answered = false;
    try std.testing.expect(r.subscribeUpstream(t, 0, 1, .{}));
    const upstream = t.pub_stream_id.?;

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeDatagramObject(&fbs, .{
        .track_alias = 5,
        .group = 0,
        .object = 0,
        .publisher_priority = 128,
        .end_of_group = false,
        .body = .{ .payload = "first" },
    });
    var publisher = tr.session(0);
    r.onDatagram(&publisher, 0, buf[0..fbs.seek]);
    try std.testing.expectEqual(@as(usize, 0), tr.conns[1].datagram_send_queue.count);

    fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 5 });
    r.onStreamData(&publisher, upstream, buf[0..fbs.seek], false);
    try std.testing.expectEqual(@as(usize, 1), tr.conns[1].datagram_send_queue.count);
}

test "a FIN on a draft-22 PUBLISH_NAMESPACE withdraws nothing" {
    // draft-19 (#1698): a requester MAY finish its side once it has nothing
    // more to send; only a reset cancels.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const ns: []const []const u8 = &.{ "moq-test", "fin" };
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 8, "", true);
    try std.testing.expect(tr.r.namespaceOwner("moq-test/fin/") != null);
    tr.r.onStreamReset(&publisher, 0, 8, 0);
    try std.testing.expect(tr.r.namespaceOwner("moq-test/fin/") == null);
}

test "a REQUEST_UPDATE is answered" {
    // draft-18 §10.10 and draft-22 §9.5: exactly one REQUEST_OK or
    // REQUEST_ERROR per update. The relay applied FORWARD and said nothing.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    try sendRequest(&tr, 1, 4, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .forward = false });
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_REQUEST_OK}, sentTypes(tr.conns[1], 4, &types));
    try std.testing.expect(!tr.r.tracks[0].subs[0].forward);
}

/// The Largest Object client 1's last REQUEST_OK on its stream `sid` gave.
fn updatedAt(tr: *TestRelay, sid: u64) !?Location {
    var data: []const u8 = tr.conns[1].streams.getStream(sid).?.send.write_buffer.items;
    var at: ?Location = null;
    while (data.len > 0) {
        const p = try moq_msg.parseEnvelope(data);
        data = data[p.consumed..];
        if (p.env.type != moq_codes.MSG_REQUEST_OK) continue;
        var params: [2]moq_msg.Param = undefined;
        const ok = try moq_msg.decodeRequestOk(p.env.payload, &params, tr.r.clients[1].draft);
        at = if (ok.params.len > 0) ok.params[0].value.location else null;
    }
    return at;
}

/// Object `id` of the group on the publisher's stream `sid`, after `id - 1`.
fn publishObject(tr: *TestRelay, sid: u64, id: u64, payload: []const u8, fin: bool) !void {
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupObject(&fbs, .{ .id = id, .payload = payload }, id - 1, false);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, sid, buf[0..fbs.seek], fin);
}

test "a REQUEST_UPDATE's filter is what its subscriber gets from then on" {
    // It was answered REQUEST_OK, and nothing came of it.
    for (moq_version.PREFERRED) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        _ = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
        try publishGroup(&tr, 2, 1, &.{"a"}, true);
        try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{
            .request_id = 10,
            .filter = .{ .type = .absolute_range, .start = .{ .group = 3, .object = 0 }, .end_group_delta = 0 },
        });
        try std.testing.expectEqual(@as(?Location, .{ .group = 1, .object = 0 }), try updatedAt(&tr, 8));
        for (2..5) |g| try publishGroup(&tr, 4 * g + 2, g, &.{"b"}, true);
        try std.testing.expectEqual(@as(usize, 2), tr.conns[1].streams.send_streams.count());
        var ids: [2]u64 = undefined;
        var payloads: [2][]const u8 = undefined;
        try std.testing.expectEqual(@as(u64, 3), (try relayedObjects(&tr, 7, &ids, &payloads)).hdr.group);
    }
}

test "a subscription widened in the middle of a group gets the rest of it" {
    // From past the Largest Object it is told: up to there it is the
    // subscriber's to FETCH (draft-17 §9.10.1).
    for (moq_version.PREFERRED) |draft| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        _ = try subscribeRange(&tr, 1, 1, null);
        try publishGroup(&tr, 2, 1, &.{"a"}, true);
        try publishGroup(&tr, 6, 2, &.{ "b", "c" }, false);
        try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{
            .request_id = 10,
            .filter = .{ .type = .absolute_start, .start = .{ .group = 0, .object = 0 } },
        });
        try std.testing.expectEqual(@as(?Location, .{ .group = 2, .object = 1 }), try updatedAt(&tr, 8));
        try publishObject(&tr, 6, 2, "d", true);
        var ids: [4]u64 = undefined;
        var payloads: [4][]const u8 = undefined;
        const got = try relayedObjects(&tr, 7, &ids, &payloads);
        try std.testing.expectEqual(@as(u64, 2), got.hdr.group);
        try std.testing.expectEqualSlices(u64, &.{2}, ids[0..got.n]);
        // The range it had was over; this one has no end.
        waitHeld(&tr);
        try std.testing.expectEqual(@as(?moq_msg.PublishDone, null), try sentPublishDone(&tr, 8));
    }
}

test "a range moved while its last group arrives ends that group where it says now" {
    // Only draft-22 can end one inside a group; this subscriber joined it
    // under way, so it is written what passes, object by object.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 1, &.{ "a", "b" }, false);
    const from: Location = .{ .group = 1, .object = 0 };
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 8,
        .track_namespace = test_ns,
        .track_name = "t",
        .filter = .{ .type = .absolute_range, .start = from, .end_group_delta = 0, .end_object = 0 },
    });
    try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .filter = .{ .type = .absolute_start, .start = from } });
    try publishObject(&tr, 2, 2, "c", true);
    var ids: [4]u64 = undefined;
    var payloads: [4][]const u8 = undefined;
    const got = try relayedObjects(&tr, 3, &ids, &payloads);
    try std.testing.expectEqual(@as(u64, 0), ids[0]);
    try std.testing.expectEqual(@as(u64, 2), ids[got.n - 1]);
    try std.testing.expectEqual(@as(usize, 1), tr.conns[1].streams.send_streams.count());
}

test "a subscription paused, or narrowed past a group, has its stream reset" {
    // It was fed the rest of it, however long that went on.
    for ([_]moq_msg.RequestUpdate{
        .{ .forward = false },
        .{ .filter = .{ .type = .absolute_start, .start = .{ .group = 3, .object = 0 } } },
    }) |update| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        _ = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
        try publishGroup(&tr, 2, 1, &.{"a"}, false);
        const ss = tr.conns[1].streams.send_streams.get(3).?;
        try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, update);
        try std.testing.expectEqual(moq_codes.STREAM_RESET_CANCELLED, ss.reset_err orelse return error.StillFed);
        try publishObject(&tr, 2, 1, "b", true);
        try std.testing.expectEqual(@as(usize, 1), tr.conns[1].streams.send_streams.count());
    }
}

test "a resumed subscription goes on from the Largest Object it is told" {
    // The rest of the group in flight never came, and a joining FETCH ended
    // where it had subscribed, not here (§5.1 of drafts 17 and 18).
    for (moq_version.PREFERRED) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        _ = namedTrack(&tr);
        try publishGroup(&tr, 2, 1, &.{"a"}, false);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t", .forward = false });
        try publishObject(&tr, 2, 1, "b", false);
        try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .forward = true });
        try std.testing.expectEqual(@as(?Location, .{ .group = 1, .object = 1 }), try updatedAt(&tr, 8));
        try publishObject(&tr, 2, 2, "c", true);
        var ids: [4]u64 = undefined;
        var payloads: [4][]const u8 = undefined;
        const got = try relayedObjects(&tr, 3, &ids, &payloads);
        try std.testing.expectEqualSlices(u64, &.{2}, ids[0..got.n]);

        if (moq_version.Rules.of(draft).fetch_range_in_filter) continue; // no joining FETCH
        try sendRequest(&tr, 1, 12, moq_msg.writeFetch, moq_msg.Fetch{
            .request_id = 12,
            .body = .{ .relative_joining = .{ .joining_request_id = 8, .joining_start = 0 } },
        });
        var items: [4]moq_obj.FetchItem = undefined;
        const joined = try fetched(&tr, 7, &items);
        try std.testing.expectEqual(@as(usize, 2), joined.len);
        try expectFetched(joined[1], 1, 1, "b");
    }
}

test "an update that comes before its SUBSCRIBE_OK is answered after it" {
    // SUBSCRIBE_OK is the first response on its stream. REQUEST_OK went out
    // at once, and for a SUBSCRIBE held until someone publishes, for nothing.
    for ([_]enum { announced, pushed }{ .announced, .pushed }) |how| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t", .rendezvous_timeout_ms = 500 });
        try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .forward = false });
        switch (how) {
            .announced => {
                try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
                try std.testing.expectEqual(@as(usize, 0), tr.conns[1].streams.getStream(8).?.send.write_buffer.items.len);
                const up = tr.r.tracks[tr.r.findTrack("ns/", "t").?].pub_stream_id.?;
                var buf: [64]u8 = undefined;
                var fbs = io_compat.fixedBufferStream(&buf);
                try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 7 });
                var publisher = tr.session(0);
                tr.r.onStreamData(&publisher, up, buf[0..fbs.seek], false);
            },
            .pushed => try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{ .request_id = 8, .track_namespace = test_ns, .track_name = "t", .track_alias = 7 }),
        }
        var types: [4]u64 = undefined;
        try std.testing.expectEqualSlices(u64, &.{ moq_codes.MSG_SUBSCRIBE_OK, moq_codes.MSG_REQUEST_OK }, sentTypes(tr.conns[1], 8, &types));
        try std.testing.expect(!tr.r.tracks[tr.r.findTrack("ns/", "t").?].subs[0].forward);
    }
}

test "a request whose stream the relay gives up is over" {
    // The stream was reset, and what it had asked for stood.
    for ([_]bool{ true, false }) |held| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const t = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .request_id = 8,
            .track_namespace = if (held) &.{"later"} else test_ns,
            .track_name = "t",
            .rendezvous_timeout_ms = 500,
        });
        var subscriber = tr.session(1);
        if (held) {
            var buf: [16]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_msg.writeRequestUpdate(&fbs, .{ .request_id = 10 }, .draft_18);
            var many: [1024]u8 = undefined;
            const n = many.len - many.len % fbs.seek;
            for (many[0..n], 0..) |*b, i| b.* = buf[i % fbs.seek];
            for (0..MAX_STREAM_BUF / n + 1) |_| tr.r.onStreamData(&subscriber, 8, many[0..n], false);
        } else {
            var part: [4096]u8 = @splat(0);
            part[0..3].* = .{ moq_codes.MSG_REQUEST_UPDATE, 0xff, 0xff };
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
            tr.r.alloc = failing.allocator();
            tr.r.onStreamData(&subscriber, 8, &part, false);
            tr.r.alloc = std.testing.allocator;
        }
        try std.testing.expect(tr.conns[1].streams.getStream(8).?.send.reset_err != null);
        try std.testing.expectEqual(@as(usize, 0), t.sub_count);
        for (&tr.r.pending) |*p| try std.testing.expect(!p.active);
    }
}

test "a REQUEST_UPDATE that can't be done ends its subscription" {
    // It got its error, and the subscription went on as it was (draft-17
    // §9.10.1 has it over).
    for (moq_version.PREFERRED) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        const t = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
        try publishGroup(&tr, 2, 1, &.{"a"}, false);
        var buf: [16]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeEnvelope(&fbs, moq_codes.MSG_REQUEST_UPDATE, &.{10});
        var subscriber = tr.session(1);
        tr.r.onStreamData(&subscriber, 8, buf[0..fbs.seek], false);
        var types: [4]u64 = undefined;
        try std.testing.expectEqualSlices(u64, &.{ moq_codes.MSG_SUBSCRIBE_OK, moq_codes.MSG_REQUEST_ERROR, moq_codes.MSG_PUBLISH_DONE }, sentTypes(tr.conns[1], 8, &types));
        try std.testing.expectEqual(moq_codes.DONE_UPDATE_FAILED, (try sentPublishDone(&tr, 8)).?.status_code);
        try std.testing.expect(tr.conns[1].streams.getStream(8).?.send.fin_queued);
        try std.testing.expect(tr.conns[1].streams.send_streams.get(3).?.reset_err != null);
        try std.testing.expectEqual(@as(usize, 0), t.sub_count);
    }
}

test "a draft-22 REQUEST_UPDATE with FILL_PARAMETERS gets a fill stream" {
    // Under the update's own Request ID (§3.4), unless it pauses.
    for ([_]bool{ true, false }) |forward| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        _ = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t", .forward = false });
        try publishGroup(&tr, 2, 3, &.{ "a", "b" }, true);
        try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{
            .request_id = 10,
            .forward = forward,
            .fill = .{ .range = .{ .type = moq_msg.LocationFilter.RELATIVE_START, .start_group = 1 } },
        });
        const ss = tr.conns[1].streams.send_streams.get(3) orelse {
            try std.testing.expect(!forward);
            continue;
        };
        try std.testing.expect(forward);
        var fbs = io_compat.fixedBufferStream(@as([]const u8, ss.write_buffer.items));
        try std.testing.expectEqual(@as(u64, 10), try moq_obj.readFetchStreamHeader(&fbs));
        var items: [4]moq_obj.FetchItem = undefined;
        const got = try fetched(&tr, 3, &items);
        try std.testing.expectEqual(@as(usize, 2), got.len);
        try expectFetched(got[1], 3, 1, "b");
    }
}

test "a watcher's PUBLISH_OK says what it wants of the track" {
    // Only its FORWARD was read; drafts 17 and 18 have it carry a filter and
    // a priority as well.
    for ([_]moq_version.Draft{ .draft_17, .draft_18 }) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        const t = namedTrack(&tr);
        try publishGroup(&tr, 2, 1, &.{"a"}, true);
        if (draft == .draft_17) {
            try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = test_ns, .options = .publish });
        } else {
            try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = test_ns });
        }
        try sendRequest(&tr, 1, t.subs[0].stream_id, moq_msg.writePublishOk, moq_msg.PublishOk{
            .subscriber_priority = 9,
            .filter = .{ .type = .absolute_start, .start = .{ .group = 3, .object = 0 } },
        });
        try std.testing.expectEqual(@as(u8, 9), t.subs[0].priority);
        try std.testing.expectEqual(@as(usize, 0), tr.conns[1].streams.send_streams.count());
        try publishGroup(&tr, 6, 2, &.{"b"}, true);
        try publishGroup(&tr, 10, 3, &.{"c"}, true);
        try std.testing.expectEqual(@as(usize, 1), tr.conns[1].streams.send_streams.count());
    }
}

test "a FORWARD that changes for a namespace changes what is offered next" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = test_ns });
    try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .forward = false });
    try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{ .request_id = 8, .track_namespace = test_ns, .track_name = "t", .track_alias = 7 });
    const sub = tr.r.tracks[tr.r.findTrack("ns/", "t").?].subs[0];
    const offer = try moq_msg.parseEnvelope(tr.conns[1].streams.getStream(sub.stream_id).?.send.write_buffer.items);
    var ns_buf: moq_msg.NamespaceBuf = undefined;
    try std.testing.expectEqual(@as(?bool, false), (try moq_msg.decodePublish(offer.env.payload, &ns_buf, .draft_18)).forward);
}

/// Client 1 sends a draft-22 request on its stream 8 that has one parameter:
/// `ns` and `name` are what is ahead of it, if anything.
fn sendWithParam(tr: *TestRelay, msg_type: u64, ns: ?[]const []const u8, name: ?[]const u8, param: moq_msg.Param) !void {
    var payload: [64]u8 = undefined;
    var w = io_compat.fixedBufferStream(&payload);
    try moq_wire.writeVarInt(&w, 8);
    if (ns) |n| try moq_wire.writeTuple(&w, n);
    if (name) |n| try moq_wire.writeVarBytes(&w, n);
    try moq_msg.writeParams(&w, &.{param});
    var buf: [128]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeEnvelope(&fbs, msg_type, payload[0..w.seek]);
    _ = try tr.conns[1].streams.getOrCreateStream(8);
    var s = tr.session(1);
    tr.r.onStreamData(&s, 8, buf[0..fbs.seek], false);
}

test "a request with a Range Filter is refused, as the relay takes none" {
    // MAX_FILTER_RANGES is 0 unless a SETUP says more (draft-22 §9.1.6). It
    // was granted, and what came was not filtered.
    const Kind = enum { subscribe, fill, fetch, subscribe_tracks, update };
    for (std.enums.values(Kind)) |kind| {
        errdefer std.debug.print("kind: {t}\n", .{kind});
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        _ = namedTrack(&tr);
        try publishGroup(&tr, 2, 1, &.{"a"}, true);
        const range: moq_msg.Param = .{ .type = moq_msg.ParamType.SUBGROUP_FILTER, .value = .{ .bytes = &.{ 0, 1, 1 } } };
        switch (kind) {
            .subscribe => try sendWithParam(&tr, moq_codes.MSG_SUBSCRIBE, test_ns, "t", range),
            .fill => try sendWithParam(&tr, moq_codes.MSG_SUBSCRIBE, test_ns, "t", .{
                .type = moq_msg.ParamType.FILL_PARAMETERS,
                .value = .{ .bytes = &.{ 1, moq_msg.ParamType.SUBGROUP_FILTER, 3, 0, 1, 1 } },
            }),
            .fetch => try sendWithParam(&tr, moq_codes.MSG_FETCH, test_ns, "t", range),
            .subscribe_tracks => try sendWithParam(&tr, moq_codes.MSG_SUBSCRIBE_TRACKS, test_ns, null, range),
            .update => {
                try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 6, .track_namespace = test_ns, .track_name = "t" });
                try sendWithParam(&tr, moq_codes.MSG_REQUEST_UPDATE, null, null, range);
            },
        }
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_INVALID_FILTER), try sentError(&tr, 1, 8));
        try std.testing.expect(tr.conns[1].streams.getStream(8).?.send.fin_queued);
    }
}

test "a REQUEST_UPDATE that moves a namespace subscription's prefix is refused, and ends it" {
    // It got REQUEST_OK, and the prefix stood. Drafts 18 and 22 have the
    // request over once an update to it fails.
    for ([_]moq_version.Draft{ .draft_18, .draft_22 }) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = test_ns });
        try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .request_id = 10, .namespace_prefix = "\x01\x01b" });
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_NOT_SUPPORTED), try sentError(&tr, 1, 8));
        try std.testing.expect(tr.conns[1].streams.getStream(8).?.send.fin_queued);
        for (&tr.r.ns_subs) |*n| try std.testing.expect(!n.active);
    }
}

test "a subscription the relay has ended answers no update, and gives its slot back" {
    // The answer went out past the FIN behind PUBLISH_DONE, which closes the
    // subscriber's connection, and the slot stayed: a client's 512th
    // subscription, one after another, was its last.
    const Over = enum { track, range, behind };
    sys.test_clock = std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]Over{ .track, .range, .behind }) |over| for ([_]bool{ false, true }) |fin_first| {
        if (over == .range and fin_first) continue; // there a FIN withdraws the request
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, if (over == .range) .draft_18 else .draft_22);
        const t = namedTrack(&tr);
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .track_namespace = test_ns,
            .track_name = "t",
            .filter = .{ .type = .absolute_range, .start = .{ .group = 1, .object = 0 }, .end_group_delta = 0 },
        });
        var subscriber = tr.session(1);
        if (fin_first) tr.r.onStreamData(&subscriber, 8, "", true);
        switch (over) {
            .track => tr.r.endPublication(t, moq_codes.DONE_TRACK_ENDED, ""),
            .range => {
                try publishGroup(&tr, 2, 2, &.{"z"}, true);
                waitHeld(&tr);
            },
            .behind => {
                _ = try leaveUnsent(&tr, 1, MAX_CLIENT_BACKLOG);
                try publishGroup(&tr, 2, 1, &.{"a"}, true);
            },
        }
        if (!fin_first) {
            // On its way since before the end.
            try sendRequest(&tr, 1, 8, moq_msg.writeRequestUpdate, moq_msg.RequestUpdate{ .forward = false });
            try std.testing.expectEqual(StreamRole.answered, tr.r.clients[1].getRole(8));
            tr.r.onStreamData(&subscriber, 8, "", true);
        }
        var types: [4]u64 = undefined;
        try std.testing.expectEqualSlices(u64, &.{ moq_codes.MSG_SUBSCRIBE_OK, moq_codes.MSG_PUBLISH_DONE }, sentTypes(tr.conns[1], 8, &types));
        try std.testing.expect(tr.r.clients[1].slotOf(8) == null);
    };
}

test "a track offered to a watcher and over keeps no slot" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    const t = namedTrack(&tr);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = &.{"ns"} });
    const offer = t.subs[0].stream_id;
    tr.r.endPublication(t, moq_codes.DONE_TRACK_ENDED, "");

    // The watcher's answer crosses it, and then its FIN.
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeRequestOk(&fbs, .{});
    var watcher = tr.session(1);
    tr.r.onStreamData(&watcher, offer, buf[0..fbs.seek], true);
    try std.testing.expect(tr.r.clients[1].slotOf(offer) == null);
}

test "a paused draft-22 publication is resumed for a subscriber that wants objects" {
    // draft-22 §7.2: PUBLISH with FORWARD=0 starts paused, and only a
    // REQUEST_UPDATE resumes it; draft-18's PUBLISH_OK did that by carrying
    // FORWARD (absent meaning 1). aiomoqt's publish-track-subscribe got no
    // objects at 22.
    for ([_]moq_version.Draft{ .draft_22, .draft_18 }) |d| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        tr.r.tracks[0].deinit(tr.r.alloc);
        tr.r.tracks[0] = .{};
        tr.r.track_count = 0;
        const ns: []const []const u8 = &.{ "moq-test", "paused" };
        try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{
            .track_namespace = ns,
            .track_name = "t",
            .track_alias = 3,
            .forward = false,
        });
        try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = ns, .track_name = "t" });
        var types: [4]u64 = undefined;
        const want: []const u64 = if (d == .draft_22)
            &.{ moq_codes.MSG_REQUEST_OK, moq_codes.MSG_REQUEST_UPDATE }
        else
            &.{moq_codes.MSG_REQUEST_OK};
        try std.testing.expectEqualSlices(u64, want, sentTypes(tr.conns[0], 8, &types));
        if (d != .draft_22) continue;
        const st = tr.conns[0].streams.getStream(8).?;
        const first = try moq_msg.parseEnvelope(st.send.write_buffer.items);
        const second = try moq_msg.parseEnvelope(st.send.write_buffer.items[first.consumed..]);
        const u = try moq_msg.decodeRequestUpdate(second.env.payload, .draft_22);
        try std.testing.expectEqual(@as(?bool, true), u.forward);
        try std.testing.expectEqual(@as(u64, 1), u.request_id & 1); // a server's request id
    }
}

test "a paused publication that is over isn't resumed" {
    // Our half of its stream is closed: the message would go nowhere.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const ns: []const []const u8 = &.{ "moq-test", "paused" };
    try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = ns, .track_name = "t", .track_alias = 3, .forward = false });
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 3, .reason = "" });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 8, buf[0..fbs.seek], false);

    const next = tr.r.clients[0].next_request_id;
    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = ns, .track_name = "t" });
    const t = &tr.r.tracks[tr.r.findTrack("moq-test/paused/", "t").?];
    try std.testing.expect(t.done != null and t.sub_count == 1 and t.subs[0].answered);
    try std.testing.expectEqual(next, tr.r.clients[0].next_request_id);
}

/// Publisher (client 0) sends group `group` of track alias 5 on its uni
/// stream `sid`, one object per payload.
fn publishGroup(tr: *TestRelay, sid: u64, group: u64, objects: []const []const u8, fin: bool) !void {
    return publishGroupAs(tr, 0, 5, sid, group, objects, fin);
}

/// The same of client `ci`'s track `alias`.
fn publishGroupAs(tr: *TestRelay, ci: usize, alias: u64, sid: u64, group: u64, objects: []const []const u8, fin: bool) !void {
    var buf: [256]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupHeader(&fbs, .{
        .track_alias = alias,
        .group = group,
        .subgroup = 0,
        .publisher_priority = 128,
        .end_of_group = false,
        .per_object_properties = false,
    }, tr.r.clients[ci].draft);
    for (objects, 0..) |o, i| try moq_obj.writeSubgroupObject(&fbs, .{ .id = i, .payload = o }, if (i == 0) null else i - 1, false);
    tr.conns[ci].last_packet_received_time = @intCast(sys.nanoTimestamp());
    var s = tr.session(ci);
    tr.r.onStreamData(&s, sid, buf[0..fbs.seek], fin);
}

/// What the relay sent client 1 on its FETCH stream `sid`.
fn fetched(tr: *TestRelay, sid: u64, out: []moq_obj.FetchItem) ![]moq_obj.FetchItem {
    const ss = tr.conns[1].streams.send_streams.get(sid) orelse return error.NoOutput;
    const all = ss.write_buffer.items;
    var fbs = io_compat.fixedBufferStream(@as([]const u8, all));
    _ = try moq_obj.readFetchStreamHeader(&fbs);
    var c = moq_obj.FetchCursor.init(tr.r.clients[1].draft, false);
    var data = all[fbs.seek..];
    var n: usize = 0;
    while (data.len > 0) : (n += 1) {
        const r = (try moq_obj.readFetchItem(data, &c)) orelse return error.Truncated;
        out[n] = r.item;
        data = data[r.consumed..];
    }
    return out[0..n];
}

fn expectFetched(item: moq_obj.FetchItem, group: u64, id: u64, payload: []const u8) !void {
    try std.testing.expectEqual(Location{ .group = group, .object = id }, Location{ .group = item.object.group, .object = item.object.id });
    try std.testing.expectEqualStrings(payload, item.object.payload);
}

const test_ns: []const []const u8 = &.{"ns"};

test "FETCH is answered from the groups the relay holds, in each draft" {
    // A FETCH went unanswered: the requester waited out its timeout.
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, d);
        _ = namedTrack(&tr);
        try publishGroup(&tr, 2, 3, &.{ "a", "b" }, true);
        try publishGroup(&tr, 6, 4, &.{"c"}, true);
        try publishGroup(&tr, 10, 5, &.{"d"}, false); // still arriving

        try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 8, .body = .{ .standalone = .{
            .track_namespace = test_ns,
            .track_name = "t",
            .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 3, .start_object = 1 },
        } } });
        const st = tr.conns[1].streams.getStream(8).?;
        const p = try moq_msg.parseEnvelope(st.send.write_buffer.items);
        try std.testing.expectEqual(moq_codes.MSG_FETCH_OK, p.env.type);
        // Open-ended: it stops at Largest Object, in the live group.
        try std.testing.expectEqual(Location{ .group = 5, .object = 0 }, (try moq_msg.decodeFetchOk(p.env.payload, d)).end);
        try std.testing.expect(st.send.fin_queued);

        var items: [8]moq_obj.FetchItem = undefined;
        const got = try fetched(&tr, 3, &items);
        try std.testing.expectEqual(@as(usize, 3), got.len);
        try expectFetched(got[0], 3, 1, "b");
        try expectFetched(got[1], 4, 0, "c");
        try expectFetched(got[2], 5, 0, "d");
        try std.testing.expect(tr.conns[1].streams.send_streams.get(3).?.fin_queued);
    }
}

test "what a FETCH asks for and the relay doesn't hold is unknown, not absent" {
    // A FIN'd FETCH stream says every Location it skips does not exist.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    const t = namedTrack(&tr);
    try publishGroup(&tr, 2, 3, &.{ "a", "b" }, true);
    try publishGroup(&tr, 6, 5, &.{"c"}, true);
    // Nobody to ask about the rest.
    t.publisher_idx = null;

    try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 8, .body = .{ .standalone = .{
        .track_namespace = test_ns,
        .track_name = "t",
        .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 1 },
    } } });
    var items: [8]moq_obj.FetchItem = undefined;
    const got = try fetched(&tr, 3, &items);
    try std.testing.expectEqual(@as(usize, 5), got.len);
    try std.testing.expectEqual(moq_obj.FetchRangeKind.unknown, got[0].end_of_range.kind);
    try std.testing.expectEqual(Location{ .group = 2, .object = moq_msg.WHOLE_GROUP }, got[0].end_of_range.at);
    try expectFetched(got[1], 3, 0, "a");
    try expectFetched(got[2], 3, 1, "b");
    try std.testing.expectEqual(Location{ .group = 4, .object = moq_msg.WHOLE_GROUP }, got[3].end_of_range.at);
    try expectFetched(got[4], 5, 0, "c");
}

test "a joining FETCH ends where its subscription began" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 3, &.{ "a", "b" }, true);
    try publishGroup(&tr, 6, 4, &.{"c"}, true);

    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 12, .track_namespace = test_ns, .track_name = "t" });
    // Joined at {4, 0}; a group after it is not the FETCH's. Left open, so
    // the two-group cache still has group 3.
    try publishGroup(&tr, 10, 5, &.{"d"}, false);
    try sendRequest(&tr, 1, 16, moq_msg.writeFetch, moq_msg.Fetch{
        .request_id = 16,
        .body = .{ .relative_joining = .{ .joining_request_id = 12, .joining_start = 1 } },
    });

    // Its Largest Object filter is replayed nothing: uni stream 3 carries
    // group 5, and 7 the FETCH.
    var items: [8]moq_obj.FetchItem = undefined;
    const got = try fetched(&tr, 7, &items);
    try std.testing.expectEqual(@as(usize, 3), got.len);
    try expectFetched(got[0], 3, 0, "a");
    try expectFetched(got[2], 4, 0, "c");

    try sendRequest(&tr, 1, 20, moq_msg.writeFetch, moq_msg.Fetch{
        .request_id = 20,
        .body = .{ .relative_joining = .{ .joining_request_id = 99, .joining_start = 1 } },
    });
    const e = try moq_msg.parseEnvelope(tr.conns[1].streams.getStream(20).?.send.write_buffer.items);
    try std.testing.expectEqual(moq_codes.ERR_INVALID_JOINING_REQUEST_ID, (try moq_msg.decodeRequestError(e.env.payload)).error_code);
}

test "TRACK_STATUS reports Largest Object, asking the publisher when the relay doesn't know" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 3, &.{ "a", "b" }, true);

    var params: [4]moq_msg.Param = undefined;
    try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = test_ns, .track_name = "t" });
    const st = tr.conns[1].streams.getStream(8).?;
    var p = try moq_msg.parseEnvelope(st.send.write_buffer.items);
    try std.testing.expectEqual(moq_codes.MSG_REQUEST_OK, p.env.type);
    var ok = try moq_msg.decodeRequestOk(p.env.payload, &params, .draft_18);
    try std.testing.expectEqual(Location{ .group = 3, .object = 1 }, ok.params[0].value.location);
    try std.testing.expect(st.send.fin_queued);

    // A track it has no state for, in a namespace someone publishes.
    try sendRequest(&tr, 0, 12, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try sendRequest(&tr, 1, 16, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = test_ns, .track_name = "u" });
    const f = tr.r.status_fwds[0];
    try std.testing.expect(f.active and f.up_ci == 0);
    var types: [2]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_TRACK_STATUS}, sentTypes(tr.conns[0], f.up_sid, &types));

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeRequestOk(&fbs, .{ .params = &.{.{ .type = moq_msg.ParamType.LARGEST_OBJECT, .value = .{ .location = .{ .group = 7, .object = 2 } } }} });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], true);
    const down = tr.conns[1].streams.getStream(16).?;
    p = try moq_msg.parseEnvelope(down.send.write_buffer.items);
    ok = try moq_msg.decodeRequestOk(p.env.payload, &params, .draft_18);
    try std.testing.expectEqual(Location{ .group = 7, .object = 2 }, ok.params[0].value.location);
    try std.testing.expect(down.send.fin_queued);
    try std.testing.expect(!tr.r.status_fwds[0].active);
    try std.testing.expect(tr.r.clients[0].slotOf(f.up_sid) == null);

    // Nobody publishes the namespace at all.
    try sendRequest(&tr, 1, 20, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .track_namespace = &.{"none"}, .track_name = "t" });
    p = try moq_msg.parseEnvelope(tr.conns[1].streams.getStream(20).?.send.write_buffer.items);
    try std.testing.expectEqual(moq_codes.ERR_DOES_NOT_EXIST, (try moq_msg.decodeRequestError(p.env.payload)).error_code);
}

test "a stream or message no draft defines ends the session, and is not kept" {
    // It was taken for one still on its way, with all that came after it, up
    // to 1 MiB a stream.
    const Case = struct { role: ?StreamRole = null, draft: moq_version.Draft = .draft_22, bytes: []const u8 };
    for ([_]Case{
        .{ .bytes = "\x16\x05\x01more" }, // a reserved Subgroup ID mode
        .{ .bytes = "\x50\x05\x01more", .draft = .draft_17 }, // draft-18's FIRST_OBJECT bit
        .{ .bytes = "\x09\x05\x01more" },
        .{ .bytes = "\xfc\x05\x01more" }, // no varint starts like this
        .{ .role = .request, .bytes = "\x20\x00\x01x" }, // drafts up to 16's CLIENT_SETUP
        .{ .role = .upstream, .bytes = "\x20\x00\x01x" },
        .{ .role = .offer, .bytes = "\x20\x00\x01x" },
        .{ .role = .status, .bytes = "\x20\x00\x01x" },
        .{ .role = .fetch_up, .bytes = "\x20\x00\x01x" },
    }) |case| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, case.draft);
        const sid: u64 = if (case.role) |role| switch (role) {
            .request => 8,
            else => tr.r.request(0, role, null, "?").?,
        } else 2;
        var s = tr.session(0);
        tr.r.onStreamData(&s, sid, case.bytes, false);
        try std.testing.expectEqual(@as(?u64, moq_codes.SESSION_PROTOCOL_VIOLATION), closedWith(&tr, 0));
        tr.r.onStreamData(&s, sid, "more", false);
        try std.testing.expectEqual(@as(usize, 0), tr.r.clients[0].slotOf(sid).?.buf.len());
    }
}

test "a client has one control stream, and what it says there is not kept" {
    // Every stream that began with a SETUP was one, and each kept up to 1 MiB
    // of what came after it for as long as the client stayed.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const c = &tr.r.clients[0];
    var s = tr.session(0);
    var setup_buf: [64]u8 = undefined;
    var setup = io_compat.fixedBufferStream(&setup_buf);
    try moq_msg.writeSetup(&setup, .{ .implementation = "test" });
    tr.r.onStreamData(&s, 2, setup_buf[0..setup.seek], false);
    try std.testing.expectEqual(StreamRole.control, c.getRole(2));

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    for (0..2) |_| try moq_msg.writeGoaway(&fbs, .{ .timeout_ms = 1 });
    tr.r.onStreamData(&s, 2, buf[0 .. fbs.seek - 1], false);
    try std.testing.expectEqual(fbs.seek / 2 - 1, c.slotOf(2).?.buf.len());
    tr.r.onStreamData(&s, 2, buf[fbs.seek - 1 .. fbs.seek], false);
    try std.testing.expectEqual(@as(usize, 0), c.slotOf(2).?.buf.len());
    try std.testing.expectEqual(@as(?u64, null), closedWith(&tr, 0));

    tr.r.onStreamData(&s, 6, setup_buf[0..setup.seek], false);
    try std.testing.expectEqual(@as(?u64, moq_codes.SESSION_PROTOCOL_VIOLATION), closedWith(&tr, 0));
}

test "padding is thrown away as it comes" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |draft| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, draft);
        const known = moq_version.Rules.of(draft).padding_streams;
        const st = try tr.conns[0].streams.getOrCreateRecvStream(2);
        var buf: [2048]u8 = @splat(0);
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_wire.writeVarInt(&fbs, moq_codes.STREAM_PADDING);
        var s = tr.session(0);
        tr.r.onStreamData(&s, 2, buf[0..3], false); // not yet all of its type
        try std.testing.expectEqual(@as(?u64, null), closedWith(&tr, 0));
        tr.r.onStreamData(&s, 2, buf[3..], false);
        try std.testing.expectEqual(if (known) null else @as(?u64, moq_codes.SESSION_PROTOCOL_VIOLATION), closedWith(&tr, 0));
        try std.testing.expectEqual(@as(usize, 0), tr.r.clients[0].slotOf(2).?.buf.len());
        try std.testing.expectEqual(@as(?u64, null), st.stop_sending_err);
        tr.r.onStreamData(&s, 2, "", true);
        try std.testing.expect(tr.r.clients[0].slotOf(2) == null);
    }
}

test "a request type the relay doesn't serve is refused, not ignored" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    _ = try tr.conns[1].streams.getOrCreateStream(8);
    var buf: [16]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeEnvelope(&fbs, 0x7E, &.{0});
    var s = tr.session(1);
    tr.r.onStreamData(&s, 8, buf[0..fbs.seek], false);
    const st = tr.conns[1].streams.getStream(8).?;
    const p = try moq_msg.parseEnvelope(st.send.write_buffer.items);
    try std.testing.expectEqual(moq_codes.ERR_NOT_SUPPORTED, (try moq_msg.decodeRequestError(p.env.payload)).error_code);
    try std.testing.expect(st.send.fin_queued);
    // Its slot goes when the requester closes its half.
    tr.r.onStreamData(&s, 8, "", true);
    try std.testing.expect(tr.r.clients[1].slotOf(8) == null);
}

test "a draft-22 SUBSCRIBE with FILL_PARAMETERS gets a fill stream" {
    // Draft-22 has no joining FETCH: aiomoqt's join asks for a fill and
    // waited out its timeout for one.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 3, &.{ "a", "b" }, true);
    try publishGroup(&tr, 6, 4, &.{"c"}, true);

    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 12,
        .track_namespace = test_ns,
        .track_name = "t",
        .fill = .{ .range = .{ .type = moq_msg.LocationFilter.RELATIVE_START, .start_group = 1 } },
    });
    // SUBSCRIBE_OK says where the subscription joined.
    const p = try moq_msg.parseEnvelope(tr.conns[1].streams.getStream(12).?.send.write_buffer.items);
    try std.testing.expectEqual(Location{ .group = 4, .object = 0 }, (try moq_msg.decodeSubscribeOk(p.env.payload, .draft_22)).largest.?);

    // The fill came first, under the SUBSCRIBE's Request ID: just group 4.
    const ss = tr.conns[1].streams.send_streams.get(3).?;
    var fbs = io_compat.fixedBufferStream(@as([]const u8, ss.write_buffer.items));
    try std.testing.expectEqual(@as(u64, 12), try moq_obj.readFetchStreamHeader(&fbs));
    var items: [4]moq_obj.FetchItem = undefined;
    const got = try fetched(&tr, 3, &items);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    try expectFetched(got[0], 4, 0, "c");

    // Without FILL_PARAMETERS, no fill, and its filter wants nothing held.
    const before = tr.conns[1].streams.send_streams.count();
    try sendRequest(&tr, 1, 16, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 16, .track_namespace = test_ns, .track_name = "t" });
    try std.testing.expectEqual(before, tr.conns[1].streams.send_streams.count());
}

test "PUBLISH_DONE's Stream Count covers the fill stream" {
    // Draft-22 §9.9: fill fetch streams count. moq-mbt drains exactly the
    // count, and one short left its join waiting out its deadline.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 3, &.{ "a", "b" }, true);
    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 12,
        .track_namespace = test_ns,
        .track_name = "t",
        .filter = .{ .type = .latest_object },
        .fill = .{ .range = .{ .type = moq_msg.LocationFilter.RELATIVE_START, .start_group = 1 } },
    });
    try publishGroup(&tr, 6, 4, &.{"c"}, true);

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writePublishDone(&fbs, .{ .status_code = moq_codes.DONE_TRACK_ENDED, .stream_count = 2, .reason = "" });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 0, buf[0..fbs.seek], true);

    const done = (try sentPublishDone(&tr, 12)) orelse return error.NoPublishDone;
    try std.testing.expectEqual(@as(usize, 2), tr.conns[1].streams.send_streams.count());
    try std.testing.expectEqual(@as(u64, 2), done.stream_count);
}

/// Client 1 subscribes with a fill to `ns`/`name`, published by client 0,
/// and the publisher answers having already produced `largest`.
fn coldFill(tr: *TestRelay, name: []const u8, largest: Location) !*Track {
    setDraft(tr, .draft_22);
    tr.r.tracks[0].deinit(tr.r.alloc);
    tr.r.tracks[0] = .{};
    tr.r.track_count = 0;
    const ns: []const []const u8 = &.{ "moq-test", "media" };
    try sendRequest(tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
    try sendRequest(tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 12,
        .track_namespace = ns,
        .track_name = name,
        .filter = .{ .type = .latest_object },
        .fill = .{ .range = .{ .type = moq_msg.LocationFilter.RELATIVE_START, .start_group = 1 } },
    });
    const t = &tr.r.tracks[tr.r.findTrack("moq-test/media/", name).?];
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeSubscribeOk(&fbs, .{ .track_alias = 5, .largest = largest });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, t.pub_stream_id.?, buf[0..fbs.seek], false);
    return t;
}

test "a fill the relay can't serve from its cache is fetched from the publisher" {
    // §7.6: a relay serves a fill from its cache and fetches what is missing
    // upstream. It answered from an empty cache instead, so the first
    // subscriber on a track heard "unknown up to Largest" and never got the
    // head of the group: moq-net's media clients saw their catalog group
    // arrive empty.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const t = try coldFill(&tr, "catalog", .{ .group = 0, .object = 0 });

    const f = tr.r.fetch_fwds[0];
    try std.testing.expect(f.active and f.up_ci == 0);
    // Open and counted already: a PUBLISH_DONE may go out before the answer.
    try std.testing.expect(tr.conns[1].streams.send_streams.get(3) != null);
    try std.testing.expectEqual(@as(u64, 1), t.subs[0].streams);
    const fp = try moq_msg.parseEnvelope(tr.conns[0].streams.getStream(f.up_sid).?.send.write_buffer.items);
    var ns_buf: moq_msg.NamespaceBuf = undefined;
    const sent = try moq_msg.decodeFetch(fp.env.payload, &ns_buf, .draft_22);
    const r = sent.body.standalone.range.resolve(.{ .group = 0, .object = 0 }).?;
    try std.testing.expectEqual(Location{ .group = 0, .object = 0 }, r.start);
    try std.testing.expectEqual(Location{ .group = 0, .object = 0 }, r.end);

    var buf: [128]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeFetchOk(&fbs, .{ .end = .{ .group = 0, .object = 0 } }, .draft_22);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);
    fbs.seek = 0;
    try moq_obj.writeFetchStreamHeader(&fbs, sent.request_id);
    var c = moq_obj.FetchCursor.init(.draft_22, false);
    try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 0, .id = 0, .payload = "catalog" } }, &c);
    tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], true);

    // The fill stream carries the SUBSCRIBE's Request ID; FETCH_OK stays
    // upstream, since a fill has none.
    var items: [2]moq_obj.FetchItem = undefined;
    const got = try fetched(&tr, 3, &items);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    try expectFetched(got[0], 0, 0, "catalog");
    const out = tr.conns[1].streams.send_streams.get(3).?;
    var hfbs = io_compat.fixedBufferStream(@as([]const u8, out.write_buffer.items));
    try std.testing.expectEqual(@as(u64, 12), try moq_obj.readFetchStreamHeader(&hfbs));
    try std.testing.expect(out.fin_queued);
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_SUBSCRIBE_OK}, sentTypes(tr.conns[1], 12, &types));
}

test "a fill the publisher refuses is a reset fill stream, and the subscription stays" {
    // §3.4.1: a fill has no REQUEST_ERROR of its own.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const t = try coldFill(&tr, "video", .{ .group = 3, .object = 2 });
    const f = tr.r.fetch_fwds[0];
    try std.testing.expect(f.active);

    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_INTERNAL_ERROR, .reason = "" });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);

    const out = tr.conns[1].streams.send_streams.get(3) orelse return error.NoFillStream;
    var hfbs = io_compat.fixedBufferStream(@as([]const u8, out.write_buffer.items));
    try std.testing.expectEqual(@as(u64, 12), try moq_obj.readFetchStreamHeader(&hfbs));
    try std.testing.expect(out.reset_err != null);
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_SUBSCRIBE_OK}, sentTypes(tr.conns[1], 12, &types));
    try std.testing.expectEqual(@as(usize, 1), t.sub_count);
    try std.testing.expect(!tr.r.fetch_fwds[0].active);
}

test "a subscriber that stops its fill keeps its subscription" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const t = try coldFill(&tr, "video", .{ .group = 3, .object = 2 });
    const f = &tr.r.fetch_fwds[0];
    try std.testing.expect(f.active and f.fill);
    var subscriber = tr.session(1);
    tr.conns[1].streams.send_streams.get(f.out.?).?.peerStopped(0);
    tr.r.onStopSending(&subscriber, 0, f.out.?, 0);

    try std.testing.expect(!f.active);
    try std.testing.expectEqual(@as(usize, 1), t.sub_count);
    const sub = tr.conns[1].streams.getStream(12).?;
    try std.testing.expect(!sub.send.fin_queued and !sub.send.resetRequested());
}

test "a FETCH for what the relay doesn't hold goes to the publisher, across drafts" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    tr.r.clients[0].draft = .draft_17;
    tr.r.clients[1].draft = .draft_18;
    const t = namedTrack(&tr);
    t.upstream_largest = .{ .group = 9, .object = 4 };

    try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 8, .body = .{ .standalone = .{
        .track_namespace = test_ns,
        .track_name = "t",
        .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
    } } });
    const f = tr.r.fetch_fwds[0];
    try std.testing.expect(f.active and f.up_ci == 0);
    const up = tr.conns[0].streams.getStream(f.up_sid).?.send.write_buffer.items;
    const fp = try moq_msg.parseEnvelope(up);
    var ns_buf: moq_msg.NamespaceBuf = undefined;
    const sent = try moq_msg.decodeFetch(fp.env.payload, &ns_buf, .draft_17);
    const r = sent.body.standalone.range.resolve(.{ .group = 9, .object = 4 }).?;
    try std.testing.expectEqual(Location{ .group = 2, .object = 0 }, r.start);
    try std.testing.expectEqual(Location{ .group = 9, .object = 4 }, r.end);

    // The publisher answers, in draft-17's encoding.
    var buf: [128]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeFetchOk(&fbs, .{ .end = .{ .group = 9, .object = 4 } }, .draft_17);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);
    const down = tr.conns[1].streams.getStream(8).?;
    const ok = try moq_msg.parseEnvelope(down.send.write_buffer.items);
    try std.testing.expectEqual(Location{ .group = 9, .object = 4 }, (try moq_msg.decodeFetchOk(ok.env.payload, .draft_18)).end);

    fbs.seek = 0;
    try moq_obj.writeFetchStreamHeader(&fbs, sent.request_id);
    var c = moq_obj.FetchCursor.init(.draft_17, false);
    try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 2, .id = 0, .payload = "x" } }, &c);
    try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 2, .id = 1, .payload = "y" } }, &c);
    try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 9, .id = 4, .payload = "z" } }, &c);
    // Split mid-object: the rest arrives with the FIN.
    tr.r.onStreamData(&publisher, 2, buf[0 .. fbs.seek - 2], false);
    tr.r.onStreamData(&publisher, 2, buf[fbs.seek - 2 .. fbs.seek], true);

    var items: [4]moq_obj.FetchItem = undefined;
    const got = try fetched(&tr, 3, &items);
    try std.testing.expectEqual(@as(usize, 3), got.len);
    try expectFetched(got[0], 2, 0, "x");
    try expectFetched(got[1], 2, 1, "y");
    try expectFetched(got[2], 9, 4, "z");
    const out = tr.conns[1].streams.send_streams.get(3).?;
    var hfbs = io_compat.fixedBufferStream(@as([]const u8, out.write_buffer.items));
    try std.testing.expectEqual(@as(u64, 8), try moq_obj.readFetchStreamHeader(&hfbs));
    try std.testing.expect(out.fin_queued);
    try std.testing.expect(!tr.r.fetch_fwds[0].active);
    try std.testing.expect(tr.r.clients[0].slotOf(2) == null);
}

/// Client 1, on draft-18, fetches what only client 0, on draft-17, has: what
/// that sends for it is re-encoded on the way.
fn fetchAcross(tr: *TestRelay) !*FetchFwd {
    tr.r.clients[0].draft = .draft_17;
    tr.r.clients[1].draft = .draft_18;
    namedTrack(tr).upstream_largest = .{ .group = 9, .object = 4 };
    try sendRequest(tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 8, .body = .{ .standalone = .{
        .track_namespace = test_ns,
        .track_name = "t",
        .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
    } } });
    return &tr.r.fetch_fwds[0];
}

/// Client 0's answer to `f`, on its stream 2.
fn answerFetch(tr: *TestRelay, f: *const FetchFwd, items: []const moq_obj.FetchItem) !void {
    var buf: [4096]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
    var c = moq_obj.FetchCursor.init(tr.r.clients[0].draft, false);
    for (items) |item| {
        moq_obj.writeFetchItem(&fbs, item, &c) catch {
            c.at = null; // out of order, so by its whole Location
            try moq_obj.writeFetchItem(&fbs, item, &c);
        };
    }
    var s = tr.session(0);
    tr.r.onStreamData(&s, 2, buf[0..fbs.seek], true);
}

test "an object is fetched with all of its properties" {
    // Past 1 KiB of them the requester got half a header with the payload
    // behind it, or, from the cache, was told of no such object.
    const properties: [2000]u8 = @splat('p');
    for ([_]bool{ false, true }) |cached| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        if (cached) {
            setDraft(&tr, .draft_18);
            _ = namedTrack(&tr);
            var buf: [4096]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            try moq_obj.writeSubgroupHeader(&fbs, .{
                .track_alias = 5,
                .group = 2,
                .subgroup = 0,
                .publisher_priority = 128,
                .end_of_group = false,
                .per_object_properties = true,
            }, .draft_18);
            try moq_obj.writeSubgroupObject(&fbs, .{ .id = 0, .properties = &properties, .payload = "x" }, null, true);
            try moq_obj.writeSubgroupObject(&fbs, .{ .id = 1, .payload = "y" }, 0, true);
            var s = tr.session(0);
            tr.r.onStreamData(&s, 2, buf[0..fbs.seek], true);
            try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 8, .body = .{ .standalone = .{
                .track_namespace = test_ns,
                .track_name = "t",
                .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
            } } });
        } else try answerFetch(&tr, try fetchAcross(&tr), &.{
            .{ .object = .{ .group = 2, .id = 0, .properties = &properties, .payload = "x" } },
            .{ .object = .{ .group = 2, .id = 1, .payload = "y" } },
        });

        var items: [8]moq_obj.FetchItem = undefined;
        const got = try fetched(&tr, 3, &items);
        try std.testing.expectEqual(@as(usize, 2), got.len);
        try expectFetched(got[0], 2, 0, "x");
        try std.testing.expectEqualStrings(&properties, got[0].object.properties.?);
        try expectFetched(got[1], 2, 1, "y");
        try std.testing.expect(tr.conns[1].streams.send_streams.get(3).?.fin_queued);
    }
}

test "a FETCH ends with a reset where its requester can't be told what comes next" {
    // The next object went out as if there were nothing before it, or behind
    // half of what couldn't be written.
    const x: moq_obj.FetchItem = .{ .object = .{ .group = 2, .id = 1, .payload = "x" } };
    const y: moq_obj.FetchItem = .{ .object = .{ .group = 2, .id = 6, .payload = "y" } };
    const Case = struct { next: moq_obj.FetchItem, code: ?u64, no_memory: bool = false };
    for ([_]Case{
        // Drafts since 18 have no range that ends inside the last object's group.
        .{ .next = .{ .end_of_range = .{ .kind = .unknown, .at = .{ .group = 2, .object = 5 } } }, .code = moq_codes.STREAM_RESET_UNKNOWN_OBJECT_STATUS },
        // Nothing there is what a gap says.
        .{ .next = .{ .end_of_range = .{ .kind = .does_not_exist, .at = .{ .group = 2, .object = 5 } } }, .code = null },
        .{ .next = .{ .object = .{ .group = 2, .id = 0, .payload = "out of order" } }, .code = moq_codes.STREAM_RESET_INTERNAL_ERROR },
        .{ .next = .{ .object = .{ .group = 2, .id = 2, .payload = &@as([2000]u8, @splat('z')) } }, .code = moq_codes.STREAM_RESET_INTERNAL_ERROR, .no_memory = true },
    }) |case| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const f = try fetchAcross(&tr);
        if (case.no_memory) {
            // Its FETCH_HEADER is out by then.
            var l = tr.r.link(1).?;
            f.out = RelayHandler.openFetchStream(&l, 8);
            tr.conns[1].streams.send_streams.get(3).?.allocator = failing.allocator();
        }
        try answerFetch(&tr, f, &.{ x, case.next, y });

        const out = tr.conns[1].streams.send_streams.get(3).?;
        try std.testing.expectEqual(case.code, out.reset_err);
        try std.testing.expect(if (case.code == null) f.delivered else !f.active);
        if (case.code == null) {
            var items: [8]moq_obj.FetchItem = undefined;
            const got = try fetched(&tr, 3, &items);
            try std.testing.expectEqual(@as(usize, 2), got.len);
            try expectFetched(got[1], 2, 6, "y");
            continue;
        }
        // It had no answer yet, and the publisher needn't go on.
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_INTERNAL_ERROR), try sentError(&tr, 1, 8));
        try std.testing.expect(tr.conns[0].streams.getStream(f.up_sid).?.send.reset_err != null);
        try std.testing.expectEqual(@as(?u64, null), closedWith(&tr, 0));
    }
}

test "a FETCH from the cache ends with a reset when it can't all be sent" {
    // Its stream stayed open, and the requester waited for the rest.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 1, &.{"object"}, true);
    var wt_client: NoCredit = undefined;
    wt_client.init(&tr, 1);
    defer wt_client.deinit();
    wt_client.grant(4); // the header fits

    var l = tr.r.link(1).?;
    const out = RelayHandler.openFetchStream(&l, 8).?;
    const at: Location = .{ .group = 1, .object = 0 };
    try std.testing.expectError(error.WtDataLimitReached, tr.r.serveFetch(&l, out, .draft_17, &tr.r.tracks[0], at, at, false));
    try std.testing.expectEqual(@as(usize, 1), try openedAndReset(&tr, 1));
}

test "a FETCH is answered as its publisher does, even behind the objects" {
    // Its FETCH_OK can be the packet that was lost. The relay had closed the
    // request by then, and the requester waited for an answer for good.
    for ([_]enum { ok, refused, closed, silent }{ .ok, .refused, .closed, .silent }) |then| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const f = try fetchAcross(&tr);
        const ours = f.up_sid;
        try answerFetch(&tr, f, &.{.{ .object = .{ .group = 2, .id = 0, .payload = "x" } }});
        var publisher = tr.session(0);
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        switch (then) {
            .ok => try moq_msg.writeFetchOk(&fbs, .{ .end = .{ .group = 9, .object = 4 } }, .draft_17),
            .refused => try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_DOES_NOT_EXIST, .reason = "" }),
            .closed, .silent => {},
        }
        if (then == .silent) {
            sys.test_clock.? += (PUBLISHER_WAIT_MS + 1) * std.time.ns_per_ms;
            _ = tr.r.onPass(sys.nanoTimestamp());
        } else tr.r.onStreamData(&publisher, ours, buf[0..fbs.seek], then == .closed);

        var types: [2]u64 = undefined;
        const answer: u64 = if (then == .ok) moq_codes.MSG_FETCH_OK else moq_codes.MSG_REQUEST_ERROR;
        try std.testing.expectEqualSlices(u64, &.{answer}, sentTypes(tr.conns[1], 8, &types));
        try std.testing.expectEqual(@as(?u64, switch (then) {
            .ok => null,
            .refused => moq_codes.ERR_DOES_NOT_EXIST,
            .closed => moq_codes.ERR_INTERNAL_ERROR,
            .silent => moq_codes.ERR_TIMEOUT,
        }), try sentError(&tr, 1, 8));
        // The objects arrive whole, and nothing is left open.
        var items: [2]moq_obj.FetchItem = undefined;
        try std.testing.expectEqual(@as(usize, 1), (try fetched(&tr, 3, &items)).len);
        const out = tr.conns[1].streams.send_streams.get(3).?;
        try std.testing.expect(out.fin_queued and !out.resetRequested());
        const up = tr.conns[0].streams.getStream(ours).?;
        try std.testing.expect(up.send.fin_queued or up.send.resetRequested());
        try std.testing.expect(tr.conns[1].streams.getStream(8).?.send.fin_queued);
        try std.testing.expect(!f.active);
    }
}

test "a FETCH whose requester stops its objects is over, answered or not" {
    for ([_]bool{ false, true }) |answered| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const f = try fetchAcross(&tr);
        var publisher = tr.session(0);
        var buf: [32]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        if (answered) {
            try moq_msg.writeFetchOk(&fbs, .{ .end = .{ .group = 9, .object = 4 } }, .draft_17);
            tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);
            fbs.seek = 0;
        }
        try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
        tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], false);
        try std.testing.expect(f.active and f.answered == answered);
        var requester = tr.session(1);
        tr.conns[1].streams.send_streams.get(f.out.?).?.peerStopped(0);
        tr.r.onStopSending(&requester, 0, f.out.?, 0);

        try std.testing.expect(!f.active);
        const asked = tr.conns[1].streams.getStream(8).?;
        try std.testing.expectEqual(answered, asked.send.fin_queued);
        // What was said stays said.
        try std.testing.expectEqual(if (answered) null else @as(?u64, moq_codes.STREAM_RESET_CANCELLED), asked.send.reset_err);
        try std.testing.expectEqual(StreamRole.answered, tr.r.clients[1].getRole(8));
    }
}

test "a FETCH refused once it has begun has its stream reset" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const f = try fetchAcross(&tr);
    var publisher = tr.session(0);
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
    var c = moq_obj.FetchCursor.init(.draft_17, false);
    try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 2, .id = 0, .payload = "x" } }, &c);
    tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], false);
    fbs.seek = 0;
    try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_DOES_NOT_EXIST, .reason = "" });
    tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);

    try std.testing.expectEqual(@as(?u64, moq_codes.ERR_DOES_NOT_EXIST), try sentError(&tr, 1, 8));
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_INTERNAL_ERROR), tr.conns[1].streams.send_streams.get(3).?.reset_err);
}

test "a FETCH the publisher has nothing for ends as soon as it says so" {
    // §3.2.1: the FETCH_HEADER and a FIN, two bytes in all. They were taken
    // for a stream not begun yet, and the requester waited out the minute.
    for ([_]bool{ true, false }) |at_once| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const f = try fetchAcross(&tr);
        var buf: [8]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
        try std.testing.expectEqual(@as(usize, 2), fbs.seek);
        var s = tr.session(0);
        if (at_once) tr.r.onStreamData(&s, 2, buf[0..2], true) else {
            for (buf[0..2]) |*b| tr.r.onStreamData(&s, 2, b[0..1], false);
            tr.r.onStreamData(&s, 2, "", true);
        }

        try std.testing.expect(f.delivered);
        var items: [1]moq_obj.FetchItem = undefined;
        try std.testing.expectEqual(@as(usize, 0), (try fetched(&tr, 3, &items)).len);
        try std.testing.expect(tr.conns[1].streams.send_streams.get(3).?.fin_queued);
    }
}

test "a FETCH passed on fails with the first object that can't be read" {
    // A bad one was waited on, as if more of it were to come, and one the
    // publisher's FIN cut short ended as if there were no more.
    for ([_]bool{ false, true }) |cut| for ([_]bool{ false, true }) |answered| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const f = try fetchAcross(&tr);
        var publisher = tr.session(0);
        var buf: [128]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        if (answered) {
            try moq_msg.writeFetchOk(&fbs, .{ .end = .{ .group = 9, .object = 4 } }, .draft_17);
            tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);
        }
        fbs.seek = 0;
        try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
        var c = moq_obj.FetchCursor.init(.draft_17, false);
        try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 2, .id = 0, .payload = "x" } }, &c);
        if (cut) {
            try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 2, .id = 1, .payload = "y" } }, &c);
            fbs.seek -= 1;
        } else try moq_wire.writeVarInt(&fbs, 0x80); // flags no draft has
        tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], cut);

        try std.testing.expectEqual(@as(?u64, moq_codes.SESSION_PROTOCOL_VIOLATION), closedWith(&tr, 0));
        if (tr.r.clients[0].slotOf(2)) |sl| try std.testing.expectEqual(@as(usize, 0), sl.buf.len());
        try std.testing.expect(!f.active);
        const out = tr.conns[1].streams.send_streams.get(3).?;
        try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_INTERNAL_ERROR), out.reset_err);
        try std.testing.expectEqual(if (answered) null else @as(?u64, moq_codes.ERR_INTERNAL_ERROR), try sentError(&tr, 1, 8));
    };
}

test "a FETCH passed on is answered once, whatever its publisher says next" {
    // The second answer went out past the FIN behind the first, which closes
    // the requester's connection, and a late refusal lost it the objects.
    for ([_]bool{ false, true }) |refusal| for ([_]bool{ false, true }) |fin_first| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        const largest: Location = .{ .group = 9, .object = 4 };
        namedTrack(&tr).upstream_largest = largest;
        try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .body = .{ .standalone = .{
            .track_namespace = test_ns,
            .track_name = "t",
            .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
        } } });
        var requester = tr.session(1);
        if (fin_first) tr.r.onStreamData(&requester, 8, "", true);
        const f = tr.r.fetch_fwds[0];

        var publisher = tr.session(0);
        var buf: [128]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeFetchOk(&fbs, .{ .end = largest }, .draft_22);
        tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);
        if (refusal) {
            fbs.seek = 0;
            try moq_msg.writeRequestError(&fbs, .{ .error_code = moq_codes.ERR_INTERNAL_ERROR, .reason = "" });
        }
        tr.r.onStreamData(&publisher, f.up_sid, buf[0..fbs.seek], false);
        var types: [4]u64 = undefined;
        try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_FETCH_OK}, sentTypes(tr.conns[1], 8, &types));

        fbs.seek = 0;
        try moq_obj.writeFetchStreamHeader(&fbs, f.up_request_id);
        var c = moq_obj.FetchCursor.init(.draft_22, false);
        try moq_obj.writeFetchItem(&fbs, .{ .object = .{ .group = 9, .id = 4, .payload = "x" } }, &c);
        tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], true);
        var items: [2]moq_obj.FetchItem = undefined;
        try std.testing.expectEqual(@as(usize, 1), (try fetched(&tr, 3, &items)).len);
        try std.testing.expect(tr.conns[1].streams.send_streams.get(3).?.fin_queued);

        if (!fin_first) tr.r.onStreamData(&requester, 8, "", true);
        try std.testing.expect(tr.r.clients[1].slotOf(8) == null);
    };
}

test "a stream past the client's table is refused, not dropped where the peer can't tell" {
    // Past 64 streams the bytes went nowhere, and a stream that found a
    // slot later was read from the middle.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const c = &tr.r.clients[0];
    var sid: u64 = 100;
    while (c.streams.count() < MAX_STREAMS_PER_CLIENT) : (sid += 4) c.setRole(sid, .answered);

    const extra: u64 = 2;
    const st = try tr.conns[0].streams.getOrCreateRecvStream(extra);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, extra, "\x10\x05\x01", false);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_INTERNAL_ERROR), st.stop_sending_err);
    try std.testing.expect(c.slotOf(extra) == null);
}

test "what still comes on a stream the relay gave up is no new stream" {
    // Once there was room again it was read from the middle, as a group of its
    // own where it looked like one.
    for ([_]enum { no_room, alias_unknown }{ .no_room, .alias_unknown }) |why| {
        sys.test_clock = std.time.ns_per_s;
        defer sys.test_clock = null;
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        const c = &tr.r.clients[0];
        const st = try tr.conns[0].streams.getOrCreateRecvStream(2);
        var publisher = tr.session(0);
        switch (why) {
            .no_room => {
                var sid: u64 = 1000;
                while (c.streams.count() < MAX_STREAMS_PER_CLIENT) : (sid += 4) c.setRole(sid, .answered);
                tr.r.onStreamData(&publisher, 2, "\x10\x05\x01", false);
                c.clearSlot(1000);
            },
            .alias_unknown => {
                tr.r.onStreamData(&publisher, 2, "\x10\x07\x01\x80", false);
                try std.testing.expect(c.held.first != null);
                waitHeld(&tr);
            },
        }
        try std.testing.expect(st.stop_sending_err != null);
        try tr.openGroup(2);
        try std.testing.expect(c.slotOf(2) == null);
        try std.testing.expect(tr.conns[1].streams.send_streams.get(3) == null);
        tr.r.onStreamData(&publisher, 2, "", true);
        try std.testing.expect(c.slotOf(2) == null);
    }
}

test "a stream that outgrows its buffer is refused, not cut short" {
    // A held data stream past 64 KiB lost the rest silently, and forwarded
    // what was left as if it were whole.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    // Alias 77: nothing has established it, so the stream is held.
    try moq_obj.writeSubgroupHeader(&fbs, .{
        .track_alias = 77,
        .group = 1,
        .subgroup = 0,
        .publisher_priority = 128,
        .end_of_group = false,
        .per_object_properties = false,
    }, .draft_17);
    const st = try tr.conns[0].streams.getOrCreateRecvStream(2);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], false);
    const chunk: [64 * 1024]u8 = @splat('x');
    for (0..MAX_STREAM_BUF / chunk.len) |_| tr.r.onStreamData(&publisher, 2, &chunk, false);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_INTERNAL_ERROR), st.stop_sending_err);
    // What comes after is ignored, and the slot goes with the FIN.
    try std.testing.expectEqual(StreamRole.answered, tr.r.clients[0].getRole(2));
    tr.r.onStreamData(&publisher, 2, "more", true);
    try std.testing.expect(tr.r.clients[0].slotOf(2) == null);
}

test "a group the relay has no memory to go on with is reset for its subscribers" {
    // Left open, it would wait for ever, and its subscriber's end of it would
    // name a stream that is gone.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const r = tr.r;
    const t = &r.tracks[0];
    const st = try tr.conns[0].streams.getOrCreateRecvStream(2);
    var publisher = tr.session(0);
    try tr.openGroup(2);
    const out = tr.conns[1].streams.send_streams.get(3) orelse return error.NoOutput;

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    r.alloc = failing.allocator();
    const chunk: [4096]u8 = @splat('x');
    r.onStreamData(&publisher, 2, &chunk, false);
    r.alloc = std.testing.allocator;
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_INTERNAL_ERROR), st.stop_sending_err);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_INTERNAL_ERROR), out.reset_err);
    try std.testing.expect(t.live_owner == null);
    try std.testing.expectEqual(@as(usize, 0), t.live.bytes().len);

    r.onStreamData(&publisher, 2, "", true);
    try std.testing.expect(r.clients[0].slotOf(2) == null);
    var subscriber = tr.session(1);
    r.onConnectionClosed(&subscriber);
    try std.testing.expect(!r.clients[1].active);
}

test "a bidi stream is a request, however late there is room for it" {
    // Without a role from its opening it was read as a data stream, which the
    // client could then stop: the slot went, and its outputs stayed.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const c = &tr.r.clients[0];
    c.raw = false; // WebTransport, which says when a stream opens
    var publisher = tr.session(0);
    var sid: u64 = 1000;
    while (c.streams.count() < MAX_STREAMS_PER_CLIENT) : (sid += 4) c.setRole(sid, .answered);
    tr.r.onBidiStream(&publisher, 0, 8);
    c.clearSlot(1000);

    try tr.openGroup(8);
    try std.testing.expectEqual(StreamRole.request, c.getRole(8));
    tr.r.onStopSending(&publisher, 0, 8, 0);
    tr.r.onStreamData(&publisher, 8, "", true);
    try std.testing.expectEqual(@as(usize, 0), tr.r.clients[1].fed.count());
}

test "a message whose handling frees its stream's slot is the last one read there" {
    // The relay's own subscription ends with the only one it was for, and the
    // slot goes while its buffer is still being read: the group held for the
    // alias it names finds that subscriber too far behind, or it says that
    // the range is over.
    for ([_]enum { behind, behind_by_publish, refused }{ .behind, .behind_by_publish, .refused }) |how| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const r = tr.r;
        const t = namedTrack(&tr);
        t.dropPublisherState(r.alloc);
        try testSub(r, t, .{ .client_idx = 1, .stream_id = 4, .answered = false, .filter = if (how == .refused) .{
            .type = .absolute_range,
            .start = .{ .group = 0, .object = 0 },
            .end_group_delta = 0,
        } else null });
        try std.testing.expect(r.subscribeUpstream(t, 0, 1, .{}));
        const upstream = t.pub_stream_id.?;
        if (how != .refused) _ = try leaveUnsent(&tr, 1, MAX_CLIENT_BACKLOG);

        try publishGroup(&tr, 2, 1, &.{"held"}, false); // under alias 5
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeSubscribeOk(&fbs, .{
            .track_alias = if (how == .behind_by_publish) 6 else 5,
            .largest = if (how == .refused) .{ .group = 1, .object = 0 } else null,
        });
        var publisher = tr.session(0);
        // With the FIN there is nothing to keep the slot for.
        const over = how != .behind_by_publish;
        r.onStreamData(&publisher, upstream, buf[0..fbs.seek], over);
        if (!over) try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{
            .track_namespace = test_ns,
            .track_name = "t",
            .track_alias = 5,
        });

        if (over) try std.testing.expect(r.clients[0].slotOf(upstream) == null);
        if (how == .refused) {
            try std.testing.expectEqual(moq_codes.ERR_INVALID_RANGE, (try sentError(&tr, 1, 4)).?);
        } else {
            const done = (try sentPublishDone(&tr, 4)) orelse return error.NoPublishDone;
            try std.testing.expectEqual(moq_version.Rules.of(.draft_18).done_too_far_behind, done.status_code);
        }
    }
}

test "a group too large to cache is forwarded but not cached" {
    // The cache cut groups at 256 KiB, mid-object, and replayed the cut
    // group to late subscribers as if it were whole.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    const t = &tr.r.tracks[0];
    try tr.openGroup(2);
    var publisher = tr.session(0);
    const chunk: [64 * 1024]u8 = @splat('x');
    for (0..CACHE_GROUP_SIZE / chunk.len + 1) |_| tr.r.onStreamData(&publisher, 2, &chunk, false);
    tr.r.onStreamData(&publisher, 2, "", true);
    for (t.cached) |g| try std.testing.expect(!g.valid);
    try std.testing.expectEqual(@as(usize, 0), t.live.bytes().len);
}

/// `n` objects of one byte each on the publisher's uni stream `sid`.
fn publishTiny(tr: *TestRelay, sid: u64, group: u64, n: usize, fin: bool) !void {
    const objects = try std.testing.allocator.alloc([3]u8, n);
    defer std.testing.allocator.free(objects);
    @memset(objects, .{ 0, 1, 'v' }); // the next ID, one byte
    try publishGroup(tr, sid, group, &.{}, false);
    var s = tr.session(0);
    tr.r.onStreamData(&s, sid, @ptrCast(objects), fin);
}

test "what a request costs doesn't grow with the objects held" {
    // Each TRACK_STATUS, SUBSCRIBE and FETCH read through every group held, up
    // to 350,000 objects in each: 50 of them in one read, 950 bytes, held the
    // relay up for half a second.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const t = namedTrack(&tr);
    const n = 3000;
    try publishTiny(&tr, 2, 1, n, true);
    try publishTiny(&tr, 6, 2, n, true);
    try publishTiny(&tr, 10, 3, n, false);

    objects_read = 0;
    try sendRequest(&tr, 1, 8, moq_msg.writeTrackStatus, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
    try std.testing.expectEqual(@as(usize, 0), objects_read);
    try std.testing.expectEqual(Location{ .group = 3, .object = n - 1 }, t.largest().?);

    // One object each: past the end, in a complete group, in the live one.
    const one = [_]struct { sid: u64, filter: moq_msg.Filter }{
        .{ .sid = 12, .filter = .{ .type = .latest_object } },
        .{ .sid = 16, .filter = .{ .type = .absolute_range, .start = .{ .group = 2, .object = 2000 }, .end_group_delta = 0, .end_object = 2000 } },
        .{ .sid = 20, .filter = .{ .type = .absolute_range, .start = .{ .group = 3, .object = 2000 }, .end_group_delta = 0, .end_object = 2000 } },
    };
    for (one) |c| {
        objects_read = 0;
        try sendRequest(&tr, 1, c.sid, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = c.sid, .track_namespace = test_ns, .track_name = "t", .filter = c.filter });
        try std.testing.expect(objects_read < 300);
    }
    for ([_]u64{ 1, 3 }, [_]u64{ 24, 28 }) |group, sid| {
        objects_read = 0;
        try sendRequest(&tr, 1, sid, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = sid, .body = .{ .standalone = .{
            .track_namespace = test_ns,
            .track_name = "t",
            .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_RANGE, .start_group = group, .start_object = 2000, .end_object = 2000 },
        } } });
        try std.testing.expect(objects_read < 300);
    }
    // The answers are the ones asked for.
    var ids: [2]u64 = undefined;
    var payloads: [2][]const u8 = undefined;
    for ([_]u64{ 7, 11 }, [_]u64{ 2, 3 }) |sid, group| {
        const got = try relayedObjects(&tr, sid, &ids, &payloads);
        try std.testing.expectEqual(group, got.hdr.group);
        try std.testing.expectEqualSlices(u64, &.{2000}, ids[0..got.n]);
    }
    for ([_]u64{ 15, 19 }, [_]u64{ 1, 3 }) |sid, group| {
        var items: [2]moq_obj.FetchItem = undefined;
        const got = try fetched(&tr, sid, &items);
        try std.testing.expectEqual(@as(usize, 1), got.len);
        try expectFetched(got[0], group, 2000, "v");
    }
}

test "a cached group finds the objects of a range, however its bytes came" {
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(37);
    const rnd = prng.random();
    for (0..40) |round| {
        const with_properties = rnd.boolean();
        var g: CachedGroup = .{};
        defer g.deinit(a);
        g.hdr.group = 7;
        g.hdr.per_object_properties = with_properties;

        // From some object on, with gaps; every other group ends in a status.
        var bytes = std.Io.Writer.Allocating.init(a);
        defer bytes.deinit();
        var ids: [1500]u64 = undefined;
        var prev: ?u64 = null;
        for (&ids, 1..) |*id, n| {
            id.* = if (prev) |x| x + 1 + rnd.uintLessThan(u64, 3) else rnd.uintLessThan(u64, 50);
            const last = n == ids.len and round % 2 == 0;
            try moq_obj.writeSubgroupObject(&bytes.writer, .{
                .id = id.*,
                .properties = if (with_properties) "ab"[0..rnd.uintAtMost(usize, 2)] else "",
                .payload = if (last) "" else "payload"[0..rnd.uintAtMost(usize, 7)],
                .status = if (last) 3 else 0,
            }, prev, with_properties);
            prev = id.*;
        }
        var left: []const u8 = bytes.written();
        while (left.len > 0) {
            const n = @min(left.len, 1 + rnd.uintLessThan(usize, 200));
            g.append(a, left[0..n]);
            left = left[n..];
        }
        try std.testing.expectEqual(ids[0], g.read.first.?);
        try std.testing.expectEqual(ids[ids.len - 1], g.read.prev.?);
        try std.testing.expectEqual(bytes.written().len, g.read.pos);

        for (0..50) |_| {
            // As often as not at a mark or the last object, or right behind it.
            const mark = (1 + rnd.uintAtMost(usize, ids.len / CachedGroup.MARK_EVERY)) * CachedGroup.MARK_EVERY;
            const start: Location = .{
                .group = 6 + rnd.uintLessThan(u64, 3),
                .object = if (rnd.boolean()) ids[@min(mark, ids.len) - 1] + rnd.uintAtMost(u64, 1) else rnd.uintLessThan(u64, prev.? + 5),
            };
            const end: ?Location = if (rnd.boolean()) .{ .group = start.group + rnd.uintLessThan(u64, 2), .object = rnd.uintLessThan(u64, prev.? + 5) } else null;
            var it = g.from(start);
            for (ids) |id| {
                if (!within(start, end, .{ .group = 7, .object = id })) continue;
                try std.testing.expectEqual(id, (it.nextWithin(start, end) orelse return error.Missing).id);
            }
            try std.testing.expect(it.nextWithin(start, end) == null);
        }
    }
}

/// The group, ids and payloads client 1 got on uni stream `sid`.
fn relayedObjects(tr: *TestRelay, sid: u64, ids: []u64, payloads: [][]const u8) !struct { hdr: moq_obj.SubgroupHeader, n: usize } {
    const ss = tr.conns[1].streams.send_streams.get(sid) orelse return error.NoOutput;
    var fbs = io_compat.fixedBufferStream(@as([]const u8, ss.write_buffer.items));
    const hdr = (try moq_obj.readSubgroupHeader(&fbs, tr.r.clients[1].draft)).header;
    var data = ss.write_buffer.items[fbs.seek..];
    var prev: ?u64 = null;
    var n: usize = 0;
    while (data.len > 0) : (n += 1) {
        const r = (try moq_obj.readSubgroupObject(data, prev, hdr.per_object_properties)) orelse return error.Truncated;
        ids[n] = r.object.id;
        payloads[n] = r.object.payload;
        prev = r.object.id;
        data = data[r.consumed..];
    }
    return .{ .hdr = hdr, .n = n };
}

test "a subscriber answered mid-group gets the rest of that group" {
    // Only the subscribers there when a group's stream opened were fed it.
    // A Next Object join, with or without a fill for the head, lost the
    // rest of the group in flight: xquic's join case wanted (2,1) onwards.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const t = namedTrack(&tr);
    try publishGroup(&tr, 2, 2, &.{ "a", "b" }, false);

    // One joins at the live edge, one from the start; "c" is cut in two.
    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 12, .track_namespace = test_ns, .track_name = "t", .filter = .{ .type = .latest_object } });
    try sendRequest(&tr, 1, 16, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 16, .track_namespace = test_ns, .track_name = "t", .filter = null });
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupObject(&fbs, .{ .id = 2, .payload = "cc" }, 1, false);
    try moq_obj.writeSubgroupObject(&fbs, .{ .id = 3, .payload = "d" }, 2, false);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 2, buf[0..3], false);
    tr.r.onStreamData(&publisher, 2, buf[3..fbs.seek], true);

    var ids: [8]u64 = undefined;
    var payloads: [8][]const u8 = undefined;
    const live = try relayedObjects(&tr, 3, &ids, &payloads);
    try std.testing.expectEqual(@as(u64, 2), live.hdr.group);
    try std.testing.expectEqual(@as(?u64, 0), live.hdr.subgroup);
    try std.testing.expectEqualSlices(u64, &.{ 2, 3 }, ids[0..live.n]);
    try std.testing.expectEqualStrings("cc", payloads[0]);
    try std.testing.expectEqualStrings("d", payloads[1]);
    try std.testing.expect(tr.conns[1].streams.send_streams.get(3).?.fin_queued);

    const whole = try relayedObjects(&tr, 7, &ids, &payloads);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1, 2, 3 }, ids[0..whole.n]);
    try std.testing.expectEqualStrings("b", payloads[1]);
    for (t.subs[0..t.sub_count]) |s| try std.testing.expectEqual(@as(u64, 1), s.streams);
}

test "a live group whose last object has the largest ID there is can be joined" {
    // The ID after it was one too many: that object, then anyone's SUBSCRIBE
    // for the track, stopped the relay.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    const last = std.math.maxInt(u64);
    var buf: [64]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_obj.writeSubgroupHeader(&fbs, .{ .track_alias = 5, .group = 1, .subgroup = 0, .publisher_priority = null, .end_of_group = false, .per_object_properties = false }, .draft_18);
    try moq_obj.writeSubgroupObject(&fbs, .{ .id = last, .payload = "x" }, null, false);
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], false);

    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 2,
        .track_namespace = test_ns,
        .track_name = "t",
        .filter = .{ .type = .absolute_start, .start = .{ .group = 1, .object = 0 } },
    });
    tr.r.onStreamData(&publisher, 2, "", true);
    var ids: [2]u64 = undefined;
    var payloads: [2][]const u8 = undefined;
    const got = try relayedObjects(&tr, 3, &ids, &payloads);
    try std.testing.expectEqualSlices(u64, &.{last}, ids[0..got.n]);
    try std.testing.expect(tr.conns[1].streams.send_streams.get(3).?.fin_queued);
}

test "what the relay prints of a client's names can't write to the terminal" {
    // An escape sequence in one reached it as it was, and a newline started a
    // line of the client's own.
    const run = struct {
        fn run(tr: *TestRelay) !void {
            const ns: []const []const u8 = &.{"\x1bns"};
            try sendRequest(tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = ns });
            try sendRequest(tr, 1, 12, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .track_namespace_prefix = ns });
            try sendRequest(tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
            try sendRequest(tr, 1, 16, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = ns, .track_name = "\x1bt" }); // passed on
            try sendRequest(tr, 0, 12, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = ns, .track_name = "\x1bu", .track_alias = 6 }); // offered
            var publisher = tr.session(0);
            tr.r.onStreamData(&publisher, 8, "", true);
            tr.r.onStreamReset(&publisher, 0, 12, 0); // the last of its tracks there
        }
    }.run;
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    try relay_test.expectEscaped(12, run, .{&tr});
}

test "a connection has one session at a time" {
    // A second took over the first one's client, and the end of either ended
    // both.
    const r = try std.testing.allocator.create(RelayHandler);
    defer std.testing.allocator.destroy(r);
    r.* = .{ .alloc = std.testing.allocator };
    defer r.deinit();
    try relay_test.expectOneSession(r);
}

test "a native-QUIC client's STOP_SENDING reaches the peer's uni streams" {
    // getStream finds only bidi streams, so moq-test-client's cancel of a
    // subgroup stream it no longer wanted was never sent.
    const c = try relay_test.conn();
    defer relay_test.free(c);
    const rs = try c.streams.getOrCreateRecvStream(2);
    var cs: event_loop.ClientSession = .{ .conn = c };
    cs.stopSendingQuicStream(2, 7);
    try std.testing.expectEqual(@as(?u64, 7), rs.stop_sending_err);
}

test "a draft-22 requester that has sent its FIN withdraws with STOP_SENDING" {
    // Draft-22 §6.4.2.3: a FIN is not a cancellation, STOP_SENDING is. The
    // relay had no onStopSending, so the namespace outlived its withdrawal.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    const ns: []const []const u8 = &.{ "moq-test", "lc" };
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribeNamespace, moq_msg.SubscribeNamespace{ .track_namespace_prefix = ns });
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
    var publisher = tr.session(0);
    tr.r.onStreamData(&publisher, 8, "", true);
    // A FIN alone leaves it standing.
    try std.testing.expect(tr.r.namespaceOwner("moq-test/lc/") != null);

    tr.r.onStopSending(&publisher, 0, 8, 0);
    try std.testing.expect(tr.r.namespaceOwner("moq-test/lc/") == null);
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{ moq_codes.MSG_REQUEST_OK, moq_codes.MSG_NAMESPACE, moq_codes.MSG_NAMESPACE_DONE }, sentTypes(tr.conns[1], 8, &types));
    // Both halves are closed: nothing of the stream is kept.
    try std.testing.expect(tr.r.clients[0].slotOf(8) == null);
}

test "a subscriber is replayed only what its filter lets through" {
    // Every new subscriber was replayed the cached groups whatever it asked
    // for, though objects before Largest Object "do not pass the Largest
    // Object filter" (draft-18 §5.1.2).
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 3, &.{ "a", "b", "c" }, true);
    try publishGroup(&tr, 6, 4, &.{ "d", "e" }, true);

    // Largest Object: nothing held passes.
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
    try std.testing.expectEqual(@as(usize, 0), tr.conns[1].streams.send_streams.count());

    // Absolute Start {3, 1}: group 3 from object 1, then group 4 whole.
    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 12,
        .track_namespace = test_ns,
        .track_name = "t",
        .filter = .{ .type = .absolute_start, .start = .{ .group = 3, .object = 1 } },
    });
    var ids: [8]u64 = undefined;
    var payloads: [8][]const u8 = undefined;
    const g3 = try relayedObjects(&tr, 3, &ids, &payloads);
    try std.testing.expectEqual(@as(u64, 3), g3.hdr.group);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2 }, ids[0..g3.n]);
    const g4 = try relayedObjects(&tr, 7, &ids, &payloads);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1 }, ids[0..g4.n]);

    // Absolute Range ending at group 4: group 5 doesn't pass.
    try sendRequest(&tr, 1, 16, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 16,
        .track_namespace = test_ns,
        .track_name = "t",
        .filter = .{ .type = .absolute_range, .start = .{ .group = 4, .object = 0 }, .end_group_delta = 0 },
    });
    const live_before = tr.conns[1].streams.send_streams.count();
    try publishGroup(&tr, 10, 5, &.{"f"}, true);
    var types: [4]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{moq_codes.MSG_SUBSCRIBE_OK}, sentTypes(tr.conns[1], 16, &types));
    // Group 5 went to the Largest Object and Absolute Start subscribers.
    try std.testing.expectEqual(live_before + 2, tr.conns[1].streams.send_streams.count());
}

test "output streams are ranked by subscriber priority, all behind unordered ones" {
    // Priority played no part in what the relay sent first.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    for ([_]u8{ 200, 10 }, [_]u64{ 8, 12 }) |prio, sid| {
        try sendRequest(&tr, 1, sid, moq_msg.writeSubscribe, moq_msg.Subscribe{
            .request_id = sid,
            .track_namespace = test_ns,
            .track_name = "t",
            .subscriber_priority = prio,
        });
    }
    try publishGroup(&tr, 2, 3, &.{"a"}, false);
    const low = tr.conns[1].streams.send_streams.get(3).?.send_order.?;
    const high = tr.conns[1].streams.send_streams.get(7).?.send_order.?;
    try std.testing.expect(high > low);
    try std.testing.expect(high < 0);
}

test "a SUBGROUP_DELIVERY_TIMEOUT resets an output not acknowledged in time" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    _ = namedTrack(&tr);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .request_id = 8,
        .track_namespace = test_ns,
        .track_name = "t",
        .subgroup_timeout_ms = 50,
    });
    try publishGroup(&tr, 2, 3, &.{"a"}, true);
    try std.testing.expectEqual(@as(usize, 1), tr.r.deadlines.items.len);
    const out = tr.conns[1].streams.send_streams.get(3).?;
    // Not yet: the timer runs from the publisher's FIN.
    tr.r.checkDeadlines(sys.nanoTimestamp());
    try std.testing.expectEqual(@as(?u64, null), out.reset_err);
    tr.r.checkDeadlines(sys.nanoTimestamp() + 100 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(?u64, moq_codes.STREAM_RESET_DELIVERY_TIMEOUT), out.reset_err);
    try std.testing.expectEqual(@as(usize, 0), tr.r.deadlines.items.len);
}

/// Client 1 leaves, and a new one has its slot.
fn replaceSubscriber(tr: *TestRelay) !void {
    const draft = tr.r.clients[1].draft;
    tr.r.dropClient(&tr.entries[1]);
    relay_test.free(tr.conns[1]);
    tr.conns[1] = try relay_test.conn();
    tr.connect(1, draft);
}

test "a delivery timeout ends with the client it was for" {
    // It reset the stream of the same number that the next client in the
    // slot had: its control stream, and with that its session.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = test_ns, .track_name = "t", .subgroup_timeout_ms = 50 });
    try publishGroup(&tr, 2, 1, &.{"a"}, true);
    try replaceSubscriber(&tr);
    try tr.r.sendSetup(1);
    const ctrl = tr.conns[1].streams.send_streams.get(tr.r.clients[1].control_out.?).?;
    tr.r.checkDeadlines(sys.nanoTimestamp() + 100 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(?u64, null), ctrl.reset_err);
}

test "what a client was catching up on ends with it" {
    // The next client in the slot was written it, on a stream of its own.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 1, &.{ "a", "b" }, false);
    var sub: moq_msg.Subscribe = .{ .track_namespace = test_ns, .track_name = "t", .filter = .{ .type = .latest_object } };
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub);
    try replaceSubscriber(&tr);
    sub.filter = .{ .type = .absolute_start, .start = .{ .group = 1, .object = 3 } };
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub);

    var publisher = tr.session(0);
    for ([_][]const u8{ "c", "d" }, 2..) |payload, id| {
        var buf: [16]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_obj.writeSubgroupObject(&fbs, .{ .id = id, .payload = payload }, id - 1, false);
        tr.r.onStreamData(&publisher, 2, buf[0..fbs.seek], false);
    }
    var ids: [4]u64 = undefined;
    var payloads: [4][]const u8 = undefined;
    const got = try relayedObjects(&tr, 3, &ids, &payloads);
    try std.testing.expectEqualSlices(u64, &.{3}, ids[0..got.n]);
}

test "a publisher that leaves in the middle of a group ends its subscribers' streams, after what it sent" {
    // They stayed open for good: nothing was left that would end them.
    for ([_]bool{ true, false }) |raw| {
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        _ = namedTrack(&tr);
        var h3c = quic.h3.H3Connection.init(std.testing.allocator, tr.conns[1], true);
        defer h3c.deinit();
        var wtc = wt.WebTransportConnection.init(std.testing.allocator, &h3c, tr.conns[1], true);
        defer wtc.deinit();
        if (!raw) {
            wtc.sessions[0].occupied = true;
            wtc.sessions[0].session_id = 0;
            wtc.sessions[0].state = .active;
            tr.entries[1] = .{ .conn = tr.conns[1], .wt_conn = &wtc, .h3_conn = &h3c };
            tr.r.clients[1].raw = false;
            var subscriber = tr.session(1);
            for ([_]u64{ 8, 12 }) |sid| {
                try wtc.wt_bidi_streams.put(sid, 0);
                tr.r.onBidiStream(&subscriber, 0, sid);
            }
        }

        var sub: moq_msg.Subscribe = .{ .track_namespace = test_ns, .track_name = "t" };
        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, sub);
        try publishGroup(&tr, 2, 1, &.{"a"}, false);
        // One who joined since is owed nothing yet, but learns of the stream.
        sub.filter = .{ .type = .latest_object };
        try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, sub);
        tr.r.dropClient(&tr.entries[0]);

        const code: u64 = if (raw) moq_codes.STREAM_RESET_CANCELLED else wt.appErrorCodeToH3(moq_codes.STREAM_RESET_CANCELLED);
        for ([_]u64{ 3, 7 }, [_]usize{ 1, 0 }) |sid, objects| {
            const out = tr.conns[1].streams.send_streams.get(sid).?;
            try std.testing.expectEqual(@as(?u64, code), out.reset_pending);
            if (raw) {
                var ids: [2]u64 = undefined;
                var payloads: [2][]const u8 = undefined;
                const got = try relayedObjects(&tr, sid, &ids, &payloads);
                try std.testing.expectEqual(@as(u64, 1), got.hdr.group);
                try std.testing.expectEqual(objects, got.n);
            }
            while (out.popStreamFrame(1200)) |f| try out.onAck(f.stream.offset, f.stream.length, f.stream.fin);
            try std.testing.expectEqual(@as(?u64, code), out.reset_err);
            try std.testing.expectEqual(out.write_offset, out.ack_offset);
        }
    }
}

test "NEW_GROUP_REQUEST goes upstream with the relay's SUBSCRIBE" {
    // §9.20.19: a relay without an established subscription MUST include it.
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_22);
    tr.r.tracks[0].deinit(tr.r.alloc);
    tr.r.tracks[0] = .{};
    tr.r.track_count = 0;
    try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
    try sendRequest(&tr, 1, 12, moq_msg.writeSubscribe, moq_msg.Subscribe{
        .track_namespace = test_ns,
        .track_name = "t",
        .new_group_request = 4,
        .object_timeout_ms = 20,
    });
    const t = &tr.r.tracks[tr.r.findTrack("ns/", "t").?];
    const env = (try moq_msg.parseEnvelope(tr.conns[0].streams.getStream(t.pub_stream_id.?).?.send.write_buffer.items)).env;
    var ns_buf: moq_msg.NamespaceBuf = undefined;
    const up = try moq_msg.decodeSubscribe(env.payload, &ns_buf, .draft_22);
    try std.testing.expectEqual(@as(?u64, 4), up.new_group_request);
    // A delivery timeout is the subscriber's own (§9.20.4).
    try std.testing.expectEqual(@as(?u64, null), up.object_timeout_ms);
}

test "a datagram before a subscriber's start is not forwarded to it" {
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    setDraft(&tr, .draft_18);
    _ = namedTrack(&tr);
    try publishGroup(&tr, 2, 5, &.{ "a", "b" }, true);
    // Largest Object: it starts at {5, 2}.
    try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "t" });
    tr.conns[1].datagrams_enabled = true;
    var publisher = tr.session(0);
    for ([_]u64{ 4, 6 }) |g| {
        var buf: [32]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_obj.writeDatagramObject(&fbs, .{
            .track_alias = 5,
            .group = g,
            .object = 0,
            .publisher_priority = 128,
            .end_of_group = false,
            .body = .{ .payload = "d" },
        });
        tr.r.onDatagram(&publisher, 0, buf[0..fbs.seek]);
    }
    try std.testing.expectEqual(@as(usize, 1), tr.conns[1].datagram_send_queue.count);
}

test "a draining relay sends each client GOAWAY once, then stops when they are gone" {
    // On SIGTERM it just died: a native-QUIC client had no warning at all.
    const FakeServer = struct {
        draining: bool = true,
        drained: bool = false,
        stopped: u32 = 0,
        fn isDrained(self: *@This()) bool {
            return self.drained;
        }
        fn stop(self: *@This()) void {
            self.stopped += 1;
        }
    };
    var tr: TestRelay = undefined;
    try tr.init();
    defer tr.deinit();
    var fake: FakeServer = .{};
    tr.r.server = ServerCtl.of(FakeServer, &fake);
    for (0..2) |i| tr.r.clients[i].control_out = (try tr.conns[i].streams.openUniStream()).stream_id;

    const now: i64 = 1_000_000_000;
    try std.testing.expectEqual(@as(?i64, now + DRAIN_MS * std.time.ns_per_ms), tr.r.onPass(now));
    for (0..2) |i| {
        const ctrl = tr.conns[i].streams.send_streams.get(tr.r.clients[i].control_out.?).?;
        const p = try moq_msg.parseEnvelope(ctrl.write_buffer.items);
        try std.testing.expectEqual(moq_codes.MSG_GOAWAY, p.env.type);
        try std.testing.expectEqual(@as(u64, DRAIN_MS), (try moq_msg.decodeGoaway(p.env.payload)).timeout_ms);
    }
    // Once is enough: a second GOAWAY is a PROTOCOL_VIOLATION (§9.4).
    _ = tr.r.onPass(now + 1);
    const again = tr.conns[0].streams.send_streams.get(tr.r.clients[0].control_out.?).?.write_buffer.items;
    try std.testing.expectEqual(@as(usize, (try moq_msg.parseEnvelope(again)).consumed), again.len);
    try std.testing.expectEqual(@as(u32, 0), fake.stopped);
    fake.drained = true;
    try std.testing.expectEqual(@as(?i64, null), tr.r.onPass(now + 2));
    try std.testing.expectEqual(@as(u32, 1), fake.stopped);
}

/// Makes a client a WebTransport one that grants no data: a stream opens to
/// it, and then nothing can be written on it.
const NoCredit = struct {
    h3c: quic.h3.H3Connection,
    wtc: wt.WebTransportConnection,

    fn init(self: *NoCredit, tr: *TestRelay, i: usize) void {
        const alloc = std.testing.allocator;
        self.h3c = quic.h3.H3Connection.init(alloc, tr.conns[i], true);
        self.h3c.local_settings.wt_max_sessions_v13 = 2;
        self.h3c.peer_settings.wt_max_sessions_v13 = 2;
        self.wtc = wt.WebTransportConnection.init(alloc, &self.h3c, tr.conns[i], true);
        const s = &self.wtc.sessions[0];
        s.occupied = true;
        s.session_id = 0;
        s.state = .active;
        self.grant(0);
        tr.entries[i].wt_conn = &self.wtc;
        tr.r.clients[i].raw = false;
    }

    /// Its session takes `n` bytes in all.
    fn grant(self: *NoCredit, n: u64) void {
        self.wtc.sessions[0].fc.raiseSendDataLimit(n);
    }

    fn deinit(self: *NoCredit) void {
        self.wtc.deinit();
        self.h3c.deinit();
    }
};

/// How many streams the relay opened to client `i`, all of which it must
/// have reset.
fn openedAndReset(tr: *TestRelay, i: usize) !usize {
    const streams = &tr.conns[i].streams;
    var n: usize = 0;
    var bidi = streams.streams.valueIterator();
    while (bidi.next()) |st| {
        if (st.*.send.stream_id & 1 == 0) continue; // the client's own
        try std.testing.expect(st.*.send.reset_err != null and st.*.recv.stop_sending_err != null);
        n += 1;
    }
    var uni = streams.send_streams.valueIterator();
    while (uni.next()) |ss| : (n += 1) try std.testing.expect(ss.*.reset_err != null);
    return n;
}

test "a group or FETCH that can't be sent whole is reset, not carried on past the gap" {
    // What WebTransport had no credit for was left out. What came next went
    // out behind it, or a FIN, as if the group had ended there.
    const Case = enum { forwarded, joined, cached, cached_from, fetched };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("case: {t}\n", .{case});
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_18);
        const t = &tr.r.tracks[0];
        const sub = &t.subs[0];
        var publisher = tr.session(0);
        if (case == .fetched) {
            namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
            try sendRequest(&tr, 1, 8, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 8, .body = .{ .standalone = .{
                .track_namespace = test_ns,
                .track_name = "t",
                .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
            } } });
        }
        var wt_client: NoCredit = undefined;
        wt_client.init(&tr, 1);
        defer wt_client.deinit();
        switch (case) {
            .forwarded => {
                tr.connect(2, .draft_18);
                requestOn(tr.r, 2, 4);
                try testSub(tr.r, t, .{ .client_idx = 2, .alias = 9, .stream_id = 4 });
                wt_client.grant(20);
                try publishGroup(&tr, 2, 1, &.{"a"}, false);
                const b = [_]u8{ 0, 100 } ++ @as([100]u8, @splat('b')); // more than is left
                tr.r.onStreamData(&publisher, 2, &b, false);
                const c = [_]u8{ 0, 1, 'c' };
                tr.r.onStreamData(&publisher, 2, &c, false);
                // The other subscriber gets it all.
                const other = tr.conns[2].streams.send_streams.get(3).?;
                try std.testing.expect(std.mem.endsWith(u8, other.write_buffer.items, "a" ++ b ++ c));
                try std.testing.expectEqual(@as(?u64, null), other.reset_err);
            },
            .joined => {
                sub.forward = false;
                try publishGroup(&tr, 2, 1, &.{ "a", "b" }, false);
                sub.forward = true;
                wt_client.grant(6);
                tr.r.joinLiveGroup(t, sub, sub.start);
            },
            .cached, .cached_from => {
                sub.forward = false;
                try publishGroup(&tr, 2, 1, &.{ "a", "b", "c" }, true);
                sub.forward = true;
                if (case == .cached_from) sub.start = .{ .group = 1, .object = 1 };
                wt_client.grant(6);
                tr.r.replayCachedGroups(t, sub, .all);
            },
            .fetched => {
                wt_client.grant(3);
                try answerFetch(&tr, &tr.r.fetch_fwds[0], &.{.{ .object = .{ .group = 2, .id = 0, .payload = "x" } }});
                try std.testing.expect(tr.conns[0].streams.getStream(tr.r.fetch_fwds[0].up_sid).?.send.reset_err != null);
            },
        }
        try std.testing.expectEqual(@as(usize, 1), try openedAndReset(&tr, 1));
        try std.testing.expectEqual(@as(usize, 0), tr.r.clients[1].fed.count());
    }
}

test "a stream that can't have its first bytes isn't left open" {
    // Each took one of the streams the client allows, for good.
    {
        // The requests passed on to a publisher, or a track offered to it.
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        setDraft(&tr, .draft_22);
        namedTrack(&tr).upstream_largest = .{ .group = 9, .object = 4 };
        try sendRequest(&tr, 0, 8, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = test_ns });
        try sendRequest(&tr, 0, 12, moq_msg.writeSubscribeTracks, moq_msg.SubscribeNamespace{ .request_id = 12, .track_namespace_prefix = &.{"other"} });
        var wt_client: NoCredit = undefined;
        wt_client.init(&tr, 0);
        defer wt_client.deinit();

        try sendRequest(&tr, 1, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .request_id = 8, .track_namespace = test_ns, .track_name = "u" });
        try std.testing.expectEqual(@as(usize, 1), try openedAndReset(&tr, 0));
        try sendRequest(&tr, 1, 12, moq_msg.writeTrackStatus, moq_msg.TrackStatus{ .request_id = 12, .track_namespace = test_ns, .track_name = "v" });
        try std.testing.expectEqual(@as(usize, 2), try openedAndReset(&tr, 0));
        try sendRequest(&tr, 1, 16, moq_msg.writeFetch, moq_msg.Fetch{ .request_id = 16, .body = .{ .standalone = .{
            .track_namespace = test_ns,
            .track_name = "t",
            .range = .{ .type = moq_msg.LocationFilter.ABSOLUTE_START, .start_group = 2 },
        } } });
        try std.testing.expectEqual(@as(usize, 3), try openedAndReset(&tr, 0));
        try sendRequest(&tr, 1, 20, moq_msg.writePublish, moq_msg.Publish{ .request_id = 20, .track_namespace = &.{"other"}, .track_name = "t", .track_alias = 7 });
        try std.testing.expectEqual(@as(usize, 4), try openedAndReset(&tr, 0));
    }
    {
        // What a subscriber is sent: a group as it arrives, one from the
        // cache, a FETCH.
        var tr: TestRelay = undefined;
        try tr.init();
        defer tr.deinit();
        var wt_client: NoCredit = undefined;
        wt_client.init(&tr, 1);
        defer wt_client.deinit();

        try publishGroup(&tr, 2, 1, &.{"object"}, true);
        try std.testing.expectEqual(@as(usize, 1), try openedAndReset(&tr, 1));
        const t = &tr.r.tracks[0];
        tr.r.replayCachedGroups(t, &t.subs[0], .all);
        try std.testing.expectEqual(@as(usize, 2), try openedAndReset(&tr, 1));
        var l = tr.r.link(1).?;
        try std.testing.expectEqual(@as(?u64, null), RelayHandler.openFetchStream(&l, 8));
        try std.testing.expectEqual(@as(usize, 3), try openedAndReset(&tr, 1));

        // On native QUIC a reset is of one half only.
        var raw = tr.r.link(0).?;
        const sid = try raw.openBidi();
        tr.conns[0].streams.getStream(sid).?.send.allocator = std.testing.failing_allocator;
        try std.testing.expectError(error.OutOfMemory, raw.begin(sid, "x"));
        try std.testing.expectEqual(@as(usize, 1), try openedAndReset(&tr, 0));
    }
}

/// Client `i` opens its control stream `sid`, with a SETUP that has `tokens`.
fn sendSetup(tr: *TestRelay, i: usize, sid: u64, tokens: moq_msg.AuthTokens) !void {
    var buf: [128]u8 = undefined;
    var fbs = io_compat.fixedBufferStream(&buf);
    try moq_msg.writeSetup(&fbs, .{ .auth_tokens = tokens });
    var s = tr.session(i);
    tr.r.onStreamData(&s, sid, buf[0..fbs.seek], false);
}

fn tokenOf(buf: []u8, value: ?[]const u8) !moq_msg.AuthTokens {
    return .one(try moq_auth.encode(buf, .{ .use_value = .{ .value = value orelse return .{} } }));
}

const alices_ns: []const []const u8 = &.{ "live", "alice" };

/// A relay that alice and bob may publish through, each beneath their own
/// namespace, where client 0 has alice's token.
fn initForTwo(tr: *TestRelay, g: *relay_auth.Grants, d: moq_version.Draft) !void {
    var problem: relay_auth.Problem = .{};
    g.* = try .parse(std.testing.allocator, "alice live/alice\nbob live/bob\n", &problem);
    errdefer g.deinit();
    try tr.init();
    errdefer tr.deinit();
    setDraft(tr, d);
    tr.connect(2, d);
    tr.r.grants = g;
    var buf: [32]u8 = undefined;
    try sendSetup(tr, 0, 2, try tokenOf(&buf, "alice"));
}

test "a PUBLISH without a right to its namespace is refused, and the one there goes on" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for ([_]?[]const u8{ null, "mallory", "bob", "alice" }) |token| {
        var tr: TestRelay = undefined;
        var g: relay_auth.Grants = undefined;
        try initForTwo(&tr, &g, d);
        defer g.deinit();
        defer tr.deinit();
        const cam: moq_msg.Publish = .{ .track_namespace = alices_ns, .track_name = "cam", .track_alias = 7 };
        try sendRequest(&tr, 0, 4, moq_msg.writePublish, cam);
        try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 0, 4));
        const t = &tr.r.tracks[tr.r.findTrack("live/alice/", "cam").?];
        try std.testing.expectEqual(@as(?usize, 0), t.publisher_idx);

        var buf: [32]u8 = undefined;
        try sendSetup(&tr, 2, 2, try tokenOf(&buf, token));
        try sendRequest(&tr, 2, 4, moq_msg.writePublish, cam);
        const may = token != null and std.mem.eql(u8, token.?, "alice");
        try std.testing.expectEqual(if (may) null else @as(?u64, moq_codes.ERR_UNAUTHORIZED), try sentError(&tr, 2, 4));
        try std.testing.expectEqual(@as(?usize, if (may) 2 else 0), t.publisher_idx);
        try std.testing.expectEqual(@as(usize, if (may) 1 else 0), t.standby.items.len);
        // It may still watch.
        try std.testing.expectEqual(@as(?u64, null), closedWith(&tr, 2));
        try sendRequest(&tr, 2, 8, moq_msg.writeSubscribe, moq_msg.Subscribe{ .track_namespace = alices_ns, .track_name = "cam" });
        try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 2, 8));
        try std.testing.expectEqual(@as(usize, 1), t.sub_count);
    };
}

test "a PUBLISH_NAMESPACE takes a right to all of the namespace" {
    const Case = struct { []const []const u8, bool };
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| for ([_]Case{
        .{ alices_ns, true },
        .{ &.{ "live", "alice", "cam" }, true },
        .{ &.{"live"}, false },
        .{ &.{ "live", "alice2" }, false },
        .{ &.{ "live", "bob" }, false },
    }) |case| {
        const ns, const may = case;
        var tr: TestRelay = undefined;
        var g: relay_auth.Grants = undefined;
        try initForTwo(&tr, &g, d);
        defer g.deinit();
        defer tr.deinit();
        try sendRequest(&tr, 0, 4, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = ns });
        try std.testing.expectEqual(if (may) null else @as(?u64, moq_codes.ERR_UNAUTHORIZED), try sentError(&tr, 0, 4));
        try std.testing.expectEqual(may, tr.r.namespaces[0].active);
        try std.testing.expectEqual(@as(?u64, null), closedWith(&tr, 0));
    };
}

test "a request's own token is for that request" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        var tr: TestRelay = undefined;
        var g: relay_auth.Grants = undefined;
        try initForTwo(&tr, &g, d);
        defer g.deinit();
        defer tr.deinit();
        try sendSetup(&tr, 2, 2, .{});
        var buf: [32]u8 = undefined;
        const token = try tokenOf(&buf, "alice");
        try sendRequest(&tr, 2, 0, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = alices_ns, .auth_tokens = token });
        try sendRequest(&tr, 2, 4, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = alices_ns, .track_name = "a", .track_alias = 1, .auth_tokens = token });
        try sendRequest(&tr, 2, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = alices_ns, .track_name = "b", .track_alias = 2 });
        try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 2, 0));
        try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 2, 4));
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_UNAUTHORIZED), try sentError(&tr, 2, 8));
        try std.testing.expect(tr.r.findTrack("live/alice/", "a") != null and tr.r.findTrack("live/alice/", "b") == null);
    }
}

test "of several tokens any may have the right, in SETUP and in a request" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        var tr: TestRelay = undefined;
        var g: relay_auth.Grants = undefined;
        try initForTwo(&tr, &g, d);
        defer g.deinit();
        defer tr.deinit();
        tr.connect(3, d);
        var bufs: [2][32]u8 = undefined;
        var both = try tokenOf(&bufs[0], "bob");
        both.buf[1] = (try tokenOf(&bufs[1], "alice")).buf[0];
        both.len = 2;
        for ([_]usize{ 2, 3 }, [_]moq_msg.AuthTokens{ both, .{} }, [_]moq_msg.AuthTokens{ .{}, both }) |i, in_setup, in_request| {
            try sendSetup(&tr, i, 2, in_setup);
            try sendRequest(&tr, i, 4, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = alices_ns, .track_name = "cam", .track_alias = 7, .auth_tokens = in_request });
            try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, i, 4));
        }
    }
}

test "a client has none of the tokens of the one whose place it takes" {
    var tr: TestRelay = undefined;
    var g: relay_auth.Grants = undefined;
    try initForTwo(&tr, &g, .draft_18);
    defer g.deinit();
    defer tr.deinit();
    tr.r.dropClient(&tr.entries[0]); // alice
    try std.testing.expectEqual(@as(?usize, 0), tr.r.findOrCreateClient(&tr.entries[0]));
    tr.r.clients[0].raw = true;
    tr.r.clients[0].draft = .draft_18;
    try sendSetup(&tr, 0, 6, .{});
    try sendRequest(&tr, 0, 8, moq_msg.writePublish, moq_msg.Publish{ .track_namespace = alices_ns, .track_name = "cam", .track_alias = 7 });
    try std.testing.expectEqual(@as(?u64, moq_codes.ERR_UNAUTHORIZED), try sentError(&tr, 0, 8));
}

test "requests that overtake their client's SETUP are answered once it is there" {
    for ([_]moq_version.Draft{ .draft_17, .draft_18, .draft_22 }) |d| {
        var tr: TestRelay = undefined;
        var g: relay_auth.Grants = undefined;
        try initForTwo(&tr, &g, d);
        defer g.deinit();
        defer tr.deinit();
        var client = tr.session(2);
        const cam: moq_msg.Publish = .{ .track_namespace = alices_ns, .track_name = "cam", .track_alias = 7 };
        // The second takes the place of the first, in the order they were sent.
        try sendRequest(&tr, 2, 0, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = &.{ "live", "alice", "gone" } });
        tr.r.onStreamData(&client, 0, "", true);
        try sendRequest(&tr, 2, 4, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = alices_ns });
        try sendRequest(&tr, 2, 8, moq_msg.writePublish, cam);
        try sendRequest(&tr, 2, 12, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{ .track_namespace = &.{ "live", "bob" } });
        var types: [4]u64 = undefined;
        for ([_]u64{ 0, 4, 8, 12 }) |sid| try std.testing.expectEqual(@as(usize, 0), sentTypes(tr.conns[2], sid, &types).len);

        var buf: [32]u8 = undefined;
        try sendSetup(&tr, 2, 2, try tokenOf(&buf, "alice"));
        for ([_]u64{ 0, 4, 8, 12 }) |sid| try std.testing.expectEqual(@as(usize, 1), sentTypes(tr.conns[2], sid, &types).len);
        for ([_]u64{ 0, 4, 8 }) |sid| try std.testing.expectEqual(@as(?u64, null), try sentError(&tr, 2, sid));
        try std.testing.expectEqual(@as(?u64, moq_codes.ERR_UNAUTHORIZED), try sentError(&tr, 2, 12));
        try std.testing.expectEqual(@as(?usize, 2), tr.r.tracks[tr.r.findTrack("live/alice/", "cam").?].publisher_idx);
        // On drafts 17 and 18 the FIN that came meanwhile took the first back.
        const kept = for (&tr.r.namespaces) |*n| {
            if (n.active and std.mem.eql(u8, n.key(), "live/alice/gone/")) break true;
        } else false;
        try std.testing.expectEqual(!moq_version.Rules.of(d).fin_withdraws_request, kept);
    }
}

test "a request ahead of its client's SETUP may be as long as any, and no longer" {
    const chunk: [4096]u8 = @splat(0);
    for ([_]usize{ 16, 17 }) |chunks| {
        var tr: TestRelay = undefined;
        var g: relay_auth.Grants = undefined;
        try initForTwo(&tr, &g, .draft_22);
        defer g.deinit();
        defer tr.deinit();
        _ = try tr.conns[2].streams.getOrCreateStream(0);
        var client = tr.session(2);
        for (0..chunks) |_| tr.r.onStreamData(&client, 0, &chunk, false);
        try std.testing.expectEqual(chunks > 16, tr.conns[2].streams.getStream(0).?.send.reset_err != null);
        try std.testing.expectEqual(if (chunks > 16) 0 else chunks * chunk.len, tr.r.clients[2].slotOf(0).?.buf.len());
    }
}

test "a token that can't be used ends the session, or fails its request" {
    const Where = enum { setup, request };
    const Case = struct { Where, []const u8, u64 };
    const register = "\x01\x05\x00alice";
    for ([_]Case{
        .{ .setup, "\x04\x00alice", moq_codes.SESSION_KEY_VALUE_FORMATTING_ERROR },
        .{ .setup, "\x02\x05", moq_codes.SESSION_PROTOCOL_VIOLATION },
        .{ .request, "\x04\x00alice", moq_codes.SESSION_KEY_VALUE_FORMATTING_ERROR },
        .{ .request, register, moq_codes.SESSION_AUTH_TOKEN_CACHE_OVERFLOW },
        .{ .request, "\x02\x05", moq_codes.SESSION_UNKNOWN_AUTH_TOKEN_ALIAS },
        // Nothing is kept of it, so it counts as if sent by value.
        .{ .setup, register, 0 },
    }) |case| for ([_]bool{ true, false }) |guarded| {
        const where, const raw, const code = case;
        var tr: TestRelay = undefined;
        var g: relay_auth.Grants = undefined;
        try initForTwo(&tr, &g, .draft_22);
        defer g.deinit();
        defer tr.deinit();
        // Open to anyone, the relay looks at no token.
        if (!guarded) tr.r.grants = null;
        try sendSetup(&tr, 2, 2, if (where == .setup) .one(raw) else .{});
        try sendRequest(&tr, 2, 0, moq_msg.writePublishNamespace, moq_msg.PublishNamespace{
            .track_namespace = alices_ns,
            .auth_tokens = if (where == .request) .one(raw) else .{},
        });
        const fails_request = code == moq_codes.SESSION_UNKNOWN_AUTH_TOKEN_ALIAS;
        const ends = guarded and code != 0 and !fails_request;
        try std.testing.expectEqual(if (ends) code else null, closedWith(&tr, 2));
        if (!ends) try std.testing.expectEqual(if (guarded and fails_request) code else null, try sentError(&tr, 2, 0));
        try std.testing.expectEqual(!guarded or code == 0, tr.r.namespaces[0].active);
    };
}
