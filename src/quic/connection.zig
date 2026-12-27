const std = @import("std");
const io = @import("../io_compat.zig");
const sys = @import("../sys.zig");
const limits = @import("limits.zig");
const net = std.net;
const posix = std.posix;
const crypto = std.crypto;
const tls = std.crypto.tls;

const protocol = @import("protocol.zig");
const packet = @import("packet.zig");
const tls13 = @import("tls13.zig");
const ja4 = @import("../tls/ja4.zig");
const frame_mod = @import("frame.zig");
const Frame = frame_mod.Frame;
const FrameType = frame_mod.FrameType;
const TransportError = frame_mod.TransportError;
const ack_handler = @import("ack_handler.zig");
const rtt_mod = @import("rtt.zig");
const congestion = @import("congestion.zig");
const flow_control = @import("flow_control.zig");
const stream_mod = @import("stream.zig");
const crypto_stream = @import("crypto_stream.zig");
const transport_params = @import("transport_params.zig");
const packet_packer = @import("packet_packer.zig");
const quic_crypto = @import("crypto.zig");
const mtu_mod = @import("mtu.zig");
const stateless_reset = @import("stateless_reset.zig");
const ecn = @import("ecn.zig");
const qlog = @import("qlog.zig");
const quic_lb = @import("quic_lb.zig");

pub const State = enum(u8) {
    first_flight = 0,
    handshake = 1,
    connected = 2,
    closing = 3,
    draining = 4,
    terminated = 5,
};

pub const PathValidationState = enum {
    idle,
    pending,
    validated,
    failed,
};

/// RFC 9002 §6.2.2's PTO before an RTT is known: what to allow a path that
/// nothing is known of.
const UNKNOWN_PATH_PTO_NS: i64 = 3 * 333 * std.time.ns_per_ms;

/// Asks whether the peer is at the other end of a path (RFC 9000 §8.2).
pub const PathValidator = struct {
    /// The same each time it goes out, so an answer to any copy will do.
    challenge_data: [8]u8 = @splat(0),
    state: PathValidationState = .idle,
    /// The challenge is to go out, for the first time or again.
    due: bool = false,
    /// Until the next copy; twice as long after each.
    wait_ns: i64 = 0,
    next_at: i64 = 0,
    give_up_at: i64 = 0,

    pub fn start(self: *PathValidator, first_wait_ns: i64, give_up_at: i64) void {
        self.* = .{ .state = .pending, .due = true, .wait_ns = first_wait_ns, .give_up_at = give_up_at };
        sys.randomBytes(&self.challenge_data);
    }

    pub fn onSent(self: *PathValidator, now: i64) void {
        self.due = false;
        self.next_at = now +| self.wait_ns;
        self.wait_ns *|= 2;
    }

    pub fn handleResponse(self: *PathValidator, data: [8]u8) bool {
        if (self.state != .pending or !std.mem.eql(u8, &data, &self.challenge_data)) return false;
        self.state = .validated;
        self.due = false;
        return true;
    }

    pub fn onTimer(self: *PathValidator, now: i64) void {
        if (self.state != .pending) return;
        if (now >= self.give_up_at) {
            self.state = .failed;
            self.due = false;
        } else if (now >= self.next_at) self.due = true;
    }

    /// When `onTimer` has something to do. A challenge that is due but may
    /// not go out yet waits for the peer, not for a timer.
    pub fn deadline(self: *const PathValidator) ?i64 {
        if (self.state != .pending) return null;
        return if (self.due) self.give_up_at else @min(self.next_at, self.give_up_at);
    }
};

pub const NetworkPath = struct {
    local_addr: posix.sockaddr.storage,
    peer_addr: posix.sockaddr.storage,
    is_initial: bool,

    /// Bytes received on this path (for amplification limit).
    bytes_received: u64 = 0,

    /// Bytes sent on this path.
    bytes_sent: u64 = 0,

    /// The peer is known to be at `peer_addr` (e.g., by Retry or handshake
    /// completion): the amplification limit is off.
    is_validated: bool = false,

    /// Path validation state machine.
    validator: PathValidator = .{},

    // Of the candidate alone, the path not in use:
    /// The connection goes here once the path has answered.
    wanted: bool = false,
    /// A PATH_CHALLENGE that came this way, to be answered the same way.
    response: ?[8]u8 = null,
    /// Sequence number of the peer's connection ID that what goes here carries.
    dcid_seq: ?u64 = null,

    pub fn init(
        local_addr: posix.sockaddr.storage,
        peer_addr: posix.sockaddr.storage,
        is_initial: bool,
    ) NetworkPath {
        return .{
            .local_addr = local_addr,
            .peer_addr = peer_addr,
            .is_initial = is_initial,
        };
    }

    /// `buf` cut to what the 3x anti-amplification limit still allows a server
    /// here (RFC 9000 §8.1): smaller packets rather than none, so every byte
    /// of it is used. Null once it is spent.
    pub fn room(self: *const NetworkPath, buf: []u8) ?[]u8 {
        if (self.is_validated) return buf;
        const left = 3 * self.bytes_received -| self.bytes_sent;
        if (left == 0) return null;
        return buf[0..@intCast(@min(left, buf.len))];
    }
};

pub const ConnectionIdEntry = struct {
    cid_buf: [20]u8 = @splat(0),
    cid_len: u8 = 0,
    seq_num: u64 = 0,
    /// Null for a client's first connection ID, which comes without one.
    stateless_reset_token: ?[16]u8 = null,
    in_use: bool = false,
    occupied: bool = false,

    pub fn getCid(self: *const ConnectionIdEntry) []const u8 {
        return self.cid_buf[0..self.cid_len];
    }

    /// The token a stateless reset may end in: only an ID that has been used
    /// can draw one (RFC 9000 §10.3.1).
    pub fn resetToken(self: *const ConnectionIdEntry) ?*const [16]u8 {
        if (!self.occupied or !self.in_use) return null;
        return if (self.stateless_reset_token) |*token| token else null;
    }
};

pub const ConnectionIdPool = struct {
    pub const MAX_POOL_SIZE: usize = 8;

    entries: [MAX_POOL_SIZE]ConnectionIdEntry = @splat(ConnectionIdEntry{}),
    /// Bumped whenever the entries or their use changes, so an index of reset
    /// tokens knows when to resync.
    generation: u32 = 0,
    /// The highest sequence number used so far.
    highest_used: u64 = 0,

    /// The handshake's, in use from the start: sequence number 0 (RFC 9000
    /// §5.1.1). Another takes its place while the handshake settles it.
    pub fn setInitial(self: *ConnectionIdPool, cid: []const u8) void {
        self.generation +%= 1;
        self.entries[0] = .{ .occupied = true, .in_use = true, .cid_len = @intCast(cid.len) };
        @memcpy(self.entries[0].cid_buf[0..cid.len], cid);
    }

    pub fn addPeerCid(self: *ConnectionIdPool, seq_num: u64, cid: []const u8, reset_token: [16]u8) void {
        self.generation +%= 1;
        // Find a free slot
        for (&self.entries) |*entry| {
            if (!entry.occupied) {
                entry.occupied = true;
                entry.in_use = false;
                entry.seq_num = seq_num;
                entry.cid_len = @intCast(cid.len);
                @memcpy(entry.cid_buf[0..cid.len], cid);
                entry.stateless_reset_token = reset_token;
                return;
            }
        }
        // Pool full — drop silently
    }

    /// The first issued of those not used yet, in use from now on.
    pub fn consumeUnused(self: *ConnectionIdPool) ?*ConnectionIdEntry {
        var first: ?*ConnectionIdEntry = null;
        for (&self.entries) |*entry| {
            if (!entry.occupied or entry.in_use) continue;
            if (first == null or entry.seq_num < first.?.seq_num) first = entry;
        }
        if (first) |entry| self.markUsed(entry);
        return first;
    }

    fn markUsed(self: *ConnectionIdPool, entry: *ConnectionIdEntry) void {
        entry.in_use = true;
        self.highest_used = @max(self.highest_used, entry.seq_num);
        self.generation +%= 1;
    }

    pub fn retirePriorTo(self: *ConnectionIdPool, seq: u64) void {
        self.generation +%= 1;
        for (&self.entries) |*entry| {
            if (entry.occupied and entry.seq_num < seq) {
                entry.* = ConnectionIdEntry{};
            }
        }
    }

    pub fn get(self: *const ConnectionIdPool, seq: u64) ?*const ConnectionIdEntry {
        for (&self.entries) |*entry| {
            if (entry.occupied and entry.seq_num == seq) return entry;
        }
        return null;
    }

    pub fn contains(self: *const ConnectionIdPool, seq: u64) bool {
        return self.get(seq) != null;
    }

    pub fn removeBySeq(self: *ConnectionIdPool, seq: u64) void {
        self.generation +%= 1;
        for (&self.entries) |*entry| {
            if (entry.occupied and entry.seq_num == seq) {
                entry.* = ConnectionIdEntry{};
                return;
            }
        }
    }

    pub fn count(self: *const ConnectionIdPool) usize {
        var n: usize = 0;
        for (&self.entries) |*entry| {
            if (entry.occupied) n += 1;
        }
        return n;
    }
};

/// Tracks a locally-issued connection ID (RFC 9000 §5.1).
pub const LocalCidEntry = struct {
    cid_buf: [20]u8 = @splat(0),
    cid_len: u8 = 0,
    seq_num: u64 = 0,
    stateless_reset_token: [16]u8 = @splat(0),
    occupied: bool = false,
    retired: bool = false,

    pub fn getCid(self: *const LocalCidEntry) []const u8 {
        return self.cid_buf[0..self.cid_len];
    }
};

/// Pool of locally-issued connection IDs (RFC 9000 §5.1).
/// Seq 0 = initial SCID. New CIDs issued via issueNewCid().
pub const LocalCidPool = struct {
    pub const MAX_POOL_SIZE: usize = 8;
    /// The most CIDs a peer is kept supplied with, whatever its limit: half
    /// the pool, so `Connection.rotateLocalCids` always has room for a full
    /// set beside the old ones the peer has yet to retire.
    pub const issue_limit: usize = MAX_POOL_SIZE / 2;

    entries: [MAX_POOL_SIZE]LocalCidEntry = @splat(LocalCidEntry{}),
    next_seq_num: u64 = 1,
    retire_prior_to: u64 = 0,
    /// Bumped whenever the set of entries changes, so a routing map knows
    /// when to resync.
    generation: u32 = 0,

    /// Register the initial SCID as sequence number 0.
    /// If static_key is provided, compute a deterministic reset token; otherwise random.
    pub fn registerInitialCid(self: *LocalCidPool, cid: []const u8, static_key: ?[16]u8) void {
        self.generation +%= 1;
        self.entries[0] = LocalCidEntry{
            .occupied = true,
            .retired = false,
            .seq_num = 0,
            .cid_len = @intCast(cid.len),
        };
        @memcpy(self.entries[0].cid_buf[0..cid.len], cid);
        if (static_key) |key| {
            self.entries[0].stateless_reset_token = stateless_reset.computeToken(key, cid);
        } else {
            sys.randomBytes(&self.entries[0].stateless_reset_token);
        }
    }

    /// Issue a new CID with the given length. Returns the entry or null if pool full.
    /// If static_key is provided, compute a deterministic reset token; otherwise random.
    pub fn issueNewCid(self: *LocalCidPool, cid_len: u8, static_key: ?[16]u8) ?*const LocalCidEntry {
        self.generation +%= 1;
        // Find a free slot
        for (&self.entries) |*entry| {
            if (!entry.occupied) {
                entry.occupied = true;
                entry.retired = false;
                entry.seq_num = self.next_seq_num;
                entry.cid_len = cid_len;
                generateConnectionId(entry.cid_buf[0..cid_len]);
                if (static_key) |key| {
                    entry.stateless_reset_token = stateless_reset.computeToken(key, entry.cid_buf[0..cid_len]);
                } else {
                    sys.randomBytes(&entry.stateless_reset_token);
                }
                self.next_seq_num += 1;
                return entry;
            }
        }
        return null;
    }

    /// Issue a new CID using QUIC-LB encoding. Returns the entry or null if pool full.
    /// If static_key is provided, compute a deterministic reset token; otherwise random.
    pub fn issueNewCidLb(self: *LocalCidPool, lb_config: *const quic_lb.Config, static_key: ?[16]u8) ?*const LocalCidEntry {
        self.generation +%= 1;
        for (&self.entries) |*entry| {
            if (!entry.occupied) {
                entry.occupied = true;
                entry.retired = false;
                entry.seq_num = self.next_seq_num;
                const cid_len = quic_lb.cidLength(lb_config);
                entry.cid_len = cid_len;
                quic_lb.generateCid(lb_config, entry.cid_buf[0..cid_len]);
                if (static_key) |key| {
                    entry.stateless_reset_token = stateless_reset.computeToken(key, entry.cid_buf[0..cid_len]);
                } else {
                    sys.randomBytes(&entry.stateless_reset_token);
                }
                self.next_seq_num += 1;
                return entry;
            }
        }
        return null;
    }

    /// Mark an entry as retired by sequence number.
    pub fn retireBySeq(self: *LocalCidPool, seq: u64) void {
        self.generation +%= 1;
        for (&self.entries) |*entry| {
            if (entry.occupied and entry.seq_num == seq) {
                entry.occupied = false;
                entry.retired = true;
                return;
            }
        }
    }

    /// Count active (occupied, non-retired) entries.
    pub fn activeCount(self: *const LocalCidPool) usize {
        var n: usize = 0;
        for (&self.entries) |*entry| {
            if (entry.occupied and !entry.retired) n += 1;
        }
        return n;
    }

    /// Active entries the peer may go on using: those below Retire Prior To
    /// still route until it retires them, but it may not pick them.
    pub fn liveCount(self: *const LocalCidPool) usize {
        var n: usize = 0;
        for (&self.entries) |*entry| {
            if (entry.occupied and !entry.retired and entry.seq_num >= self.retire_prior_to) n += 1;
        }
        return n;
    }
};

/// Queue of QUIC DATAGRAM payloads (RFC 9221), at most `max_items` of them,
/// with optional max-age expiry and a high water mark. Entries lie end to end
/// in one buffer, allocated on first push and reset whenever the queue
/// empties: an unused queue costs nothing, and one that drains every pass
/// holds only what a pass queues.
pub const DatagramQueue = struct {
    pub const DEFAULT_MAX_ITEMS: usize = limits.datagram_queue_items;
    /// Each entry: u16 length, i64 push time, then the payload.
    const header_len = 10;

    bytes: std.ArrayList(u8) = .empty,
    /// Where the oldest entry starts in `bytes`.
    head: usize = 0,
    max_items: usize = DEFAULT_MAX_ITEMS,
    count: usize = 0,

    /// Max age in nanoseconds, counted from the push. Datagrams older than
    /// this are dropped on read. null = `default_max_age_ns`.
    max_age_ns: ?i64 = null,

    /// The age limit while `max_age_ns` is null, counted from the first
    /// `stamp` an entry sees rather than from its push. null = none.
    default_max_age_ns: ?i64 = null,

    /// Where in `bytes` the entries `stamp` has yet to see begin.
    unstamped: usize = 0,

    /// Datagrams dropped unsent: past their age, or too large for the path.
    expired: u64 = 0,

    /// High water mark (max queued items). null = use max_items (default).
    high_water_mark: ?usize = null,

    pub fn deinitQueue(self: *DatagramQueue, gpa: std.mem.Allocator) void {
        self.bytes.deinit(gpa);
    }

    fn effectiveCapacity(self: *const DatagramQueue) usize {
        return self.high_water_mark orelse self.max_items;
    }

    fn headLen(self: *const DatagramQueue) usize {
        return std.mem.readInt(u16, self.bytes.items[self.head..][0..2], .little);
    }

    fn headTime(self: *const DatagramQueue) i64 {
        return std.mem.readInt(i64, self.bytes.items[self.head + 2 ..][0..8], .little);
    }

    /// False when full, out of memory, or past what a UDP datagram can hold.
    pub fn push(self: *DatagramQueue, gpa: std.mem.Allocator, data: []const u8) bool {
        return self.pushParts(gpa, &.{data});
    }

    /// `push` of the parts one after another, copied in once.
    pub fn pushParts(self: *DatagramQueue, gpa: std.mem.Allocator, parts: []const []const u8) bool {
        var len: usize = 0;
        for (parts) |p| len += p.len;
        if (self.isFull() or len > std.math.maxInt(u16)) return false;
        const need = header_len + len;
        // Reuse the room pops left at the front before growing.
        if (self.head > 0 and self.bytes.items.len + need > self.bytes.capacity) {
            const rest = self.bytes.items.len - self.head;
            @memmove(self.bytes.items[0..rest], self.bytes.items[self.head..]);
            self.bytes.items.len = rest;
            self.unstamped -|= self.head;
            self.head = 0;
        }
        const e = self.bytes.addManyAsSlice(gpa, need) catch return false;
        std.mem.writeInt(u16, e[0..2], @intCast(len), .little);
        // Only an age limit reads the stamp; the clock read showed up per datagram.
        std.mem.writeInt(i64, e[2..10], if (self.max_age_ns != null) @intCast(sys.nanoTimestamp()) else 0, .little);
        var at: usize = header_len;
        for (parts) |p| {
            @memcpy(e[at..][0..p.len], p);
            at += p.len;
        }
        self.count += 1;
        return true;
    }

    /// Set the age limit; entries already queued count their age from `now`.
    pub fn setMaxAge(self: *DatagramQueue, max_age_ns: ?i64, now: i64) void {
        if (self.max_age_ns == null and max_age_ns != null) self.stampFrom(self.head, now);
        // Under a limit of its own, every entry carries its time.
        if (self.max_age_ns != null or max_age_ns != null) self.unstamped = self.bytes.items.len;
        self.max_age_ns = max_age_ns;
    }

    /// Start the default age of the entries pushed since the last call, at
    /// `now`, and make `default_max_age_ns` the limit. Called on each chance
    /// to send them: the age is then the time the transport held them, not
    /// the loop's own delay before it flushed, and a push reads no clock.
    pub fn stamp(self: *DatagramQueue, now: i64, default_max_age_ns: i64) void {
        self.default_max_age_ns = default_max_age_ns;
        // Pushed under `max_age_ns`, entries carry their push time already.
        if (self.max_age_ns == null) self.stampFrom(@max(self.unstamped, self.head), now);
        self.unstamped = self.bytes.items.len;
    }

    fn stampFrom(self: *DatagramQueue, start: usize, now: i64) void {
        var at = start;
        while (at < self.bytes.items.len) {
            std.mem.writeInt(i64, self.bytes.items[at + 2 ..][0..8], now, .little);
            at += header_len + std.mem.readInt(u16, self.bytes.items[at..][0..2], .little);
        }
    }

    pub fn pop(self: *DatagramQueue, out: []u8) ?usize {
        const data = self.peekData() orelse return null;
        if (out.len < data.len) return null;
        @memcpy(out[0..data.len], data);
        self.consume();
        return data.len;
    }

    fn dropExpired(self: *DatagramQueue, now: i64) void {
        const max_age = self.max_age_ns orelse self.default_max_age_ns orelse return;
        // Under the default, an entry `stamp` has not seen has no age yet.
        while (self.count > 0 and (self.max_age_ns != null or self.head < self.unstamped) and
            now - self.headTime() > max_age) self.drop();
    }

    /// Drop the head entry unsent, counting it in `expired`.
    pub fn drop(self: *DatagramQueue) void {
        if (self.count == 0) return;
        self.consume();
        self.expired += 1;
    }

    pub fn isEmpty(self: *const DatagramQueue) bool {
        return self.count == 0;
    }

    pub fn isFull(self: *const DatagramQueue) bool {
        return self.count >= self.effectiveCapacity();
    }

    pub fn queueLen(self: *const DatagramQueue) usize {
        return self.count;
    }

    /// Peek at the length of the next datagram without removing it.
    pub fn peekLen(self: *DatagramQueue) ?usize {
        if (self.count == 0) return null;
        return self.headLen();
    }

    /// Return a slice into the queue's buffer without copying.
    /// The slice is valid until the next push(), pop() or consume() call.
    pub fn peekData(self: *DatagramQueue) ?[]const u8 {
        if (self.count == 0) return null;
        return self.bytes.items[self.head + header_len ..][0..self.headLen()];
    }

    /// Peek at next non-expired datagram, consuming any expired entries.
    /// Returns null if queue is empty or all remaining entries are expired.
    pub fn peekDataSkipExpired(self: *DatagramQueue, now: i64) ?[]const u8 {
        self.dropExpired(now);
        return self.peekData();
    }

    /// `peekData` of the oldest entry `waits` is false for, moved ahead of
    /// those it passes over.
    pub fn peekPast(self: *DatagramQueue, ctx: anytype, comptime waits: fn (@TypeOf(ctx), []const u8) bool) ?[]const u8 {
        var at = self.head;
        while (at < self.bytes.items.len) {
            const end = at + header_len + std.mem.readInt(u16, self.bytes.items[at..][0..2], .little);
            if (!waits(ctx, self.bytes.items[at + header_len .. end])) {
                if (at != self.head) std.mem.rotate(u8, self.bytes.items[self.head..end], at - self.head);
                return self.peekData();
            }
            at = end;
        }
        return null;
    }

    /// Advance past the head entry (after peekData was used).
    pub fn consume(self: *DatagramQueue) void {
        if (self.count == 0) return;
        self.head += header_len + self.headLen();
        self.count -= 1;
        if (self.count == 0) {
            self.bytes.items.len = 0;
            self.head = 0;
            self.unstamped = 0;
        }
    }
};

pub const ConnectionError = struct {
    is_app: bool,
    code: u64,
    /// The reason, copied: a peer's is a view of the receive buffer, and a
    /// caller's may not outlive the call. Truncated past `max_reason`.
    reason_buf: [max_reason]u8 = undefined,
    reason_len: u16 = 0,

    pub const max_reason = 256;

    pub fn init(is_app: bool, code: u64, reason_bytes: []const u8) ConnectionError {
        var e: ConnectionError = .{ .is_app = is_app, .code = code };
        e.reason_len = @intCast(@min(reason_bytes.len, max_reason));
        @memcpy(e.reason_buf[0..e.reason_len], reason_bytes[0..e.reason_len]);
        return e;
    }

    pub fn reason(self: *const ConnectionError) []const u8 {
        return self.reason_buf[0..self.reason_len];
    }
};

// ECN codepoint values from IP TOS field (2 low bits)
pub const ECN_NOT_ECT: u2 = 0b00;
pub const ECN_ECT1: u2 = 0b01;
pub const ECN_ECT0: u2 = 0b10;
pub const ECN_CE: u2 = 0b11;

pub const RecvInfo = struct {
    to: posix.sockaddr.storage,
    from: posix.sockaddr.storage,
    // ECN codepoint from IP header (0=Not-ECT, 1=ECT(1), 2=ECT(0), 3=CE)
    ecn: u2 = ECN_NOT_ECT,
    // Size of the UDP datagram (for amplification limit accounting).
    // Set to the datagram size for the first packet; 0 for subsequent coalesced packets.
    datagram_size: u64 = 0,
    /// When the datagram was read (`sys.nanoTimestamp()`), if the caller has
    /// it: spares a clock read per packet. Null reads the clock. It must not
    /// predate a wait the datagram wasn't queued through, or RTT samples and
    /// ack delays are skewed by it.
    now: ?i64 = null,
};

/// Configuration for a QUIC connection.
pub const ConnectionConfig = struct {
    max_idle_timeout: u64 = 30_000, // ms
    /// Milliseconds a handshake may take from the first packet; past it the
    /// connection closes silently, like an idle timeout. Zero disables it.
    handshake_timeout: u64 = 10_000,
    initial_max_data: u64 = 16_777_216, // 16MB
    initial_max_stream_data_bidi_local: u64 = 6_291_456, // 6MB
    initial_max_stream_data_bidi_remote: u64 = 6_291_456, // 6MB
    initial_max_stream_data_uni: u64 = 1_048_576, // 1MB
    initial_max_streams_bidi: u64 = 100,
    initial_max_streams_uni: u64 = 100,
    max_datagram_frame_size: ?u64 = null,
    /// Servers only: where clients are asked to go on once their handshake is
    /// done (RFC 9000 §9.6). Only the addresses and ports count; the
    /// connection ID and reset token are each connection's own.
    preferred_address: ?transport_params.PreferredAddress = null,
    // Key for NEW_TOKEN generation (server) — should match the Retry token key
    token_key: ?[16]u8 = null,
    // Enable Compatible Version Negotiation to QUIC v2 (RFC 9368/9369)
    enable_v2: bool = false,
    // Disable Path MTU Discovery (PMTUD)
    disable_pmtud: bool = false,
    // QUIC-LB CID encoding config (server-side, for load balancer routing)
    quic_lb: ?quic_lb.Config = null,
    // QLOG output directory (if set, writes .sqlog files). A server writes none
    // for a client that never proves its address: see QlogWriter.init.
    qlog_dir: ?[]const u8 = null,
    // Keep-alive period in milliseconds (0 = disabled). When enabled, PINGs are
    // sent after this duration of silence, clamped to idle_timeout/2 so the
    // connection stays alive without tripping the idle timeout.
    keep_alive_period: u64 = 0,
    // Datagram queue capacity (per direction). Default 32. Increase for apps
    // that send/receive large bursts of datagrams (e.g. WebTransport datagram tests).
    datagram_queue_capacity: usize = DatagramQueue.DEFAULT_MAX_ITEMS,
    /// Pack queued datagrams into each packet before STREAM frames. Off,
    /// streams fill a packet first and datagrams take the room left, so a
    /// backlogged stream — a joiner's full game state, say — holds back
    /// the datagrams behind it, the latest state among them, until it
    /// drains or they expire. On, the datagrams go first, and the stream
    /// gets what they leave.
    datagrams_before_streams: bool = false,
    // Auto-close connection when all data is sent and acknowledged.
    close_when_idle: bool = false,
    // Key deriving our stateless reset tokens (server). Must be the key the
    // ConnectionManager signs its resets with, or they never match.
    static_reset_key: ?[16]u8 = null,
    /// Milliseconds we may hold the ACK for a peer's 1-RTT packet while
    /// waiting for data it can ride on, advertised as the max_ack_delay
    /// transport parameter (RFC 9000 18.2); the delayed-ACK alarm keeps to
    /// it. The peer adds it to its PTO (RFC 9002 6.2.1), so a longer delay
    /// saves ACK-only packets but makes a peer whose last packet was lost
    /// wait that much longer to resend it, and, without
    /// `ack_bytes_threshold`, can stall a peer's upload that long while its
    /// congestion window is small. An ACK_FREQUENCY frame from the peer
    /// overrides it.
    max_ack_delay: u14 = 25,
    /// Payload bytes the ack-eliciting packets since our last ACK must add
    /// up to, besides RFC 9000 13.2.2's two packets, before an ACK goes out
    /// at once. Small packets then wait for data to ride on, or for
    /// `max_ack_delay`, while full-size ones still draw an ACK every two, as
    /// RFC 5681 counts full-sized segments: two 1200-byte datagrams carry
    /// over 2300 bytes of payload, so 2000 keeps that. Once half of it is
    /// owed, about a full packet, the ACK waits no longer than QUIC's
    /// default 25 ms, so a bulk sender's odd packet out doesn't hold its
    /// window for `max_ack_delay`. 0 counts packets alone. An ACK_FREQUENCY
    /// frame from the peer replaces it with the peer's threshold.
    ack_bytes_threshold: u32 = 0,
    /// Servers only: ask a client that advertises min_ack_delay
    /// (draft-ietf-quic-ack-frequency: quinn and quic-zig do, browsers
    /// don't) to acknowledge every 11th ack-eliciting packet rather than
    /// every 2nd. That spares the client's ACK-only packets and our reading
    /// them. The client keeps the max_ack_delay it advertised, so our PTO
    /// doesn't change. The packet that fills our congestion window, and
    /// each PTO probe, carries IMMEDIATE_ACK, so a transfer waiting on the
    /// window isn't held back. A client never asks: it would replace the
    /// server's own ACK policy.
    request_ack_frequency: bool = true,
};

/// The min_ack_delay we advertise (draft-ietf-quic-ack-frequency), in µs:
/// 1 ms, but never above max_ack_delay, which the draft forbids.
fn minAckDelayUs(max_ack_delay_ms: u14) u64 {
    return @min(1000, @as(u64, max_ack_delay_ms) * 1000);
}

/// The Ack-Eliciting Threshold `request_ack_frequency` asks for: an ACK after
/// more than this many ack-eliciting packets.
const ACK_FREQUENCY_THRESHOLD: u64 = 10;

/// An idle timeout in nanoseconds. The wire allows 2^62 ms, past what i64
/// nanoseconds hold, and deadlines add it to the clock: capped at 2^32 ms
/// (about 50 days).
fn idleTimeoutNs(ms: u64) i64 {
    return @as(i64, @min(ms, 1 << 32)) * std.time.ns_per_ms;
}

/// Milliseconds as nanoseconds, saturating at what an i64 holds.
fn msToNs(ms: u64) i64 {
    return std.math.mul(i64, std.math.cast(i64, ms) orelse std.math.maxInt(i64), std.time.ns_per_ms) catch std.math.maxInt(i64);
}

/// See `Connection.defaultDatagramMaxAge`.
const DATAGRAM_MAX_AGE_FLOOR_NS: i64 = 20 * std.time.ns_per_ms;

/// A QUIC connection.
///
// General queue for packets that can't be decrypted yet because the keys
// for their encryption level aren't installed (0-RTT before the early-data
// key, Handshake/1-RTT before those keys — e.g. a multi-Initial ClientHello
// or reordering). Mirrors quic-go's single `undecryptablePackets` queue
// (RFC 9001 §4.1.4); replayed when any read key is installed. Bounded for
// anti-amplification — cap matches quic-go's protocol.MaxUndecryptablePackets.
const UNDECRYPTABLE_MAX_PKTS = limits.undecryptable_max_pkts;
const UNDECRYPTABLE_BUF_LEN = limits.undecryptable_buf_len;

const UndecryptablePackets = struct {
    /// Allocated for the first packet held and freed once they are replayed:
    /// most connections never hold one, and none past their handshake.
    held: ?*Held = null,
    used: u32 = 0,
    count: u8 = 0,

    const Held = struct {
        buf: [UNDECRYPTABLE_BUF_LEN]u8,
        off: [UNDECRYPTABLE_MAX_PKTS]u32,
        plen: [UNDECRYPTABLE_MAX_PKTS]u16,
        /// One each: nothing says yet that they came from one peer.
        info: [UNDECRYPTABLE_MAX_PKTS]RecvInfo,
    };

    fn reset(self: *UndecryptablePackets, gpa: std.mem.Allocator) void {
        if (self.held) |h| gpa.destroy(h);
        self.* = .{};
    }

    /// Store a raw packet to replay later. Bounded; excess silently dropped
    /// (RFC 9001 §4.1.4 allows dropping when the buffer is full).
    fn push(self: *UndecryptablePackets, gpa: std.mem.Allocator, bytes: []const u8, rinfo: RecvInfo) void {
        if (self.count >= UNDECRYPTABLE_MAX_PKTS) return;
        if (self.used + bytes.len > UNDECRYPTABLE_BUF_LEN) return;
        const held = self.held orelse (gpa.create(Held) catch return);
        self.held = held;
        @memcpy(held.buf[self.used..][0..bytes.len], bytes);
        held.off[self.count] = self.used;
        held.plen[self.count] = @intCast(bytes.len);
        held.info[self.count] = rinfo;
        self.used += @intCast(bytes.len);
        self.count += 1;
    }
};

/// This is the central state machine that manages the QUIC protocol.
/// Following quic-go's architecture, the connection runs an event-driven
/// loop that processes received packets, handles timers, and sends data.
pub const Connection = struct {
    version: u32 = undefined,
    is_server: bool,
    state: State = .first_flight,
    allocator: std.mem.Allocator,

    // Connection IDs
    dcid: [packet.CONNECTION_ID_MAX_SIZE]u8 = @splat(0),
    dcid_len: u8 = 0,
    scid: [packet.CONNECTION_ID_MAX_SIZE]u8 = @splat(0),
    scid_len: u8 = 0,

    // TLS 1.3 handshake (null if not configured with TlsConfig)
    /// Heap-allocated: the handshake state is ~52 KB, which by value made it
    /// the single largest member of Connection. A client keeps it to read
    /// NewSessionTicket after the handshake; a server, which has nothing left
    /// to read, lets it go once the handshake completes (`releaseHandshake`).
    tls13_hs: ?*tls13.Tls13Handshake = null,
    /// RFC 8446 §7.5's exporter master secret, kept past the handshake's
    /// release for `exportKeyingMaterial`. Null until the handshake has it.
    exporter_secret: ?[32]u8 = null,
    /// What a released handshake leaves for `negotiatedAlpn`, `serverName`,
    /// `peerCertificate` and `clientAuth`.
    alpn_buf: [32]u8 = undefined,
    alpn_len: u8 = 0,
    server_name: ?[]u8 = null,
    peer_cert: ?[]u8 = null,
    client_auth: ?*const tls13.ClientAuth = null,
    fp: ?ja4.Ja4 = null,

    // Network paths: the one in use, and a candidate, which may be none: all
    // zeroes. What is sent to that is what it takes to know whether the peer
    // is there, and only once it has answered do we go there.
    paths: [2]NetworkPath = .{ std.mem.zeroes(NetworkPath), std.mem.zeroes(NetworkPath) },
    active_path_idx: u8 = 0,
    path_initialized: bool = false,
    /// The path the datagram `send` has just returned goes by, if it is not
    /// the active one. See `peerAddress`.
    probed_path: ?u8 = null,
    /// What paths since replaced had sent and received, for `getStats`.
    past_bytes_sent: u64 = 0,
    past_bytes_received: u64 = 0,

    // Packet number spaces and crypto
    pkt_num_spaces: [3]packet.PacketNumSpace = .{
        packet.PacketNumSpace{},
        packet.PacketNumSpace{},
        packet.PacketNumSpace{},
    },

    // New subsystems
    pkt_handler: ack_handler.PacketHandler = undefined,
    /// Reused by every ACK frame: a fresh one regrew its lists each time.
    ack_result: ack_handler.AckResult = .{},
    cc: congestion.Cubic = congestion.Cubic.init(),
    /// The largest window the connection has had, which sizes the record
    /// limit: a migration resets the window while the old path's packets
    /// are still held.
    max_send_window: u64 = 0,
    pacer: congestion.Pacer = congestion.Pacer.init(),
    conn_flow_ctrl: flow_control.ConnectionFlowController = undefined,
    streams: stream_mod.StreamsMap = undefined,
    crypto_streams: crypto_stream.CryptoStreamManager = undefined,
    packer: packet_packer.PacketPacker = undefined,

    // Transport parameters
    local_params: transport_params.TransportParams = .{},
    peer_params: ?transport_params.TransportParams = null,

    // Pending control frames queue
    pending_frames: frame_mod.PendingFrameQueue = .{},
    /// Frames the peer must see that found `pending_frames` full. Moved over
    /// before each send; bounded by what we have in flight or have issued.
    control_retry: std.ArrayListUnmanaged(frame_mod.PendingControlFrame) = .empty,

    // Pool of peer-issued connection IDs for migration
    peer_cid_pool: ConnectionIdPool = .{},
    /// Sequence numbers we have sent RETIRE_CONNECTION_ID for and the peer
    /// has not yet acknowledged. Capped at twice our
    /// active_connection_id_limit; a peer pushing past it gets
    /// CONNECTION_ID_LIMIT_ERROR.
    retiring_cids: std.ArrayListUnmanaged(u64) = .empty,

    // Pool of locally-issued connection IDs (RFC 9000 §5.1)
    local_cid_pool: LocalCidPool = .{},

    // Static key for deterministic stateless reset tokens (RFC 9000 §10.3)
    static_reset_key: [16]u8 = @splat(0),

    // QUIC-LB CID encoding config (server-side, for load balancer routing)
    quic_lb_config: ?quic_lb.Config = null,

    // Key update manager for 1-RTT key rotation (RFC 9001 Section 6)
    key_update: ?quic_crypto.KeyUpdateManager = null,

    // Whether PMTUD is disabled
    disable_pmtud: bool = false,

    // Keep-alive: computed interval in nanoseconds (0 = disabled)
    keep_alive_interval_ns: i64 = 0,
    // True after a keep-alive PING has been sent; reset on packet receipt
    keep_alive_ping_sent: bool = false,
    // When true, the connection will close as soon as all stream data has been
    // sent and acknowledged, or after too many idle PTO cycles.
    close_when_idle: bool = false,
    // Counter for consecutive PTO fires with no data to send.
    // Unlike pto_count, this is NOT reset by received ACKs.
    idle_pto_count: u32 = 0,

    // Path MTU Discovery (DPLPMTUD, RFC 8899)
    mtu_discoverer: mtu_mod.MtuDiscoverer = .{},
    /// The last MAX_STREAM_DATA scan stopped early on a full frame queue.
    window_scan_pending: bool = false,
    /// Where a burst (`beginBurst`) stands with its one flow-control scan.
    burst: enum { off, fresh, scanned } = .off,

    // HANDSHAKE_DONE delivery tracking (server only)
    // True from handshake completion until the client ACKs a packet carrying HANDSHAKE_DONE.
    // Used to re-arm packer.send_handshake_done on PTO/loss retransmission.
    handshake_done_pending: bool = false,

    // QUIC DATAGRAM support (RFC 9221)
    datagram_recv_queue: DatagramQueue = .{},
    datagram_send_queue: DatagramQueue = .{},
    /// The peer takes datagrams, so we may send them. What we take ourselves
    /// is `local_params`' business: neither side's word covers the other's
    /// direction (RFC 9221 §3).
    datagrams_enabled: bool = false,

    // Connection-level statistics counters
    total_packets_sent: u64 = 0,
    total_packets_received: u64 = 0,
    total_packets_lost: u64 = 0,
    datagrams_dropped_incoming: u64 = 0,
    datagrams_lost_outgoing: u64 = 0,

    /// Optional zero-copy datagram callback. When set, incoming DATAGRAM frames
    /// are delivered directly during packet processing (inside recv()) instead of
    /// being copied to the ring buffer. The data slice points into the decrypted
    /// packet buffer and is only valid for the duration of the callback.
    /// This eliminates 2 memcpy operations per datagram on the receive path.
    datagram_recv_callback: ?*const fn (data: []const u8, ctx: ?*anyopaque) void = null,
    datagram_recv_ctx: ?*anyopaque = null,

    /// A frame arrived that the layers above may act on: anything but the
    /// transport's own ACK, PADDING, PING, CID and path bookkeeping, or a
    /// DATAGRAM, which is handed to `datagram_recv_callback` or waits for
    /// `peekDatagram`. The loops poll a connection's protocol layers only on
    /// this, a datagram or the application's say-so (`ConnEntry.needs_poll`),
    /// and clear it then.
    app_frames: bool = false,

    // draft-ietf-quic-ack-frequency
    ack_freq_send_seq: u64 = 0, // > 0 once we asked: IMMEDIATE_ACK is then ours to send
    ack_freq_wanted: bool = false, // ConnectionConfig.request_ack_frequency, on a server

    // 0-RTT (early data) keys
    early_data_open: ?quic_crypto.Open = null, // Server: decrypt 0-RTT packets
    early_data_seal: ?quic_crypto.Seal = null, // Client: encrypt 0-RTT packets

    // Packets received before the keys for their encryption level were
    // available. Buffered (not dropped) and replayed once a read key is
    // installed. See UndecryptablePackets above.
    undecryptable: UndecryptablePackets = .{},
    pending_replay_undecryptable: bool = false,
    replaying_undecryptable: bool = false,

    // Session ticket received from server (readable by application)
    session_ticket: ?tls13.SessionTicket = null,

    // Client: the ticket 0-RTT was sent with, for the limits it goes by (RFC 9000 §7.4.1)
    remembered_params: ?tls13.SessionTicket = null,

    // NEW_TOKEN received from server (client stores for reuse in future connections)
    new_token_buf: [packet.TOKEN_MAX_LEN]u8 = @splat(0),
    new_token_len: u8 = 0,

    // Token key for NEW_TOKEN generation (server, shared with retry_token_key)
    token_key: [16]u8 = @splat(0),

    // ECN validation: peer-reported ECN counts from ACK_ECN frames (RFC 9000 §13.4.2.1)
    // Track per-space to detect increases; only Application space matters in practice
    peer_ecn_ect0: [3]u64 = .{ 0, 0, 0 },
    peer_ecn_ect1: [3]u64 = .{ 0, 0, 0 },
    peer_ecn_ce: [3]u64 = .{ 0, 0, 0 },

    // ECN validation state machine (RFC 9000 §13.4.2.1)
    ecn_validator: ecn.EcnValidator = .{},

    // Connection state
    got_peer_conn_id: bool = false,
    /// Sequence number of our CID the 1-RTT packet being processed came on,
    /// which the peer may not retire in that packet (RFC 9000 §19.16). Looked
    /// up only ahead of a RETIRE_CONNECTION_ID frame.
    current_dcid_seq: ?u64 = null,
    /// The SCID of the first long-header packet from the peer that
    /// decrypted: what initial_source_connection_id must name (RFC 9000 §7.3).
    peer_initial_scid: [packet.CONNECTION_ID_MAX_SIZE]u8 = undefined,
    peer_initial_scid_len: u8 = 0,
    /// Client: the SCID of the Retry we followed, for retry_source_connection_id.
    retry_scid: [packet.CONNECTION_ID_MAX_SIZE]u8 = undefined,
    retry_scid_len: u8 = 0,
    peer_max_cid_seq: u64 = 0,
    active_cid_seq: u64 = 0,
    /// Sequence number of the peer CID we send to; 0 is the handshake DCID.
    dcid_seq: u64 = 0,
    local_err: ?ConnectionError = null,
    /// The peer ended the connection with a stateless reset (RFC 9000 §10.3).
    received_stateless_reset: bool = false,
    handshake_confirmed: bool = false,
    spin_bit: bool = false, // Spin bit for passive RTT measurement (RFC 9000 §17.4)
    largest_pn_received: ?u64 = null, // Tracks largest 1-RTT PN for spin bit toggling
    enable_v2: bool = false, // Compatible Version Negotiation (RFC 9368/9369)
    /// The client has moved to the server's negotiated version; it moves once.
    version_negotiated: bool = false,
    // DCID used for initial key derivation (needed for v2 re-derivation)
    initial_dcid_buf: [packet.CONNECTION_ID_MAX_SIZE]u8 = @splat(0),
    initial_dcid_len: u8 = 0,

    // QLOG structured logging (optional, enabled via QLOGDIR)
    qlog_writer: ?qlog.QlogWriter = null,

    // PTO probe pending — bypass congestion control for one packet (RFC 9002 §6.2.4)
    pto_probe_pending: u2 = 0,

    // Connection close state (RFC 9000 Section 10)
    closing_start_time: i64 = 0,
    /// Ends the closing or draining period sooner than 3x PTO: a handshake
    /// that never finished keeps its deadline, and an owner about to give up
    /// its socket sets its own.
    closing_limit: i64 = std.math.maxInt(i64),
    /// A close `closeBy` scheduled, made when `at` comes unless one came first.
    close_deadline: ?struct { at: i64, code: u64 } = null,
    close_pkt_buf: [1500]u8 = undefined,
    close_pkt_len: u16 = 0,
    needs_close_retransmit: bool = false,
    /// Packets received while closing. The close is resent only when this
    /// reaches a power of two, so a peer (or a spoofer) cannot make us
    /// answer each packet 1:1 (RFC 9000 10.2.1).
    close_trigger_count: u64 = 0,

    // Retry state (client-side)
    odcid_buf: [packet.CONNECTION_ID_MAX_SIZE]u8 = @splat(0),
    odcid_len: u8 = 0,
    retry_received: bool = false,
    /// What our Initials carry: a token from NEW_TOKEN, then a Retry's.
    /// Allocated, as `connect` returns the connection by value.
    initial_token: []u8 = &.{},

    // Timing
    last_packet_received_time: i64 = 0,
    last_packet_sent_time: i64 = 0,
    /// When the first ack-eliciting packet since the peer was last heard
    /// from went out. RFC 9000 §10.1 restarts the idle timer there, and at
    /// no later send.
    idle_restart_sent: ?i64 = null,
    creation_time: i64 = 0,
    idle_timeout_ns: i64 = 30_000_000_000, // 30s default
    handshake_timeout_ns: i64 = 10_000_000_000,

    /// Builds the connection in place — see connectInto for why.
    pub fn acceptInto(
        conn: *Connection,
        allocator: std.mem.Allocator,
        header: packet.Header,
        local: posix.sockaddr.storage,
        remote: posix.sockaddr.storage,
        comptime is_server: bool,
        config: ConnectionConfig,
        tls_config: ?tls13.TlsConfig,
        odcid: ?[]const u8,
        retry_scid: ?[]const u8,
    ) !void {
        // A 1-RTT packet carries no SCID to answer to. A long header's may be
        // empty (RFC 9000 §5.1) — Safari's is — so test the type, not the length.
        if (is_server and header.packet_type == .one_rtt) return error.PacketError;

        var initial_path = NetworkPath.init(local, remote, true);
        // If Retry was used, the path is already validated
        if (odcid != null) {
            initial_path.is_validated = true;
        }
        const now: i64 = @intCast(sys.nanoTimestamp());

        conn.* = Connection{
            .allocator = allocator,
            .pending_frames = .{ .allocator = allocator },
            .version = header.version,
            .is_server = is_server,
            .paths = .{ initial_path, std.mem.zeroes(NetworkPath) },
            .path_initialized = true,
            .creation_time = now,
            .last_packet_received_time = now,

            // Initialize new subsystems
            .pkt_handler = ack_handler.PacketHandler.init(allocator),
            .conn_flow_ctrl = flow_control.ConnectionFlowController.init(
                config.initial_max_data,
                6 * 1024 * 1024, // 6MB max
            ),
            .streams = stream_mod.StreamsMap.init(allocator, is_server),
            .crypto_streams = crypto_stream.CryptoStreamManager.init(allocator),
        };
        errdefer conn.deinit();

        // Set connection IDs:
        // Server: dcid = client's SCID (for sending TO client), scid = our generated CID
        // Client: dcid = header.dcid, scid = header.scid
        if (is_server) {
            conn.dcid_len = @intCast(header.scid.len);
            @memcpy(conn.dcid[0..header.scid.len], header.scid);
            if (config.quic_lb) |lb_config| {
                // Use QUIC-LB encoded CID for load balancer routing
                const scid_len = quic_lb.cidLength(&lb_config);
                conn.scid_len = scid_len;
                quic_lb.generateCid(&lb_config, conn.scid[0..scid_len]);
                conn.quic_lb_config = lb_config;
            } else {
                conn.scid_len = 8;
                generateConnectionId(conn.scid[0..8]);
            }
            // header.scid is not decrypted yet: the first packet that is sets it.
            conn.peer_cid_pool.setInitial(header.scid);
        } else {
            conn.dcid_len = @intCast(header.dcid.len);
            @memcpy(conn.dcid[0..header.dcid.len], header.dcid);
            conn.peer_cid_pool.setInitial(header.dcid);
            conn.scid_len = @intCast(header.scid.len);
            @memcpy(conn.scid[0..header.scid.len], header.scid);
        }

        if (config.static_reset_key) |k| {
            conn.static_reset_key = k;
        } else {
            sys.randomBytes(&conn.static_reset_key);
        }

        // Register initial SCID in local CID pool with deterministic token
        conn.local_cid_pool.registerInitialCid(conn.scid[0..conn.scid_len], conn.static_reset_key);

        // Its CID and token are this client's alone: a token ends a connection.
        var preferred: ?transport_params.PreferredAddress = if (is_server) config.preferred_address else null;
        if (preferred) |*pref| {
            const own = conn.issueLocalCid().?; // sequence number 1 (RFC 9000 §5.1.1)
            pref.cid_buf = own.cid_buf;
            pref.cid_len = own.cid_len;
            pref.stateless_reset_token = own.stateless_reset_token;
        }

        // For Retry: use the original DCID (before Retry) for the transport param
        const tp_odcid: ?[]const u8 = odcid orelse (if (is_server) header.dcid else null);

        // Server SHOULD include stateless_reset_token for the initial SCID (RFC 9000 §18.2)
        const reset_token: ?[16]u8 = if (is_server) conn.local_cid_pool.entries[0].stateless_reset_token else null;

        // Build transport params AFTER CIDs are stored in conn (to avoid dangling slices)
        var local_params: transport_params.TransportParams = .{
            .original_destination_connection_id = if (tp_odcid) |c| .init(c) else null,
            .initial_source_connection_id = .init(conn.scid[0..conn.scid_len]),
            .retry_source_connection_id = if (retry_scid) |c| .init(c) else null,
            .stateless_reset_token = reset_token,
            .max_idle_timeout = config.max_idle_timeout,
            .initial_max_data = config.initial_max_data,
            .initial_max_stream_data_bidi_local = config.initial_max_stream_data_bidi_local,
            .initial_max_stream_data_bidi_remote = config.initial_max_stream_data_bidi_remote,
            .initial_max_stream_data_uni = config.initial_max_stream_data_uni,
            .initial_max_streams_bidi = config.initial_max_streams_bidi,
            .initial_max_streams_uni = config.initial_max_streams_uni,
            .max_datagram_frame_size = config.max_datagram_frame_size,
            .reset_stream_at = true,
            .max_ack_delay = config.max_ack_delay,
            .min_ack_delay = minAckDelayUs(config.max_ack_delay),
            .preferred_address = preferred,
        };

        // RFC 9368: Include version_information transport parameter when v2 is enabled
        if (config.enable_v2) {
            local_params.version_info_chosen = header.version; // v1 for client, may be updated by server
            local_params.version_info_available = .{ protocol.QUIC_V2, protocol.QUIC_V1, 0, 0, 0, 0, 0, 0 };
            local_params.version_info_available_count = 2;
        }

        conn.local_params = local_params;
        conn.applyAckConfig(config);
        conn.enable_v2 = config.enable_v2;
        conn.disable_pmtud = config.disable_pmtud;

        // Compute keep-alive interval: clamp to idle_timeout/2
        if (config.keep_alive_period > 0) {
            const ka_ns: i64 = @intCast(config.keep_alive_period * 1_000_000);
            conn.keep_alive_interval_ns = @min(ka_ns, @divTrunc(conn.idle_timeout_ns, 2));
        }
        conn.close_when_idle = config.close_when_idle;

        // Initialize TLS 1.3 handshake if config provided
        if (tls_config) |tc| {
            var tc_versioned = tc;
            tc_versioned.quic_version = conn.version;
            const hs = try allocator.create(tls13.Tls13Handshake);
            if (is_server)
                tls13.Tls13Handshake.initServerInto(hs, tc_versioned, local_params)
            else
                tls13.Tls13Handshake.initClientInto(hs, tc_versioned, local_params);
            hs.allocator = allocator;
            conn.tls13_hs = hs;
        }

        // Store the DCID used for initial key derivation (needed for v2 re-derivation)
        conn.initial_dcid_len = @intCast(header.dcid.len);
        @memcpy(conn.initial_dcid_buf[0..header.dcid.len], header.dcid);

        // Set up initial crypto keys (always use header.dcid for key derivation)
        try conn.pkt_num_spaces[@backingInt(packet.Epoch.initial)].setupInitial(
            header.dcid,
            header.version,
            is_server,
        );

        // Initialize the packet packer
        conn.packer = packet_packer.PacketPacker.init(
            allocator,
            is_server,
            conn.scid[0..conn.scid_len],
            conn.dcid[0..conn.dcid_len],
            header.version,
        );

        if (preferred != null) conn.packer.cid_seq_sent = 1; // in the transport parameters

        // Initialize QLOG if configured
        if (config.qlog_dir) |dir| {
            const qlog_odcid = if (odcid) |o| o else header.dcid;
            conn.qlog_writer = .init(allocator, dir, qlog_odcid, is_server);
            conn.qlog_writer.?.connectionStarted(now);
            if (conn.paths[0].is_validated) conn.openQlog();
        }

        // Set token key for NEW_TOKEN generation (server)
        if (config.token_key) |tk| {
            conn.token_key = tk;
        }

        // Configure stream limits
        conn.streams.setMaxIncomingStreams(
            config.initial_max_streams_bidi,
            config.initial_max_streams_uni,
        );
        conn.streams.local_max_stream_data_bidi_local = config.initial_max_stream_data_bidi_local;
        conn.streams.local_max_stream_data_bidi_remote = config.initial_max_stream_data_bidi_remote;
        conn.streams.local_max_stream_data_uni = config.initial_max_stream_data_uni;

        // Set initial send window from connection flow control
        conn.conn_flow_ctrl.base.send_window = config.initial_max_data;

        if (config.max_idle_timeout > 0) {
            conn.idle_timeout_ns = idleTimeoutNs(config.max_idle_timeout);
        }
        conn.handshake_timeout_ns = idleTimeoutNs(config.handshake_timeout);

        // Resize datagram queues if configured larger than default
        conn.datagram_recv_queue.max_items = config.datagram_queue_capacity;
        conn.datagram_send_queue.max_items = config.datagram_queue_capacity;
        conn.packer.datagrams_first = config.datagrams_before_streams;
    }

    /// Convenience wrapper for callers with stack to spare.
    pub fn accept(
        allocator: std.mem.Allocator,
        header: packet.Header,
        local: posix.sockaddr.storage,
        remote: posix.sockaddr.storage,
        comptime is_server: bool,
        config: ConnectionConfig,
        tls_config: ?tls13.TlsConfig,
        odcid: ?[]const u8,
        retry_scid: ?[]const u8,
    ) !Connection {
        var conn: Connection = undefined;
        try acceptInto(&conn, allocator, header, local, remote, is_server, config, tls_config, odcid, retry_scid);
        return conn;
    }

    /// Holds 1-RTT ACKs to the max_ack_delay the transport parameters
    /// advertise, with `config`'s byte threshold.
    fn applyAckConfig(self: *Connection, config: ConnectionConfig) void {
        const app = &self.pkt_handler.recv[@backingInt(ack_handler.EncLevel.application)];
        app.max_ack_delay_ns = @as(i64, config.max_ack_delay) * std.time.ns_per_ms;
        app.ack_bytes_threshold = config.ack_bytes_threshold;
        self.ack_freq_wanted = self.is_server and config.request_ack_frequency;
    }

    /// Asks the peer to acknowledge less often (draft-ietf-quic-ack-frequency
    /// 4), and to hold an ACK for as long as we hold ours: `max_ack_delay` is
    /// set to outlast the wait for the next packet it can ride on, and a peer
    /// that sends at our pace waits as long for its own.
    fn requestAckFrequency(self: *Connection) void {
        const peer = self.peer_params orelse return;
        if (peer.min_ack_delay == null) return;
        const delay_ms = @max(peer.max_ack_delay, self.local_params.max_ack_delay);
        // Our PTO allows for it from now on (7): never less than what is in force.
        const rtt = &self.pkt_handler.rtt_stats;
        rtt.max_ack_delay = @max(rtt.max_ack_delay, @as(i64, @intCast(delay_ms)) * std.time.ns_per_ms);
        self.pushReliable(.{
            .ack_frequency = .{
                .sequence_number = self.ack_freq_send_seq,
                .ack_eliciting_threshold = ACK_FREQUENCY_THRESHOLD,
                // Never under its min_ack_delay, which may not exceed it.
                .request_max_ack_delay = delay_ms * std.time.us_per_ms,
                .reordering_threshold = 1,
            },
        });
        self.ack_freq_send_seq += 1;
    }

    fn openQlog(self: *Connection) void {
        const ql = if (self.qlog_writer) |*w| w else return;
        if (ql.open()) return;
        ql.deinit();
        self.qlog_writer = null;
    }

    pub fn deinit(self: *Connection) void {
        if (self.tls13_hs) |hs| {
            hs.deinit();
            self.allocator.destroy(hs);
            self.tls13_hs = null;
        }
        inline for (.{ "key_update", "exporter_secret", "early_data_open", "early_data_seal", "session_ticket", "remembered_params" }) |name| wipe(&@field(self, name));
        for (&self.pkt_num_spaces) |*space| {
            wipe(&space.crypto_open);
            wipe(&space.crypto_seal);
        }
        if (self.server_name) |name| self.allocator.free(name);
        self.server_name = null;
        if (self.peer_cert) |cert| self.allocator.free(cert);
        self.peer_cert = null;
        self.allocator.free(self.initial_token);
        self.initial_token = &.{};
        if (self.qlog_writer) |*ql| {
            const now: i64 = @intCast(sys.nanoTimestamp());
            ql.connectionClosed(now, "application", 0);
            ql.deinit();
            self.qlog_writer = null;
        }
        self.ack_result.deinit(self.allocator); // its packets are pkt_handler's
        self.pkt_handler.deinit();
        self.streams.deinit();
        self.crypto_streams.deinit();
        self.undecryptable.reset(self.allocator);
        self.pending_frames.deinit();
        self.datagram_recv_queue.deinitQueue(self.allocator);
        self.datagram_send_queue.deinitQueue(self.allocator);
        self.control_retry.deinit(self.allocator);
        self.retiring_cids.deinit(self.allocator);
    }

    /// Handle a Version Negotiation packet (RFC 9000 §6.2, client only).
    /// Since we support Compatible Version Negotiation (RFC 9368), VN packets
    /// indicate the server doesn't support any of our versions — close the connection.
    fn handleVersionNegotiation(self: *Connection, header: *const packet.Header, fbs: anytype) void {
        // RFC 9000 §6.2: A client MUST discard VN if it has already received and
        // successfully processed any packet, including an earlier VN.
        if (self.state != .first_flight) return;

        // Validate: the VN's DCID must match our SCID, and SCID must match our DCID
        if (!std.mem.eql(u8, header.dcid, self.scid[0..self.scid_len])) return;
        if (!std.mem.eql(u8, header.scid, self.dcid[0..self.dcid_len])) return;

        // Read listed versions from the remaining bytes
        const remaining = fbs.buffer.len - fbs.seek;
        if (remaining < 4 or remaining % 4 != 0) return;

        const version_data = fbs.buffer[fbs.seek..];
        const version_count = remaining / 4;

        // Check if any listed version is one we support (skip reserved versions)
        var has_supported = false;
        var i: usize = 0;
        while (i < version_count) : (i += 1) {
            const v = std.mem.readInt(u32, version_data[i * 4 ..][0..4], .big);
            if (protocol.isSupportedVersion(v)) {
                has_supported = true;
                break;
            }
        }

        if (has_supported) {
            // The server lists a version we support but sent VN anyway.
            // This shouldn't happen with compatible VN — possible downgrade attack.
            // RFC 9000 §6.2: "A client MUST discard a Version Negotiation packet
            // that lists the QUIC version selected by the client."
            std.log.warn("VN packet lists our version — possible downgrade attack, ignoring", .{});
            return;
        }

        // No compatible version — close the connection
        std.log.info("VN: server does not support any of our versions, closing", .{});
        self.closeWithTransportError(@backingInt(TransportError.version_negotiation_error), 0, "Version negotiation failed");
    }

    /// Handle a Retry packet (client only).
    /// Verifies the integrity tag, saves ODCID, re-derives Initial keys with new DCID,
    /// and resets crypto stream so the same ClientHello is re-sent.
    pub fn handleRetryPacket(self: *Connection, header: *const packet.Header, raw_packet: []const u8) !void {
        // Only accept one Retry, only before handshake progresses
        if (self.retry_received or self.state != .first_flight) {
            std.log.warn("ignoring Retry: retry_received={}, state={}", .{ self.retry_received, @backingInt(self.state) });
            return;
        }

        // RFC 9000 §17.2.5.2: discard one with no token or naming our own
        // DCID; and one whose token we cannot echo back is no use either.
        // Checked before anything is committed.
        const odcid = self.odcid_buf[0..self.odcid_len]; // the DCID we first sent to
        const token = header.token orelse &.{};
        if (token.len == 0 or token.len > packet.MAX_INITIAL_TOKEN or std.mem.eql(u8, header.scid, odcid)) {
            std.log.warn("discarding Retry: token_len={d}", .{token.len});
            return;
        }
        if (!(packet.verifyRetryIntegrity(raw_packet, odcid, self.version) catch false)) {
            std.log.warn("Retry integrity tag verification failed", .{});
            return;
        }
        try self.setInitialToken(token);

        self.setHandshakeDcid(header.scid);
        @memcpy(self.retry_scid[0..header.scid.len], header.scid);
        self.retry_scid_len = @intCast(header.scid.len);

        // Re-derive Initial keys with the new DCID (Retry SCID)
        try self.pkt_num_spaces[0].setupInitial(
            self.dcid[0..self.dcid_len],
            self.version,
            false, // client
        );

        // Reset packet number so the next Initial starts from 0
        self.pkt_num_spaces[0].next_packet_number = 0;

        // Reset the crypto stream send offset to re-send the same ClientHello
        self.crypto_streams.getStream(0).resetSendOffset();

        self.retry_received = true;
        self.got_peer_conn_id = false; // will pick up server's SCID from ServerHello

        std.log.info("Retry handled: new DCID={any}, token_len={d}", .{
            self.dcid[0..self.dcid_len],
            token.len,
        });
    }

    /// Has our Initials carry `token`, of `packet.MAX_INITIAL_TOKEN` at most.
    fn setInitialToken(self: *Connection, token: []const u8) !void {
        const own = try self.allocator.dupe(u8, token);
        self.allocator.free(self.initial_token);
        self.initial_token = own;
        self.packer.initial_token = own;
    }

    /// Decrypt and process a single 0-RTT packet (early data). Caller must
    /// have `early_data_open` installed. Does not advance the handshake.
    fn processZeroRttPacket(self: *Connection, header: *packet.Header, fbs: anytype, info: RecvInfo) !void {
        std.log.debug("recv: processing 0-RTT packet (early data)", .{});
        // 0-RTT uses pkt_num_spaces[2] (application) for PN tracking
        var space = self.pkt_num_spaces[2];
        const saved_open = space.crypto_open;
        space.crypto_open = self.early_data_open.?;
        const payload = packet.decrypt(header, fbs, &space) catch |err| {
            std.log.debug("dropping a 0-RTT packet that doesn't open: {}", .{err});
            space.crypto_open = saved_open;
            return error.InvalidPacket;
        };
        space.crypto_open = saved_open;

        if (payload.len == 0) {
            self.closeWithTransportError(@backingInt(TransportError.protocol_violation), 0, "empty packet payload");
            return error.InvalidPacket;
        }
        // RFC 9000 §17.2: reserved bits MUST be zero after header protection removal
        if (header.reserved_bits_set) {
            self.closeWithTransportError(@backingInt(TransportError.protocol_violation), 0, "reserved header bits are non-zero");
            return error.ProtocolViolation;
        }

        const now: i64 = @intCast(sys.nanoTimestamp());
        self.total_packets_received += 1;
        // RFC 9000 §12.3: a replay is dropped, and restarts no timer.
        if (self.pkt_handler.recv[2].isDuplicate(header.packet_number)) return;
        self.last_packet_received_time = now;
        self.idle_restart_sent = null;
        self.keep_alive_ping_sent = false;

        // Process 0-RTT frames (STREAM, DATAGRAM etc. - no CRYPTO or HANDSHAKE_DONE)
        var remaining = payload;
        var ack_eliciting = false;
        var challenge: ?[8]u8 = null;
        while (remaining.len > 0) {
            if (remaining[0] == 0x00) {
                remaining = remaining[frame_mod.paddingLen(remaining)..];
                continue;
            }
            var frame_len: usize = undefined;
            const frame = Frame.parseSized(remaining, &frame_len) catch {
                self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), 0, "frame encoding error");
                return error.ProtocolViolation;
            };
            // Enforce frame-in-correct-space (RFC 9000 §12.5)
            if (!frame.isAllowedIn(.zero_rtt)) {
                self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.crypto), "frame not allowed in 0-RTT");
                return error.ProtocolViolation;
            }
            if (frame.isAckEliciting()) ack_eliciting = true;
            if (frame == .path_challenge) challenge = frame.path_challenge;
            try self.processFrame(&frame, .application, now);
            if (self.state == .closing) break; // as in `recv`
            remaining = remaining[frame_len..];
        }
        try self.followPeer(&info, false, challenge, now);
        try self.pkt_handler.onPacketReceived(.application, header.packet_number, ack_eliciting, now, info.ecn, payload.len);
        if (header.packet_number + 1 > self.pkt_num_spaces[2].next_packet_number) {
            self.pkt_num_spaces[2].next_packet_number = header.packet_number + 1;
        }
        if (self.state == .first_flight) self.state = .handshake;
    }

    /// The raw bytes of the packet currently being parsed, from its start to
    /// the end of its payload (excludes any coalesced packets that follow).
    /// Valid before decrypt() advances the stream.
    fn currentPacketBytes(header: *packet.Header, fbs: anytype) ?[]const u8 {
        const pkt_len = (fbs.seek - header.packet_start) +| header.remainder_len;
        if (pkt_len > fbs.buffer.len - header.packet_start) return null;
        return fbs.buffer[header.packet_start..][0..pkt_len];
    }

    /// Buffer a packet whose encryption-level keys aren't installed yet,
    /// instead of dropping it (RFC 9001 §4.1.4). No-op while replaying so a
    /// still-undecryptable packet is dropped rather than re-queued, and once
    /// connected: the keys missing then are the ones already dropped.
    fn bufferUndecryptable(self: *Connection, header: *packet.Header, fbs: anytype, info: RecvInfo, what: []const u8) void {
        if (self.replaying_undecryptable or self.state == .connected) return;
        const bytes = currentPacketBytes(header, fbs) orelse return;
        self.undecryptable.push(self.allocator, bytes, info);
        std.log.debug("recv: buffered undecryptable {s} packet ({d} bytes; {d} queued)", .{ what, bytes.len, self.undecryptable.count });
    }

    /// Replay packets that were buffered because their keys weren't installed
    /// yet (RFC 9001 §4.1.4; mirrors quic-go's undecryptablePacketsToProcess).
    /// Called from recv() after advanceHandshake() returns, never re-entrantly
    /// from inside the handshake action loop. The `replaying_undecryptable`
    /// guard makes recv() drop (not re-queue) anything still undecryptable.
    fn replayUndecryptable(self: *Connection) void {
        const n = self.undecryptable.count;
        if (n == 0) return;
        std.log.debug("replaying {d} buffered undecryptable packet(s)", .{n});
        // Taken out first: a replayed packet may finish the handshake, and
        // that resets the queue under us.
        var queue = self.undecryptable;
        self.undecryptable = .{};
        defer queue.reset(self.allocator);
        const held = queue.held.?;
        self.replaying_undecryptable = true;
        defer self.replaying_undecryptable = false;
        for (held.off[0..n], held.plen[0..n], held.info[0..n]) |off, len, info| {
            var rinfo = info;
            rinfo.datagram_size = 0; // counted when it came
            rinfo.now = null; // read long before
            var rfbs = io.fixedBufferStream(held.buf[off..][0..len]);
            var h = packet.Header.parse(&rfbs, self.scid_len) catch continue;
            self.recv(&h, &rfbs, rinfo) catch continue;
        }
    }

    /// Replay buffered packets if a read key was just installed. Safe to call
    /// after any advanceHandshake(); the guard prevents nested replay.
    fn drainUndecryptableIfPending(self: *Connection) void {
        if (self.pending_replay_undecryptable and !self.replaying_undecryptable) {
            self.pending_replay_undecryptable = false;
            self.replayUndecryptable();
        }
    }

    /// The path a datagram came by, if we have one there. A client's own
    /// address can change without its knowing: only the server's tells.
    fn pathOf(self: *Connection, info: *const RecvInfo) ?*NetworkPath {
        for ([_]u8{ self.active_path_idx, 1 - self.active_path_idx }) |i| {
            const path = &self.paths[i];
            if (!sockaddrEql(&info.from, &path.peer_addr)) continue;
            if (!self.is_server or sockaddrEql(&info.to, &path.local_addr)) return path;
        }
        return null;
    }

    /// Count a datagram for the address it came from, if we have a path there:
    /// RFC 9000 §8.1 counts every one meant for this connection, whatever is
    /// in it, before it proves anything.
    fn creditPath(self: *Connection, info: RecvInfo) void {
        if (self.pathOf(&info)) |path| path.bytes_received += info.datagram_size;
    }

    /// Close for want of memory: something the peer sent, or must hear, is
    /// lost. It takes what we acknowledged for handled, and would wait for the
    /// rest. For the layers above too.
    pub fn outOfMemory(self: *Connection) void {
        self.closeWithTransportError(@backingInt(TransportError.internal_error), 0, "out of memory");
    }

    /// Process a received packet.
    pub fn recv(self: *Connection, header: *packet.Header, fbs: anytype, info: RecvInfo) !void {
        self.probed_path = null;
        self.recvPacket(header, fbs, info) catch |err| {
            if (err == error.OutOfMemory) self.outOfMemory();
            return err;
        };
    }

    fn recvPacket(self: *Connection, header: *packet.Header, fbs: anytype, info: RecvInfo) !void {
        // Guard: don't process packets in terminal states (RFC 9000 §10)
        if (self.state == .terminated) return;
        if (self.state == .draining) {
            self.last_packet_received_time = @intCast(sys.nanoTimestamp());
            return;
        }
        self.creditPath(info);
        if (self.state == .closing) {
            self.close_trigger_count += 1;
            if (std.math.isPowerOfTwo(self.close_trigger_count)) self.needs_close_retransmit = true;
            self.last_packet_received_time = @intCast(sys.nanoTimestamp());
            return;
        }

        // RFC 9000 §9: a client initiates every migration, so a packet from a
        // server address it isn't using or asking is not the server's.
        if (!self.is_server and self.path_initialized and self.pathOf(&info) == null) return;

        // Intercept Retry packets before normal processing (client only)
        if (header.packet_type == .retry) {
            if (!self.is_server) {
                try self.handleRetryPacket(header, fbs.buffer[header.packet_start..fbs.buffer.len]);
            }
            return;
        }

        // RFC 9000 §6.2: Handle Version Negotiation packets (client only)
        if (header.packet_type == .version_negotiation) {
            if (!self.is_server and !self.handshake_confirmed) {
                self.handleVersionNegotiation(header, fbs);
            }
            return;
        }

        const epoch = try packet.Epoch.fromPacketType(header.packet_type);
        std.log.debug("recv: packet_type={s}, epoch={s}", .{ @tagName(header.packet_type), @tagName(epoch) });

        // RFC 9368: the server's long header names the version it negotiated.
        // Initial keys come from public inputs, so the header proves nothing:
        // a client moves only for an Initial that opens under the new
        // version's keys, and only once.
        var prior: VersionState = undefined; // not an optional: null is 800 bytes zeroed per packet
        var switched = false;
        var opened = false;
        defer if (switched) {
            if (opened) {
                self.version_negotiated = true;
                self.early_data_seal = null; // 0-RTT never goes in this version (RFC 9369 §4.1)
            } else self.restoreVersion(prior);
        };
        if (!self.is_server and self.enable_v2 and header.version != 0 and header.version != self.version) {
            if (header.packet_type != .initial or self.version_negotiated or !protocol.isSupportedVersion(header.version)) return;
            prior = self.versionState();
            switched = true;
            try self.switchVersion(header.version);
        }

        // 0-RTT packets use the application PN space but with early data keys
        if (epoch == packet.Epoch.zero_rtt) {
            if (self.early_data_open == null) {
                // Buffer until the ClientHello is in (it may take several
                // Initials); replayed on early-data key install. Once it was
                // read without that, or got a retry, no keys will come.
                const hs = self.tls13_hs orelse return;
                if (hs.state == .server_wait_client_hello and !hs.hrr_seen) self.bufferUndecryptable(header, fbs, info, "0-RTT");
                return;
            }
            try self.processZeroRttPacket(header, fbs, info);
            try self.advanceHandshake();
            self.drainUndecryptableIfPending();
            return;
        }

        const enc_level = epochToEncLevel(epoch);
        const space_idx = @backingInt(enc_level);
        const space = &self.pkt_num_spaces[space_idx];
        const has_keys = space.crypto_open != null and space.crypto_seal != null;
        std.log.debug("recv: using space {d} ({s}), has_keys={}", .{ space_idx, @tagName(enc_level), has_keys });

        if (!has_keys) {
            // Keys for this level aren't installed yet (early Handshake/1-RTT,
            // e.g. reordering). Buffer rather than drop; replayed on key
            // install (RFC 9001 §4.1.4; quic-go undecryptablePackets).
            self.bufferUndecryptable(header, fbs, info, @tagName(enc_level));
            return;
        }

        // RFC 9001 §5.7: until the client's Finished, 1-RTT data comes from a
        // peer not yet authenticated. Held, and replayed once the handshake completes.
        if (self.is_server and enc_level == .application and self.state != .connected) {
            self.bufferUndecryptable(header, fbs, info, "pre-Finished 1-RTT");
            return;
        }

        // For 1-RTT packets with key update manager, use the appropriate key generation
        var payload: []u8 = undefined;
        var key_generation: quic_crypto.KeyUpdateManager.Generation = .current;
        if (epoch == .application and self.key_update != null) {
            // Decrypt using KeyUpdateManager: first do header unprotection with the
            // (unchanging) HP key, then select the right AEAD key based on key phase
            const result = packet.decryptWithKeyUpdate(header, fbs, space, &self.key_update.?) catch {
                // Dropped (RFC 9001 §6.3); the error lets the caller test for a stateless reset.
                return error.UndecryptablePacket;
            };
            payload = result.payload;
            key_generation = result.generation;
        } else {
            payload = packet.decrypt(header, fbs, space) catch {
                std.log.debug("silently dropping packet enc_level={s}", .{@tagName(enc_level)});
                // A short header ends the datagram, and may be a stateless reset.
                if (header.packet_type == .one_rtt) return error.UndecryptablePacket;
                return;
            };
        }
        opened = true;

        if (payload.len == 0) {
            self.closeWithTransportError(@backingInt(TransportError.protocol_violation), 0, "empty packet payload");
            return error.InvalidPacket;
        }

        // RFC 9000 §17.2, §17.3: reserved bits MUST be zero after header protection removal
        if (header.reserved_bits_set) {
            self.closeWithTransportError(@backingInt(TransportError.protocol_violation), 0, "reserved header bits are non-zero");
            return error.ProtocolViolation;
        }

        const now: i64 = info.now orelse sys.nanoTimestamp();

        // RFC 9000 §8.1: Receipt of a Handshake packet from the client confirms
        // address ownership (client derived keys → it processed our Initial).
        // Lift the anti-amplification limit immediately.
        if (self.is_server and epoch == .handshake and !self.paths[self.active_path_idx].is_validated) {
            self.paths[self.active_path_idx].is_validated = true;
            self.openQlog();
            std.log.debug("path validated via Handshake packet (amplification limit lifted)", .{});
        }

        // Handle key phase change for 1-RTT packets (RFC 9001 Section 6)
        if (epoch == .application) {
            if (self.key_update) |*ku| {
                const pto_ns = self.pkt_handler.rtt_stats.pto();
                switch (key_generation) {
                    .previous => {},
                    // Opened with the next keys: the peer updated, and our
                    // send keys MUST follow before we acknowledge (§6.2).
                    .next => {
                        ku.rollKeys();
                        self.packer.key_phase = ku.key_phase;
                        std.log.debug("key update: peer-initiated, new key_phase={}", .{ku.key_phase});
                        ku.onCurrentPacketOpened(header.packet_number, now, pto_ns);
                    },
                    .current => ku.onCurrentPacketOpened(header.packet_number, now, pto_ns),
                }
                ku.maybeDropPrevKeys(now);
            }
        }

        // Spin bit handling (RFC 9000 §17.4) for 1-RTT packets only
        if (epoch == .application) {
            const is_new_largest = self.largest_pn_received == null or header.packet_number > self.largest_pn_received.?;
            if (is_new_largest) {
                self.largest_pn_received = header.packet_number;
                if (self.is_server) {
                    // Server: reflect the spin bit from the client
                    self.spin_bit = header.spin_bit;
                } else {
                    // Client: invert the spin bit on each new largest PN
                    self.spin_bit = !header.spin_bit;
                }
                self.packer.spin_bit = self.spin_bit;
            }
        }

        self.total_packets_received += 1;

        // Check for duplicate
        if (self.pkt_handler.recv[@backingInt(enc_level)].isDuplicate(header.packet_number)) {
            return; // Duplicate, ignore
        }
        // RFC 9000 §10.1: only a packet processed restarts the idle timer; a
        // replay must not keep a dead connection alive.
        self.last_packet_received_time = now;
        self.idle_restart_sent = null;
        self.keep_alive_ping_sent = false;

        // The peer's SCID comes from its first long-header packet that
        // decrypts, and then holds: RFC 9000 §7.2 drops later packets naming
        // another, and §7.3 checks it against initial_source_connection_id.
        // (A server's accept() read it off a packet not yet decrypted.)
        if (header.packet_type != .one_rtt) {
            if (!self.got_peer_conn_id) {
                std.log.debug("recv: peer SCID={any}", .{header.scid});
                self.setHandshakeDcid(header.scid);
                @memcpy(self.peer_initial_scid[0..header.scid.len], header.scid);
                self.peer_initial_scid_len = @intCast(header.scid.len);
                self.got_peer_conn_id = true;
            } else if (!std.mem.eql(u8, header.scid, self.peer_initial_scid[0..self.peer_initial_scid_len])) {
                return;
            }
        }

        self.current_dcid_seq = null;

        // Process all frames from the decrypted payload
        var ack_eliciting = false;
        var has_non_probing = false;
        var challenge: ?[8]u8 = null;
        var remaining = payload;

        // Collect frames for QLOG
        var qlog_frames: [32]Frame = undefined;
        var qlog_frame_count: usize = 0;

        while (remaining.len > 0) {
            if (remaining[0] == 0x00) {
                remaining = remaining[frame_mod.paddingLen(remaining)..];
                continue;
            }

            var frame_len: usize = undefined;
            const frame = Frame.parseSized(remaining, &frame_len) catch |err| {
                std.log.warn("frame that can't be parsed, closing: {}", .{err});
                // RFC 9000 §12.4: frame encoding errors
                if (err == error.FrameEncodingError) {
                    self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), 0, "unknown or malformed frame type");
                } else {
                    self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), 0, "frame encoding error");
                }
                return error.ProtocolViolation;
            };

            std.log.debug("recv: parsed frame type={s}", .{@tagName(frame)});

            // Enforce frame-in-correct-space (RFC 9000 §12.5)
            if (!frame.isAllowedIn(header.packet_type)) {
                std.log.warn("frame {s} not allowed in {s} packet, closing", .{ @tagName(frame), @tagName(header.packet_type) });
                self.closeWithTransportError(@backingInt(TransportError.protocol_violation), 0, "frame not allowed in this packet type");
                return error.ProtocolViolation;
            }

            if (frame.isAckEliciting()) {
                ack_eliciting = true;
            }
            if (!frame.isProbing()) {
                has_non_probing = true;
            }
            if (frame == .path_challenge) challenge = frame.path_challenge;

            // Track frames for QLOG
            if (self.qlog_writer != null and qlog_frame_count < qlog_frames.len) {
                qlog_frames[qlog_frame_count] = frame;
                qlog_frame_count += 1;
            }

            // Only this frame asks, so the scan isn't paid per packet.
            if (frame == .retire_connection_id and header.packet_type == .one_rtt) {
                for (&self.local_cid_pool.entries) |*e| {
                    if (e.occupied and std.mem.eql(u8, e.getCid(), header.dcid)) self.current_dcid_seq = e.seq_num;
                }
            }
            try self.processFrame(&frame, epoch, now);
            // Closed by a datagram's handler, which hears no more. A peer's
            // close is read past: our packer puts stream data behind it.
            if (self.state == .closing) break;

            remaining = remaining[frame_len..];
        }

        // QLOG: packet_received
        if (self.qlog_writer) |*ql| {
            var frames_buf: [2048]u8 = undefined;
            const frames_len = qlog.QlogWriter.serializeFrames(qlog_frames[0..qlog_frame_count], &frames_buf);
            ql.packetReceived(now, qlog.packetTypeStr(header.packet_type), header.packet_number, payload.len, frames_buf[0..frames_len]);
        }

        // Record receipt for ACK generation
        try self.pkt_handler.onPacketReceived(enc_level, header.packet_number, ack_eliciting, now, info.ecn, payload.len);

        // Update expected packet number for correct decoding of subsequent packets
        // (critical for coalesced packets where multiple packets share a datagram)
        if (header.packet_number + 1 > self.pkt_num_spaces[space_idx].next_packet_number) {
            self.pkt_num_spaces[space_idx].next_packet_number = header.packet_number + 1;
        }

        // Initialize path on first received packet (client-side: connect() doesn't know server addr)
        if (!self.path_initialized) {
            self.paths[self.active_path_idx] = NetworkPath.init(info.to, info.from, true);
            self.path_initialized = true;
            self.creditPath(info);
        }

        // RFC 9000 §9.3: only the highest-numbered packet moves the path, so a
        // reordered one from the old address does not move it back.
        if (epoch == .application) {
            try self.followPeer(&info, has_non_probing and self.largest_pn_received == header.packet_number, challenge, now);
        }

        // Update connection state
        if (self.state == .first_flight and epoch == .initial) {
            self.state = .handshake;
        }

        // After processing crypto frames, try advancing the handshake
        try self.advanceHandshake();

        // If advanceHandshake() just installed a read key, replay any packets
        // buffered before that key was available. Done here, after it returns,
        // to avoid re-entering the handshake action loop where keys install.
        self.drainUndecryptableIfPending();
    }

    /// Queue CRYPTO frame retransmission by resetting the crypto stream's send offset.
    /// This causes the packer to re-send all crypto data at the given level (RFC 9002 §6.2).
    fn queueCryptoRetransmission(self: *Connection, level: ack_handler.EncLevel) void {
        const crypto_idx: u8 = switch (level) {
            .initial => 0,
            .handshake => 2,
            .application => 3,
        };
        const cs = self.crypto_streams.getStream(crypto_idx);
        if (cs.write_offset > 0) {
            cs.resetSendOffset();
        }
    }

    /// Announces one of our CIDs, with the current Retire Prior To.
    fn newConnectionIdFrame(self: *const Connection, e: *const LocalCidEntry) frame_mod.PendingControlFrame {
        return .{ .new_connection_id = .{
            .seq_num = e.seq_num,
            .retire_prior_to = self.local_cid_pool.retire_prior_to,
            .cid_buf = e.cid_buf,
            .cid_len = e.cid_len,
            .stateless_reset_token = e.stateless_reset_token,
        } };
    }

    /// A fresh NEW_TOKEN for the current peer address (RFC 9000 8.1.3), which
    /// it vouches for: null while that is not validated.
    fn newTokenFrame(self: *Connection) ?frame_mod.PendingControlFrame {
        const path = &self.paths[self.active_path_idx];
        if (!path.is_validated) return null;
        var nt_buf: [packet.TOKEN_MAX_LEN]u8 = undefined;
        const nt_len = packet.generateNewToken(&nt_buf, path.peer_addr, self.token_key) catch return null;
        var pcf: frame_mod.PendingControlFrame = .{ .new_token = .{} };
        if (nt_len == 0 or nt_len > pcf.new_token.token_buf.len) return null;
        @memcpy(pcf.new_token.token_buf[0..nt_len], nt_buf[0..nt_len]);
        pcf.new_token.token_len = @intCast(nt_len);
        return pcf;
    }

    /// Close for a RESET_STREAM the receive side refused (RFC 9000 4.5, 4.1).
    fn rejectResetStream(self: *Connection, err: anyerror) error{ FlowControlError, ProtocolViolation } {
        if (err == error.FlowControlError) {
            self.closeWithTransportError(@backingInt(TransportError.flow_control_error), @backingInt(FrameType.reset_stream), "RESET_STREAM exceeds stream flow control");
            return error.FlowControlError;
        }
        // draft-ietf-quic-reliable-stream-reset §5.2: the code can't change.
        if (err == error.StreamStateError) {
            self.closeWithTransportError(@backingInt(TransportError.stream_state_error), frame_mod.RESET_STREAM_AT, "RESET_STREAM_AT changed the error code");
            return error.ProtocolViolation;
        }
        self.closeWithTransportError(@backingInt(TransportError.final_size_error), @backingInt(FrameType.reset_stream), "RESET_STREAM final_size mismatch");
        return error.ProtocolViolation;
    }

    /// Charge a STREAM frame to flow control and buffer it, closing the
    /// connection for whatever the receive side refuses.
    fn recvStreamFrame(self: *Connection, rs: *stream_mod.ReceiveStream, offset: u64, data: []const u8, fin: bool) !void {
        try self.chargeConnWindow(rs, offset + data.len, .stream);
        rs.handleStreamFrame(offset, data, fin) catch |err| switch (err) {
            error.FinalSizeError => {
                self.closeWithTransportError(@backingInt(TransportError.final_size_error), @backingInt(FrameType.stream), "STREAM final_size mismatch");
                return error.ProtocolViolation;
            },
            error.TooManyChunks => {
                self.closeWithTransportError(@backingInt(TransportError.internal_error), @backingInt(FrameType.stream), "too many reassembly gaps");
                return error.ProtocolViolation;
            },
            error.FlowControlError => {
                self.closeWithTransportError(@backingInt(TransportError.flow_control_error), @backingInt(FrameType.stream), "STREAM exceeds stream flow control limit");
                return error.FlowControlError;
            },
            else => return err,
        };
    }

    /// Queue retransmission for stream frames that were in a lost packet.
    fn queueStreamRetransmissions(self: *Connection, pkt: *const ack_handler.SentPacket) void {
        for (pkt.getStreamFrames()) |sf| {
            // Look up the stream and queue the retransmission
            if (stream_mod.isBidi(sf.stream_id)) {
                if (self.streams.getStream(sf.stream_id)) |s| {
                    if (s.send.reset_err == null) {
                        s.send.queueRetransmit(sf.offset, sf.length, sf.fin);
                    }
                }
            } else {
                // Unidirectional send stream
                if (self.streams.send_streams.get(sf.stream_id)) |s| {
                    if (s.reset_err == null) {
                        s.queueRetransmit(sf.offset, sf.length, sf.fin);
                    }
                }
            }
        }
    }

    /// What packets declared lost carried is sent again, and the window
    /// answers for all of them but MTU probes.
    fn onPacketsLost(self: *Connection, result: *const ack_handler.AckResult, now: i64) void {
        var earliest: ?i64 = null;
        for (result.lost.constSlice()) |pkt| {
            if (self.resendLost(pkt, now) == .mtu_probe) continue;
            earliest = @min(earliest orelse pkt.time_sent, pkt.time_sent);
        }
        const sent_at = earliest orelse return;
        if (!result.persistent_congestion) return self.cc.onCongestionEvent(sent_at, now);
        // Once per recovery epoch: after a blackhole its packets are declared
        // lost a few at a time, over many ACKs.
        if (self.cc.inCongestionRecovery(sent_at)) return;
        self.cc.onPersistentCongestion(now);
        std.log.info("persistent congestion detected, window reduced to minimum", .{});
    }

    /// Queue what a lost packet carried and the peer still needs.
    fn resendLost(self: *Connection, pkt: *const ack_handler.SentPacket, now: i64) enum { mtu_probe, other } {
        self.total_packets_lost += 1;
        if (pkt.has_datagram) self.datagrams_lost_outgoing += 1;
        if (self.qlog_writer) |*ql| {
            const packet_type: []const u8 = switch (pkt.enc_level) {
                .initial => "initial",
                .handshake => "handshake",
                .application => "1RTT",
            };
            ql.packetLost(now, packet_type, pkt.pn, "time_threshold");
        }
        self.queueStreamRetransmissions(pkt);
        self.requeueLostControlFrames(pkt);
        if (pkt.has_crypto_data) self.queueCryptoRetransmission(pkt.enc_level);
        if (pkt.has_handshake_done and self.handshake_done_pending) self.packer.send_handshake_done = true;
        return if (self.mtu_discoverer.onProbeLost(pkt.pn, now)) .mtu_probe else .other;
    }

    /// Process a single frame.
    pub fn processFrame(self: *Connection, frame: *const Frame, epoch: packet.Epoch, now: i64) !void {
        switch (frame.*) { // see app_frames
            .padding, .ping, .ack, .ack_ecn, .new_connection_id, .retire_connection_id => {},
            .path_challenge, .path_response, .ack_frequency, .immediate_ack => {},
            .datagram, .datagram_with_length => {}, // handed over, or `peekDatagram` tells
            else => self.app_frames = true,
        }
        switch (frame.*) {
            .padding => {},
            .ping => {},

            .ack => |ack| {
                const enc_level = epochToEncLevel(epoch);
                var ranges_buf: [frame_mod.MAX_ACK_RANGES]frame_mod.AckRange = undefined;
                const ack_ranges = ack.ack_ranges.slice(&ranges_buf);
                if (self.pkt_handler.acksUnsentPacket(enc_level, ack.largest_ack, ack.first_ack_range, ack_ranges)) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.ack), "ACK for unsent packet");
                    return error.ProtocolViolation;
                }
                const peer_tp = self.peer_params orelse transport_params.TransportParams{};

                // Before the ACK takes its packets out of bytes_in_flight.
                self.cc.app_limited = self.cc.windowUnderused(self.pkt_handler.bytes_in_flight);

                defer self.ack_result.release(self.allocator);
                try self.pkt_handler.onAckReceived(
                    enc_level,
                    ack.largest_ack,
                    ack.ack_delay,
                    @intCast(peer_tp.ack_delay_exponent),
                    ack_ranges,
                    ack.first_ack_range,
                    now,
                    &self.ack_result,
                );
                const result = &self.ack_result;

                // Notify congestion controller, track key update ACKs, and PMTUD
                for (result.acked.constSlice()) |pkt| {
                    // Check if this is an MTU probe ACK
                    if (self.mtu_discoverer.onProbeAcked(pkt.pn, now)) {
                        // Probe succeeded — update packet size and congestion controller
                        const new_mtu = self.mtu_discoverer.current_mtu;
                        self.packer.max_packet_size = new_mtu;
                        self.cc.setMaxDatagramSize(new_mtu);
                        self.pacer.max_datagram_size = new_mtu;
                        std.log.debug("PMTUD: probe ACK'd, MTU raised to {d}", .{new_mtu});
                    }

                    self.cc.onPacketAcked(pkt.size, pkt.time_sent, now);
                    for (pkt.getControlFrames()) |cf| switch (cf) {
                        .retire_connection_id => |seq| self.onRetireCidAcked(seq),
                        .reset_stream_at => |id| self.onResetAtAcked(id),
                        else => {},
                    };

                    // Update stream ack_offset for ACKed stream frames
                    for (pkt.getStreamFrames()) |sf| {
                        if (stream_mod.isBidi(sf.stream_id)) {
                            if (self.streams.getStream(sf.stream_id)) |s| {
                                try s.send.onAck(sf.offset, sf.length, sf.fin);
                                // The last ACK of a closed stream is the moment
                                // it stops being needed for retransmission.
                                self.streams.disposeIfSettled(s);
                            }
                        } else {
                            if (self.streams.send_streams.get(sf.stream_id)) |s| {
                                try s.onAck(sf.offset, sf.length, sf.fin);
                                self.streams.disposeUniIfSettled(s);
                            }
                        }
                    }

                    // Track whether a packet sent with current keys has been ACKed
                    if (enc_level == .application) {
                        if (self.key_update) |*ku| {
                            if (ku.first_sent_with_current) |first_pn| {
                                if (pkt.pn >= first_pn) {
                                    ku.first_acked_with_current = true;
                                }
                            }
                        }
                    }
                }

                self.onPacketsLost(result, now);

                // QLOG: metrics_updated after ACK processing
                if (self.qlog_writer) |*ql| {
                    const rs = &self.pkt_handler.rtt_stats;
                    ql.metricsUpdated(now, rs.min_rtt, rs.smoothed_rtt, rs.latest_rtt, rs.rtt_var, self.cc.sendWindow(), self.pkt_handler.bytes_in_flight);
                }

                self.maybeConfirmHandshake(enc_level, result.acked.count(), now);

                // Update pacer
                self.pacer.setBandwidth(self.cc.sendWindow(), &self.pkt_handler.rtt_stats);
            },

            .ack_ecn => |ack| {
                const enc_level = epochToEncLevel(epoch);
                var ranges_buf: [frame_mod.MAX_ACK_RANGES]frame_mod.AckRange = undefined;
                const ack_ranges = ack.ack_ranges.slice(&ranges_buf);
                if (self.pkt_handler.acksUnsentPacket(enc_level, ack.largest_ack, ack.first_ack_range, ack_ranges)) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.ack_ecn), "ACK for unsent packet");
                    return error.ProtocolViolation;
                }
                const space_idx = @backingInt(enc_level);
                const peer_tp = self.peer_params orelse transport_params.TransportParams{};

                // Before the ACK takes its packets out of bytes_in_flight.
                self.cc.app_limited = self.cc.windowUnderused(self.pkt_handler.bytes_in_flight);

                defer self.ack_result.release(self.allocator);
                try self.pkt_handler.onAckReceived(
                    enc_level,
                    ack.largest_ack,
                    ack.ack_delay,
                    @intCast(peer_tp.ack_delay_exponent),
                    ack_ranges,
                    ack.first_ack_range,
                    now,
                    &self.ack_result,
                );
                const result = &self.ack_result;

                // Notify congestion controller, track key update ACKs, and PMTUD
                for (result.acked.constSlice()) |pkt| {
                    if (self.mtu_discoverer.onProbeAcked(pkt.pn, now)) {
                        const new_mtu = self.mtu_discoverer.current_mtu;
                        self.packer.max_packet_size = new_mtu;
                        self.cc.setMaxDatagramSize(new_mtu);
                        self.pacer.max_datagram_size = new_mtu;
                        std.log.debug("PMTUD: probe ACK'd, MTU raised to {d}", .{new_mtu});
                    }
                    self.cc.onPacketAcked(pkt.size, pkt.time_sent, now);
                    for (pkt.getControlFrames()) |cf| switch (cf) {
                        .retire_connection_id => |seq| self.onRetireCidAcked(seq),
                        .reset_stream_at => |id| self.onResetAtAcked(id),
                        else => {},
                    };

                    // Stop including HANDSHAKE_DONE once a packet containing it is ACKed
                    if (pkt.has_handshake_done) {
                        self.packer.send_handshake_done = false;
                        self.handshake_done_pending = false;
                    }

                    // Update stream ack_offset for ACKed stream frames
                    for (pkt.getStreamFrames()) |sf| {
                        if (stream_mod.isBidi(sf.stream_id)) {
                            if (self.streams.getStream(sf.stream_id)) |s| {
                                try s.send.onAck(sf.offset, sf.length, sf.fin);
                                // The last ACK of a closed stream is the moment
                                // it stops being needed for retransmission.
                                self.streams.disposeIfSettled(s);
                            }
                        } else {
                            if (self.streams.send_streams.get(sf.stream_id)) |s| {
                                try s.onAck(sf.offset, sf.length, sf.fin);
                                self.streams.disposeUniIfSettled(s);
                            }
                        }
                    }

                    if (enc_level == .application) {
                        if (self.key_update) |*ku| {
                            if (ku.first_sent_with_current) |first_pn| {
                                if (pkt.pn >= first_pn) {
                                    ku.first_acked_with_current = true;
                                }
                            }
                        }
                    }
                }

                self.onPacketsLost(result, now);

                // QLOG: metrics_updated after ACK_ECN processing
                if (self.qlog_writer) |*ql| {
                    const rs = &self.pkt_handler.rtt_stats;
                    ql.metricsUpdated(now, rs.min_rtt, rs.smoothed_rtt, rs.latest_rtt, rs.rtt_var, self.cc.sendWindow(), self.pkt_handler.bytes_in_flight);
                }

                // ECN validation (RFC 9000 §13.4.2.1):
                // Count how many newly-acked packets were ECN-marked
                var newly_acked_ect0: u64 = 0;
                for (result.acked.constSlice()) |pkt| {
                    if (pkt.ecn_marked) newly_acked_ect0 += 1;
                }

                // Validate ECN counts from peer
                const ecn_valid = self.ecn_validator.validate(
                    ack.ecn_ect0,
                    ack.ecn_ect1,
                    ack.ecn_ce,
                    self.peer_ecn_ect0[space_idx],
                    self.peer_ecn_ect1[space_idx],
                    self.peer_ecn_ce[space_idx],
                    newly_acked_ect0,
                );

                // If valid and CE count increased, treat as congestion event
                if (ecn_valid and ack.ecn_ce > self.peer_ecn_ce[space_idx]) {
                    std.log.debug("ECN: CE count increased {d} -> {d}, congestion signal", .{ self.peer_ecn_ce[space_idx], ack.ecn_ce });
                    self.cc.onCongestionEvent(now, now);
                }
                self.peer_ecn_ect0[space_idx] = ack.ecn_ect0;
                self.peer_ecn_ect1[space_idx] = ack.ecn_ect1;
                self.peer_ecn_ce[space_idx] = ack.ecn_ce;

                self.maybeConfirmHandshake(enc_level, result.acked.count(), now);

                // Update pacer
                self.pacer.setBandwidth(self.cc.sendWindow(), &self.pkt_handler.rtt_stats);
            },

            .reset_stream => |rs| {
                // RFC 9000 §19.4: RESET_STREAM on a send-only stream, or on one of
                // ours not yet opened, is STREAM_STATE_ERROR
                if (stream_mod.isLocal(rs.stream_id, self.is_server) and
                    (!stream_mod.isBidi(rs.stream_id) or self.streams.localNeverOpened(rs.stream_id)))
                {
                    self.closeWithTransportError(@backingInt(TransportError.stream_state_error), @backingInt(FrameType.reset_stream), "RESET_STREAM on send-only stream");
                    return error.ProtocolViolation;
                }
                // Without the stream its final size never reached connection flow
                // control, whose window was short by that much for good.
                try self.openPeerStream(rs.stream_id, .reset_stream);
                if (self.streams.getStream(rs.stream_id)) |s| {
                    s.recv.handleResetStreamAt(rs.error_code, rs.final_size, rs.reliable_size) catch |err| return self.rejectResetStream(err);
                    // RFC 9000 §4.5: the final size counts once; the credit
                    // comes back when queueFlowControlUpdates harvests it.
                    try self.chargeConnWindow(&s.recv, rs.final_size, .reset_stream);
                    self.streams.closeIfDone(s);
                } else if (self.streams.recv_streams.get(rs.stream_id)) |s| {
                    // Peer-initiated uni stream. The peer counted final_size
                    // against connection flow control when it sent the data, so
                    // we have to release that credit here or the connection
                    // stalls at the window even though the bytes never arrived.
                    s.handleResetStreamAt(rs.error_code, rs.final_size, rs.reliable_size) catch |err| return self.rejectResetStream(err);
                    try self.chargeConnWindow(s, rs.final_size, .reset_stream);
                    self.streams.disposeRecvIfSettled(s);
                }
            },

            .stop_sending => |ss| {
                // RFC 9000 §19.5: STOP_SENDING for a receive-only stream is STREAM_STATE_ERROR
                if (!stream_mod.isLocal(ss.stream_id, self.is_server) and !stream_mod.isBidi(ss.stream_id)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_state_error), @backingInt(FrameType.stop_sending), "STOP_SENDING on receive-only stream");
                    return error.ProtocolViolation;
                }
                // RFC 9000 §19.5: STOP_SENDING for a locally-initiated stream not yet created
                if (stream_mod.isLocal(ss.stream_id, self.is_server) and self.streams.localNeverOpened(ss.stream_id)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_state_error), @backingInt(FrameType.stop_sending), "STOP_SENDING for stream not yet created");
                    return error.ProtocolViolation;
                }
                try self.openPeerStream(ss.stream_id, .stop_sending);
                const sender: ?*stream_mod.SendStream = if (self.streams.getStream(ss.stream_id)) |s|
                    &s.send
                else
                    self.streams.send_streams.get(ss.stream_id);
                if (sender) |snd| snd.peerStopped(ss.error_code);
            },

            .crypto => |crypto_frame| {
                const level: u8 = @backingInt(epoch);
                self.crypto_streams.handleCryptoFrame(level, crypto_frame.offset, crypto_frame.data) catch |err| switch (err) {
                    // RFC 9000 7.5: an oversized or heavily fragmented flight is
                    // refused rather than buffered for an unauthenticated peer.
                    error.CryptoBufferExceeded, error.TooManyChunks => {
                        self.closeWithTransportError(@backingInt(TransportError.crypto_buffer_exceeded), @backingInt(FrameType.crypto), "CRYPTO buffer exceeded");
                        return error.ProtocolViolation;
                    },
                    else => return err,
                };
                // Handshake advancement happens after all frames are processed
            },

            .new_token => |token| {
                // RFC 9000 §19.7: server MUST NOT send NEW_TOKEN; client receiving it is valid
                if (self.is_server) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.new_token), "server received NEW_TOKEN");
                    return error.ProtocolViolation;
                }
                if (token.len == 0) {
                    self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), @backingInt(FrameType.new_token), "empty NEW_TOKEN");
                    return error.ProtocolViolation;
                }
                if (token.len <= self.new_token_buf.len) {
                    @memcpy(self.new_token_buf[0..token.len], token);
                    self.new_token_len = @intCast(token.len);
                    std.log.debug("stored NEW_TOKEN from server ({d} bytes)", .{token.len});
                }
            },

            .stream => |s| {
                // RFC 9000 §19.8: STREAM on send-only stream is STREAM_STATE_ERROR
                if (stream_mod.isLocal(s.stream_id, self.is_server) and !stream_mod.isBidi(s.stream_id)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_state_error), @backingInt(FrameType.stream), "STREAM on send-only stream");
                    return error.ProtocolViolation;
                }
                // RFC 9000 §19.8: STREAM for locally-initiated stream not yet created
                if (stream_mod.isLocal(s.stream_id, self.is_server) and self.streams.localNeverOpened(s.stream_id)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_state_error), @backingInt(FrameType.stream), "STREAM for locally-initiated stream not yet created");
                    return error.ProtocolViolation;
                }
                try self.checkPeerStreamLimit(s.stream_id, .stream);
                if (stream_mod.isBidi(s.stream_id)) {
                    // Bidirectional stream
                    const strm = self.streams.getOrCreateStream(s.stream_id) catch |err| switch (err) {
                        // Retransmission of data we acked before reclaiming the
                        // stream. Nothing to deliver, and no error to raise.
                        error.StreamAlreadyClosed => return,
                        else => |e| return e,
                    };
                    try self.recvStreamFrame(&strm.recv, s.offset, s.data, s.fin);
                    if (s.fin) self.streams.needs_gc_scan = true;

                    // With the FIN ahead of a hole, the frame filling it closes.
                    self.streams.closeIfDone(strm);
                } else {
                    // Unidirectional stream — route to recv_streams
                    const recv_strm = self.streams.getOrCreateRecvStream(s.stream_id) catch |err| switch (err) {
                        // Retransmission of data the consumer took before the
                        // stream was reclaimed. Nothing to deliver.
                        error.StreamAlreadyClosed => return,
                        else => |e| return e,
                    };
                    try self.recvStreamFrame(recv_strm, s.offset, s.data, s.fin);
                    // A FIN is the end of one nobody reads.
                    self.streams.disposeRecvIfSettled(recv_strm);
                }
            },

            .max_data => |max| {
                self.conn_flow_ctrl.updateSendWindow(max);
            },

            .max_stream_data => |msd| {
                // RFC 9000 §19.10: MAX_STREAM_DATA on receive-only stream is STREAM_STATE_ERROR
                if (!stream_mod.isLocal(msd.stream_id, self.is_server) and !stream_mod.isBidi(msd.stream_id)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_state_error), @backingInt(FrameType.max_stream_data), "MAX_STREAM_DATA on receive-only stream");
                    return error.ProtocolViolation;
                }
                // RFC 9000 §19.10: MAX_STREAM_DATA for locally-initiated stream not yet created
                if (stream_mod.isLocal(msd.stream_id, self.is_server) and self.streams.localNeverOpened(msd.stream_id)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_state_error), @backingInt(FrameType.max_stream_data), "MAX_STREAM_DATA for stream not yet created");
                    return error.ProtocolViolation;
                }
                try self.openPeerStream(msd.stream_id, .max_stream_data);
                // Update send window on bidi streams
                if (self.streams.getStream(msd.stream_id)) |s| {
                    s.send.updateSendWindow(msd.max);
                }
                // Update send window on uni send streams
                if (self.streams.send_streams.get(msd.stream_id)) |s| {
                    s.updateSendWindow(msd.max);
                }
            },

            .max_streams_bidi => |max| {
                // RFC 9000 §19.11: MAX_STREAMS must not exceed 2^60
                if (max > (1 << 60)) {
                    self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), @backingInt(FrameType.max_streams_bidi), "MAX_STREAMS_BIDI exceeds 2^60");
                    return error.ProtocolViolation;
                }
                self.streams.setMaxStreams(@max(max, self.streams.max_bidi_streams), self.streams.max_uni_streams);
            },

            .max_streams_uni => |max| {
                // RFC 9000 §19.11: MAX_STREAMS must not exceed 2^60
                if (max > (1 << 60)) {
                    self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), @backingInt(FrameType.max_streams_uni), "MAX_STREAMS_UNI exceeds 2^60");
                    return error.ProtocolViolation;
                }
                self.streams.setMaxStreams(self.streams.max_bidi_streams, @max(max, self.streams.max_uni_streams));
            },

            .data_blocked => |limit| {
                // If the peer is blocked on connection credit, immediately
                // re-advertise our current receive limit. MAX_DATA is
                // idempotent, and blocked frames are the peer's explicit
                // signal that a previous update might not have arrived.
                // No stream walk here: two bytes of frame would buy one, and
                // the send path runs it before packing anyway.
                const current = self.conn_flow_ctrl.base.receive_window;
                if (current > limit) {
                    self.pending_frames.push(.{ .max_data = current });
                }
            },
            .stream_data_blocked => |blocked| {
                try self.openPeerStream(blocked.stream_id, .stream_data_blocked);
                // Same logic for per-stream credit. For bidi streams, the
                // receive side carries the limit we advertise to the peer.
                if (self.streams.getRecvStream(blocked.stream_id)) |rs| {
                    const current = rs.receive_window;
                    if (rs.receive_window_size > 0 and current > blocked.limit) {
                        self.pending_frames.push(.{ .max_stream_data = .{
                            .stream_id = blocked.stream_id,
                            .max = current,
                        } });
                    }
                }
            },
            .streams_blocked_bidi => |val| {
                // RFC 9000 §19.14: STREAMS_BLOCKED must not exceed 2^60
                if (val > (1 << 60)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_limit_error), @backingInt(FrameType.streams_blocked_bidi), "STREAMS_BLOCKED_BIDI exceeds 2^60");
                    return error.ProtocolViolation;
                }
                if (self.answerStreamsBlocked(true, val)) |max| self.pending_frames.push(.{ .max_streams_bidi = max });
            },
            .streams_blocked_uni => |val| {
                // RFC 9000 §19.14: STREAMS_BLOCKED must not exceed 2^60
                if (val > (1 << 60)) {
                    self.closeWithTransportError(@backingInt(TransportError.stream_limit_error), @backingInt(FrameType.streams_blocked_uni), "STREAMS_BLOCKED_UNI exceeds 2^60");
                    return error.ProtocolViolation;
                }
                if (self.answerStreamsBlocked(false, val)) |max| self.pending_frames.push(.{ .max_streams_uni = max });
            },

            .new_connection_id => |ncid| {
                // RFC 9000 §19.15: Retire_Prior_To must not exceed Sequence_Number
                if (ncid.retire_prior_to > ncid.seq_num) {
                    self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), @backingInt(FrameType.new_connection_id), "NEW_CONNECTION_ID: retire_prior_to > seq_num");
                    return error.ProtocolViolation;
                }
                // RFC 9000 §19.15: CID length of 0 is invalid (except for initial)
                if (ncid.conn_id.len == 0) {
                    self.closeWithTransportError(@backingInt(TransportError.frame_encoding_error), @backingInt(FrameType.new_connection_id), "NEW_CONNECTION_ID: 0-byte connection ID");
                    return error.ProtocolViolation;
                }
                if (self.dcid_len == 0) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.new_connection_id), "NEW_CONNECTION_ID from a peer that uses none");
                    return error.ProtocolViolation;
                }
                if (ncid.seq_num > self.peer_max_cid_seq) {
                    self.peer_max_cid_seq = ncid.seq_num;
                }

                // RFC 9000 19.15: a CID arriving already below Retire Prior To
                // is retired straight away, never used. So is one that we have
                // retired, or passed over: a late copy, or one out of order.
                const pool = &self.peer_cid_pool;
                if (ncid.seq_num < self.active_cid_seq or (ncid.seq_num <= pool.highest_used and !pool.contains(ncid.seq_num))) {
                    try self.retirePeerCid(ncid.seq_num);
                    return;
                }

                // Retire only the CIDs we actually hold: the jump itself can
                // be as large as 2^62.
                if (ncid.retire_prior_to > self.active_cid_seq) {
                    for (&self.peer_cid_pool.entries) |*entry| {
                        if (entry.occupied and entry.seq_num < ncid.retire_prior_to) {
                            try self.retirePeerCid(entry.seq_num);
                        }
                    }
                    self.active_cid_seq = ncid.retire_prior_to;
                    self.peer_cid_pool.retirePriorTo(ncid.retire_prior_to);
                }

                // A retransmitted frame repeats a CID we already hold.
                if (!self.peer_cid_pool.contains(ncid.seq_num)) {
                    self.peer_cid_pool.addPeerCid(ncid.seq_num, ncid.conn_id, ncid.stateless_reset_token);
                    std.log.debug("stored peer CID in pool from NEW_CONNECTION_ID seq={d}, pool_size={d}", .{ ncid.seq_num, self.peer_cid_pool.count() });
                }

                // RFC 9000 §5.1.1: what is left active must fit the limit we
                // advertised.
                if (self.peer_cid_pool.count() > self.local_params.active_connection_id_limit) {
                    self.closeWithTransportError(@backingInt(TransportError.connection_id_limit_error), @backingInt(FrameType.new_connection_id), "more active connection IDs than our limit");
                    return error.ProtocolViolation;
                }

                // §5.1.2: keep the DCID in use until Retire Prior To takes it.
                // Switching early moved our Handshake Finished onto a CID
                // imquic does not route long headers by, so it never arrived.
                if (self.dcid_seq < self.active_cid_seq) self.replaceRetiredDcid();
            },

            .retire_connection_id => |rcid| {
                // RFC 9000 §19.16: only a CID the peer was sent, and not the one
                // this very packet came on. Were issued enough, it could retire
                // each replacement as it is queued, without end.
                if (rcid.seq_num > self.packer.cid_seq_sent or self.current_dcid_seq == rcid.seq_num) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.retire_connection_id), "RETIRE_CONNECTION_ID for a CID not ours to retire");
                    return error.ProtocolViolation;
                }
                std.log.debug("peer retired connection ID seq={d}", .{rcid.seq_num});
                self.local_cid_pool.retireBySeq(rcid.seq_num);

                // Issue a replacement CID to stay at the peer's limit
                if (self.local_cid_pool.liveCount() < self.wantedLocalCids()) {
                    if (self.issueLocalCid()) |entry| {
                        self.pushReliable(self.newConnectionIdFrame(entry));
                        std.log.debug("issued replacement NEW_CONNECTION_ID seq={d}", .{entry.seq_num});
                    }
                }
            },

            .path_challenge => {}, // `followPeer` answers, knowing where it came from

            .path_response => |data| {
                // Whichever way it comes back (RFC 9000 §8.2.3).
                const candidate = &self.paths[1 - self.active_path_idx];
                if (candidate.validator.handleResponse(data)) candidate.is_validated = true;
            },

            .connection_close => |cc| {
                // The reason is the peer's bytes: escaped, so they cannot forge log lines.
                std.log.warn("peer CONNECTION_CLOSE: error_code=0x{x}, frame_type=0x{x}, reason_len={d}, reason=\"{f}\"", .{
                    cc.error_code,
                    cc.frame_type,
                    cc.reason.len,
                    std.zig.fmtString(cc.reason[0..@min(cc.reason.len, ConnectionError.max_reason)]),
                });
                self.beginClosing(.draining, now);
                self.local_err = .init(false, cc.error_code, cc.reason);
            },

            .application_close => |ac| {
                std.log.debug("peer APPLICATION_CLOSE: error_code=0x{x}, reason_len={d}", .{ ac.error_code, ac.reason.len });
                self.beginClosing(.draining, now);
                self.local_err = .init(true, ac.error_code, ac.reason);
            },

            .handshake_done => {
                // RFC 9000 §19.20: only server sends HANDSHAKE_DONE
                if (self.is_server) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.handshake_done), "server received HANDSHAKE_DONE");
                    return error.ProtocolViolation;
                }
                self.confirmHandshake(now);
                if (!self.hasEnded()) self.state = .connected;
                self.ecn_validator.start();

                // Drop Initial and Handshake packet number spaces and encryption keys
                self.pkt_handler.dropSpace(.initial);
                self.pkt_handler.dropSpace(.handshake);
                self.pkt_num_spaces[0].crypto_open = null;
                self.pkt_num_spaces[0].crypto_seal = null;
                self.pkt_num_spaces[1].crypto_open = null;
                self.pkt_num_spaces[1].crypto_seal = null;
            },

            // Ours to take if we said so, whatever the peer said of itself.
            inline .datagram, .datagram_with_length => |d| {
                try self.checkDatagramAllowed(d.data.len);
                if (self.datagram_recv_callback) |cb| cb(d.data, self.datagram_recv_ctx) else self.keepDatagram(d.data);
            },

            .ack_frequency => |af| {
                // draft-ietf-quic-ack-frequency 3: allowed by OUR min_ack_delay,
                // whether or not the peer advertised its own.
                if (self.local_params.min_ack_delay == null) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), 0xaf, "ACK_FREQUENCY not negotiated");
                    return error.ProtocolViolation;
                }
                // draft-ietf-quic-ack-frequency 4: under our min_ack_delay, or
                // 2^14 ms or more (RFC 9000 18.2's limit), is invalid.
                if (af.request_max_ack_delay < (self.local_params.min_ack_delay orelse 0) or
                    af.request_max_ack_delay >= (1 << 14) * std.time.us_per_ms)
                {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), 0xaf, "ACK_FREQUENCY delay out of range");
                    return error.ProtocolViolation;
                }
                const applied = self.pkt_handler.recv[2].applyAckFrequency(
                    af.sequence_number,
                    af.ack_eliciting_threshold,
                    af.request_max_ack_delay,
                    af.reordering_threshold,
                );
                if (applied) {
                    std.log.debug("ACK_FREQUENCY applied: seq={d} threshold={d} max_delay={d}µs reorder={d}", .{
                        af.sequence_number, af.ack_eliciting_threshold, af.request_max_ack_delay, af.reordering_threshold,
                    });
                }
            },

            .immediate_ack => {
                // draft-ietf-quic-ack-frequency: force immediate ACK
                self.pkt_handler.recv[2].triggerImmediateAck();
            },
        }
    }

    /// RFC 9221 §3: a DATAGRAM we never advertised support for, or larger than
    /// we advertised, is PROTOCOL_VIOLATION.
    fn checkDatagramAllowed(self: *Connection, len: usize) error{ProtocolViolation}!void {
        const max = self.local_params.max_datagram_frame_size orelse 0;
        if (max == 0 or len > max) {
            self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.datagram), "DATAGRAM not advertised or too large");
            return error.ProtocolViolation;
        }
    }

    /// Hands TLS what CRYPTO stream `level` has contiguous, as much as it has
    /// room for before it reads some; whether there was any.
    fn feedCrypto(self: *Connection, hs: *tls13.Tls13Handshake, level: u8) bool {
        const cs = self.crypto_streams.getStream(level);
        var fed = false;
        var buf: [2048]u8 = undefined;
        while (true) {
            const n = cs.read(buf[0..@min(buf.len, hs.inputRoom())]);
            if (n == 0) return fed;
            hs.provideData(buf[0..n]);
            fed = true;
        }
    }

    /// Takes over the session ticket TLS has read, if any.
    fn keepTicket(self: *Connection, hs: *const tls13.Tls13Handshake) void {
        const ticket = hs.received_ticket orelse return;
        if (ticket.max_early_data_size != 0 and ticket.max_early_data_size != tls13.max_early_data) {
            self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.crypto), "invalid max_early_data_size");
            return;
        }
        self.session_ticket = ticket;
        std.log.debug("stored session ticket (lifetime={d}s)", .{ticket.lifetime});
    }

    /// The code to close with when TLS fails: its alert, as a CRYPTO_ERROR
    /// (RFC 9001 §4.8).
    fn tlsErrorCode(err: tls13.HandshakeError) u64 {
        const alert: tls.Alert.Description = switch (err) {
            error.BadCertificate => .bad_certificate,
            error.UnexpectedMessage => .unexpected_message,
            error.DecodeError => .decode_error,
            error.BadCertificateVerify, error.BadFinished, error.BadPskBinder => .decrypt_error,
            error.NoKeyShare, error.HandshakeFailure => .handshake_failure,
            error.UnsupportedVersion => .protocol_version,
            error.NoApplicationProtocol => .no_application_protocol,
            error.MissingExtension => .missing_extension,
            error.UnknownCa => .unknown_ca,
            error.CertificateExpired => .certificate_expired,
            error.CertificateRequired => .certificate_required,
            error.IllegalParameter => .illegal_parameter,
            error.UnsupportedExtension => .unsupported_extension,
            error.InternalError, error.KeyScheduleError => .internal_error,
            // The transport's own, not TLS's (RFC 9000 §7.4, §7.5).
            error.TransportParameterError => return @backingInt(TransportError.transport_parameter_error),
            error.CryptoBufferExceeded => return @backingInt(TransportError.crypto_buffer_exceeded),
        };
        return TransportError.cryptoError(@backingInt(alert));
    }

    /// Advance the TLS 1.3 handshake by reading contiguous crypto data.
    fn advanceHandshake(self: *Connection) !void {
        // Allow post-handshake messages (NST) even after handshake_confirmed
        const hs = self.tls13_hs orelse return;

        // If handshake is confirmed, only feed application-level crypto data for NST
        if (self.handshake_confirmed) {
            while (self.feedCrypto(hs, 3)) {
                while (true) {
                    const action = hs.step() catch |err| {
                        self.closeWithTransportError(tlsErrorCode(err), @backingInt(FrameType.crypto), "post-handshake TLS error");
                        return;
                    };
                    if (action != ._continue) break;
                }
                self.keepTicket(hs);
            }
            return;
        }
        // A Finished that came with a CONNECTION_CLOSE connects nothing.
        if (self.hasEnded()) return;

        std.log.debug("advanceHandshake: state={}, iterations starting", .{@backingInt(hs.state)});

        // RFC 9001 §4.1.3: TLS reads each level's CRYPTO data only while it
        // is at that level; the rest waits in its own stream.
        var level = hs.readLevel();
        _ = self.feedCrypto(hs, level);

        // Drive the state machine until it needs more data or completes
        var iterations: usize = 0;
        while (iterations < 50) {
            iterations += 1;
            const action = hs.step() catch |err| {
                // The peer's doing, such as a certificate we don't trust.
                std.log.warn("TLS 1.3 handshake error: {}", .{err});
                self.closeWithTransportError(tlsErrorCode(err), @backingInt(FrameType.crypto), "TLS handshake failure");
                return;
            };
            std.log.debug("advanceHandshake: step {d} produced action={s}", .{ iterations, @tagName(action) });

            // Moving to a new level: nothing may be left of the old one.
            const next_level = hs.readLevel();
            if (next_level != level) {
                if (hs.hasUnreadInput() or self.crypto_streams.getStream(level).hasReadable()) {
                    self.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.crypto), "CRYPTO data left at a superseded level");
                    return;
                }
                level = next_level;
                _ = self.feedCrypto(hs, level);
            }

            switch (action) {
                .send_data => |sd| {
                    // Write the TLS handshake data to the appropriate crypto stream
                    const cs_level: u8 = @backingInt(sd.level);
                    const cs = self.crypto_streams.getStream(cs_level);
                    // Log hash of data being written to crypto stream for corruption debugging
                    var data_hash: [32]u8 = undefined;
                    std.crypto.hash.sha2.Sha256.hash(sd.data, &data_hash, .{});
                    std.log.debug("advanceHandshake: writing {d} bytes to level {}, first4={x:0>2}{x:0>2}{x:0>2}{x:0>2}, sha256={x}", .{
                        sd.data.len,
                        cs_level,
                        sd.data[0],
                        if (sd.data.len > 1) sd.data[1] else @as(u8, 0),
                        if (sd.data.len > 2) sd.data[2] else @as(u8, 0),
                        if (sd.data.len > 3) sd.data[3] else @as(u8, 0),
                        data_hash,
                    });
                    try cs.writeData(sd.data);
                    // A HelloRetryRequest rejects 0-RTT (RFC 8446 4.2.10): stop
                    // sending it; completion resends what was sent as 1-RTT.
                    if (!self.is_server and hs.hrr_seen) self.early_data_seal = null;
                },
                .install_keys => |ik| {
                    switch (ik.level) {
                        .early_data => {
                            if (self.is_server) {
                                self.early_data_open = ik.open;
                                self.pending_replay_undecryptable = true;
                                std.log.debug("installed 0-RTT decrypt keys (server)", .{});
                            } else {
                                self.early_data_seal = ik.seal;
                                // RFC 9000 §7.4.1: restore remembered transport params for 0-RTT
                                const rp = hs.config.session_ticket.?;
                                self.remembered_params = rp.*;
                                self.streams.setMaxStreams(rp.initial_max_streams_bidi, rp.initial_max_streams_uni);
                                self.streams.setPeerInitialMaxStreamData(
                                    rp.initial_max_stream_data_bidi_local,
                                    rp.initial_max_stream_data_bidi_remote,
                                    rp.initial_max_stream_data_uni,
                                );
                                self.conn_flow_ctrl.base.send_window = rp.initial_max_data;
                                std.log.debug("installed 0-RTT keys (client), restored remembered params: max_bidi={d}, max_uni={d}, max_data={d}", .{
                                    rp.initial_max_streams_bidi, rp.initial_max_streams_uni, rp.initial_max_data,
                                });
                            }
                            if (self.qlog_writer) |*ql| {
                                const now_ql: i64 = @intCast(sys.nanoTimestamp());
                                ql.keyUpdated(now_ql, "tls", if (self.is_server) "server_0rtt_secret" else "client_0rtt_secret");
                            }
                        },
                        .handshake => {
                            self.installHandshakeKeys(ik.open, ik.seal);
                            self.pending_replay_undecryptable = true;
                            // RFC 9001 §4.9.1: client stops sending Initial packets after
                            // receiving the first Handshake packet (which installs these keys).
                            // Drop the Initial seal to prevent the packer from generating
                            // Initial packets with the (now shorter) DCID.
                            if (!self.is_server) {
                                self.pkt_num_spaces[0].crypto_seal = null;
                            }
                            if (self.qlog_writer) |*ql| {
                                const now_ql: i64 = @intCast(sys.nanoTimestamp());
                                ql.keyUpdated(now_ql, "tls", "server_handshake_secret");
                                ql.keyUpdated(now_ql, "tls", "client_handshake_secret");
                            }
                            if (self.is_server and self.enable_v2) {
                                if (hs.config.quic_version != self.version) {
                                    try self.switchVersion(hs.config.quic_version);
                                }
                            }
                        },
                        .application => {
                            self.installAppKeys(ik.open, ik.seal);
                            self.pending_replay_undecryptable = true;
                            // Ahead of `.complete`: a server's 0.5-RTT data goes out under them.
                            if (hs.peer_transport_params) |tp| try self.applyPeerParams(tp);
                            if (self.qlog_writer) |*ql| {
                                const now_ql: i64 = @intCast(sys.nanoTimestamp());
                                ql.keyUpdated(now_ql, "tls", "server_1rtt_secret");
                                ql.keyUpdated(now_ql, "tls", "client_1rtt_secret");
                            }
                        },
                        else => {},
                    }
                },
                .wait_for_data => if (!self.feedCrypto(hs, level)) break,
                .complete => {
                    // Skip if already connected (duplicate .complete from post-handshake messages)
                    if (self.state == .connected) {
                        self.keepTicket(hs);
                        if (self.feedCrypto(hs, level)) continue;
                        break;
                    }

                    self.state = .connected;
                    self.ecn_validator.start();
                    self.paths[self.active_path_idx].is_validated = true;

                    // Drop Initial space and keys (both client and server)
                    self.pkt_handler.dropSpace(.initial);
                    self.pkt_num_spaces[0].crypto_open = null;
                    self.pkt_num_spaces[0].crypto_seal = null;

                    // Clear early data keys (0-RTT period is over)
                    self.early_data_open = null;
                    self.early_data_seal = null;
                    // Handshake done. A server replays the 1-RTT packets it
                    // held for this; anything else still buffered is dropped
                    // (RFC 9001 §4.1.4 — peers retransmit if needed).
                    if (self.is_server) {
                        self.pending_replay_undecryptable = true;
                    } else {
                        self.undecryptable.reset(self.allocator);
                        self.pending_replay_undecryptable = false;
                    }

                    // RFC 9001 §4.6.2: a server that took no 0-RTT has none of
                    // the streams opened for it. All of them start over, as
                    // 1-RTT data and under the limits it gives now; under
                    // another protocol, they are over (RFC 8446 §4.2.10).
                    if (!self.is_server and !hs.zero_rtt_accepted) {
                        self.pkt_handler.forgetSent(.application);
                        self.conn_flow_ctrl.base.bytes_sent = 0;
                        self.conn_flow_ctrl.base.blocked_at = null;
                        const protocol_then = if (self.remembered_params) |*rp| rp.getAlpn() else hs.negotiatedAlpn();
                        self.streams.restartOwn(std.mem.eql(u8, protocol_then, hs.negotiatedAlpn()));
                    }

                    if (self.is_server) {
                        // Server confirms handshake immediately and clears Handshake keys
                        self.handshake_confirmed = true;
                        self.pkt_handler.dropSpace(.handshake);
                        self.pkt_num_spaces[1].crypto_open = null;
                        self.pkt_num_spaces[1].crypto_seal = null;

                        // Server must send HANDSHAKE_DONE to the client (RFC 9001 Section 4.1.2)
                        self.packer.send_handshake_done = true;
                        self.handshake_done_pending = true;
                    }
                    // Client: Keep Handshake keys until HANDSHAKE_DONE received (RFC 9001 §4.9.2)
                    // This allows the client to ACK server's Handshake retransmissions under loss

                    self.keepTicket(hs);

                    // Initialize KeyUpdateManager from TLS traffic secrets (RFC 9001 Section 6)
                    if (hs.key_schedule.computed_app) {
                        self.exporter_secret = hs.key_schedule.exporter_master_secret;
                        const recv_secret = if (self.is_server)
                            hs.key_schedule.client_app_traffic_secret
                        else
                            hs.key_schedule.server_app_traffic_secret;
                        const send_secret = if (self.is_server)
                            hs.key_schedule.server_app_traffic_secret
                        else
                            hs.key_schedule.client_app_traffic_secret;

                        // Get HP keys from current app-level Open/Seal (they never change)
                        const app_open = self.pkt_num_spaces[2].crypto_open.?;
                        const app_seal = self.pkt_num_spaces[2].crypto_seal.?;

                        self.key_update = quic_crypto.KeyUpdateManager.initFull(
                            recv_secret,
                            send_secret,
                            app_open.hp_key,
                            app_seal.hp_key,
                            hs.negotiated_cipher_suite,
                            self.version,
                        );
                        std.log.debug("KeyUpdateManager initialized for 1-RTT key rotation", .{});
                    }

                    // draft-ietf-quic-ack-frequency, if the peer supports it
                    if (self.ack_freq_wanted) self.requestAckFrequency();

                    // Issue NEW_CONNECTION_ID frames up to peer's active_connection_id_limit (RFC 9000 §5.1)
                    while (self.local_cid_pool.liveCount() < self.wantedLocalCids()) {
                        const entry = self.issueLocalCid() orelse break; // pool full
                        self.pushReliable(self.newConnectionIdFrame(entry));
                        std.log.debug("issued NEW_CONNECTION_ID seq={d}, cid_len={d}", .{ entry.seq_num, entry.cid_len });
                    }

                    // Server: issue NEW_TOKEN for client address validation (RFC 9000 §8.1.3)
                    if (self.is_server) {
                        if (self.newTokenFrame()) |pcf| {
                            self.pushReliable(pcf);
                            std.log.debug("issued NEW_TOKEN ({d} bytes)", .{pcf.new_token.token_len});
                        }
                    }

                    // Start PMTUD now that the handshake is complete
                    if (!self.disable_pmtud) self.mtu_discoverer.start();

                    if (self.is_server) self.releaseHandshake();
                    break;
                },
                ._continue => continue,
            }
        }
    }

    /// Store the peer's transport parameters and apply what they set: stream
    /// and flow-control limits, DATAGRAM, the idle timeout, max_ack_delay.
    fn applyPeerParams(self: *Connection, peer_tp: transport_params.TransportParams) !void {
        try self.validatePeerTransportParams(&peer_tp);
        self.peer_params = peer_tp;

        self.streams.setMaxStreams(
            peer_tp.initial_max_streams_bidi,
            peer_tp.initial_max_streams_uni,
        );
        self.streams.setPeerInitialMaxStreamData(
            peer_tp.initial_max_stream_data_bidi_local,
            peer_tp.initial_max_stream_data_bidi_remote,
            peer_tp.initial_max_stream_data_uni,
        );
        self.conn_flow_ctrl.base.send_window = peer_tp.initial_max_data;

        // RFC 9221 §3: absent and 0 both mean the peer takes none.
        self.datagrams_enabled = (peer_tp.max_datagram_frame_size orelse 0) > 0;

        // Negotiate idle timeout: use min of local and peer when both non-zero (RFC 9000 §10.1)
        if (peer_tp.max_idle_timeout > 0 and self.local_params.max_idle_timeout > 0) {
            const effective_ms = @min(peer_tp.max_idle_timeout, self.local_params.max_idle_timeout);
            self.idle_timeout_ns = idleTimeoutNs(effective_ms);
        } else if (peer_tp.max_idle_timeout > 0) {
            self.idle_timeout_ns = idleTimeoutNs(peer_tp.max_idle_timeout);
        }
        // else: keep local timeout (already set)

        // Recompute keep-alive interval after idle timeout negotiation
        if (self.keep_alive_interval_ns > 0) {
            self.keep_alive_interval_ns = @min(self.keep_alive_interval_ns, @divTrunc(self.idle_timeout_ns, 2));
        }

        // Apply peer's max_ack_delay to RTT stats (RFC 9002 §5.3)
        self.pkt_handler.rtt_stats.max_ack_delay = @as(i64, @intCast(peer_tp.max_ack_delay)) * 1_000_000;

        // The server's, for the connection ID of its handshake (RFC 9000 §18.2).
        self.peer_cid_pool.entries[0].stateless_reset_token = peer_tp.stateless_reset_token;
        self.peer_cid_pool.generation +%= 1;
        // The next one it issued (§5.1.1), to go to its preferred address with.
        if (peer_tp.preferred_address) |*pref| {
            if (!self.peer_cid_pool.contains(1)) self.peer_cid_pool.addPeerCid(1, pref.getCid(), pref.stateless_reset_token);
        }

        std.log.debug("applied peer transport params: max_bidi={d}, max_uni={d}, max_data={d}, max_datagram={?d}", .{
            peer_tp.initial_max_streams_bidi,
            peer_tp.initial_max_streams_uni,
            peer_tp.initial_max_data,
            peer_tp.max_datagram_frame_size,
        });
    }

    /// Install handshake-level encryption keys.
    /// Called when the TLS handshake produces Handshake-level secrets.
    /// What `switchVersion` changes on a client, to undo a move that a packet
    /// didn't earn.
    const VersionState = struct {
        version: u32,
        initial_open: @FieldType(packet.PacketNumSpace, "crypto_open"),
    };

    fn versionState(self: *const Connection) VersionState {
        return .{
            .version = self.version,
            .initial_open = self.pkt_num_spaces[@backingInt(packet.Epoch.initial)].crypto_open,
        };
    }

    fn restoreVersion(self: *Connection, s: VersionState) void {
        self.version = s.version;
        self.pkt_num_spaces[@backingInt(packet.Epoch.initial)].crypto_open = s.initial_open;
        self.packer.version = s.version;
        if (self.tls13_hs) |hs| hs.config.quic_version = s.version;
    }

    /// Switch the connection to a new QUIC version (Compatible Version Negotiation, RFC 9368).
    /// Re-derives Initial keys asymmetrically:
    /// - Server: keeps v1 open keys (to decrypt client retransmissions), switches seal to v2
    /// - Client: switches open keys to v2 (to decrypt server's v2 response), keeps v1 seal
    /// Handshake/Application keys are already correct (TLS derives them with the new version's labels).
    pub fn switchVersion(self: *Connection, new_version: u32) !void {
        const old_version = self.version;
        self.version = new_version;

        // Re-derive Initial keys with the new version's salt
        const dcid = self.initial_dcid_buf[0..self.initial_dcid_len];
        const space = &self.pkt_num_spaces[@backingInt(packet.Epoch.initial)];
        if (self.is_server) {
            // Server: only switch seal keys to v2 (keep v1 open for client retransmissions)
            const saved_open = space.crypto_open;
            const keys = try quic_crypto.deriveInitialKeyMaterial(dcid, new_version, true);
            space.crypto_open = saved_open; // restore v1 open
            space.crypto_seal = keys[1]; // v2 seal
        } else {
            // Client: only switch open keys to v2 (keep v1 seal, though we won't send more Initials)
            const saved_seal = space.crypto_seal;
            const keys = try quic_crypto.deriveInitialKeyMaterial(dcid, new_version, false);
            space.crypto_open = keys[0]; // v2 open
            space.crypto_seal = saved_seal; // restore v1 seal
        }

        // Update packet packer version
        self.packer.version = new_version;

        // Update TLS config version so handshake/app key derivation uses v2 HKDF labels
        if (self.tls13_hs) |hs| {
            hs.config.quic_version = new_version;
        }

        std.log.info("switchVersion: 0x{x:0>8} -> 0x{x:0>8}", .{ old_version, new_version });
    }

    pub fn installHandshakeKeys(self: *Connection, open: quic_crypto.Open, seal: quic_crypto.Seal) void {
        // Packet number space index 1 = Handshake
        self.pkt_num_spaces[1].crypto_open = open;
        self.pkt_num_spaces[1].crypto_seal = seal;
        std.log.debug("installHandshakeKeys: keys installed for space 1", .{});
    }

    /// Install 1-RTT (Application) encryption keys.
    /// Queue every stream's unacknowledged bytes as retransmit ranges for a PTO
    /// probe. Returns whether anything was queued.
    ///
    /// RFC 9002 §6.2.1 gives the Application space no PTO timer until the
    /// handshake is confirmed: 0-RTT data cannot have been acknowledged yet, and
    /// resending it at 1-RTT spends the round trip 0-RTT exists to save.
    ///
    /// The range stops at `send_offset`, not `write_offset`. What the
    /// application has written can run past the peer's MAX_STREAM_DATA, and this
    /// is the one send path with no window check of its own. `send_offset` is
    /// not rewound either: already-sent bytes must not be recounted against
    /// connection flow control when MAX_DATA credit is zero.
    fn queueStreamPtoRetransmissions(self: *Connection) bool {
        if (!self.handshake_confirmed) return false;
        var queued = false;
        var it = self.streams.streams.valueIterator();
        while (it.next()) |s_ptr| queued = queuePtoRetransmit(&s_ptr.*.send) or queued;
        var uni_it = self.streams.send_streams.valueIterator();
        while (uni_it.next()) |ss_ptr| queued = queuePtoRetransmit(ss_ptr.*) or queued;
        return queued;
    }

    fn queuePtoRetransmit(ss: *stream_mod.SendStream) bool {
        if (!ss.hasUnackedData()) return false;
        const start = ss.ack_offset;
        const end = ss.send_offset;
        if (end > start) {
            ss.queueRetransmit(start, end - start, ss.fin_sent);
        } else if (ss.fin_sent) {
            ss.queueRetransmit(end, 0, true);
        }
        return true;
    }

    /// Called when the TLS handshake produces application-level secrets.
    pub fn installAppKeys(self: *Connection, open: quic_crypto.Open, seal: quic_crypto.Seal) void {
        // Packet number space index 2 = Application (1-RTT)
        self.pkt_num_spaces[2].crypto_open = open;
        self.pkt_num_spaces[2].crypto_seal = seal;
        std.log.debug("installAppKeys: keys installed for space 2", .{});
    }

    /// RFC 9000 §4.6: the MAX_STREAMS for a peer that has opened all the `at`
    /// streams it knows it may. Echoing the limit it is already sitting at
    /// unblocks nothing: it gets what its closed streams have earned. With
    /// nothing to grant, our last MAX_STREAMS was probably lost, so resend it.
    fn answerStreamsBlocked(self: *Connection, comptime bidi: bool, at: u64) ?u64 {
        // The grant is final as it is returned: only when its frame is sure to fit.
        if (!self.pending_frames.hasRoomFor(1)) return null;
        if (self.streams.flushMaxStreams(bidi)) |new_max| return new_max;
        const max = if (bidi) self.streams.max_incoming_bidi_streams else self.streams.max_incoming_uni_streams;
        return if (at < max) max else null;
    }

    /// STREAM_DATA_BLOCKED and RESET_STREAM for one stream we send on, bidi or
    /// uni alike.
    fn queueSendSideFrames(self: *Connection, ss: *stream_mod.SendStream) void {
        if (ss.shouldSendBlocked()) |limit| {
            self.pending_frames.push(.{ .stream_data_blocked = .{
                .stream_id = ss.stream_id,
                .limit = limit,
            } });
        }
        if (ss.reset_err != null and !ss.reset_stream_sent) {
            // What went out, not what was written: buffered bytes were never
            // sent and may lie past the peer's window (RFC 9000 §4.5).
            // Marked sent only once queued; a full queue is retried next pass.
            const reliable = if (self.peerTakesResetStreamAt()) ss.reliable_size else 0;
            ss.reset_stream_sent = self.pending_frames.tryPush(.{ .reset_stream = .{
                .stream_id = ss.stream_id,
                .error_code = ss.reset_err.?,
                .final_size = ss.send_offset,
                .reliable_size = reliable,
            } });
            ss.reset_at_unacked = ss.reset_stream_sent and reliable > 0;
            // The stream may stay on, for as long as the peer leaves its half open.
            if (ss.reset_stream_sent) ss.releaseBuffer() else self.framesStillDue();
        }
    }

    /// The control frames due before packing: the whole scan once per burst
    /// (every packet outside one), and the frames waiting for room always.
    fn queueControlForPacket(self: *Connection) void {
        switch (self.burst) {
            .off => self.queueFlowControlUpdates(),
            .fresh => {
                self.queueFlowControlUpdates();
                self.burst = .scanned;
            },
            .scanned => self.retryControlFrames(),
        }
    }

    /// Packets sent from here to `endBurst` share one flow-control scan,
    /// the first `send`'s. The scan can walk every stream; between the
    /// sends of a burst nothing it reads changes but through the packer,
    /// and what the packer changes (a stream finishing, a limit reached)
    /// can wait for the next burst.
    pub fn beginBurst(self: *Connection) void {
        self.burst = .fresh;
    }

    pub fn endBurst(self: *Connection) void {
        self.burst = .off;
        self.probed_path = null;
    }

    /// Frames that found the queue full last time, while there is room.
    fn retryControlFrames(self: *Connection) void {
        var moved: usize = 0;
        for (self.control_retry.items) |f| {
            if (!self.pending_frames.tryPush(f)) break;
            moved += 1;
        }
        if (moved > 0) {
            const rest = self.control_retry.items[moved..];
            @memmove(self.control_retry.items[0..rest.len], rest);
            self.control_retry.shrinkRetainingCapacity(rest.len);
        }
    }

    /// Check if connection-level flow control needs a MAX_DATA or MAX_STREAMS update.
    fn queueFlowControlUpdates(self: *Connection) void {
        // A client's 0-RTT packets carry none of these, and what they say may
        // no longer hold once its 1-RTT ones can.
        if (!self.is_server and self.state != .connected) return;

        // Frames that found the queue full last time go first.
        self.retryControlFrames();

        // Garbage-collect fully-closed bidi streams so consumed count advances
        // and MAX_STREAMS updates can fire.
        self.streams.collectClosedStreams();

        // What streams raised since the last scan. Without a ledger no stream
        // has been made through the map to raise anything, so look anyway.
        const ledger = self.streams.send_ledger;
        const credit_due = if (ledger) |l| l.credit_due else true;
        const frames_due = if (ledger) |l| l.frames_due else true;
        if (ledger) |l| {
            l.credit_due = false;
            l.frames_due = false;
        }

        // MAX_DATA grows only with what the consumer took or a reset abandoned.
        // With every byte charged already credited, no stream has any to give.
        const conn_fc = &self.conn_flow_ctrl.base;
        var credit: u64 = 0;
        if (credit_due and conn_fc.bytes_read != conn_fc.highest_received) {
            credit = self.streams.takeConnCredit();
            self.conn_flow_ctrl.addBytesRead(credit);
        }

        // Credit generators commit the new limit as they return it, so each
        // one runs only when its frame is sure to fit.
        if (self.pending_frames.hasRoomFor(1)) {
            if (self.conn_flow_ctrl.getWindowUpdate(&self.pkt_handler.rtt_stats)) |new_max| {
                self.pending_frames.push(.{ .max_data = new_max });
            }
        }

        // Check if MAX_STREAMS updates are needed (sliding window)
        if (self.pending_frames.hasRoomFor(2)) {
            const ms_update = self.streams.getMaxStreamsUpdates();
            if (ms_update.bidi) |new_max| {
                self.pending_frames.push(.{ .max_streams_bidi = new_max });
            }
            if (ms_update.uni) |new_max| {
                self.pending_frames.push(.{ .max_streams_uni = new_max });
            }
        }

        // MAX_STREAM_DATA: update peer's send window as we consume stream data.
        // A stream's update only comes due when its consumer reads, which is
        // what `credit` just measured, so with none there is nothing to find:
        // skipping the walk saves one of this function's per-datagram scans of
        // every stream. When `takeConnCredit` was not called at all, every
        // received byte was credited already and no stream can read more.
        if (credit > 0 or self.window_scan_pending) scan: {
            self.window_scan_pending = false;
            var stream_it = self.streams.streams.valueIterator();
            while (stream_it.next()) |s_ptr| {
                if (!self.queueWindowUpdate(&s_ptr.*.recv)) {
                    self.window_scan_pending = true;
                    break :scan;
                }
            }
            // Peer-initiated uni streams carry H3 control, QPACK, WT and MoQ
            // data; without this they stall once the initial window is spent.
            var recv_it = self.streams.recv_streams.valueIterator();
            while (recv_it.next()) |rs_ptr| {
                if (!self.queueWindowUpdate(rs_ptr.*)) {
                    self.window_scan_pending = true;
                    break :scan;
                }
            }
        }

        // DATA_BLOCKED: signal peer when connection-level flow control blocks sending (RFC 9000 §4.1)
        if (self.conn_flow_ctrl.base.shouldSendBlocked()) |limit| {
            self.pending_frames.push(.{ .data_blocked = limit });
        }

        // RESET_STREAM, STOP_SENDING and STREAM_DATA_BLOCKED come due only
        // where a stream raises `frames_due`; one the queue turns away
        // raises it again.
        if (!frames_due) return;
        {
            // One walk of the bidi streams for both directions' frames.
            var stream_it = self.streams.streams.valueIterator();
            while (stream_it.next()) |s_ptr| {
                if (s_ptr.*.send.past_limit) continue;
                self.queueSendSideFrames(&s_ptr.*.send);
                self.queueStopSending(&s_ptr.*.recv);
                // A reset on our side finishes it here, with no FIN to pack.
                self.streams.closeIfDone(s_ptr.*);
            }
            var uni_it = self.streams.send_streams.valueIterator();
            while (uni_it.next()) |ss_ptr| {
                if (ss_ptr.*.past_limit) continue;
                self.queueSendSideFrames(ss_ptr.*);
                // A queued RESET_STREAM is the last thing a reset stream sends.
                self.streams.disposeUniIfSettled(ss_ptr.*);
            }
        }

        // STOP_SENDING for the peer's uni streams (bidi ones went above).
        {
            var recv_it = self.streams.recv_streams.valueIterator();
            while (recv_it.next()) |rs_ptr| {
                self.queueStopSending(rs_ptr.*);
                self.streams.disposeRecvIfSettled(rs_ptr.*); // it may have waited on that
            }
        }
    }

    /// MAX_STREAM_DATA for window the consumer freed. False once the queue is
    /// full: getWindowUpdate commits the limit it returns, so it runs only
    /// when the frame is sure to fit.
    fn queueWindowUpdate(self: *Connection, rs: *stream_mod.ReceiveStream) bool {
        if (!self.pending_frames.hasRoomFor(1)) return false;
        if (rs.getWindowUpdate()) |new_max| {
            self.pending_frames.push(.{ .max_stream_data = .{ .stream_id = rs.stream_id, .max = new_max } });
        }
        return true;
    }

    fn queueStopSending(self: *Connection, rs: *stream_mod.ReceiveStream) void {
        if (rs.stop_sending_err == null or rs.stop_sending_sent) return;
        rs.stop_sending_sent = self.pending_frames.tryPush(.{ .stop_sending = .{
            .stream_id = rs.stream_id,
            .error_code = rs.stop_sending_err.?,
        } });
        if (!rs.stop_sending_sent) self.framesStillDue();
    }

    /// Bring the next scan back for a frame the queue had no room for.
    fn framesStillDue(self: *Connection) void {
        if (self.streams.send_ledger) |l| l.frames_due = true;
    }

    /// RFC 9000 §4.6: the peer names no stream of its own past the limit we set.
    fn checkPeerStreamLimit(self: *Connection, id: u64, frame_type: FrameType) error{ProtocolViolation}!void {
        if (stream_mod.isLocal(id, self.is_server)) return;
        const limit = if (stream_mod.isBidi(id)) self.streams.max_incoming_bidi_streams else self.streams.max_incoming_uni_streams;
        if (id / 4 < limit) return;
        self.closeWithTransportError(@backingInt(TransportError.stream_limit_error), @backingInt(frame_type), "stream ID exceeds MAX_STREAMS limit");
        return error.ProtocolViolation;
    }

    /// Any frame about a stream of the peer's opens it (RFC 9000 §3.2): what
    /// it says is acknowledged with the packet, and never said again. One
    /// reclaimed already stays gone.
    fn openPeerStream(self: *Connection, id: u64, frame_type: FrameType) !void {
        if (stream_mod.isLocal(id, self.is_server)) return;
        try self.checkPeerStreamLimit(id, frame_type);
        if (stream_mod.isBidi(id)) {
            _ = self.streams.getOrCreateStream(id) catch |err| if (err != error.StreamAlreadyClosed) return err;
        } else {
            _ = self.streams.getOrCreateRecvStream(id) catch |err| if (err != error.StreamAlreadyClosed) return err;
        }
    }

    /// RFC 9000 4.1: the connection window bounds the sum over streams of each
    /// stream's highest offset (or final size), so only growth past what the
    /// stream already charged counts — a retransmission charges nothing.
    fn chargeConnWindow(self: *Connection, rs: *stream_mod.ReceiveStream, end: u64, frame_type: FrameType) error{FlowControlError}!void {
        if (end <= rs.conn_counted) return;
        // Data after a reset is dropped, and its final size already counted.
        if (frame_type == .stream and rs.reset_err != null) return;
        const fc = &self.conn_flow_ctrl.base;
        fc.addBytesReceived(fc.highest_received + (end - rs.conn_counted)) catch {
            self.closeWithTransportError(@backingInt(TransportError.flow_control_error), @backingInt(frame_type), "data exceeds connection flow control limit");
            return error.FlowControlError;
        };
        rs.conn_counted = end;
    }

    /// How many of our CIDs the peer is kept supplied with (RFC 9000 §5.1.1).
    fn wantedLocalCids(self: *const Connection) usize {
        const peer_limit = if (self.peer_params) |pp| pp.active_connection_id_limit else 2;
        return @min(peer_limit, LocalCidPool.issue_limit);
    }

    /// One more CID of ours, QUIC-LB encoded when configured; null with the
    /// pool full.
    fn issueLocalCid(self: *Connection) ?*const LocalCidEntry {
        if (self.quic_lb_config) |*lb| return self.local_cid_pool.issueNewCidLb(lb, self.static_reset_key);
        return self.local_cid_pool.issueNewCid(self.scid_len, self.static_reset_key);
    }

    /// Give the peer a fresh set of our CIDs, issued under `lb` from now on,
    /// and retire every earlier one with Retire Prior To (RFC 9000 §5.1.2):
    /// the peer must switch to the new ones and retire the old. For a
    /// connection that moved to a server with another QUIC-LB server id, so
    /// its packets come to be steered there. The old CIDs keep routing until
    /// the peer retires them. False, and nothing changed but `lb`, when the
    /// pool had no room for a new CID.
    pub fn rotateLocalCids(self: *Connection, lb: ?quic_lb.Config) bool {
        self.quic_lb_config = lb;
        const pool = &self.local_cid_pool;
        const first = pool.next_seq_num;
        var issued: usize = 0;
        while (issued < self.wantedLocalCids()) : (issued += 1) {
            _ = self.issueLocalCid() orelse break;
        }
        if (issued == 0) return false;
        // Raised before the frames are built: each carries it.
        pool.retire_prior_to = first;
        for (&pool.entries) |*e| {
            if (e.occupied and !e.retired and e.seq_num >= first) self.pushReliable(self.newConnectionIdFrame(e));
        }
        return true;
    }

    /// Queue a frame the peer must eventually see, holding it back if the
    /// queue is full rather than dropping it.
    fn pushReliable(self: *Connection, frame: frame_mod.PendingControlFrame) void {
        if (self.pending_frames.tryPush(frame)) return;
        self.control_retry.append(self.allocator, frame) catch
            std.log.warn("control frame {s} dropped: out of memory", .{@tagName(frame)});
    }

    /// Queue RETIRE_CONNECTION_ID for a peer CID, tracking it until acked.
    /// RFC 9000 5.1.2 lets us bound retirements in flight: past twice our
    /// active_connection_id_limit the peer is closed with
    /// CONNECTION_ID_LIMIT_ERROR, as quic-go and quinn do.
    fn retirePeerCid(self: *Connection, seq: u64) error{ProtocolViolation}!void {
        if (std.mem.indexOfScalar(u64, self.retiring_cids.items, seq) != null) return;
        if (self.retiring_cids.items.len >= 2 * self.local_params.active_connection_id_limit) {
            self.closeWithTransportError(@backingInt(TransportError.connection_id_limit_error), @backingInt(FrameType.new_connection_id), "too many connection IDs pending retirement");
            return error.ProtocolViolation;
        }
        self.retiring_cids.append(self.allocator, seq) catch {
            self.closeWithTransportError(@backingInt(TransportError.internal_error), @backingInt(FrameType.new_connection_id), "out of memory");
            return error.ProtocolViolation;
        };
        self.pushReliable(.{ .retire_connection_id = seq });
    }

    /// A RESET_STREAM_AT is acknowledged: its stream has nothing left to resend.
    fn onResetAtAcked(self: *Connection, stream_id: u64) void {
        if (self.streams.getStream(stream_id)) |s| {
            s.send.reset_at_unacked = false;
            self.streams.disposeIfSettled(s);
        } else if (self.streams.send_streams.get(stream_id)) |ss| {
            ss.reset_at_unacked = false;
            self.streams.disposeUniIfSettled(ss);
        }
    }

    fn onRetireCidAcked(self: *Connection, seq: u64) void {
        if (std.mem.indexOfScalar(u64, self.retiring_cids.items, seq)) |i| {
            _ = self.retiring_cids.swapRemove(i);
            self.retireLeftCids();
        }
    }

    /// Give back the peer's connection IDs that no path uses any more
    /// (RFC 9000 §5.1.2), for it to issue others. No more at a time than it
    /// had us hold: the rest follow as those are acknowledged.
    fn retireLeftCids(self: *Connection) void {
        const kept = self.paths[1 - self.active_path_idx].dcid_seq;
        for (&self.peer_cid_pool.entries) |*entry| {
            const seq = entry.seq_num;
            if (!entry.occupied or !entry.in_use or seq == self.dcid_seq or seq == kept) continue;
            if (self.retiring_cids.items.len >= self.local_params.active_connection_id_limit) return;
            self.retirePeerCid(seq) catch return; // out of memory, and closing for it
            self.peer_cid_pool.removeBySeq(seq);
        }
    }

    /// RFC 9000 13.3: what a lost packet's control frames become. Credit is
    /// resent at its current value, not the one lost; anything the stream
    /// no longer needs is not resent at all.
    fn requeueLostControlFrames(self: *Connection, pkt: *const ack_handler.SentPacket) void {
        for (pkt.getControlFrames()) |cf| {
            const frame: frame_mod.PendingControlFrame = switch (cf) {
                .max_data => .{ .max_data = self.conn_flow_ctrl.base.receive_window },
                .max_stream_data => |id| blk: {
                    const rs = self.streams.getRecvStream(id) orelse continue;
                    // The final size is known: no more credit is needed.
                    if (rs.receive_window_size == 0 or rs.sorter.fin_offset != null) continue;
                    break :blk .{ .max_stream_data = .{ .stream_id = id, .max = rs.receive_window } };
                },
                .max_streams_bidi => .{ .max_streams_bidi = self.streams.max_incoming_bidi_streams },
                .max_streams_uni => .{ .max_streams_uni = self.streams.max_incoming_uni_streams },
                .data_blocked => |limit| blk: {
                    const fc = &self.conn_flow_ctrl.base;
                    if (fc.send_window != limit or !fc.isBlocked()) continue;
                    break :blk .{ .data_blocked = limit };
                },
                .stream_data_blocked => |b| blk: {
                    const ss = self.streams.getSendStream(b.stream_id) orelse continue;
                    if (ss.send_window != b.limit or ss.reset_err != null) continue;
                    break :blk .{ .stream_data_blocked = .{ .stream_id = b.stream_id, .limit = b.limit } };
                },
                .streams_blocked_bidi => |l| if (self.streams.max_bidi_streams == l) .{ .streams_blocked_bidi = l } else continue,
                .streams_blocked_uni => |l| if (self.streams.max_uni_streams == l) .{ .streams_blocked_uni = l } else continue,
                // Rebuilt from the record: a reset uni stream is already gone.
                .reset_stream => |r| .{ .reset_stream = .{ .stream_id = r.stream_id, .error_code = r.error_code, .final_size = r.final_size } },
                .reset_stream_at => |id| blk: {
                    const ss = self.streams.getSendStream(id) orelse continue;
                    break :blk .{ .reset_stream = .{
                        .stream_id = id,
                        .error_code = ss.reset_err.?,
                        .final_size = ss.send_offset,
                        .reliable_size = ss.reliable_size,
                    } };
                },
                .stop_sending => |ss| blk: {
                    const rs = self.streams.getRecvStream(ss.stream_id) orelse continue;
                    // Data Recvd or Reset Recvd: the request is moot.
                    if (rs.reset_err != null or rs.sorter.fin_offset != null) continue;
                    break :blk .{ .stop_sending = .{ .stream_id = ss.stream_id, .error_code = ss.error_code } };
                },
                .new_connection_id => |seq| blk: {
                    // One a rotation has since retired is not worth handing out.
                    if (seq < self.local_cid_pool.retire_prior_to) continue;
                    for (&self.local_cid_pool.entries) |*e| {
                        if (e.occupied and !e.retired and e.seq_num == seq) break :blk self.newConnectionIdFrame(e);
                    }
                    continue;
                },
                .retire_connection_id => |seq| if (std.mem.indexOfScalar(u64, self.retiring_cids.items, seq) != null)
                    .{ .retire_connection_id = seq }
                else
                    continue,
                .new_token => self.newTokenFrame() orelse continue,
                // draft-ietf-quic-ack-frequency 4: another, with the next sequence number.
                .ack_frequency => {
                    self.requestAckFrequency();
                    continue;
                },
            };
            self.pushReliable(frame);
        }
    }

    /// The 1-RTT seal, once there is one to use; see `halfRtt` for what a
    /// server may send under it before its handshake is confirmed.
    fn appSeal(self: *Connection) ?*const quic_crypto.Seal {
        if (self.key_update) |*ku| return &ku.current_seal;
        return self.levelSeal(2);
    }

    /// A server whose handshake is not yet confirmed: its 1-RTT packets are
    /// 0.5-RTT data, which HTTP/3's SETTINGS ride, and carry no control
    /// frames (`PacketPacker.half_rtt`) and no probes (`probeSeal`).
    fn halfRtt(self: *const Connection) bool {
        return self.is_server and !self.handshake_confirmed;
    }

    /// The seal for a 1-RTT packet built on its own, a PMTU probe or a bare
    /// PING: none in 0.5-RTT, where a PING would draw a 1-RTT ACK instead of
    /// the Handshake one the server still needs.
    fn probeSeal(self: *Connection) ?*const quic_crypto.Seal {
        return if (self.halfRtt()) null else self.appSeal();
    }

    /// A server with 1-RTT keys, its handshake not yet complete: stream data
    /// written now leaves as 0.5-RTT data (RFC 9001 5.7), ahead of the
    /// client's Finished.
    pub fn canSendHalfRtt(self: *const Connection) bool {
        return self.is_server and self.state == .handshake and self.pkt_num_spaces[2].crypto_seal != null;
    }

    fn levelSeal(self: *Connection, space_idx: usize) ?*const quic_crypto.Seal {
        return if (self.pkt_num_spaces[space_idx].crypto_seal) |*s| s else null;
    }

    /// `out_buf` cut to what may still be sent on `path`; null for nothing.
    fn roomOn(self: *const Connection, path: *const NetworkPath, out_buf: []u8) ?[]u8 {
        return if (self.is_server) path.room(out_buf) else out_buf;
    }

    fn amplificationLimit(self: *const Connection, out_buf: []u8) ?[]u8 {
        return self.roomOn(&self.paths[self.active_path_idx], out_buf);
    }

    /// Write the next datagram there is to send into `out_buf` and return its
    /// length, 0 for none. It goes to `peerAddress()`, which has to be asked
    /// after each call: one that asks another path whether the peer is there
    /// proves nothing if it goes anywhere else.
    pub fn send(self: *Connection, out_buf: []u8) !usize {
        return self.sendAt(out_buf, @intCast(sys.nanoTimestamp()));
    }

    /// `send` at `now`, a `sys.nanoTimestamp()` the caller read: packets of one
    /// burst can share it rather than each paying for a clock read.
    pub fn sendAt(self: *Connection, out_buf: []u8, now: i64) !usize {
        self.probed_path = null;
        if (self.streams.send_ledger) |l| if (l.short_of_memory) self.outOfMemory();
        return self.sendPacket(out_buf, now) catch |err| {
            if (err != error.OutOfMemory or self.state == .closing) return err;
            self.outOfMemory();
            return self.sendPacket(out_buf, now);
        };
    }

    fn sendPacket(self: *Connection, out_buf: []u8, now: i64) !usize {
        // Draining/terminated: do not send anything
        if (self.state == .draining or self.state == .terminated) return 0;
        self.packer.qlog_writer = if (self.qlog_writer) |*ql| ql else null;
        self.packer.half_rtt = self.halfRtt();

        // Closing: retransmit saved close packet on each incoming packet (RFC 9000 §10.2.1)
        if (self.state == .closing) {
            if (self.close_pkt_len > 0) {
                // Already built the close packet
                if (self.needs_close_retransmit) {
                    // Retransmit saved close packet
                    self.needs_close_retransmit = false;
                    const len = self.close_pkt_len;
                    const room = self.amplificationLimit(out_buf) orelse return 0;
                    if (len > room.len) return 0;
                    @memcpy(room[0..len], self.close_pkt_buf[0..len]);
                    self.paths[self.active_path_idx].bytes_sent += len;
                    return len;
                }
                // Not triggered by incoming packet — just waiting for timeout
                return 0;
            }

            // First time: build close packet at best available encryption level
            self.packer.closing = true;
            self.packer.window_left = null;
            const app_seal = self.appSeal();
            const handshake_seal = self.levelSeal(1);
            const initial_seal = self.levelSeal(0);

            // Try 1-RTT, then Handshake, then Initial
            const seal = app_seal orelse handshake_seal orelse initial_seal;
            if (seal != null) {
                // During closing, send at ALL available encryption levels
                // so the peer can decrypt at whatever level they've reached.
                // Include Initial/Handshake crypto data so the peer can
                // derive keys before seeing the CONNECTION_CLOSE.
                const room = self.amplificationLimit(out_buf) orelse return 0;
                const bytes_written = try self.packer.packCoalesced(
                    room[0..@min(room.len, self.close_pkt_buf.len)],
                    &self.pkt_handler,
                    &self.crypto_streams,
                    &self.streams,
                    &self.pending_frames,
                    initial_seal,
                    null,
                    handshake_seal,
                    app_seal,
                    now,
                    null,
                    false, // not ack_only — sending CONNECTION_CLOSE
                );
                if (bytes_written > 0) {
                    // Saved whole for retransmission
                    @memcpy(self.close_pkt_buf[0..bytes_written], out_buf[0..bytes_written]);
                    self.close_pkt_len = @intCast(bytes_written);
                    self.paths[self.active_path_idx].bytes_sent += bytes_written;
                }
                return bytes_written;
            }
            return 0;
        }

        const probe_len = try self.sendPathProbe(out_buf, now);
        if (probe_len > 0) return probe_len;

        // Before the window can hold them back: that wait is what the age counts.
        if (self.datagram_send_queue.count > 0) self.datagram_send_queue.stamp(now, self.defaultDatagramMaxAge());

        // Check congestion window — only send ACKs + control frames when congestion-limited
        // Exception: PTO probes MUST bypass congestion control (RFC 9002 §6.2.4);
        // past the record limit they go out as bare PINGs.
        // DATAGRAM frames are subject to CC per RFC 9221 §5: "DATAGRAM frames SHOULD be
        // subject to congestion control" — they piggyback on CC-allowed packets only.
        if (self.trackedFull()) {
            if (self.pto_probe_pending > 0) return try self.sendBarePing(out_buf, now);
            return try self.sendAckOnly(out_buf, now);
        }
        if (self.pkt_handler.bytes_in_flight >= self.cc.sendWindow() and self.pto_probe_pending == 0) {
            // ACK-only packets bypass pacing (RFC 9002 §7.7)
            return try self.sendAckOnly(out_buf, now);
        }

        // PMTUD: a probe is its own datagram, and goes above the pacer. Below it
        // the only way here is a pass that has nothing to send and is not paced,
        // which a connection carrying requests back to back never gets: routez
        // sent no probe at all over 128 connections and stayed at 1200 bytes.
        // At most one probe per 5×RTT (200 ms floor), so the data it delays is
        // one datagram that rarely exists.
        self.mtu_discoverer.checkRaiseTimer(now);
        // shouldProbe first: it is almost always false. A probe fills out_buf,
        // not the amplification budget below, so an unvalidated path gets none.
        if (self.mtu_discoverer.shouldProbe(now, self.pkt_handler.rtt_stats.smoothedRttOrDefault()) and
            (!self.is_server or self.paths[self.active_path_idx].is_validated))
        {
            if (self.probeSeal()) |seal| {
                const probe_size: usize = self.mtu_discoverer.nextProbeSize();
                if (out_buf.len >= probe_size) {
                    const result = try self.packer.packMtuProbe(
                        out_buf,
                        probe_size,
                        &self.pkt_handler,
                        seal,
                        now,
                    );
                    if (result.bytes_written > 0) {
                        self.mtu_discoverer.onProbeSent(result.pn, @intCast(probe_size), now);
                        self.paths[self.active_path_idx].bytes_sent += result.bytes_written;
                        self.total_packets_sent += 1;
                        return result.bytes_written;
                    }
                }
            }
        }

        // Check if pacer allows sending
        // Exception: PTO probes bypass pacing (RFC 9002 §6.2.4)
        // Note: ACK-only path above bypasses pacer per RFC 9002 §7.7
        if (self.pto_probe_pending == 0) {
            const pacer_delay = self.pacer.timeUntilSend(now);
            if (pacer_delay > 0) {
                return 0;
            }
        }

        self.queueControlForPacket();

        // Check if we should proactively initiate a key update (RFC 9001 Section 6)
        if (self.key_update) |*ku| {
            if (ku.shouldInitiateUpdate() and ku.canUpdate()) {
                ku.rollKeys();
                self.packer.key_phase = ku.key_phase;
                std.log.debug("key update: self-initiated at {d} packets, new key_phase={}", .{
                    quic_crypto.CONFIDENTIALITY_LIMIT,
                    ku.key_phase,
                });
            }
        }

        const send_buf = self.amplificationLimit(out_buf) orelse return 0;

        // Build coalesced packet with available encryption levels
        // Packet number space indices: 0=Initial, 1=Handshake, 2=Application
        const initial_seal = self.levelSeal(0);
        const handshake_seal = self.levelSeal(1);
        const app_seal = self.appSeal();

        // 0-RTT seal (client only, before handshake completes)
        const early_seal: ?*const quic_crypto.Seal = if (self.handshake_confirmed) null else if (self.early_data_seal) |*s| s else null;

        const dq: ?*DatagramQueue = if (self.datagrams_enabled and !self.datagram_send_queue.isEmpty())
            &self.datagram_send_queue
        else
            null;

        self.packer.conn_flow_ctrl = &self.conn_flow_ctrl;
        self.packer.ecn_mark = self.ecn_validator.shouldMark();
        // Once the peer was asked for fewer ACKs, the packet that fills the
        // window, or a probe, asks for one at once.
        self.packer.window_left = if (self.ack_freq_send_seq == 0)
            null
        else if (self.pto_probe_pending > 0)
            0
        else
            self.cc.sendWindow() -| self.pkt_handler.bytes_in_flight;

        const bytes_written = try self.packer.packCoalesced(
            send_buf,
            &self.pkt_handler,
            &self.crypto_streams,
            &self.streams,
            &self.pending_frames,
            initial_seal,
            early_seal,
            handshake_seal,
            app_seal,
            now,
            dq,
            false, // ack_only
        );

        // Always consume PTO probe slots, even if nothing was packed.
        // Without this, an empty second probe leaves pto_probe_pending=1 forever,
        // blocking all subsequent PTO fires from re-queuing crypto data.
        if (bytes_written == 0 and self.pto_probe_pending > 0) {
            self.pto_probe_pending -|= 1;
        }

        if (bytes_written > 0) {
            self.pto_probe_pending -|= 1;
            self.paths[self.active_path_idx].bytes_sent += bytes_written;
            self.total_packets_sent += 1;
            self.pacer.onPacketSent(bytes_written, now);
            self.last_packet_sent_time = now;
            if (self.idle_restart_sent == null and self.sentAckElicitingAt(now)) self.idle_restart_sent = now;

            // If more PTO probes are pending, re-queue stream data + crypto data
            // so the next probe ALSO carries the retransmission (not just a PING).
            // Under burst-3 loss, both probes carrying data doubles the delivery chance.
            if (self.pto_probe_pending > 0) {
                // Re-queue crypto retransmissions
                if (self.pkt_num_spaces[0].crypto_seal != null and self.pkt_handler.cryptoInFlight(.initial)) {
                    self.queueCryptoRetransmission(.initial);
                }
                if (self.pkt_num_spaces[1].crypto_seal != null and self.pkt_handler.cryptoInFlight(.handshake)) {
                    self.queueCryptoRetransmission(.handshake);
                }
                _ = self.queueStreamPtoRetransmissions();
            }

            // Client: auto-clear Handshake keys once Finished has been sent AND acknowledged
            // RFC 9001 §4.9.2: "A client MUST NOT discard keys for the Handshake packet
            // number space until ... its HANDSHAKE packets have been acknowledged."
            if (!self.is_server and self.handshake_confirmed and self.pkt_num_spaces[1].crypto_seal != null) {
                if (!self.crypto_streams.getStream(1).hasData()) {
                    const hs_tracker = &self.pkt_handler.sent[@backingInt(ack_handler.EncLevel.handshake)];
                    if (hs_tracker.ack_eliciting_in_flight == 0) {
                        self.dropHandshakeKeys();
                    }
                }
            }

            // Track packets sent with current keys for key update
            if (self.key_update) |*ku| {
                if (app_seal != null) {
                    const app_idx = @backingInt(ack_handler.EncLevel.application);
                    const pn = self.pkt_handler.next_pn[app_idx];
                    if (pn > 0) ku.onPacketSent(pn - 1);
                }
            }

            // Track ECN marking for sent packets
            if (self.ecn_validator.shouldMark() and app_seal != null) {
                self.ecn_validator.onPacketSent();
            }
        }

        return bytes_written;
    }

    /// Send ACK-only packets (when congestion limited).
    /// Whether the loss detector holds all the records it may; see
    /// `ack_handler.maxTrackedPackets`.
    fn trackedFull(self: *Connection) bool {
        self.max_send_window = @max(self.max_send_window, self.cc.sendWindow());
        return self.pkt_handler.trackedPackets() >= ack_handler.maxTrackedPackets(self.max_send_window, self.cc.max_datagram_size);
    }

    /// The probe sent at the record limit: a PING that keeps no record, so
    /// a peer that never answers gets nothing more to hold, while the ACK a
    /// live one sends lets loss detection free the rest.
    fn sendBarePing(self: *Connection, out_buf: []u8, now: i64) !usize {
        const seal = self.probeSeal() orelse return self.sendAckOnly(out_buf, now);
        const send_buf = self.amplificationLimit(out_buf) orelse return 0;
        self.pto_probe_pending -|= 1;
        const n = try self.packer.packBarePing(send_buf, &self.pkt_handler, seal, now);
        if (n > 0) {
            self.paths[self.active_path_idx].bytes_sent += n;
            self.total_packets_sent += 1;
        }
        return n;
    }

    /// ACKs are NOT congestion-controlled per RFC 9000 §13.2.
    fn sendAckOnly(self: *Connection, out_buf: []u8, now: i64) !usize {
        // Piggyback flow control updates (MAX_DATA, MAX_STREAMS)
        self.queueControlForPacket();

        const send_buf = self.amplificationLimit(out_buf) orelse return 0;

        // Path probes and credit may overrun the window, but only by this
        // much: a peer acknowledging nothing never brings it back down.
        self.packer.urgent_allowed = !self.trackedFull() and
            self.pkt_handler.bytes_in_flight < self.cc.sendWindow() + 2 * self.cc.max_datagram_size;

        // Gather seals at all encryption levels
        const initial_seal = self.levelSeal(0);
        const handshake_seal = self.levelSeal(1);
        const app_seal = self.appSeal();

        const bytes_written = try self.packer.packCoalesced(
            send_buf,
            &self.pkt_handler,
            &self.crypto_streams,
            &self.streams,
            &self.pending_frames,
            initial_seal,
            null, // no 0-RTT for ACK-only
            handshake_seal,
            app_seal,
            now,
            null, // no datagrams
            true, // ack_only
        );

        if (bytes_written > 0) {
            self.pto_probe_pending -|= 1;
            self.paths[self.active_path_idx].bytes_sent += bytes_written;
            self.total_packets_sent += 1;
            // Don't update pacer — ACKs are not paced
        }

        return bytes_written;
    }

    /// What the candidate path is owed: our question, and the answer to the
    /// peer's (RFC 9000 §8.2). Loss recovery, which is about the active path,
    /// hears nothing of it: either side asks again until it is answered.
    fn sendPathProbe(self: *Connection, out_buf: []u8, now: i64) !usize {
        const idx = 1 - self.active_path_idx;
        const path = &self.paths[idx];
        if (!path.validator.due and path.response == null) return 0;
        const seal = self.probeSeal() orelse return 0;
        const room = self.roomOn(path, out_buf) orelse return 0;
        const dcid = self.candidateCid(path) orelse return 0;

        var frames: [2]Frame = undefined;
        var count: usize = 0;
        if (path.response) |data| {
            frames[count] = .{ .path_response = data };
            count += 1;
        }
        if (path.validator.due) {
            frames[count] = .{ .path_challenge = path.validator.challenge_data };
            count += 1;
        }
        // Full-size, which shows that the path takes such datagrams, or else as
        // small as can be, so that the 3x limit leaves room for another.
        const min_size: usize = if (room.len >= mtu_mod.BASE_PLPMTU) mtu_mod.BASE_PLPMTU else 0;
        const n = try self.packer.packPathProbe(room, min_size, dcid, frames[0..count], &self.pkt_handler, seal, now);
        if (n == 0) return 0;
        path.response = null;
        if (path.validator.due) path.validator.onSent(now);
        path.bytes_sent += n;
        self.total_packets_sent += 1;
        self.probed_path = idx;
        return n;
    }

    /// The connection ID for what goes to the candidate `path`: one of its own
    /// (RFC 9000 §9.5), as long as the peer has given us any to spare. A peer
    /// that moved gets the one in use otherwise, as NATs move it unasked.
    fn candidateCid(self: *Connection, path: *NetworkPath) ?[]const u8 {
        const pool = &self.peer_cid_pool;
        if (path.dcid_seq) |seq| {
            if (pool.get(seq)) |entry| return entry.getCid();
        }
        const entry = pool.consumeUnused() orelse {
            path.dcid_seq = null;
            return if (self.is_server) self.dcid[0..self.dcid_len] else null;
        };
        path.dcid_seq = entry.seq_num;
        return entry.getCid();
    }

    /// See what the 1-RTT packet just processed says of where the peer is
    /// (RFC 9000 §9). `moves`: it is the peer's newest, and not just a probe.
    /// A peer that shows up elsewhere is followed there only once it has
    /// answered from there: anyone on the way can send on one of its packets
    /// and have it come first (§9.3.3). `challenge` is the data of the
    /// packet's PATH_CHALLENGE, if it had one.
    fn followPeer(self: *Connection, info: *const RecvInfo, moves: bool, challenge: ?[8]u8, now: i64) !void {
        const active = &self.paths[self.active_path_idx];
        const candidate = &self.paths[1 - self.active_path_idx];
        const path = self.pathOf(info);
        if (path == active) {
            if (!self.is_server) active.local_addr = info.to;
            if (challenge) |data| self.pending_frames.push(.{ .path_response = data });
            if (moves and self.is_server) candidate.wanted = false;
        } else {
            if (!self.handshake_confirmed) return;
            // RFC 9000 §18.2: disable_active_migration is what we promised not to
            // follow. The peer's own says nothing about its address changing.
            if (self.is_server and self.local_params.disable_active_migration and !sockaddrEql(&info.from, &active.peer_addr)) return;
            if (path == null) {
                // The newest takes the place, unless it only asks and the other is where the peer went.
                if (!moves and (challenge == null or candidate.wanted)) return;
                self.replacePath(candidate, .init(info.to, info.from, false));
                candidate.bytes_received = info.datagram_size;
            }
            if (challenge) |data| candidate.response = data;
            if (self.is_server) {
                if (moves) candidate.wanted = true;
                if (candidate.validator.state == .idle and (moves or challenge != null)) {
                    self.askCandidate(now);
                    // §9.3.3: if it never left, this has it say so, from where it is.
                    if (moves) {
                        var data: [8]u8 = undefined;
                        sys.randomBytes(&data);
                        self.pending_frames.push(.{ .path_challenge = data });
                    }
                }
            }
        }
        if (candidate.wanted and candidate.validator.state == .validated) try self.switchPath(now);
    }

    /// Start validating the candidate path. It has three times the PTO to
    /// answer in, its own being unknown (RFC 9000 §8.2.4).
    fn askCandidate(self: *Connection, now: i64) void {
        const active = &self.paths[self.active_path_idx];
        const candidate = &self.paths[1 - self.active_path_idx];
        const pto = self.pkt_handler.rtt_stats.pto();
        const unknown = @max(pto, UNKNOWN_PATH_PTO_NS);
        const first_wait = if (sockaddrSameIp(&candidate.peer_addr, &active.peer_addr)) pto else unknown;
        candidate.validator.start(first_wait, now +| 3 *| unknown);
    }

    /// Put `next` where `path` was, and give back the connection ID it had.
    fn replacePath(self: *Connection, path: *NetworkPath, next: NetworkPath) void {
        self.past_bytes_sent += path.bytes_sent;
        self.past_bytes_received += path.bytes_received;
        path.* = next;
        self.retireLeftCids();
    }

    /// Go over to the candidate path, which has answered.
    fn switchPath(self: *Connection, now: i64) !void {
        const left = &self.paths[self.active_path_idx];
        self.active_path_idx = 1 - self.active_path_idx;
        const path = &self.paths[self.active_path_idx];
        // RFC 9000 §9.4: another port of the same host is most often a NAT's
        // doing, and what is known of the path holds.
        const same_host = sockaddrSameIp(&left.peer_addr, &path.peer_addr) and sockaddrSameIp(&left.local_addr, &path.local_addr);
        std.log.debug("moved to another path, same_host={}", .{same_host});

        if (path.dcid_seq) |seq| {
            if (self.peer_cid_pool.get(seq)) |entry| self.useDcid(entry);
        }
        if (path.response) |data| self.pending_frames.push(.{ .path_response = data });
        path.dcid_seq = null;
        path.response = null;
        path.wanted = false;
        const back: NetworkPath = .init(left.local_addr, left.peer_addr, false);
        self.replacePath(left, back);

        // What was on its way to where we were is sent again now, rather than
        // as a PTO finds it missing, and says nothing of the way there is now.
        defer self.ack_result.release(self.allocator);
        try self.pkt_handler.loseAll(.application, &self.ack_result);
        for (self.ack_result.lost.constSlice()) |pkt| _ = self.resendLost(pkt, now);
        self.pto_probe_pending = 0;
        if (!same_host) self.resetPathEstimates();
        self.pacer.setBandwidth(self.cc.sendWindow(), &self.pkt_handler.rtt_stats);
    }

    /// Client: ask the server's preferred address, if it has given one, and go
    /// there once it has answered (RFC 9000 §9.6).
    fn tryPreferredAddress(self: *Connection, now: i64) void {
        const tp = if (self.peer_params) |*tp| tp else return;
        const pref = if (tp.preferred_address) |*pref| pref else return;
        if (tp.disable_active_migration) return;
        const active = &self.paths[self.active_path_idx];
        const to = preferredFrom(pref, &active.peer_addr) orelse return;
        const candidate = &self.paths[1 - self.active_path_idx];
        self.replacePath(candidate, .init(active.local_addr, to, false));
        candidate.wanted = true;
        self.askCandidate(now);
    }

    /// A new peer IP: congestion control, RTT, MTU and ECN start over (RFC
    /// 9000 9.4). max_ack_delay stays: it is the peer's transport parameter,
    /// or what we asked it for, not an estimate of the path.
    fn resetPathEstimates(self: *Connection) void {
        self.cc = congestion.Cubic.init();
        self.pacer = congestion.Pacer.init();
        self.pkt_handler.rtt_stats = .{ .max_ack_delay = self.pkt_handler.rtt_stats.max_ack_delay };
        self.mtu_discoverer.reset();
        self.packer.max_packet_size = mtu_mod.BASE_PLPMTU;
        self.ecn_validator.reset();
    }

    /// The idle timeout in force: at least 3x the base PTO, so that probes get
    /// a chance to be answered (RFC 9000 10.1), and while a packet is in
    /// flight long enough to cover the PTO backoff, up to 5 doublings and
    /// `MAX_PTO`. Past that it would keep a dead peer's connection for minutes.
    fn effectiveIdleNs(self: *const Connection) i64 {
        const base_pto = self.pkt_handler.rtt_stats.pto();
        var effective_idle = @max(self.idle_timeout_ns, 3 * base_pto);
        const app_idx = @backingInt(ack_handler.EncLevel.application);
        if (self.handshake_confirmed and self.pkt_handler.sent[app_idx].ack_eliciting_in_flight > 0) {
            const shift: u6 = @intCast(@min(self.pkt_handler.pto_count, 5));
            effective_idle = @max(effective_idle, 3 * @min(base_pto << shift, rtt_mod.MAX_PTO));
        }
        return effective_idle;
    }

    /// Check for timeouts and maintenance tasks.
    pub fn onTimeout(self: *Connection) !void {
        self.probed_path = null;
        self.runTimers() catch |err| {
            if (err == error.OutOfMemory) self.outOfMemory();
            return err;
        };
    }

    fn runTimers(self: *Connection) !void {
        if (self.state == .terminated) return;

        const now: i64 = @intCast(sys.nanoTimestamp());

        if (self.closingEnd()) |end| {
            if (now >= end) {
                self.state = .terminated;
                std.log.debug("connection terminated after draining period", .{});
            }
            return;
        }

        if (self.handshakeDeadline()) |deadline| {
            if (now >= deadline) {
                std.log.debug("handshake not complete after {d} ms; closing", .{@divTrunc(self.handshake_timeout_ns, std.time.ns_per_ms)});
                self.state = .terminated;
                return;
            }
        }

        if (self.key_update) |*ku| ku.maybeDropPrevKeys(now);

        if (self.close_deadline) |d| if (now >= d.at) {
            self.close(d.code, "");
            return;
        };

        // Check idle timeout (RFC 9000 §10.1, §10.1.2)
        if (now - self.idleTimerStart() > self.effectiveIdleNs()) {
            self.state = .terminated;
            return;
        }
        // Auto-close: when close_when_idle is set and all stream data has been
        // sent (FIN queued, no pending retransmissions), close the connection.
        // Don't wait for control frame ACKs (HANDSHAKE_DONE, NEW_CONNECTION_ID)
        // which can take multiple RTTs under loss.
        // Auto-close: when close_when_idle is set, close the connection once all
        // stream data has been queued for sending (FIN queued, no pending retransmissions).
        // This triggers close BEFORE the data is necessarily ACKed — the CONNECTION_CLOSE
        // is coalesced with or sent after the data, so the peer receives both. Under loss,
        // if the data packet is lost, the CONNECTION_CLOSE packet still reaches the peer,
        // which then closes its side. The server's draining period handles retransmission
        // of the close frame.
        if (self.close_when_idle and self.handshake_confirmed and self.state == .connected) {
            if (self.streams.streams.count() > 0) {
                var all_streams_done = true;
                var stream_it = self.streams.streams.valueIterator();
                while (stream_it.next()) |s_ptr| {
                    if (s_ptr.*.send.hasData() or !s_ptr.*.send.fin_queued) {
                        all_streams_done = false;
                        break;
                    }
                }
                if (all_streams_done) {
                    self.close(0, "");
                    return;
                }
            }
        }

        // Loss detection timer: check loss_time BEFORE PTO (RFC 9002 §6.2.1).
        // Loss timers don't increment pto_count — they run loss detection directly.
        if (self.pkt_handler.getExpiredLossTime(now)) |loss_level| {
            var loss_result: ack_handler.AckResult = .{};
            defer loss_result.deinit(self.allocator);
            try self.pkt_handler.detectLossesForSpace(loss_level, now, &loss_result);
            self.onPacketsLost(&loss_result, now);
            self.pacer.setBandwidth(self.cc.sendWindow(), &self.pkt_handler.rtt_stats);
        }

        // Check PTO — fire when any space has an expired deadline.
        // Loss detection and PTO can both fire in the same onTimeout() call.
        if (self.pkt_handler.getPtoTimeout(self.handshake_confirmed)) |pto_time| {
            if (now >= pto_time) {
                self.pkt_handler.pto_count += 1;
                // Increment per-space PTO count for the space that triggered
                if (self.pkt_handler.getPtoSpace(self.handshake_confirmed)) |pto_space| {
                    const tracker = &self.pkt_handler.sent[@backingInt(pto_space)];
                    tracker.pto_count += 1;
                    tracker.pto_fired_at = now;
                }

                // Force-arm ACKs so probes include acknowledgements.
                // When a PTO fires, our previous packets (which carried ACK frames) likely
                // never reached the peer. onAckSent() cleared ack_queued with the first,
                // so without re-arming, PTO probes go out without ACKs. This is critical
                // for amplification-limited handshakes: the server needs ACKs to know the
                // client received its data, and the client needs ACKs in its probes to
                // give the server enough anti-amplification credit.
                //
                // Force-arm ALL spaces (not just the PTO space), because:
                // - Initial PTO should include Handshake ACKs (coalesced packets)
                // - The server needs Handshake ACKs to lift the amplification limit
                for (&self.pkt_handler.recv) |*recv_tracker| {
                    if (recv_tracker.largest_received != null) {
                        recv_tracker.ack_queued = true;
                    }
                }

                // Queue retransmission for ALL spaces with outstanding data.
                // quic-go fires PTO for each space separately, sending 2 probes per
                // space. This maximizes the chance of at least one packet getting
                // through burst loss (burst_to_client=3 drops 3 consecutive packets).
                var has_data = false;

                // Handshake spaces: resend CRYPTO only while it is in flight;
                // without, the probe is a PING — the client's anti-deadlock
                // probe (RFC 9002 §6.2.2.1).
                {
                    // A client with Handshake keys has had its ClientHello
                    // answered; a server has them as soon as it sends its
                    // ServerHello, which the client may never have seen.
                    const has_hs_keys = self.pkt_num_spaces[1].crypto_seal != null;
                    if ((self.is_server or !has_hs_keys) and self.pkt_num_spaces[0].crypto_seal != null and self.pkt_handler.cryptoInFlight(.initial)) {
                        self.queueCryptoRetransmission(.initial);
                    }
                    if (self.pkt_num_spaces[1].crypto_seal != null and self.pkt_handler.cryptoInFlight(.handshake)) {
                        self.queueCryptoRetransmission(.handshake);
                    }
                    if (self.crypto_streams.getStream(0).hasData() or
                        self.crypto_streams.getStream(2).hasData())
                    {
                        has_data = true;
                    }
                }

                // Application space — always process, not just when it's the earliest.
                // quic-go fires PTO for each space independently; we process all
                // spaces in a single onTimeout() to maximize packet diversity.
                {
                    {
                        // Client: also retransmit Handshake Finished when Application
                        // PTO fires but the handshake is not yet confirmed.
                        if (!self.is_server and !self.handshake_confirmed and self.pkt_handler.cryptoInFlight(.handshake)) {
                            self.queueCryptoRetransmission(.handshake);
                            if (self.crypto_streams.getStream(2).hasData()) {
                                has_data = true;
                            }
                        }
                        // Check application-level crypto stream (e.g. NewSessionTicket)
                        if (self.crypto_streams.getStream(3).hasData()) {
                            has_data = true;
                        }
                        // HANDSHAKE_DONE: re-arm for retransmission on PTO
                        if (self.handshake_done_pending) {
                            self.packer.send_handshake_done = true;
                            has_data = true;
                        }
                        // Check if any stream has data to send
                        {
                            var stream_it = self.streams.streams.valueIterator();
                            while (stream_it.next()) |s_ptr| {
                                if (s_ptr.*.send.hasData()) {
                                    has_data = true;
                                    break;
                                }
                            }
                        }
                        if (self.queueStreamPtoRetransmissions()) has_data = true;
                    }
                }

                // RFC 9002 §6.2.4: "An endpoint MUST send at least one
                // ack-eliciting packet in the packet number space..."
                // Always push a PING so the second probe (pto_probe_pending=2)
                // has content even after the first probe consumed crypto data.
                // For has_data=false, only push if stream data or control frames are in flight
                // (to allow idle timeout when all data is delivered).
                if (has_data) {
                    // PING for second probe (first probe has crypto/stream data)
                    self.pending_frames.push(.{ .ping = {} });
                    self.idle_pto_count = 0;
                } else {
                    // Control frames count as much as stream data: a lost
                    // MAX_STREAM_DATA with nothing behind it is only ever
                    // declared lost by a probe's ACK, and the peer blocked on
                    // it sends nothing that would prompt one.
                    var has_frames_in_flight = false;
                    const app_tracker2 = &self.pkt_handler.sent[@backingInt(ack_handler.EncLevel.application)];
                    var pkt_it2 = app_tracker2.sent_packets.iterator();
                    while (pkt_it2.next()) |pkt| {
                        if (pkt.in_flight and (pkt.getStreamFrames().len > 0 or pkt.control_frame_count > 0)) {
                            has_frames_in_flight = true;
                            break;
                        }
                    }
                    // A PTO in a handshake space must produce an ack-eliciting
                    // probe even with nothing to resend (RFC 9002 §6.2.4).
                    // Sending nothing leaves last_ack_eliciting_sent_time — what
                    // the deadline is measured from — where it was, so the
                    // deadline stays expired and the PTO re-fires on every tick
                    // without ever probing: 22365 fires in 10 s of
                    // handshakecorruption. Letting the app space stay quiet is
                    // deliberate, so that a delivered connection can idle out.
                    const in_handshake_space = if (self.pkt_handler.getPtoSpace(self.handshake_confirmed)) |sp|
                        sp != .application
                    else
                        false;
                    if (in_handshake_space or has_frames_in_flight) {
                        self.pending_frames.push(.{ .ping = {} });
                    }
                    self.idle_pto_count += 1;
                }
                // RFC 9002 §6.2.4: "An endpoint MUST send at least one ack-eliciting
                // packet in the packet number space..." — quic-go sends 2 probes per
                // PTO fire for burst loss resilience. With burst_to_client=3, a single
                // probe can be wiped; 2 probes double the chance of getting through.
                self.pto_probe_pending = 2;
                if (self.pkt_handler.getPtoSpace(self.handshake_confirmed)) |space| {
                    std.log.debug("PTO fired: count={d}, space={s}, has_data={}", .{ self.pkt_handler.pto_count, @tagName(space), has_data });
                }
            }
        }

        // Keep-alive PING: send a PING after keep_alive_interval_ns of silence
        // to prevent the connection from hitting the idle timeout (RFC 9000 §10.1.2).
        if (self.keep_alive_interval_ns > 0 and self.handshake_confirmed and !self.keep_alive_ping_sent) {
            const pto_ns = self.pkt_handler.rtt_stats.pto();
            const interval = @max(self.keep_alive_interval_ns, pto_ns + @divTrunc(pto_ns, 2)); // floor at 1.5×PTO
            const silence = now - self.last_packet_received_time;
            if (silence >= interval) {
                self.pending_frames.push(.{ .ping = {} });
                self.keep_alive_ping_sent = true;
            }
        }

        // A candidate that never answered is forgotten.
        const candidate = &self.paths[1 - self.active_path_idx];
        candidate.validator.onTimer(now);
        if (candidate.validator.state == .failed) self.replacePath(candidate, std.mem.zeroes(NetworkPath));
    }

    /// `close(error_code, "")` once `deadline_ns` (`sys.nanoTimestamp()`)
    /// comes, unless the connection closes before; null cancels it. For a
    /// close that waits on the peer, bounded: the caller closes as soon as
    /// what it waits for is in, and this when it is not.
    pub fn closeBy(self: *Connection, deadline_ns: ?i64, error_code: u64) void {
        self.close_deadline = if (deadline_ns) |at| .{ .at = at, .code = error_code } else null;
    }

    /// Nothing we sent on a stream is still in flight: every byte and FIN
    /// acked, every RESET_STREAM queued. What a close would otherwise throw
    /// away, as RFC 9000 §10.2 stops retransmission.
    pub fn sendsSettled(self: *Connection) bool {
        var it = self.streams.streams.valueIterator();
        while (it.next()) |s| if (!sendSettled(&s.*.send)) return false;
        var uit = self.streams.send_streams.valueIterator();
        while (uit.next()) |ss| if (!sendSettled(ss.*)) return false;
        return true;
    }

    fn sendSettled(ss: *const stream_mod.SendStream) bool {
        if (ss.reset_err != null) return ss.resetSettled();
        return !ss.hasUnackedData();
    }

    /// Closed by us or the peer, for good: closing, draining or terminated.
    fn hasEnded(self: *const Connection) bool {
        return self.state == .closing or self.state == .draining or self.state == .terminated;
    }

    /// Into `.closing` or `.draining`, until `closingEnd`.
    fn beginClosing(self: *Connection, state: State, now: i64) void {
        if (self.handshakeDeadline()) |at| self.closing_limit = @min(self.closing_limit, at);
        self.state = state;
        self.closing_start_time = now;
    }

    /// When a closing or draining connection is over: after 3x PTO (RFC 9000
    /// §10.2), or at `closing_limit`. Null for one that is neither.
    fn closingEnd(self: *const Connection) ?i64 {
        if (self.state != .closing and self.state != .draining) return null;
        return @min(self.closing_start_time + 3 * self.pkt_handler.rtt_stats.pto(), self.closing_limit);
    }

    /// Close the connection gracefully with an application error.
    pub fn close(self: *Connection, code: u64, reason: []const u8) void {
        if (self.hasEnded()) return;
        const error_code = @min(code, packet.MAX_VARINT); // or its frame could not be written
        self.beginClosing(.closing, @intCast(sys.nanoTimestamp()));
        self.local_err = .init(true, error_code, reason);
        self.pending_frames.push(.{ .connection_close = .{
            .error_code = error_code,
            .frame_type = 0,
            .is_app = true,
        } });
    }

    /// Validate peer transport parameters (RFC 9000 §7.3, §7.4, §18.2).
    fn validatePeerTransportParams(self: *Connection, peer_tp: *const transport_params.TransportParams) !void {
        // RFC 9000 §7.3: initial_source_connection_id names the SCID the
        // peer's packets carried, or someone rewrote them in flight.
        const iscid = peer_tp.initial_source_connection_id orelse {
            self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "missing initial_source_connection_id");
            return error.TransportParameterError;
        };
        if (!std.mem.eql(u8, iscid.slice(), self.peer_initial_scid[0..self.peer_initial_scid_len])) {
            self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "initial_source_connection_id mismatch");
            return error.TransportParameterError;
        }

        // Validate numeric ranges (RFC 9000 §7.4, §18.2)
        if (peer_tp.max_udp_payload_size < 1200) {
            self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "max_udp_payload_size below 1200");
            return error.TransportParameterError;
        }
        if (peer_tp.ack_delay_exponent > 20) {
            self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "ack_delay_exponent exceeds 20");
            return error.TransportParameterError;
        }
        if (peer_tp.max_ack_delay >= 16384) {
            self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "max_ack_delay exceeds 2^14");
            return error.TransportParameterError;
        }
        // draft-ietf-quic-ack-frequency 3 (µs against ms).
        if ((peer_tp.min_ack_delay orelse 0) > peer_tp.max_ack_delay * std.time.us_per_ms) {
            self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "min_ack_delay above max_ack_delay");
            return error.TransportParameterError;
        }

        // Client-side: validate ODCID and retry_scid transport params (RFC 9000 §7.3)
        if (!self.is_server) {
            // original_destination_connection_id must match the DCID we initially sent
            if (peer_tp.original_destination_connection_id) |*peer_odcid| {
                if (!std.mem.eql(u8, peer_odcid.slice(), self.odcid_buf[0..self.odcid_len])) {
                    self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "ODCID mismatch");
                    return error.TransportParameterError;
                }
            } else {
                self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "server must send ODCID");
                return error.TransportParameterError;
            }

            // If Retry was used, retry_source_connection_id must be present
            // If not, it must be absent
            if (self.retry_received) {
                const rscid = peer_tp.retry_source_connection_id orelse {
                    self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "retry_scid missing after Retry");
                    return error.TransportParameterError;
                };
                if (!std.mem.eql(u8, rscid.slice(), self.retry_scid[0..self.retry_scid_len])) {
                    self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "retry_scid mismatch");
                    return error.TransportParameterError;
                }
            } else {
                if (peer_tp.retry_source_connection_id != null) {
                    self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "retry_scid present without Retry");
                    return error.TransportParameterError;
                }
            }

            // RFC 9000 §18.2
            if (peer_tp.preferred_address != null and self.dcid_len == 0) {
                self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "preferred_address without connection IDs");
                return error.TransportParameterError;
            }

            // RFC 9368 §4: TLS authenticates the Chosen Version and not the
            // long header, so this is what catches a forged Version field.
            // The version in use is always one we offered.
            if (peer_tp.version_info_chosen) |chosen| {
                if (chosen != self.version) {
                    self.closeWithTransportError(@backingInt(TransportError.version_negotiation_error), @backingInt(FrameType.crypto), "Chosen Version differs from the negotiated one");
                    return error.VersionNegotiationError;
                }
            }
        }

        // Server-side: reject server-only params from client (RFC 9000 §18.2)
        if (self.is_server) {
            if (peer_tp.original_destination_connection_id != null) {
                self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "client sent original_destination_connection_id");
                return error.TransportParameterError;
            }
            if (peer_tp.preferred_address != null) {
                self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "client sent preferred_address");
                return error.TransportParameterError;
            }
            if (peer_tp.retry_source_connection_id != null) {
                self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "client sent retry_source_connection_id");
                return error.TransportParameterError;
            }
            if (peer_tp.stateless_reset_token != null) {
                self.closeWithTransportError(@backingInt(TransportError.transport_parameter_error), @backingInt(FrameType.crypto), "client sent stateless_reset_token");
                return error.TransportParameterError;
            }
        }

        // RFC 9000 §7.4.1: a server that took our 0-RTT may not go below the
        // limits it was sent under. One that refused it may.
        const zero_rtt_accepted = if (self.tls13_hs) |hs| hs.zero_rtt_accepted else false;
        if (self.remembered_params != null and zero_rtt_accepted) {
            const rp = self.remembered_params.?;
            if (peer_tp.initial_max_data < rp.initial_max_data or
                peer_tp.initial_max_stream_data_bidi_local < rp.initial_max_stream_data_bidi_local or
                peer_tp.initial_max_stream_data_bidi_remote < rp.initial_max_stream_data_bidi_remote or
                peer_tp.initial_max_stream_data_uni < rp.initial_max_stream_data_uni or
                peer_tp.initial_max_streams_bidi < rp.initial_max_streams_bidi or
                peer_tp.initial_max_streams_uni < rp.initial_max_streams_uni or
                peer_tp.active_connection_id_limit < rp.active_connection_id_limit)
            {
                self.closeWithTransportError(
                    @backingInt(TransportError.transport_parameter_error),
                    0,
                    "0-RTT transport params reduced",
                );
                return error.TransportParameterError;
            }
            // Clear remembered params after successful validation
            self.remembered_params = null;
        }
    }

    /// Close the connection with a transport error (RFC 9000 §10.2).
    pub fn closeWithTransportError(self: *Connection, error_code: u64, frame_type: u64, reason: []const u8) void {
        if (self.hasEnded()) return;
        self.beginClosing(.closing, @intCast(sys.nanoTimestamp()));
        self.local_err = .init(false, error_code, reason);
        self.pending_frames.push(.{ .connection_close = .{
            .error_code = error_code,
            .frame_type = frame_type,
            .is_app = false,
        } });
    }

    /// Open a new bidirectional stream.
    ///
    /// Keep its `stream_id`, not the pointer: the peer can end any stream
    /// (STOP_SENDING), and one that is over is freed at the end of the event
    /// loop's pass (`streams.drainDisposalQueue`).
    pub fn openStream(self: *Connection) !*stream_mod.Stream {
        return self.streams.openBidiStream();
    }

    /// Open a new unidirectional stream. As with `openStream`, keep its
    /// `stream_id`, not the pointer.
    pub fn openUniStream(self: *Connection) !*stream_mod.SendStream {
        return self.streams.openUniStream();
    }

    /// Send a QUIC DATAGRAM frame (RFC 9221).
    /// Returns error.DatagramsNotEnabled, error.DatagramTooLarge (larger than
    /// `maxDatagramPayloadSize`: no packet on this path could carry it), or
    /// error.DatagramQueueFull (transient — retry after sending).
    pub fn sendDatagram(self: *Connection, data: []const u8) !void {
        return self.sendDatagramParts(&.{data});
    }

    /// `sendDatagram` of the parts one after another, as one datagram: a
    /// header goes in front without first copying the payload behind it.
    pub fn sendDatagramParts(self: *Connection, parts: []const []const u8) !void {
        if (!self.datagrams_enabled) return error.DatagramsNotEnabled;
        var len: usize = 0;
        for (parts) |p| len += p.len;
        if (len > self.datagramLimit()) return error.DatagramTooLarge;
        if (self.datagram_send_queue.isFull()) return error.DatagramQueueFull;
        if (!self.datagram_send_queue.pushParts(self.allocator, parts)) return error.OutOfMemory;
    }

    /// Returns true if the datagram send queue is full.
    /// Bytes the application can still write, across every stream, before the
    /// peer's MAX_DATA is spent. Bytes written but not yet sent count as spent:
    /// they spend it on the way out. Advisory — a write past it is not refused,
    /// it waits in the send buffer for credit.
    pub fn sendCapacity(self: *const Connection) u64 {
        const fc = &self.conn_flow_ctrl.base;
        return fc.send_window -| self.streams.committedSendBytes() -| fc.kept;
    }

    /// `sendCapacity` narrowed by the stream's own MAX_STREAM_DATA. Null for a
    /// stream we cannot send on; zero once it is reset or its FIN is queued.
    pub fn streamSendCapacity(self: *const Connection, stream_id: u64) ?u64 {
        const ss = self.streams.getSendStream(stream_id) orelse return null;
        return @min(ss.sendCredit(), self.sendCapacity());
    }

    /// Bytes written to the stream but not yet sent, whatever holds them back.
    /// Null for a stream we cannot send on.
    pub fn streamBufferedBytes(self: *const Connection, stream_id: u64) ?u64 {
        const ss = self.streams.getSendStream(stream_id) orelse return null;
        return ss.unsent();
    }

    /// `streamBufferedBytes` over every stream: what a peer that withholds
    /// flow control has us holding. Two counters' difference, so it can be
    /// asked before each write, however many streams there are.
    pub fn sendBufferedBytes(self: *const Connection) u64 {
        return self.streams.committedSendBytes() -| self.conn_flow_ctrl.base.bytes_sent;
    }

    /// Whether `sendBufferedBytes` is over zero.
    pub fn hasUnsentData(self: *const Connection) bool {
        return self.sendBufferedBytes() > 0;
    }

    pub fn isDatagramSendQueueFull(self: *const Connection) bool {
        return self.datagram_send_queue.isFull();
    }

    /// Returns the number of datagrams currently in the send queue.
    pub fn datagramSendQueueLen(self: *const Connection) usize {
        return self.datagram_send_queue.queueLen();
    }

    /// Whether the peer takes RESET_STREAM_AT, so a reset can still deliver
    /// the start of a stream (draft-ietf-quic-reliable-stream-reset §3).
    pub fn peerTakesResetStreamAt(self: *const Connection) bool {
        const pp = self.peer_params orelse return false;
        return pp.reset_stream_at;
    }

    /// The largest datagram `sendDatagram` takes now: what an otherwise empty
    /// 1-RTT packet holds at the current packet size and DCID, within the
    /// peer's max_datagram_frame_size. Null if the peer takes none. It grows
    /// as path MTU discovery raises the packet size, and can shrink, with the
    /// path MTU or a longer CID: a datagram queued before then and too large
    /// after is dropped unsent.
    pub fn maxDatagramPayloadSize(self: *const Connection) ?usize {
        if (!self.datagrams_enabled) return null;
        const pp = self.peer_params orelse return null;
        if (pp.max_datagram_frame_size == null) return null;
        const max = self.datagramLimit();
        return if (max == 0) null else max;
    }

    fn datagramLimit(self: *const Connection) usize {
        const room = self.packer.maxDatagramPayload();
        const pp = self.peer_params orelse return room;
        // RFC 9221 §3: the peer's limit counts the frame's type and length too.
        const peer_max = pp.max_datagram_frame_size orelse return 0;
        return @min(room, peer_max -| packet_packer.DATAGRAM_FRAME_OVERHEAD);
    }

    /// The outgoing datagram age limit while the application sets none:
    /// max(1.25 × min RTT, 20 ms), from the first chance to send. 1.25 is
    /// Chrome's multiple (quiche's QuicDatagramQueue); the floor is
    /// Firefox's (neqo), one frame at 60 fps, so a loopback or LAN path does
    /// not shed datagrams faster than a game or a page uses them.
    fn defaultDatagramMaxAge(self: *const Connection) i64 {
        const rtt = &self.pkt_handler.rtt_stats;
        const min_rtt = if (rtt.has_measurement) rtt.min_rtt else rtt.smoothedRttOrDefault();
        return @max(@divTrunc(min_rtt * 5, 4), DATAGRAM_MAX_AGE_FLOOR_NS);
    }

    /// The ALPN this connection settled on, or "" before the handshake
    /// has got that far, and for good when neither side names any. A server
    /// that advertises several — two MoQ drafts, say — needs this to know
    /// which one it is speaking.
    pub fn negotiatedAlpn(self: *const Connection) []const u8 {
        const hs = self.tls13_hs orelse return self.alpn_buf[0..self.alpn_len];
        return hs.negotiatedAlpn();
    }

    /// Server: the host name the client sent in SNI, once its ClientHello is
    /// in, whether or not a certificate matched it.
    pub fn serverName(self: *const Connection) ?[]const u8 {
        const hs = self.tls13_hs orelse return self.server_name;
        return hs.serverName();
    }

    /// Server: the client's verified certificate (DER leaf); see
    /// `Tls13Handshake.peerCertificate`.
    pub fn peerCertificate(self: *const Connection) ?[]const u8 {
        const hs = self.tls13_hs orelse return self.peer_cert;
        return hs.peerCertificate();
    }

    /// Server: the client-auth policy the handshake ran under, from the
    /// certificate entry SNI selected; null when none asked for a certificate.
    pub fn clientAuth(self: *const Connection) ?*const tls13.ClientAuth {
        const hs = self.tls13_hs orelse return self.client_auth;
        return hs.client_auth;
    }

    /// Server: the JA4 fingerprint of the client's first ClientHello, when
    /// `TlsConfig.fingerprint_filter` is set and the ClientHello parsed.
    pub fn fingerprint(self: *const Connection) ?ja4.Ja4 {
        const hs = self.tls13_hs orelse return self.fp;
        return hs.fp;
    }

    /// Free a finished server handshake, keeping what the accessors above
    /// still answer: 52 KB a connection otherwise held for its lifetime.
    fn releaseHandshake(self: *Connection) void {
        const hs = self.tls13_hs orelse return;
        const alpn = hs.negotiatedAlpn();
        if (alpn.len > self.alpn_buf.len) return;
        if (hs.serverName()) |name| self.server_name = self.allocator.dupe(u8, name) catch return; // stays there
        @memcpy(self.alpn_buf[0..alpn.len], alpn);
        self.alpn_len = @intCast(alpn.len);
        self.client_auth = hs.client_auth;
        self.fp = hs.fp;
        // Its allocator is ours (acceptInto), so the certificate can move.
        self.peer_cert = hs.peer_cert;
        hs.peer_cert = null;
        hs.deinit();
        self.allocator.destroy(hs);
        self.tls13_hs = null;
    }

    /// Copy the next received datagram (RFC 9221) into `buf`: its length, or
    /// null when there is none. One longer than `buf` is dropped, counted in
    /// the stats' `datagrams_dropped_incoming`, and the next one tried;
    /// `peekDatagram` reads one of any length in place.
    pub fn recvDatagram(self: *Connection, buf: []u8) ?usize {
        while (self.peekDatagram()) |d| {
            if (d.len <= buf.len) return self.datagram_recv_queue.pop(buf);
            self.consumeDatagram();
            self.datagrams_dropped_incoming += 1;
        }
        return null;
    }

    /// Leave a received datagram for `peekDatagram`, as a `datagram_recv_callback`
    /// does with one it can't deliver yet. Dropped and counted when the queue is full.
    pub fn keepDatagram(self: *Connection, data: []const u8) void {
        if (!self.datagram_recv_queue.push(self.allocator, data)) self.datagrams_dropped_incoming += 1;
    }

    /// Zero-copy datagram receive: returns a slice into the internal ring buffer.
    /// Caller MUST call consumeDatagram() after processing the data.
    pub fn peekDatagram(self: *Connection) ?[]const u8 {
        const q = &self.datagram_recv_queue;
        // Polled per connection per pass, mostly empty: no clock without an age limit.
        if (q.max_age_ns == null) return q.peekData();
        return q.peekDataSkipExpired(@intCast(sys.nanoTimestamp()));
    }

    /// Advance past the datagram returned by peekDatagram().
    pub fn consumeDatagram(self: *Connection) void {
        self.datagram_recv_queue.consume();
    }

    /// Set max age for incoming datagrams (milliseconds). null = no limit.
    pub fn setIncomingDatagramMaxAge(self: *Connection, max_age_ms: ?u64) void {
        self.datagram_recv_queue.setMaxAge(if (max_age_ms) |ms| msToNs(ms) else null, @intCast(sys.nanoTimestamp()));
    }

    /// Set max age for outgoing datagrams (milliseconds), counted from the
    /// send: an older one is dropped unsent, and counts in the stats'
    /// `datagrams_expired_outgoing`. null restores the default, max(1.25 ×
    /// min RTT, 20 ms) from the first chance to send it: without an age, a
    /// datagram held back by congestion control or a backlogged stream
    /// delays every one behind it. `std.math.maxInt(u64)` keeps them all.
    pub fn setOutgoingDatagramMaxAge(self: *Connection, max_age_ms: ?u64) void {
        self.datagram_send_queue.setMaxAge(if (max_age_ms) |ms| msToNs(ms) else null, @intCast(sys.nanoTimestamp()));
    }

    /// Set high water mark for incoming datagram queue (count).
    pub fn setIncomingDatagramHighWaterMark(self: *Connection, count: usize) void {
        self.datagram_recv_queue.high_water_mark = count;
    }

    /// Set high water mark for outgoing datagram queue (count).
    pub fn setOutgoingDatagramHighWaterMark(self: *Connection, count: usize) void {
        self.datagram_send_queue.high_water_mark = count;
    }

    pub fn isClosed(self: *const Connection) bool {
        return self.state == .terminated;
    }

    pub fn isDraining(self: *const Connection) bool {
        return self.state == .draining;
    }

    /// The handshake is complete and neither end has closed. Until a server's
    /// is, what its streams and datagrams hold came as 0-RTT, which anyone who
    /// saw it can send again: don't act on it before (RFC 8446 §8).
    pub fn isEstablished(self: *const Connection) bool {
        return self.state == .connected;
    }

    /// RFC 8446 §7.5's TLS-Exporter: `out.len` bytes that both ends derive
    /// alike from the label and context. `error.NotReady` before the
    /// handshake's secrets are there.
    pub fn exportKeyingMaterial(self: *const Connection, label: []const u8, context: []const u8, out: []u8) error{ NotReady, LabelTooLong, OutputTooLong }!void {
        const secret = self.exporter_secret orelse return error.NotReady;
        return tls13.exportKeyingMaterial(secret, label, context, out);
    }

    /// Where the idle timer last restarted (RFC 9000 §10.1): a packet
    /// received, or the first ack-eliciting one sent after it. Not every
    /// send, or a client probing a silent server would never time out.
    fn idleTimerStart(self: *const Connection) i64 {
        return @max(self.last_packet_received_time, self.idle_restart_sent orelse 0);
    }

    /// Whether a packet sent at `now` was ack-eliciting.
    fn sentAckElicitingAt(self: *const Connection, now: i64) bool {
        for (self.pkt_handler.sent) |t| {
            if (t.last_ack_eliciting_sent_time == now) return true;
        }
        return false;
    }

    /// When a connection still in its handshake gives up on it; null once
    /// it is not, or when the limit is off.
    fn handshakeDeadline(self: *const Connection) ?i64 {
        if (self.handshake_timeout_ns == 0) return null;
        if (self.state != .first_flight and self.state != .handshake) return null;
        return self.creation_time +| self.handshake_timeout_ns;
    }

    /// Compute the next timeout deadline (nanosecond timestamp) without side effects.
    /// Returns null if the connection is terminated and needs no timer.
    /// Used by event loop to schedule the global timer.
    pub fn nextTimeoutNs(self: *const Connection) ?i64 {
        return self.nextTimeoutNsAt(@intCast(sys.nanoTimestamp()));
    }

    /// `nextTimeoutNs` at `now`, a `sys.nanoTimestamp()` the caller read: an
    /// event loop asks every connection each pass, and one read serves them all.
    pub fn nextTimeoutNsAt(self: *const Connection, now: i64) ?i64 {
        var earliest = self.nextOnTimeoutNs();
        if (self.hasEnded()) return earliest;

        // ACK alarm: if we have pending ACKs to send (delayed ACK timer),
        // include the alarm deadline so the event loop wakes up in time (RFC 9000 §13.2.1).
        for (self.pkt_handler.recv) |tracker| {
            if (tracker.ack_alarm) |alarm| {
                if (earliest == null or alarm < earliest.?) {
                    earliest = alarm;
                }
            }
        }

        // Pacer: if the pacer has bandwidth set (active transfer), include its
        // next-send time so the event loop wakes up promptly to send more data.
        if (self.pacer.bandwidth_shifted > 0 and self.state == .connected) {
            const delay = self.pacer.delayAt(now);
            if (delay > 0) {
                const pacer_deadline = now + delay;
                if (earliest == null or pacer_deadline < earliest.?) {
                    earliest = pacer_deadline;
                }
            }
        }

        return earliest;
    }

    /// When `onTimeout` next has something to do: `nextTimeoutNsAt` but for
    /// the ACK alarm and the pacer, which a send answers.
    pub inline fn nextOnTimeoutNs(self: *const Connection) ?i64 {
        if (self.state == .terminated) return null;

        if (self.closingEnd()) |end| return end;

        var earliest = self.handshakeDeadline();
        if (self.close_deadline) |d| {
            if (earliest == null or d.at < earliest.?) earliest = d.at;
        }

        // Idle timeout: the one onTimeout() acts on, or the loop wakes before it
        // to find nothing to do, every pass, until it comes.
        {
            const idle_deadline = self.idleTimerStart() + self.effectiveIdleNs();
            if (earliest == null or idle_deadline < earliest.?) {
                earliest = idle_deadline;
            }
        }

        // Keep-alive deadline
        if (self.keep_alive_interval_ns > 0 and self.handshake_confirmed and !self.keep_alive_ping_sent) {
            const pto_ns = self.pkt_handler.rtt_stats.pto();
            const interval = @max(self.keep_alive_interval_ns, pto_ns + @divTrunc(pto_ns, 2));
            const ka_deadline = self.last_packet_received_time + interval;
            if (earliest == null or ka_deadline < earliest.?) {
                earliest = ka_deadline;
            }
        }

        if (self.paths[1 - self.active_path_idx].validator.deadline()) |at| {
            if (earliest == null or at < earliest.?) earliest = at;
        }

        // Loss detection timer — must fire immediately, no clamping
        for (self.pkt_handler.sent) |tracker| {
            if (tracker.loss_time) |lt| {
                if (earliest == null or lt < earliest.?) {
                    earliest = lt;
                }
            }
        }

        // PTO timer — delegates to spacePtoDeadline which correctly handles
        // handshake spaces per RFC 9002 §6.2.2.1.
        // Clamp past deadlines to avoid spinning on stale handshake spaces
        // (client waiting for HANDSHAKE_DONE after TLS completion).
        {
            var pto_earliest: ?i64 = null;
            for (self.pkt_handler.sent, 0..) |tracker, idx| {
                if (tracker.loss_time != null) continue; // handled above
                const deadline = self.pkt_handler.spacePtoDeadline(tracker, idx, self.handshake_confirmed) orelse continue;
                if (pto_earliest == null or deadline < pto_earliest.?) {
                    pto_earliest = deadline;
                }
            }
            if (pto_earliest) |pto_deadline| {
                if (earliest == null or pto_deadline < earliest.?) {
                    earliest = pto_deadline;
                }
            }
        }

        // No pending data check needed — spacePtoDeadline handles this via
        // last_ack_eliciting_sent_time for handshake spaces. For application space,
        // the loss detection timer + send loop handles retransmissions.

        return earliest;
    }

    /// `onTimeout` until none of its deadlines has passed, so the PTOs of
    /// several spaces that expired together all fire; at most 8 calls.
    /// Returns how many it took. An ACK alarm that has passed stays due
    /// until a send carries the ACK, so it is not one of the deadlines
    /// checked here: it would take all 8 calls, each doing nothing.
    pub fn fireTimers(self: *Connection) !usize {
        var calls: usize = 0;
        while (calls < 8) {
            calls += 1;
            try self.onTimeout();
            if (self.isClosed()) break;
            const next = self.nextOnTimeoutNs() orelse break;
            if (next > sys.nanoTimestamp()) break;
        }
        return calls;
    }

    /// A client's handshake is confirmed: it may use other paths from now on.
    fn confirmHandshake(self: *Connection, now: i64) void {
        if (self.handshake_confirmed) return;
        self.handshake_confirmed = true;
        self.tryPreferredAddress(now);
    }

    /// RFC 9001 §4.1.2: At the client, the handshake is considered confirmed
    /// when it receives an acknowledgment for a 1-RTT packet.
    fn maybeConfirmHandshake(self: *Connection, enc_level: ack_handler.EncLevel, acked_count: usize, now: i64) void {
        if (!self.is_server and !self.handshake_confirmed and enc_level == .application and acked_count > 0) {
            self.confirmHandshake(now);
            // RFC 9001 §4.9.2: Do NOT drop Handshake keys here — they must be kept
            // until the client's Handshake packets (Finished) have been acknowledged.
            // In 0-RTT scenarios, the server may send 1-RTT ACKs (for 0-RTT data)
            // before receiving the client's Handshake Finished. Dropping keys here
            // would prevent the client from retransmitting the Finished if lost.
            // The auto-clear in emitPackets() handles key discard safely.
            std.log.debug("handshake confirmed via 1-RTT ACK", .{});
        }
    }

    /// Drop Initial and Handshake encryption keys (RFC 9001 §4.9).
    /// Called automatically for server in advanceHandshake, and for client
    /// after the Handshake Finished has been sent. Applications should not
    /// need to call this directly.
    pub fn dropHandshakeKeys(self: *Connection) void {
        if (self.qlog_writer) |*ql| {
            const now_ql: i64 = @intCast(sys.nanoTimestamp());
            ql.keyDiscarded(now_ql, "client_initial_secret");
            ql.keyDiscarded(now_ql, "server_initial_secret");
            ql.keyDiscarded(now_ql, "client_handshake_secret");
            ql.keyDiscarded(now_ql, "server_handshake_secret");
        }
        self.pkt_num_spaces[0].crypto_open = null;
        self.pkt_num_spaces[0].crypto_seal = null;
        self.pkt_num_spaces[1].crypto_open = null;
        self.pkt_num_spaces[1].crypto_seal = null;
        // Drop Initial and Handshake packet number spaces so PTO won't fire for them
        self.pkt_handler.dropSpace(.initial);
        self.pkt_handler.dropSpace(.handshake);
    }

    /// Initiate a key update (RFC 9001 §6).
    /// The next 1-RTT packet will use the new key phase.
    /// Returns true if the key update was initiated, false if not possible
    /// (e.g., no key update manager, or update already in progress).
    pub fn initiateKeyUpdate(self: *Connection) bool {
        if (self.key_update) |*ku| {
            if (ku.canUpdate()) {
                ku.rollKeys();
                self.packer.key_phase = ku.key_phase;
                return true;
            }
        }
        return false;
    }

    /// Manually queue a keep-alive PING frame.
    /// No-op if the connection is not yet fully established.
    pub fn sendKeepAlive(self: *Connection) void {
        if (self.state != .connected or !self.handshake_confirmed) return;
        self.pending_frames.push(.{ .ping = {} });
    }

    /// Connection-level statistics (matches browser WebTransport.getStats()).
    pub const Stats = struct {
        bytes_sent: u64,
        bytes_received: u64,
        packets_sent: u64,
        packets_received: u64,
        packets_lost: u64,
        num_outgoing_streams_created: u64,
        num_incoming_streams_created: u64,
        smoothed_rtt_ns: i64,
        rtt_variation_ns: i64,
        min_rtt_ns: i64,
        datagrams_dropped_incoming: u64,
        datagrams_lost_outgoing: u64,
        /// Dropped from the send queue unsent: past their max age, or too
        /// large for the path once it shrank. W3C `expiredOutgoing`.
        datagrams_expired_outgoing: u64,
    };

    pub fn getStats(self: *const Connection) Stats {
        // Aggregate bytes across all paths
        var bytes_sent = self.past_bytes_sent;
        var bytes_received = self.past_bytes_received;
        for (&self.paths) |*p| {
            bytes_sent += p.bytes_sent;
            bytes_received += p.bytes_received;
        }

        // IDs of a kind count up by 4 from below it, so the next one tells
        // how many there have been.
        const outgoing = self.streams.next_bidi_stream_id / 4 + self.streams.next_uni_stream_id / 4;
        const incoming = self.streams.next_peer_bidi_to_open / 4 + self.streams.next_peer_uni_to_open / 4;

        return .{
            .bytes_sent = bytes_sent,
            .bytes_received = bytes_received,
            .packets_sent = self.total_packets_sent,
            .packets_received = self.total_packets_received,
            .packets_lost = self.total_packets_lost,
            .num_outgoing_streams_created = outgoing,
            .num_incoming_streams_created = incoming,
            .smoothed_rtt_ns = self.pkt_handler.rtt_stats.smoothed_rtt,
            .rtt_variation_ns = self.pkt_handler.rtt_stats.rtt_var,
            .min_rtt_ns = self.pkt_handler.rtt_stats.min_rtt,
            .datagrams_dropped_incoming = self.datagrams_dropped_incoming,
            .datagrams_lost_outgoing = self.datagrams_lost_outgoing,
            .datagrams_expired_outgoing = self.datagram_send_queue.expired,
        };
    }

    /// Return the ECN codepoint to mark on outgoing packets.
    /// Returns ECT(0) if ECN validation allows it, else Not-ECT. As
    /// `peerAddress`, to be asked after each `send`.
    pub fn getEcnMark(self: *const Connection) u2 {
        if (self.probed_path != null) return ECN_NOT_ECT; // not among those validation counts
        return if (self.ecn_validator.shouldMark()) ECN_ECT0 else ECN_NOT_ECT;
    }

    /// Moves off a DCID the peer retired, onto one it still allows: the
    /// candidate's only if there is no other.
    fn replaceRetiredDcid(self: *Connection) void {
        const pool = &self.peer_cid_pool;
        const entry: *const ConnectionIdEntry = pool.consumeUnused() orelse for (&pool.entries) |*e| {
            if (e.occupied) break e;
        } else return; // replacement not here yet
        self.useDcid(entry);
        std.log.debug("updated DCID to seq={d}, the previous one was retired", .{entry.seq_num});
    }

    fn setHandshakeDcid(self: *Connection, cid: []const u8) void {
        self.peer_cid_pool.setInitial(cid);
        self.useDcid(&self.peer_cid_pool.entries[0]);
    }

    fn useDcid(self: *Connection, entry: *const ConnectionIdEntry) void {
        const cid = entry.getCid();
        self.packer.updateDcid(cid);
        self.dcid_len = @intCast(cid.len);
        @memcpy(self.dcid[0..cid.len], cid);
        self.dcid_seq = entry.seq_num;
    }

    /// Client: get ready to go on from another local address (RFC 9000 §9.2),
    /// which is the caller's to do, as soon as this returns true. What is sent
    /// from now on carries a connection ID not used before (§9.5); false if
    /// the server has yet to issue one.
    pub fn initiateClientMigration(self: *Connection) bool {
        const entry = self.peer_cid_pool.consumeUnused() orelse return false;
        self.useDcid(entry);
        self.retireLeftCids();
        std.log.info("client migration: switched to new DCID seq={d}", .{entry.seq_num});
        return true;
    }

    /// Where the peer is. Right after `send`, where the datagram it returned
    /// goes, which is another address for one that asks whether the peer is
    /// there: a loop of one's own asks after each `send`, not once ahead of
    /// them all. That lasts until the next call that sends, receives or runs
    /// timers, or `endBurst`.
    pub fn peerAddress(self: *const Connection) *const posix.sockaddr.storage {
        return &self.paths[self.probed_path orelse self.active_path_idx].peer_addr;
    }

    /// The local address that goes with `peerAddress`.
    pub fn localAddress(self: *const Connection) *const posix.sockaddr.storage {
        return &self.paths[self.probed_path orelse self.active_path_idx].local_addr;
    }

    // Get the NEW_TOKEN received from the server (for reuse in future connections).
    // Returns null if no token was received.
    pub fn getNewToken(self: *const Connection) ?[]const u8 {
        if (self.new_token_len == 0) return null;
        return self.new_token_buf[0..self.new_token_len];
    }

    /// Enter draining if `datagram` ends in a reset token the peer issued for
    /// a connection ID it has not retired (RFC 9000 §10.3.1). Call only for a
    /// datagram whose first packet could not be decrypted. Sends nothing;
    /// the connection terminates after the draining period, with
    /// `received_stateless_reset` set. Returns whether it was a reset.
    pub fn handleStatelessReset(self: *Connection, datagram: []const u8) bool {
        if (self.state == .closing or self.state == .draining or self.state == .terminated) return false;
        if (!self.matchesStatelessReset(datagram)) return false;
        std.log.info("stateless reset received, draining", .{});
        self.beginClosing(.draining, @intCast(sys.nanoTimestamp()));
        self.received_stateless_reset = true;
        self.local_err = .init(false, 0, "stateless reset");
        return true;
    }

    /// Whether `data` ends in the reset token of a peer's connection ID in use
    /// (RFC 9000 §10.3).
    pub fn matchesStatelessReset(self: *const Connection, data: []const u8) bool {
        var tokens: [ConnectionIdPool.MAX_POOL_SIZE][stateless_reset.TOKEN_LEN]u8 = undefined;
        var count: usize = 0;
        for (&self.peer_cid_pool.entries) |*entry| {
            tokens[count] = (entry.resetToken() orelse continue).*;
            count += 1;
        }
        if (count == 0) return false;
        return stateless_reset.isStatelessReset(data, tokens[0..count]);
    }

    fn epochToEncLevel(epoch: packet.Epoch) ack_handler.EncLevel {
        return switch (epoch) {
            .initial => .initial,
            .zero_rtt, .handshake => .handshake,
            .application => .application,
        };
    }

    /// Process a raw UDP datagram containing one or more coalesced QUIC packets.
    /// Handles header parsing, coalesced packet boundaries (RFC 9000 §12.2),
    /// and dispatches each packet through recv().
    pub fn handleDatagram(self: *Connection, bytes: []u8, info: RecvInfo) void {
        var fbs = io.fixedBufferStream(bytes);
        var first_packet = true;
        while (fbs.seek < bytes.len) {
            // All valid QUIC packets have the fixed bit (0x40) set.
            // If not set, remaining bytes are padding — stop parsing.
            if (bytes[fbs.seek] & 0x40 == 0) break;

            const pkt_start = fbs.seek;
            var header = packet.Header.parse(&fbs, self.scid_len) catch break;
            // Clamped: a Length past the datagram would wrap a 32-bit usize.
            const full_size = @min(fbs.seek - pkt_start +| header.remainder_len, bytes.len - pkt_start);

            // Only count datagram_size for the first packet to avoid
            // double-counting in amplification limit calculations.
            var pkt_info = info;
            if (!first_packet) pkt_info.datagram_size = 0;
            first_packet = false;
            self.recv(&header, &fbs, pkt_info) catch |err| {
                if (err == error.UndecryptablePacket and pkt_start == 0) _ = self.handleStatelessReset(bytes);
                break;
            };

            const next_pos = pkt_start + full_size;
            if (fbs.seek < next_pos) fbs.seek = next_pos;
        }
    }
};

/// Compare two sockaddrs for equality (IPv4: port + address).
/// Uses byte-level reads to avoid alignment issues with posix.sockaddr (align=1).
/// Check if an AF_INET6 address is IPv4-mapped (::ffff:a.b.c.d).
pub fn isV4Mapped(addr: *const posix.sockaddr.storage) bool {
    if (addr.family != posix.AF.INET6) return false;
    const in6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(addr));
    // ::ffff:0:0/96 — first 10 bytes zero, bytes 10-11 are 0xff
    for (0..10) |i| {
        if (in6.addr[i] != 0) return false;
    }
    return in6.addr[10] == 0xff and in6.addr[11] == 0xff;
}

/// Check if an address is effectively IPv4 (AF_INET or IPv4-mapped AF_INET6).
pub fn isEffectivelyV4(addr: *const posix.sockaddr.storage) bool {
    return addr.family == posix.AF.INET or isV4Mapped(addr);
}

/// The preferred address to go to from `current`, on the same socket, or null
/// if there is no other one it reaches. The family in use is known to work.
fn preferredFrom(pref: *const transport_params.PreferredAddress, current: *const posix.sockaddr.storage) ?posix.sockaddr.storage {
    const v6_socket = current.family == posix.AF.INET6;
    var v4: ?posix.sockaddr.storage = null;
    if (pref.hasIpv4()) v4 = if (v6_socket) pref.toSockaddrV4Mapped() else pref.toSockaddrV4();
    const v6: ?posix.sockaddr.storage = if (v6_socket and pref.hasIpv6()) pref.toSockaddrV6() else null;
    const in_order: [2]?posix.sockaddr.storage = if (isEffectivelyV4(current)) .{ v4, v6 } else .{ v6, v4 };
    for (in_order) |addr| {
        const to = addr orelse continue;
        if (!sockaddrEql(&to, current)) return to;
    }
    return null;
}

pub fn sockaddrEql(a: *const posix.sockaddr.storage, b: *const posix.sockaddr.storage) bool {
    if (a.family != b.family) return false;
    if (a.family == posix.AF.INET6) {
        const a_bytes: *const [@sizeOf(posix.sockaddr.in6)]u8 = @ptrCast(a);
        const b_bytes: *const [@sizeOf(posix.sockaddr.in6)]u8 = @ptrCast(b);
        const a6 = std.mem.bytesToValue(posix.sockaddr.in6, a_bytes);
        const b6 = std.mem.bytesToValue(posix.sockaddr.in6, b_bytes);
        return a6.port == b6.port and std.mem.eql(u8, &a6.addr, &b6.addr) and a6.scope_id == b6.scope_id;
    }
    const a_bytes: *const [@sizeOf(posix.sockaddr.in)]u8 = @ptrCast(a);
    const b_bytes: *const [@sizeOf(posix.sockaddr.in)]u8 = @ptrCast(b);
    const a_in = std.mem.bytesToValue(posix.sockaddr.in, a_bytes);
    const b_in = std.mem.bytesToValue(posix.sockaddr.in, b_bytes);
    return a_in.port == b_in.port and a_in.addr == b_in.addr;
}

/// Compare two sockaddrs for same IP address (ignoring port).
/// Uses byte-level reads to avoid alignment issues with posix.sockaddr (align=1).
pub fn sockaddrSameIp(a: *const posix.sockaddr.storage, b: *const posix.sockaddr.storage) bool {
    if (a.family != b.family) return false;
    if (a.family == posix.AF.INET6) {
        const a_bytes: *const [@sizeOf(posix.sockaddr.in6)]u8 = @ptrCast(a);
        const b_bytes: *const [@sizeOf(posix.sockaddr.in6)]u8 = @ptrCast(b);
        const a6 = std.mem.bytesToValue(posix.sockaddr.in6, a_bytes);
        const b6 = std.mem.bytesToValue(posix.sockaddr.in6, b_bytes);
        return std.mem.eql(u8, &a6.addr, &b6.addr);
    }
    const a_bytes: *const [@sizeOf(posix.sockaddr.in)]u8 = @ptrCast(a);
    const b_bytes: *const [@sizeOf(posix.sockaddr.in)]u8 = @ptrCast(b);
    const a_in = std.mem.bytesToValue(posix.sockaddr.in, a_bytes);
    const b_in = std.mem.bytesToValue(posix.sockaddr.in, b_bytes);
    return a_in.addr == b_in.addr;
}

/// Get the correct address length for sendto() based on the address family.
pub fn sockaddrLen(addr: *const posix.sockaddr.storage) posix.socklen_t {
    return if (addr.family == posix.AF.INET6) @sizeOf(posix.sockaddr.in6) else @sizeOf(posix.sockaddr.in);
}

/// Extract port from a sockaddr in host byte order.
pub fn sockaddrPort(addr: *const posix.sockaddr.storage) u16 {
    if (addr.family == posix.AF.INET6) {
        const in6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(addr));
        return std.mem.bigToNative(u16, in6.port);
    } else if (addr.family == posix.AF.INET) {
        const in4: *const posix.sockaddr.in = @ptrCast(@alignCast(addr));
        return std.mem.bigToNative(u16, in4.port);
    }
    return 0;
}

/// Convert a posix.sockaddr (from std.net.Address.any) to posix.sockaddr.storage.
pub fn sockaddrToStorage(addr: *const posix.sockaddr) posix.sockaddr.storage {
    var storage: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    const src_bytes: [*]const u8 = @ptrCast(addr);
    const dst_bytes: [*]u8 = @ptrCast(&storage);
    const len: usize = if (addr.family == posix.AF.INET6) @sizeOf(posix.sockaddr.in6) else @sizeOf(posix.sockaddr.in);
    @memcpy(dst_bytes[0..len], src_bytes[0..len]);
    return storage;
}

/// Generates a new random connection ID of the given size into the provided buffer.
pub fn generateConnectionId(buf: []u8) void {
    sys.randomBytes(buf);
}

/// Create a client-side connection and generate the initial packet.
/// The returned Connection is ready to produce an Initial packet
/// containing a ClientHello.
///
/// If `tls_config` is provided, a real TLS 1.3 ClientHello is generated.
/// Otherwise, transport parameters are queued as a placeholder.
/// Builds the connection in place. Connection is ~185 KB; returning it by
/// value puts that on the caller's stack, which is more than a FreeRTOS task
/// gets — and GCC will not finish optimising the copy on a 32-bit target.
pub fn connectInto(
    conn: *Connection,
    allocator: std.mem.Allocator,
    server_name: []const u8,
    config: ConnectionConfig,
    tls_config: ?tls13.TlsConfig,
    initial_token: ?[]const u8,
) !void {
    const now: i64 = @intCast(sys.nanoTimestamp());
    var scid: [8]u8 = undefined;
    var dcid: [8]u8 = undefined;
    generateConnectionId(&scid);
    generateConnectionId(&dcid);

    var local_params: transport_params.TransportParams = .{
        .max_idle_timeout = config.max_idle_timeout,
        .initial_max_data = config.initial_max_data,
        .initial_max_stream_data_bidi_local = config.initial_max_stream_data_bidi_local,
        .initial_max_stream_data_bidi_remote = config.initial_max_stream_data_bidi_remote,
        .initial_max_stream_data_uni = config.initial_max_stream_data_uni,
        .initial_max_streams_bidi = config.initial_max_streams_bidi,
        .initial_max_streams_uni = config.initial_max_streams_uni,
        .max_datagram_frame_size = config.max_datagram_frame_size,
        .reset_stream_at = true,
        .max_ack_delay = config.max_ack_delay,
        .min_ack_delay = minAckDelayUs(config.max_ack_delay),
        .initial_source_connection_id = .init(&scid),
    };

    // RFC 9368: Include version_information when v2 is enabled
    if (config.enable_v2) {
        local_params.version_info_chosen = protocol.QUIC_V1; // Client starts with v1
        local_params.version_info_available = .{ protocol.QUIC_V2, protocol.QUIC_V1, 0, 0, 0, 0, 0, 0 };
        local_params.version_info_available_count = 2;
    }

    conn.* = Connection{
        .allocator = allocator,
        .pending_frames = .{ .allocator = allocator },
        .version = protocol.SUPPORTED_VERSIONS[0],
        .is_server = false,
        .state = .first_flight,
        .creation_time = now,
        .last_packet_received_time = now,

        .pkt_handler = ack_handler.PacketHandler.init(allocator),
        .conn_flow_ctrl = flow_control.ConnectionFlowController.init(
            config.initial_max_data,
            6 * 1024 * 1024,
        ),
        .streams = stream_mod.StreamsMap.init(allocator, false),
        .crypto_streams = crypto_stream.CryptoStreamManager.init(allocator),

        .local_params = local_params,
    };
    errdefer conn.deinit();
    conn.pkt_handler.is_client = true;
    conn.applyAckConfig(config);

    // Set connection IDs
    conn.scid_len = 8;
    @memcpy(conn.scid[0..8], &scid);
    conn.dcid_len = 8;
    @memcpy(conn.dcid[0..8], &dcid);
    conn.peer_cid_pool.setInitial(&dcid);

    // Save the initial DCID as the Original Destination CID (needed for Retry handling)
    conn.odcid_len = 8;
    @memcpy(conn.odcid_buf[0..8], &dcid);

    // Store DCID for v2 re-derivation and enable_v2 flag
    conn.initial_dcid_len = 8;
    @memcpy(conn.initial_dcid_buf[0..8], &dcid);
    conn.enable_v2 = config.enable_v2;
    conn.disable_pmtud = config.disable_pmtud;

    // Compute keep-alive interval: clamp to idle_timeout/2
    if (config.keep_alive_period > 0) {
        const ka_ns: i64 = @intCast(config.keep_alive_period * 1_000_000);
        conn.keep_alive_interval_ns = @min(ka_ns, @divTrunc(conn.idle_timeout_ns, 2));
    }
    conn.close_when_idle = config.close_when_idle;

    // Initialize QLOG if configured
    if (config.qlog_dir) |dir| {
        conn.qlog_writer = .init(allocator, dir, &dcid, false);
        conn.qlog_writer.?.connectionStarted(now);
        conn.openQlog();
    }

    // Generate static reset key and register initial SCID with deterministic token
    sys.randomBytes(&conn.static_reset_key);
    conn.local_cid_pool.registerInitialCid(conn.scid[0..conn.scid_len], conn.static_reset_key);

    std.log.debug("connection.connect: dcid={any}, scid={any}", .{ dcid, scid });

    // Derive Initial encryption keys from the DCID we chose
    try conn.pkt_num_spaces[@backingInt(packet.Epoch.initial)].setupInitial(
        &dcid,
        conn.version,
        false, // client-side
    );

    // Initialize packet packer
    conn.packer = packet_packer.PacketPacker.init(
        allocator,
        false,
        conn.scid[0..conn.scid_len],
        conn.dcid[0..conn.dcid_len],
        conn.version,
    );

    // From an earlier connection's NEW_TOKEN. It only saves a round trip, so
    // one too long to send is left out.
    if (initial_token) |token| {
        if (token.len <= packet.MAX_INITIAL_TOKEN) try conn.setInitialToken(token);
        std.log.debug("NEW_TOKEN from previous connection ({d} bytes)", .{token.len});
    }

    // Configure stream limits
    conn.streams.setMaxIncomingStreams(
        config.initial_max_streams_bidi,
        config.initial_max_streams_uni,
    );
    conn.streams.local_max_stream_data_bidi_local = config.initial_max_stream_data_bidi_local;
    conn.streams.local_max_stream_data_bidi_remote = config.initial_max_stream_data_bidi_remote;
    conn.streams.local_max_stream_data_uni = config.initial_max_stream_data_uni;

    conn.conn_flow_ctrl.base.send_window = config.initial_max_data;

    if (config.max_idle_timeout > 0) {
        conn.idle_timeout_ns = idleTimeoutNs(config.max_idle_timeout);
    }
    conn.handshake_timeout_ns = idleTimeoutNs(config.handshake_timeout);

    // Initialize TLS 1.3 handshake and generate ClientHello
    if (tls_config) |tc| {
        try tls13.checkOffer(server_name, tc.alpn);
        var tc_with_sni = tc;
        tc_with_sni.server_name = server_name;
        tc_with_sni.quic_version = conn.version;

        const hs = try allocator.create(tls13.Tls13Handshake);
        tls13.Tls13Handshake.initClientInto(hs, tc_with_sni, local_params);
        conn.tls13_hs = hs;

        // Step the handshake to generate the ClientHello
        try conn.advanceHandshake();
    } else {
        // Legacy: queue transport parameters as placeholder crypto data
        var tp_buf: [256]u8 = undefined;
        var tp_fbs = io.fixedBufferStream(&tp_buf);
        try conn.local_params.encode(&tp_fbs);
        const tp_data = tp_fbs.buffered();
        const cs = conn.crypto_streams.getStream(0); // Initial level
        try cs.writeData(tp_data);
    }

    // Resize datagram queues if configured larger than default
    conn.datagram_recv_queue.max_items = config.datagram_queue_capacity;
    conn.datagram_send_queue.max_items = config.datagram_queue_capacity;
    conn.packer.datagrams_first = config.datagrams_before_streams;

    return;
}

/// Clears an optional that holds secrets, not leaving them behind in memory
/// that is about to be freed.
fn wipe(field: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(field));
    field.* = null;
}

/// Convenience wrapper for callers with stack to spare. Prefer connectInto
/// anywhere the 185 KB temporary matters.
pub fn connect(
    allocator: std.mem.Allocator,
    server_name: []const u8,
    config: ConnectionConfig,
    tls_config: ?tls13.TlsConfig,
    initial_token: ?[]const u8,
) !Connection {
    var conn: Connection = undefined;
    try connectInto(&conn, allocator, server_name, config, tls_config, initial_token);
    return conn;
}

test "connect: create client connection" {
    var conn = try connect(std.testing.allocator, "example.com", .{}, null, null);
    defer conn.deinit();

    try std.testing.expect(!conn.is_server);
    try std.testing.expectEqual(conn.state, .first_flight);
    try std.testing.expectEqual(conn.version, protocol.SUPPORTED_VERSIONS[0]);
    try std.testing.expectEqual(@as(u8, 8), conn.scid_len);
    try std.testing.expectEqual(@as(u8, 8), conn.dcid_len);

    // Should have crypto data queued (transport parameters)
    const cs = conn.crypto_streams.getStream(0);
    try std.testing.expect(cs.hasData());

    // Should have Initial encryption keys
    const seal = conn.pkt_num_spaces[@backingInt(packet.Epoch.initial)].crypto_seal;
    try std.testing.expect(seal != null);
}

test "Connection: init and basic state" {
    const dcid_val = "dest1234" ++ @as([12]u8, @splat(0));
    const scid_val = "src12345" ++ @as([12]u8, @splat(0));

    var conn = Connection{
        .allocator = std.testing.allocator,
        .pending_frames = .{ .allocator = std.testing.allocator },
        .is_server = true,
        .dcid = dcid_val.*,
        .dcid_len = 8,
        .scid = scid_val.*,
        .scid_len = 8,
        .version = protocol.SUPPORTED_VERSIONS[0],
        .pkt_handler = ack_handler.PacketHandler.init(std.testing.allocator),
        .conn_flow_ctrl = flow_control.ConnectionFlowController.init(1048576, 6 * 1024 * 1024),
        .streams = stream_mod.StreamsMap.init(std.testing.allocator, true),
        .crypto_streams = crypto_stream.CryptoStreamManager.init(std.testing.allocator),
        .packer = packet_packer.PacketPacker.init(
            std.testing.allocator,
            true,
            dcid_val[0..8],
            scid_val[0..8],
            protocol.SUPPORTED_VERSIONS[0],
        ),
    };
    defer conn.deinit();

    try std.testing.expectEqual(conn.dcid[0..8].*, dcid_val[0..8].*);
    try std.testing.expectEqual(conn.state, .first_flight);
    try std.testing.expect(!conn.isClosed());
    try std.testing.expect(!conn.isDraining());
}

// ConnectionIdPool tests
test "ConnectionIdPool: add and consume" {
    var pool = ConnectionIdPool{};
    const cid1 = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const token1: [16]u8 = @splat(0xAA);
    pool.addPeerCid(1, &cid1, token1);

    try std.testing.expectEqual(@as(usize, 1), pool.count());

    const entry = pool.consumeUnused();
    try std.testing.expect(entry != null);
    try std.testing.expectEqualSlices(u8, &cid1, entry.?.getCid());
    try std.testing.expect(entry.?.in_use);

    // No more unused entries
    try std.testing.expect(pool.consumeUnused() == null);
}

test "ConnectionIdPool: retire prior to" {
    var pool = ConnectionIdPool{};
    const token: [16]u8 = @splat(0);
    pool.addPeerCid(0, &[_]u8{ 0x01, 0x02 }, token);
    pool.addPeerCid(1, &[_]u8{ 0x03, 0x04 }, token);
    pool.addPeerCid(2, &[_]u8{ 0x05, 0x06 }, token);

    try std.testing.expectEqual(@as(usize, 3), pool.count());
    pool.retirePriorTo(2);
    try std.testing.expectEqual(@as(usize, 1), pool.count());

    const entry = pool.consumeUnused();
    try std.testing.expect(entry != null);
    try std.testing.expectEqual(@as(u64, 2), entry.?.seq_num);
}

test "ConnectionIdPool: remove by seq" {
    var pool = ConnectionIdPool{};
    const token: [16]u8 = @splat(0);
    pool.addPeerCid(5, &[_]u8{ 0x01, 0x02, 0x03 }, token);
    pool.addPeerCid(6, &[_]u8{ 0x04, 0x05, 0x06 }, token);

    try std.testing.expectEqual(@as(usize, 2), pool.count());
    pool.removeBySeq(5);
    try std.testing.expectEqual(@as(usize, 1), pool.count());
}

test "ConnectionIdPool: pool full" {
    var pool = ConnectionIdPool{};
    const token: [16]u8 = @splat(0);
    var i: u64 = 0;
    while (i < ConnectionIdPool.MAX_POOL_SIZE + 2) : (i += 1) {
        pool.addPeerCid(i, &[_]u8{@intCast(i)}, token);
    }
    // Should cap at MAX_POOL_SIZE
    try std.testing.expectEqual(ConnectionIdPool.MAX_POOL_SIZE, pool.count());
}

// PathValidator tests
test "PathValidator: asks again, less and less often, then gives up" {
    var validator: PathValidator = .{};
    validator.start(100, 1000);
    const data = validator.challenge_data;
    var now: i64 = 0;
    for ([_]i64{ 0, 100, 300, 700 }) |at| {
        try std.testing.expect(validator.due);
        try std.testing.expectEqual(at, now);
        validator.onSent(now);
        try std.testing.expect(!validator.due);
        now = validator.deadline().?;
        validator.onTimer(now - 1);
        try std.testing.expect(!validator.due and validator.state == .pending);
        validator.onTimer(now);
        try std.testing.expectEqual(data, validator.challenge_data);
    }
    try std.testing.expectEqual(@as(i64, 1000), now);
    try std.testing.expectEqual(PathValidationState.failed, validator.state);
    try std.testing.expectEqual(@as(?i64, null), validator.deadline());
    try std.testing.expect(!validator.handleResponse(data));
}

test "PathValidator: one it can't send is no reason to wake up early" {
    var validator: PathValidator = .{};
    validator.start(100, 1000);
    try std.testing.expectEqual(@as(?i64, 1000), validator.deadline());
}

test "PathValidator: only its own data answers it" {
    var validator: PathValidator = .{};
    try std.testing.expect(!validator.handleResponse(validator.challenge_data));
    validator.start(100, 1000);
    try std.testing.expect(!validator.handleResponse(@splat(0xFF)));
    try std.testing.expectEqual(PathValidationState.pending, validator.state);
    try std.testing.expect(validator.handleResponse(validator.challenge_data));
    try std.testing.expectEqual(PathValidationState.validated, validator.state);
    try std.testing.expect(!validator.due);
}

// LocalCidPool tests
test "LocalCidPool: register and issue" {
    var pool = LocalCidPool{};
    const initial_cid = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    pool.registerInitialCid(&initial_cid, null);

    // Seq 0 should be registered
    try std.testing.expectEqual(@as(usize, 1), pool.activeCount());
    try std.testing.expectEqual(@as(u64, 1), pool.next_seq_num);

    // Issue a new CID
    const entry1 = pool.issueNewCid(8, null).?;
    try std.testing.expectEqual(@as(u64, 1), entry1.seq_num);
    try std.testing.expectEqual(@as(u8, 8), entry1.cid_len);
    try std.testing.expectEqual(@as(usize, 2), pool.activeCount());

    // Issue another
    const entry2 = pool.issueNewCid(8, null).?;
    try std.testing.expectEqual(@as(u64, 2), entry2.seq_num);
    try std.testing.expectEqual(@as(usize, 3), pool.activeCount());
}

test "LocalCidPool: retire and replace" {
    var pool = LocalCidPool{};
    pool.registerInitialCid(&[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, null);

    // Issue 2 more CIDs (seq 1, 2)
    _ = pool.issueNewCid(8, null);
    _ = pool.issueNewCid(8, null);
    try std.testing.expectEqual(@as(usize, 3), pool.activeCount());

    // Retire seq 0
    pool.retireBySeq(0);
    try std.testing.expectEqual(@as(usize, 2), pool.activeCount());

    // Can issue a replacement into the freed slot
    const replacement = pool.issueNewCid(8, null).?;
    try std.testing.expectEqual(@as(u64, 3), replacement.seq_num);
    try std.testing.expectEqual(@as(usize, 3), pool.activeCount());
}

test "LocalCidPool: pool full" {
    var pool = LocalCidPool{};
    pool.registerInitialCid(&[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, null);

    // Fill remaining 7 slots
    var i: usize = 0;
    while (i < LocalCidPool.MAX_POOL_SIZE - 1) : (i += 1) {
        try std.testing.expect(pool.issueNewCid(8, null) != null);
    }
    try std.testing.expectEqual(@as(usize, LocalCidPool.MAX_POOL_SIZE), pool.activeCount());

    // Pool full — should return null
    try std.testing.expect(pool.issueNewCid(8, null) == null);
}

// --- DatagramQueue tests ---

test "DatagramQueue: push and pop" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    try std.testing.expect(q.isEmpty());
    try std.testing.expectEqual(@as(usize, 0), q.queueLen());
    try std.testing.expect(!q.isFull());

    const data1 = "hello";
    const data2 = "world!";
    try std.testing.expect(q.push(std.testing.allocator, data1));
    try std.testing.expect(q.push(std.testing.allocator, data2));
    try std.testing.expect(!q.isEmpty());
    try std.testing.expectEqual(@as(usize, 2), q.queueLen());

    var buf: [1200]u8 = undefined;
    const len1 = q.pop(&buf).?;
    try std.testing.expectEqual(@as(usize, 5), len1);
    try std.testing.expectEqualSlices(u8, "hello", buf[0..len1]);

    const len2 = q.pop(&buf).?;
    try std.testing.expectEqual(@as(usize, 6), len2);
    try std.testing.expectEqualSlices(u8, "world!", buf[0..len2]);

    // Empty now
    try std.testing.expect(q.pop(&buf) == null);
    try std.testing.expect(q.isEmpty());
    try std.testing.expectEqual(@as(usize, 0), q.queueLen());
}

test "DatagramQueue: full queue" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    // Fill the queue (MAX_ITEMS = 32)
    var i: usize = 0;
    while (i < DatagramQueue.DEFAULT_MAX_ITEMS) : (i += 1) {
        try std.testing.expect(!q.isFull());
        try std.testing.expect(q.push(std.testing.allocator, "data"));
    }
    // Queue full — push should fail
    try std.testing.expect(q.isFull());
    try std.testing.expectEqual(@as(usize, DatagramQueue.DEFAULT_MAX_ITEMS), q.queueLen());
    try std.testing.expect(!q.push(std.testing.allocator, "overflow"));
}

test "DatagramQueue: takes as much as a UDP datagram holds, and no more" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    const big: [std.math.maxInt(u16) + 1]u8 = @splat(0xAA);
    try std.testing.expect(!q.push(std.testing.allocator, &big));
    try std.testing.expect(q.isEmpty());
    try std.testing.expect(q.push(std.testing.allocator, big[1..]));
    try std.testing.expectEqualSlices(u8, big[1..], q.peekData().?);
}

test "DatagramQueue: pop with small buffer" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    try std.testing.expect(q.push(std.testing.allocator, "hello"));
    var small_buf: [2]u8 = undefined;
    // Buffer too small — should return null
    try std.testing.expect(q.pop(&small_buf) == null);
}

test "DatagramQueue: high water mark limits push" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    q.high_water_mark = 3;

    try std.testing.expect(q.push(std.testing.allocator, "one"));
    try std.testing.expect(q.push(std.testing.allocator, "two"));
    try std.testing.expect(q.push(std.testing.allocator, "three"));
    // At high water mark — push should fail
    try std.testing.expect(!q.push(std.testing.allocator, "four"));
    try std.testing.expect(q.isFull());
    try std.testing.expectEqual(@as(usize, 3), q.queueLen());

    // Pop one, then push succeeds again
    var buf: [1200]u8 = undefined;
    _ = q.pop(&buf);
    try std.testing.expect(q.push(std.testing.allocator, "four"));
}

test "DatagramQueue: max age expiry on pop" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    q.max_age_ns = 10_000_000; // 10ms

    try std.testing.expect(q.push(std.testing.allocator, "old"));
    try std.testing.expect(q.push(std.testing.allocator, "new"));

    // Both are fresh: the first one stays first.
    const now: i64 = @intCast(sys.nanoTimestamp());
    try std.testing.expectEqualStrings("old", q.peekDataSkipExpired(now).?);
}

test "DatagramQueue: peekDataSkipExpired with no max age" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    // No max_age set — behaves like peekData
    try std.testing.expect(q.push(std.testing.allocator, "data"));
    const now: i64 = @intCast(sys.nanoTimestamp());
    const peeked = q.peekDataSkipExpired(now);
    try std.testing.expect(peeked != null);
    try std.testing.expectEqualSlices(u8, "data", peeked.?);
}

test "DatagramQueue: keeps order across sizes as pops free the front" {
    var q: DatagramQueue = .{ .max_items = 8 };
    defer q.deinitQueue(std.testing.allocator);
    var payload: [1400]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    var buf: [payload.len]u8 = undefined;
    var pushed: usize = 0;
    var popped: usize = 0;
    // Sizes cycle 1..1400; three in, two out, until 500 have gone through.
    while (popped < 500) {
        for (0..3) |_| {
            const n = 1 + (pushed * 37) % payload.len;
            if (q.push(std.testing.allocator, payload[0..n])) pushed += 1;
        }
        for (0..2) |_| {
            const len = q.pop(&buf) orelse break;
            try std.testing.expectEqual(1 + (popped * 37) % payload.len, len);
            try std.testing.expectEqualSlices(u8, payload[0..len], buf[0..len]);
            popped += 1;
        }
    }
}

test "DatagramQueue: a queue drained each pass stays the size of one pass" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    var buf: [64]u8 = undefined;
    for (0..1000) |_| {
        for (0..4) |_| try std.testing.expect(q.push(std.testing.allocator, &buf));
        while (q.pop(&buf)) |_| {}
    }
    try std.testing.expect(q.bytes.capacity < 4 * (DatagramQueue.header_len + buf.len) * 2);
}

test "DatagramQueue: an age limit set late counts from when it was set" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    try std.testing.expect(q.push(std.testing.allocator, "early"));
    q.setMaxAge(10_000_000, 1_000_000_000);
    try std.testing.expectEqualStrings("early", q.peekDataSkipExpired(1_005_000_000).?);
}

test "DatagramQueue: the default age counts from the first stamp an entry sees" {
    var q: DatagramQueue = .{};
    defer q.deinitQueue(std.testing.allocator);
    const age: i64 = 20_000_000;
    try std.testing.expect(q.push(std.testing.allocator, "a"));
    q.stamp(1_000_000_000, age);
    try std.testing.expect(q.push(std.testing.allocator, "b"));

    // "b" has no age until a stamp sees it, however late the clock.
    try std.testing.expectEqualStrings("b", q.peekDataSkipExpired(1_000_000_000 + age + 1).?);
    try std.testing.expectEqual(@as(u64, 1), q.expired);

    q.stamp(5_000_000_000, age);
    q.stamp(5_010_000_000, age); // seen already: its age keeps running
    try std.testing.expectEqualStrings("b", q.peekDataSkipExpired(5_000_000_000 + age).?);
    try std.testing.expectEqual(@as(?[]const u8, null), q.peekDataSkipExpired(5_000_000_000 + age + 1));
    try std.testing.expectEqual(@as(u64, 2), q.expired);

    // An age of the application's own counts from the push, as before.
    q.setMaxAge(10_000_000, 6_000_000_000);
    sys.test_clock = 7_000_000_000;
    defer sys.test_clock = null;
    try std.testing.expect(q.push(std.testing.allocator, "c"));
    q.stamp(7_050_000_000, age);
    try std.testing.expectEqual(@as(?[]const u8, null), q.peekDataSkipExpired(7_010_000_001));
}

test "DatagramQueue: the stamped boundary survives compaction" {
    var q: DatagramQueue = .{ .max_items = 64 };
    defer q.deinitQueue(std.testing.allocator);
    var payload: [300]u8 = @splat('p');
    var buf: [300]u8 = undefined;
    // Pops free the front, and a later push moves what is left down to it.
    for (0..3) |_| try std.testing.expect(q.push(std.testing.allocator, &payload));
    q.stamp(1_000, 20);
    for (0..2) |_| _ = q.pop(&buf).?;
    while (q.bytes.items.len + DatagramQueue.header_len + payload.len <= q.bytes.capacity) {
        try std.testing.expect(q.push(std.testing.allocator, &payload));
    }
    try std.testing.expect(q.push(std.testing.allocator, &payload));
    try std.testing.expectEqual(@as(usize, 0), q.head);
    // Only the entry stamped before the move is old.
    _ = q.peekDataSkipExpired(1_000_000);
    try std.testing.expectEqual(@as(u64, 1), q.expired);
    try std.testing.expect(q.count > 0);
    q.stamp(2_000_000, 20);
    _ = q.peekDataSkipExpired(3_000_000);
    try std.testing.expect(q.isEmpty());
}

// --- Address utility function tests ---

fn makeIpv4Addr(a: u8, b: u8, c: u8, d: u8, port: u16) posix.sockaddr.storage {
    var in4: posix.sockaddr.in = std.mem.zeroes(posix.sockaddr.in);
    in4.family = posix.AF.INET;
    in4.port = std.mem.nativeToBig(u16, port);
    in4.addr = (@as(u32, d) << 24) | (@as(u32, c) << 16) | (@as(u32, b) << 8) | @as(u32, a);
    return sockaddrToStorage(@ptrCast(&in4));
}

fn makeIpv6Addr(addr_bytes_in: [16]u8, port: u16) posix.sockaddr.storage {
    var in6: posix.sockaddr.in6 = std.mem.zeroes(posix.sockaddr.in6);
    in6.family = posix.AF.INET6;
    in6.port = std.mem.nativeToBig(u16, port);
    in6.addr = addr_bytes_in;
    return sockaddrToStorage(@ptrCast(&in6));
}

test "sockaddrEql: same IPv4 addresses" {
    const a = makeIpv4Addr(127, 0, 0, 1, 4433);
    const b = makeIpv4Addr(127, 0, 0, 1, 4433);
    try std.testing.expect(sockaddrEql(&a, &b));
}

test "sockaddrEql: different IPv4 ports" {
    const a = makeIpv4Addr(127, 0, 0, 1, 4433);
    const b = makeIpv4Addr(127, 0, 0, 1, 4434);
    try std.testing.expect(!sockaddrEql(&a, &b));
}

test "sockaddrEql: different IPv4 addresses" {
    const a = makeIpv4Addr(127, 0, 0, 1, 4433);
    const b = makeIpv4Addr(192, 168, 1, 1, 4433);
    try std.testing.expect(!sockaddrEql(&a, &b));
}

test "sockaddrSameIp: same IP different ports" {
    const a = makeIpv4Addr(10, 0, 0, 1, 1234);
    const b = makeIpv4Addr(10, 0, 0, 1, 5678);
    try std.testing.expect(sockaddrSameIp(&a, &b));
}

test "sockaddrSameIp: different IPs" {
    const a = makeIpv4Addr(10, 0, 0, 1, 1234);
    const b = makeIpv4Addr(10, 0, 0, 2, 1234);
    try std.testing.expect(!sockaddrSameIp(&a, &b));
}

test "isV4Mapped: IPv4-mapped IPv6" {
    // ::ffff:127.0.0.1
    var addr_bytes: [16]u8 = @splat(0);
    addr_bytes[10] = 0xff;
    addr_bytes[11] = 0xff;
    addr_bytes[12] = 127;
    addr_bytes[13] = 0;
    addr_bytes[14] = 0;
    addr_bytes[15] = 1;
    const addr = makeIpv6Addr(addr_bytes, 4433);
    try std.testing.expect(isV4Mapped(&addr));
}

test "isV4Mapped: regular IPv6 is not mapped" {
    // ::1 (loopback)
    var addr_bytes: [16]u8 = @splat(0);
    addr_bytes[15] = 1;
    const addr = makeIpv6Addr(addr_bytes, 4433);
    try std.testing.expect(!isV4Mapped(&addr));
}

test "isV4Mapped: IPv4 is not mapped" {
    const addr = makeIpv4Addr(127, 0, 0, 1, 4433);
    try std.testing.expect(!isV4Mapped(&addr));
}

test "isEffectivelyV4: IPv4" {
    const addr = makeIpv4Addr(10, 0, 0, 1, 80);
    try std.testing.expect(isEffectivelyV4(&addr));
}

test "isEffectivelyV4: IPv4-mapped IPv6" {
    var addr_bytes: [16]u8 = @splat(0);
    addr_bytes[10] = 0xff;
    addr_bytes[11] = 0xff;
    addr_bytes[12] = 10;
    addr_bytes[13] = 0;
    addr_bytes[14] = 0;
    addr_bytes[15] = 1;
    const addr = makeIpv6Addr(addr_bytes, 80);
    try std.testing.expect(isEffectivelyV4(&addr));
}

test "isEffectivelyV4: native IPv6 is not v4" {
    var addr_bytes: [16]u8 = @splat(0);
    addr_bytes[0] = 0x20;
    addr_bytes[1] = 0x01;
    const addr = makeIpv6Addr(addr_bytes, 80);
    try std.testing.expect(!isEffectivelyV4(&addr));
}

test "sockaddrLen: IPv4 vs IPv6" {
    const v4 = makeIpv4Addr(127, 0, 0, 1, 80);
    try std.testing.expectEqual(@as(posix.socklen_t, @sizeOf(posix.sockaddr.in)), sockaddrLen(&v4));

    var v6_bytes: [16]u8 = @splat(0);
    v6_bytes[15] = 1;
    const v6 = makeIpv6Addr(v6_bytes, 80);
    try std.testing.expectEqual(@as(posix.socklen_t, @sizeOf(posix.sockaddr.in6)), sockaddrLen(&v6));
}

// --- Connection state and method tests ---

fn testConnection(allocator: std.mem.Allocator) Connection {
    const dcid_val = "dest1234" ++ @as([12]u8, @splat(0));
    const scid_val = "src12345" ++ @as([12]u8, @splat(0));
    var peer_cids: ConnectionIdPool = .{};
    peer_cids.setInitial(dcid_val[0..8]);
    return Connection{
        .allocator = allocator,
        .pending_frames = .{ .allocator = allocator },
        .is_server = true,
        .dcid = dcid_val.*,
        .dcid_len = 8,
        .peer_cid_pool = peer_cids,
        .scid = scid_val.*,
        .scid_len = 8,
        .version = protocol.SUPPORTED_VERSIONS[0],
        .pkt_handler = ack_handler.PacketHandler.init(allocator),
        .conn_flow_ctrl = flow_control.ConnectionFlowController.init(1048576, 6 * 1024 * 1024),
        .streams = stream_mod.StreamsMap.init(allocator, true),
        .crypto_streams = crypto_stream.CryptoStreamManager.init(allocator),
        .packer = packet_packer.PacketPacker.init(
            allocator,
            true,
            dcid_val[0..8],
            scid_val[0..8],
            protocol.SUPPORTED_VERSIONS[0],
        ),
    };
}

test "Connection: close transitions to closing state" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    try std.testing.expectEqual(State.first_flight, conn.state);
    conn.close(0, "done");
    try std.testing.expectEqual(State.closing, conn.state);
    try std.testing.expect(conn.local_err != null);
    try std.testing.expect(conn.local_err.?.is_app);
    try std.testing.expectEqual(@as(u64, 0), conn.local_err.?.code);
}

test "Connection: close is idempotent in terminal states" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    conn.close(1, "first");
    try std.testing.expectEqual(State.closing, conn.state);
    // Second close should be ignored
    conn.close(2, "second");
    try std.testing.expectEqual(@as(u64, 1), conn.local_err.?.code);
}

test "Connection: closeWithTransportError" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    conn.closeWithTransportError(@backingInt(TransportError.protocol_violation), @backingInt(FrameType.crypto), "flow control");
    try std.testing.expectEqual(State.closing, conn.state);
    try std.testing.expect(!conn.local_err.?.is_app);
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.protocol_violation)), conn.local_err.?.code);
}

test "Connection: state queries" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // first_flight
    try std.testing.expect(!conn.isClosed());
    try std.testing.expect(!conn.isDraining());
    try std.testing.expect(!conn.isEstablished());

    // connected
    conn.state = .connected;
    try std.testing.expect(conn.isEstablished());
    try std.testing.expect(!conn.isClosed());

    // draining
    conn.state = .draining;
    try std.testing.expect(conn.isDraining());

    // terminated
    conn.state = .terminated;
    try std.testing.expect(conn.isClosed());
}

test "Connection: datagram send requires enabled" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // Datagrams not enabled — should error
    try std.testing.expectError(error.DatagramsNotEnabled, conn.sendDatagram("test"));

    // Enable datagrams and send
    conn.datagrams_enabled = true;
    try conn.sendDatagram("hello datagram");

    // Verify it's in the send queue (not recv queue)
    try std.testing.expect(!conn.datagram_send_queue.isEmpty());
    try std.testing.expect(conn.datagram_recv_queue.isEmpty());
}

test "Connection: DatagramTooLarge vs DatagramQueueFull" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.datagrams_enabled = true;

    // Too-large payload → permanent error
    const big: [1200]u8 = @splat(0xAA);
    try std.testing.expectError(error.DatagramTooLarge, conn.sendDatagram(&big));

    // Fill the queue → transient error
    var i: usize = 0;
    while (i < DatagramQueue.DEFAULT_MAX_ITEMS) : (i += 1) {
        try conn.sendDatagram("x");
    }
    try std.testing.expect(conn.isDatagramSendQueueFull());
    try std.testing.expectEqual(@as(usize, DatagramQueue.DEFAULT_MAX_ITEMS), conn.datagramSendQueueLen());
    try std.testing.expectError(error.DatagramQueueFull, conn.sendDatagram("overflow"));
}

test "Connection: maxDatagramPayloadSize" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // Datagrams not enabled → null
    try std.testing.expect(conn.maxDatagramPayloadSize() == null);

    // Enable datagrams but no peer params → null
    conn.datagrams_enabled = true;
    try std.testing.expect(conn.maxDatagramPayloadSize() == null);

    // Set peer params with max_datagram_frame_size
    conn.peer_params = transport_params.TransportParams{};
    conn.peer_params.?.max_datagram_frame_size = 65536;
    conn.dcid_len = 8;
    // Short header: 1 + 8 + 4 + 16 = 29 overhead
    // max_packet_size default = 1200, payload budget = 1200 - 29 = 1171
    // frame overhead = 3 (type + 2-byte varint)
    try std.testing.expectEqual(@as(?usize, 1168), conn.maxDatagramPayloadSize());

    // Disabled peer param → null
    conn.peer_params.?.max_datagram_frame_size = null;
    try std.testing.expect(conn.maxDatagramPayloadSize() == null);
}

test "Connection: sendDatagram refuses a datagram no packet of the path holds" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.datagrams_enabled = true;
    conn.peer_params = transport_params.TransportParams{};
    conn.peer_params.?.max_datagram_frame_size = 65536;
    var big: [1500]u8 = @splat('d');

    // 1200 - (1 + 8-byte DCID + 4-byte PN) - 16 (tag) - 3 (frame header)
    try std.testing.expectEqual(@as(?usize, 1168), conn.maxDatagramPayloadSize());
    try conn.sendDatagram(big[0..1168]);
    try std.testing.expectError(error.DatagramTooLarge, conn.sendDatagram(big[0..1169]));

    // A 20-byte CID takes 12 more bytes of every packet.
    conn.packer.updateDcid(&(@as([20]u8, @splat(7))));
    try std.testing.expectEqual(@as(?usize, 1156), conn.maxDatagramPayloadSize());
    try std.testing.expectError(error.DatagramTooLarge, conn.sendDatagram(big[0..1157]));

    // A path PMTUD raised holds more: 1452 - 44.
    conn.packer.max_packet_size = 1452;
    try std.testing.expectEqual(@as(?usize, 1408), conn.maxDatagramPayloadSize());
    try conn.sendDatagram(big[0..1408]);
    try std.testing.expectError(error.DatagramTooLarge, conn.sendDatagram(big[0..1409]));

    // RFC 9221 §3: the peer's limit counts the frame's type and length.
    conn.peer_params.?.max_datagram_frame_size = 100;
    try std.testing.expectEqual(@as(?usize, 97), conn.maxDatagramPayloadSize());
    try conn.sendDatagram(big[0..97]);
    try std.testing.expectError(error.DatagramTooLarge, conn.sendDatagram(big[0..98]));
}

test "Connection: an outgoing datagram expires by default, from the first chance to send it" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.datagrams_enabled = true;

    // No RTT yet: 1.25 × the initial 100 ms. Then the 20 ms floor, then RTT.
    try std.testing.expectEqual(@as(i64, 125_000_000), conn.defaultDatagramMaxAge());
    conn.pkt_handler.rtt_stats.updateRtt(1_000_000, 0, false);
    try std.testing.expectEqual(DATAGRAM_MAX_AGE_FLOOR_NS, conn.defaultDatagramMaxAge());
    conn.pkt_handler.rtt_stats.min_rtt = 80_000_000;
    try std.testing.expectEqual(@as(i64, 100_000_000), conn.defaultDatagramMaxAge());

    try conn.sendDatagram("held back");
    const t0: i64 = 1_000_000_000;
    var out: [1500]u8 = undefined;
    _ = try conn.sendAt(&out, t0); // no keys: a chance to send that sends nothing
    try std.testing.expectEqualStrings("held back", conn.datagram_send_queue.peekDataSkipExpired(t0 + 100_000_000).?);
    try std.testing.expectEqual(@as(?[]const u8, null), conn.datagram_send_queue.peekDataSkipExpired(t0 + 100_000_001));
    try std.testing.expectEqual(@as(u64, 1), conn.getStats().datagrams_expired_outgoing);

    // One of the application's own replaces the default.
    conn.setOutgoingDatagramMaxAge(std.math.maxInt(u64));
    try conn.sendDatagram("kept");
    _ = try conn.sendAt(&out, t0);
    try std.testing.expect(conn.datagram_send_queue.peekDataSkipExpired(std.math.maxInt(i64)) != null);
}

test "Connection: datagram receive" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // Nothing to receive initially
    var buf: [1200]u8 = undefined;
    try std.testing.expect(conn.recvDatagram(&buf) == null);

    // Simulate receiving a datagram (push to recv queue)
    try std.testing.expect(conn.datagram_recv_queue.push(std.testing.allocator, "incoming data"));

    const len = conn.recvDatagram(&buf).?;
    try std.testing.expectEqualSlices(u8, "incoming data", buf[0..len]);
    try std.testing.expect(conn.recvDatagram(&buf) == null);
}

test "Connection: a DATAGRAM is taken at any size up to the one we advertised" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.local_params.max_datagram_frame_size = 65536;

    var payload: [9000]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i *% 31);
    for ([_]usize{ 1200, 1201, 1400, payload.len }) |n| {
        try conn.processFrame(&.{ .datagram_with_length = .{ .data = payload[0..n] } }, .application, 0);
        try std.testing.expectEqualSlices(u8, payload[0..n], conn.peekDatagram() orelse return error.Dropped);
        conn.consumeDatagram();
    }
    try std.testing.expectEqual(@as(u64, 0), conn.getStats().datagrams_dropped_incoming);

    // RFC 9221 §3: past it is a PROTOCOL_VIOLATION.
    conn.local_params.max_datagram_frame_size = 1400;
    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .datagram = .{ .data = payload[0..1401] } }, .application, 0));
}

test "Connection: a DATAGRAM is taken from a peer that takes none itself" {
    // RFC 9221 §3: the parameter covers what its sender receives, no more.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.local_params.max_datagram_frame_size = 65536;
    try conn.applyPeerParams(.{ .initial_source_connection_id = .init("") });

    var payload = "one way".*;
    try conn.processFrame(&.{ .datagram = .{ .data = &payload } }, .application, 0);
    try std.testing.expectEqualStrings("one way", conn.peekDatagram() orelse return error.Dropped);
    try std.testing.expectError(error.DatagramsNotEnabled, conn.sendDatagram("the other"));
}

test "Connection: datagrams go to a peer that takes them, whether or not we do" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    try conn.applyPeerParams(.{ .initial_source_connection_id = .init(""), .max_datagram_frame_size = 65536 });
    try conn.sendDatagram("one way");

    // RFC 9221 §3: 0 is no support, for an empty one too.
    var other = testConnection(std.testing.allocator);
    defer other.deinit();
    other.local_params.max_datagram_frame_size = 65536;
    try other.applyPeerParams(.{ .initial_source_connection_id = .init(""), .max_datagram_frame_size = 0 });
    try std.testing.expectError(error.DatagramsNotEnabled, other.sendDatagram(""));
}

test "Connection: a datagram longer than recvDatagram's buffer doesn't hold up the ones behind it" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    try std.testing.expect(conn.datagram_recv_queue.push(std.testing.allocator, "too long"));
    try std.testing.expect(conn.datagram_recv_queue.push(std.testing.allocator, "short"));

    var buf: [5]u8 = undefined;
    try std.testing.expectEqual(@as(?usize, 5), conn.recvDatagram(&buf));
    try std.testing.expectEqualStrings("short", &buf);
    try std.testing.expectEqual(@as(?usize, null), conn.recvDatagram(&buf));
    try std.testing.expectEqual(@as(u64, 1), conn.getStats().datagrams_dropped_incoming);
}

test "Connection: getStats returns counters" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // Initial stats should be zero
    const stats0 = conn.getStats();
    try std.testing.expectEqual(@as(u64, 0), stats0.packets_sent);
    try std.testing.expectEqual(@as(u64, 0), stats0.packets_received);
    try std.testing.expectEqual(@as(u64, 0), stats0.packets_lost);
    try std.testing.expectEqual(@as(u64, 0), stats0.bytes_sent);
    try std.testing.expectEqual(@as(u64, 0), stats0.bytes_received);
    try std.testing.expectEqual(@as(u64, 0), stats0.datagrams_dropped_incoming);
    try std.testing.expectEqual(@as(u64, 0), stats0.datagrams_lost_outgoing);

    // Manually bump counters to verify aggregation
    conn.total_packets_sent = 10;
    conn.total_packets_received = 20;
    conn.total_packets_lost = 2;
    conn.paths[0].bytes_sent = 5000;
    conn.paths[0].bytes_received = 8000;
    conn.datagrams_dropped_incoming = 3;
    conn.datagrams_lost_outgoing = 1;

    const stats1 = conn.getStats();
    try std.testing.expectEqual(@as(u64, 10), stats1.packets_sent);
    try std.testing.expectEqual(@as(u64, 20), stats1.packets_received);
    try std.testing.expectEqual(@as(u64, 2), stats1.packets_lost);
    try std.testing.expectEqual(@as(u64, 5000), stats1.bytes_sent);
    try std.testing.expectEqual(@as(u64, 8000), stats1.bytes_received);
    try std.testing.expectEqual(@as(u64, 3), stats1.datagrams_dropped_incoming);
    try std.testing.expectEqual(@as(u64, 1), stats1.datagrams_lost_outgoing);
}

test "Connection: getNewToken" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // No token initially
    try std.testing.expect(conn.getNewToken() == null);

    // Simulate receiving a token
    const token = "test-token-12345";
    @memcpy(conn.new_token_buf[0..token.len], token);
    conn.new_token_len = @intCast(token.len);

    const got = conn.getNewToken().?;
    try std.testing.expectEqualSlices(u8, token, got);
}

test "Connection: dropHandshakeKeys clears Initial and Handshake" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // Initial keys should be set (from testConnection → pkt_num_spaces default)
    // Set dummy keys to verify they get cleared
    const dummy_seal = conn.pkt_num_spaces[0].crypto_seal;
    _ = dummy_seal;
    conn.dropHandshakeKeys();

    try std.testing.expect(conn.pkt_num_spaces[0].crypto_open == null);
    try std.testing.expect(conn.pkt_num_spaces[0].crypto_seal == null);
    try std.testing.expect(conn.pkt_num_spaces[1].crypto_open == null);
    try std.testing.expect(conn.pkt_num_spaces[1].crypto_seal == null);
}

test "Connection: initiateKeyUpdate without key_update manager" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // No key update manager — should return false
    try std.testing.expect(!conn.initiateKeyUpdate());
}

test "Connection: getEcnMark" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // ECN validator starts disabled — shouldMark() = false
    try std.testing.expectEqual(ECN_NOT_ECT, conn.getEcnMark());

    // Start ECN validation (transitions to testing)
    conn.ecn_validator.start();
    try std.testing.expectEqual(ECN_ECT0, conn.getEcnMark());

    // If ECN fails
    conn.ecn_validator.state = .failed;
    try std.testing.expectEqual(ECN_NOT_ECT, conn.getEcnMark());
}

test "Connection: a datagram ending in the peer's reset token drains without sending" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    try conn.pkt_num_spaces[@backingInt(ack_handler.EncLevel.application)].setupInitial("dest1234", conn.version, true);
    conn.state = .connected;
    const token: [16]u8 = @splat(0xBB);
    conn.peer_cid_pool.entries[0].stateless_reset_token = token;
    const info: RecvInfo = .{ .to = undefined, .from = undefined, .datagram_size = 40 };

    // Undecryptable junk that doesn't end in the token is dropped.
    var junk: [40]u8 = undefined;
    sys.randomBytes(&junk);
    junk[0] = 0x40 | (junk[0] & 0x3f);
    conn.handleDatagram(&junk, info);
    try std.testing.expectEqual(State.connected, conn.state);

    // Under 21 bytes a datagram is never a reset (RFC 9000 §10.3).
    var tiny: [20]u8 = undefined;
    @memcpy(tiny[0..4], junk[0..4]);
    @memcpy(tiny[4..], &token);
    conn.handleDatagram(&tiny, info);
    try std.testing.expectEqual(State.connected, conn.state);

    var reset = junk;
    @memcpy(reset[reset.len - 16 ..], &token);
    conn.handleDatagram(&reset, info);
    try std.testing.expect(conn.isDraining());
    try std.testing.expect(conn.received_stateless_reset);
    var out: [1500]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try conn.send(&out));
}

test "Connection: a retired peer CID's reset token is no longer honoured" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    try conn.pkt_num_spaces[@backingInt(ack_handler.EncLevel.application)].setupInitial("dest1234", conn.version, true);
    conn.state = .connected;
    const token: [16]u8 = @splat(0xBB);
    conn.peer_cid_pool.entries[0].stateless_reset_token = token;
    conn.peer_cid_pool.retirePriorTo(1);

    var reset: [40]u8 = undefined;
    sys.randomBytes(&reset);
    reset[0] = 0x40 | (reset[0] & 0x3f);
    @memcpy(reset[reset.len - 16 ..], &token);
    conn.handleDatagram(&reset, .{ .to = undefined, .from = undefined, .datagram_size = 40 });
    try std.testing.expectEqual(State.connected, conn.state);
}

test "Connection: matchesStatelessReset with no tokens" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    const data: [32]u8 = @splat(0xAA);
    try std.testing.expect(!conn.matchesStatelessReset(&data));
}

test "Connection: matchesStatelessReset with matching token" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    const token: [16]u8 = @splat(0xBB);
    conn.peer_cid_pool.entries[0].stateless_reset_token = token;

    // Build a packet whose last 16 bytes are the token
    var data: [32]u8 = undefined;
    @memset(data[0..16], 0xCC); // random prefix
    @memcpy(data[16..32], &token); // token at end
    try std.testing.expect(conn.matchesStatelessReset(&data));
}

test "Connection: a reset token counts once its connection ID has been used" {
    // RFC 9000 §10.3.1.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    const token: [16]u8 = @splat(0xBB);
    var cid: [8]u8 = @splat(0xab);
    try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 1, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = token } }, .application, 0);
    var reset: [40]u8 = @splat(0x4c);
    @memcpy(reset[reset.len - 16 ..], &token);
    try std.testing.expect(!conn.matchesStatelessReset(&reset));

    try std.testing.expect(conn.initiateClientMigration());
    try std.testing.expectEqual(@as(u64, 1), conn.dcid_seq);
    try std.testing.expect(conn.matchesStatelessReset(&reset));
}

test "Connection: openStream" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // Set peer's max bidi streams limit (simulating received transport params)
    conn.streams.max_bidi_streams = 100;

    // Server opens bidi stream (stream ID 1 for server-initiated bidi)
    const s = try conn.openStream();
    try std.testing.expectEqual(@as(u64, 1), s.stream_id);
}

test "accept: create server connection" {
    const local = makeIpv4Addr(0, 0, 0, 0, 443);
    const remote = makeIpv4Addr(192, 168, 1, 100, 12345);

    const dcid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    const scid = [_]u8{ 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18 };

    const header = packet.Header{
        .packet_type = .initial,
        .version = protocol.SUPPORTED_VERSIONS[0],
        .dcid = &dcid,
        .scid = &scid,
        .token = &.{},
        .packet_number = 0,
        .packet_number_len = 1,
        .remainder_len = 0,
    };

    var conn = try Connection.accept(
        std.testing.allocator,
        header,
        local,
        remote,
        true,
        .{},
        null,
        null,
        null,
    );
    defer conn.deinit();

    try std.testing.expect(conn.is_server);
    try std.testing.expectEqual(State.first_flight, conn.state);
    // Server: dcid = client's SCID, scid = generated
    try std.testing.expectEqual(@as(u8, 8), conn.dcid_len);
    try std.testing.expectEqualSlices(u8, &scid, conn.dcid[0..8]);
    try std.testing.expectEqual(@as(u8, 8), conn.scid_len);
    // Path should be initialized
    try std.testing.expect(conn.path_initialized);
}

test "acceptInto keeps its own copy of the ODCID and retry SCID" {
    // Both come from a Retry token decoded on route()'s stack.
    const local = makeIpv4Addr(0, 0, 0, 0, 443);
    const remote = makeIpv4Addr(192, 168, 1, 100, 12345);
    const dcid: [8]u8 = @splat(0x0d);
    const header = packet.Header{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &dcid, .scid = &dcid };
    var odcid: [8]u8 = @splat(0x0a);
    var retry_scid: [8]u8 = @splat(0x0b);
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try Connection.acceptInto(conn, std.testing.allocator, header, local, remote, true, .{}, null, &odcid, &retry_scid);
    defer conn.deinit();
    @memset(&odcid, 0);
    @memset(&retry_scid, 0);
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0x0a)), conn.local_params.original_destination_connection_id.?.slice());
    try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0x0b)), conn.local_params.retry_source_connection_id.?.slice());
}

test "datagrams_before_streams reaches the packer of either end" {
    var plain = try connect(std.testing.allocator, "example.com", .{}, null, null);
    defer plain.deinit();
    try std.testing.expect(!plain.packer.datagrams_first);
    var client = try connect(std.testing.allocator, "example.com", .{ .datagrams_before_streams = true }, null, null);
    defer client.deinit();
    try std.testing.expect(client.packer.datagrams_first);

    const dcid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    const header = packet.Header{
        .packet_type = .initial,
        .version = protocol.SUPPORTED_VERSIONS[0],
        .dcid = &dcid,
        .scid = &dcid,
        .token = &.{},
        .packet_number = 0,
        .packet_number_len = 1,
        .remainder_len = 0,
    };
    const local = makeIpv4Addr(0, 0, 0, 0, 443);
    const remote = makeIpv4Addr(192, 168, 1, 100, 12345);
    var server = try Connection.accept(std.testing.allocator, header, local, remote, true, .{ .datagrams_before_streams = true }, null, null, null);
    defer server.deinit();
    try std.testing.expect(server.packer.datagrams_first);
}

test "accept: a client may choose a zero-length SCID" {
    // RFC 9000 §5.1 allows it and Safari does it; we answer to an empty DCID.
    const local = makeIpv4Addr(0, 0, 0, 0, 443);
    const remote = makeIpv4Addr(192, 168, 1, 100, 12345);
    const dcid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };

    var header = packet.Header{
        .packet_type = .initial,
        .version = protocol.SUPPORTED_VERSIONS[0],
        .dcid = &dcid,
        .scid = &.{},
        .token = &.{},
        .packet_number = 0,
        .packet_number_len = 1,
        .remainder_len = 0,
    };

    var conn = try Connection.accept(std.testing.allocator, header, local, remote, true, .{}, null, null, null);
    defer conn.deinit();
    try std.testing.expectEqual(@as(u8, 0), conn.dcid_len);
    try std.testing.expectEqual(@as(u8, 8), conn.scid_len);

    // A short header still cannot open one.
    header.packet_type = .one_rtt;
    try std.testing.expectError(
        error.PacketError,
        Connection.accept(std.testing.allocator, header, local, remote, true, .{}, null, null, null),
    );
}

test "NetworkPath: amplification limit" {
    var path = NetworkPath.init(
        makeIpv4Addr(0, 0, 0, 0, 443),
        makeIpv4Addr(192, 168, 1, 1, 12345),
        true,
    );

    // Not validated — 3x amplification limit applies
    var buf: [1000]u8 = undefined;
    try std.testing.expect(!path.is_validated);
    try std.testing.expectEqual(@as(?[]u8, null), path.room(&buf)); // 0 received * 3 = 0 budget

    path.bytes_received = 100;
    try std.testing.expectEqual(@as(usize, 300), path.room(&buf).?.len);
    path.bytes_sent = 290;
    try std.testing.expectEqual(@as(usize, 10), path.room(&buf).?.len);
    path.bytes_sent = 300;
    try std.testing.expectEqual(@as(?[]u8, null), path.room(&buf));

    // After validation, no limit
    path.is_validated = true;
    try std.testing.expectEqual(buf.len, path.room(&buf).?.len);
}

// Keep-alive tests

test "keep_alive_period = 0 means no keep-alive interval" {
    var conn = try connect(std.testing.allocator, "example.com", .{ .keep_alive_period = 0 }, null, null);
    defer conn.deinit();
    try std.testing.expectEqual(@as(i64, 0), conn.keep_alive_interval_ns);
}

test "keep_alive_period within idle_timeout/2 is used directly" {
    // keep_alive_period = 10s, idle_timeout = 30s → interval = 10s
    var conn = try connect(std.testing.allocator, "example.com", .{
        .keep_alive_period = 10_000,
        .max_idle_timeout = 30_000,
    }, null, null);
    defer conn.deinit();
    try std.testing.expectEqual(@as(i64, 10_000_000_000), conn.keep_alive_interval_ns);
}

test "keep_alive_period capped at idle_timeout/2" {
    // keep_alive_period = 20s, idle_timeout = 30s → interval = 15s (capped)
    var conn = try connect(std.testing.allocator, "example.com", .{
        .keep_alive_period = 20_000,
        .max_idle_timeout = 30_000,
    }, null, null);
    defer conn.deinit();
    try std.testing.expectEqual(@as(i64, 15_000_000_000), conn.keep_alive_interval_ns);
}

test "sendKeepAlive queues PING when connected" {
    var conn = try connect(std.testing.allocator, "example.com", .{}, null, null);
    defer conn.deinit();

    // Not connected yet — should be no-op
    conn.sendKeepAlive();
    try std.testing.expectEqual(@as(usize, 0), conn.pending_frames.len);

    // Simulate connected state
    conn.state = .connected;
    conn.handshake_confirmed = true;
    conn.sendKeepAlive();
    try std.testing.expectEqual(@as(usize, 1), conn.pending_frames.len);
}

test "nextTimeoutNs includes keep-alive deadline" {
    var conn = try connect(std.testing.allocator, "example.com", .{
        .keep_alive_period = 5_000, // 5s
        .max_idle_timeout = 30_000,
    }, null, null);
    defer conn.deinit();

    conn.state = .connected;
    conn.handshake_confirmed = true;

    const timeout_with_ka = conn.nextTimeoutNs();
    try std.testing.expect(timeout_with_ka != null);

    // Now disable keep-alive and check that the deadline changes
    conn.keep_alive_interval_ns = 0;
    const timeout_without_ka = conn.nextTimeoutNs();
    try std.testing.expect(timeout_without_ka != null);

    // Keep-alive deadline should be earlier than idle timeout alone
    try std.testing.expect(timeout_with_ka.? <= timeout_without_ka.?);
}

test "keep_alive_ping_sent resets on packet receipt simulation" {
    var conn = try connect(std.testing.allocator, "example.com", .{
        .keep_alive_period = 5_000,
        .max_idle_timeout = 30_000,
    }, null, null);
    defer conn.deinit();

    conn.keep_alive_ping_sent = true;
    // Simulate what recv() does
    conn.last_packet_received_time = @intCast(sys.nanoTimestamp());
    conn.keep_alive_ping_sent = false;
    try std.testing.expect(!conn.keep_alive_ping_sent);
}

test "RESET_STREAM on a peer uni stream releases connection flow control" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    // Peer opens uni stream 2, sends 10 bytes, then resets at final size 100.
    var payload = "0123456789".*;
    try conn.processFrame(&.{ .stream = .{
        .stream_id = 2,
        .offset = 0,
        .length = payload.len,
        .data = &payload,
        .fin = false,
    } }, .application, 0);

    const before = conn.conn_flow_ctrl.base.receive_window;
    try conn.processFrame(&.{ .reset_stream = .{
        .stream_id = 2,
        .error_code = 7,
        .final_size = 100,
    } }, .application, 0);

    // The peer counted all 100 bytes against the connection window when it
    // sent them; the 10 unread and the 90 that never arrived are all credited.
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 100), conn.conn_flow_ctrl.base.highest_received);
    try std.testing.expectEqual(@as(u64, 100), conn.conn_flow_ctrl.base.bytes_read);
    try std.testing.expect(conn.conn_flow_ctrl.base.receive_window >= before);

    const rs = conn.streams.recv_streams.get(2).?;
    try std.testing.expectEqual(@as(?u64, 7), rs.reset_err);
    conn.streams.releaseRecvStream(2);
    try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_uni_streams);
}

test "a burst scans for control frames once; what comes due inside it waits for the next" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    var payload = "0123456789".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 2, .offset = 0, .length = payload.len, .data = &payload, .fin = false } }, .application, 0);
    const rs = conn.streams.recv_streams.get(2).?;

    conn.beginBurst();
    conn.queueControlForPacket();
    // The application gives up on the stream between two packets of a burst.
    rs.stopSending(9);
    conn.queueControlForPacket();
    try std.testing.expect(!rs.stop_sending_sent);
    conn.endBurst();

    conn.beginBurst();
    conn.queueControlForPacket();
    try std.testing.expect(rs.stop_sending_sent);
    conn.endBurst();

    // Outside a burst every packet scans.
    var payload2 = "0123456789".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 6, .offset = 0, .length = payload2.len, .data = &payload2, .fin = false } }, .application, 0);
    const rs2 = conn.streams.recv_streams.get(6).?;
    conn.queueControlForPacket();
    rs2.stopSending(9);
    conn.queueControlForPacket();
    try std.testing.expect(rs2.stop_sending_sent);
}

test "a retransmitted uni FIN is counted against MAX_STREAMS only once" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var payload = "hi".*;
    const fin_frame: Frame = .{ .stream = .{
        .stream_id = 2,
        .offset = 0,
        .length = payload.len,
        .data = &payload,
        .fin = true,
    } };
    try conn.processFrame(&fin_frame, .application, 0);
    try conn.processFrame(&fin_frame, .application, 0);
    conn.streams.releaseRecvStream(2);
    try conn.processFrame(&fin_frame, .application, 0);

    try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_uni_streams);
    try std.testing.expectEqual(@as(u64, 0), conn.streams.open_uni_streams);
}

test "a uni STREAM retransmit after reclamation is dropped, not resurrected" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var payload = "hi".*;
    const fin_frame: Frame = .{ .stream = .{
        .stream_id = 2,
        .offset = 0,
        .length = payload.len,
        .data = &payload,
        .fin = true,
    } };
    try conn.processFrame(&fin_frame, .application, 0);

    const rs = conn.streams.recv_streams.get(2).?;
    const data = rs.read().?;
    std.testing.allocator.free(data);
    _ = rs.read();
    conn.streams.releaseRecvStream(2);
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.recv_streams.get(2) == null);

    // Retransmit: silently ignored, and it must not open a second stream.
    try conn.processFrame(&fin_frame, .application, 0);
    try std.testing.expect(conn.streams.recv_streams.get(2) == null);
    try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_uni_streams);
}

test "a peer's uni stream keeps its slot until its end is known and its reader lets go" {
    var x = "x".*;
    // The first of two bytes never comes.
    const ends = [_]Frame{
        .{ .stream = .{ .stream_id = 2, .offset = 1, .length = 1, .data = &x, .fin = true } },
        .{ .reset_stream = .{ .stream_id = 2, .error_code = 0, .final_size = 2 } },
        .{ .reset_stream = .{ .stream_id = 2, .error_code = 0, .final_size = 2, .reliable_size = 1 } },
    };
    for (ends) |end| for ([_]bool{ true, false }) |end_first| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.streams.setMaxIncomingStreams(10, 10);
        _ = try conn.streams.getOrCreateRecvStream(2);

        if (end_first) try conn.processFrame(&end, .application, 0) else conn.streams.releaseRecvStream(2);
        conn.streams.drainDisposalQueue();
        try std.testing.expectEqual(@as(u32, 1), conn.streams.recv_streams.count());
        try std.testing.expectEqual(@as(u64, 0), conn.streams.consumed_uni_streams);

        if (end_first) conn.streams.releaseRecvStream(2) else try conn.processFrame(&end, .application, 0);
        conn.streams.drainDisposalQueue();
        try std.testing.expectEqual(@as(u32, 0), conn.streams.recv_streams.count());
        try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_uni_streams);
        // What nobody read of it is the connection's window again.
        conn.queueFlowControlUpdates();
        try std.testing.expectEqual(@as(u64, 2), conn.conn_flow_ctrl.base.bytes_read);
    };
}

test "STREAMS_BLOCKED is answered with credit the peer does not already have" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(4, 4);

    // The peer opens all four streams we allowed and closes three of them.
    var id: u64 = 0;
    while (id < 16) : (id += 4) _ = try conn.streams.getOrCreateStream(id);
    conn.streams.consumed_bidi_streams = 3;

    try conn.processFrame(&.{ .streams_blocked_bidi = 4 }, .application, 0);

    const frame = conn.pending_frames.pop().?;
    // Echoing 4 — the limit it is already at — would leave it blocked.
    try std.testing.expectEqual(@as(u64, 7), frame.max_streams_bidi);
    try std.testing.expectEqual(@as(u64, 7), conn.streams.max_incoming_bidi_streams);
    try std.testing.expectEqual(@as(u64, 0), conn.streams.consumed_bidi_streams);
}

test "STREAMS_BLOCKED below our limit resends it, and grants nothing twice" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(4, 4);

    // A stale view of the limit: our MAX_STREAMS was lost in flight.
    conn.streams.max_incoming_bidi_streams = 9;
    try conn.processFrame(&.{ .streams_blocked_bidi = 4 }, .application, 0);
    try std.testing.expectEqual(@as(u64, 9), conn.pending_frames.pop().?.max_streams_bidi);

    // At the real limit with no closed streams there is nothing to give.
    try conn.processFrame(&.{ .streams_blocked_bidi = 9 }, .application, 0);
    try std.testing.expect(conn.pending_frames.pop() == null);
}

test "STREAMS_BLOCKED with the control queue full keeps the credit for later" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(4, 4);
    _ = try conn.streams.getOrCreateStream(12);
    _ = try conn.streams.getOrCreateRecvStream(14);
    conn.streams.consumed_bidi_streams = 3;
    conn.streams.consumed_uni_streams = 3;

    var seq: u64 = 0;
    while (conn.pending_frames.hasRoomFor(1)) : (seq += 1) conn.pending_frames.push(.{ .retire_connection_id = seq });
    try conn.processFrame(&.{ .streams_blocked_bidi = 4 }, .application, 0);
    try conn.processFrame(&.{ .streams_blocked_uni = 4 }, .application, 0);
    try std.testing.expectEqual(@as(u64, 4), conn.streams.max_incoming_bidi_streams);
    try std.testing.expectEqual(@as(u64, 4), conn.streams.max_incoming_uni_streams);

    while (conn.pending_frames.pop()) |f| try std.testing.expect(f == .retire_connection_id);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 7), conn.pending_frames.pop().?.max_streams_bidi);
    try std.testing.expectEqual(@as(u64, 7), conn.pending_frames.pop().?.max_streams_uni);
}

test "getStats counts every stream the peer opened, whatever was granted since" {
    inline for (.{ true, false }) |is_server| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.is_server = is_server;
        conn.streams.deinit();
        conn.streams = .init(std.testing.allocator, is_server);
        conn.streams.setMaxIncomingStreams(4, 4);
        const first: u64 = if (is_server) 0 else 1;
        try std.testing.expectEqual(@as(u64, 0), conn.getStats().num_incoming_streams_created);
        _ = try conn.streams.getOrCreateStream(first + 8);
        _ = try conn.streams.getOrCreateRecvStream(first + 2);
        try std.testing.expectEqual(@as(u64, 4), conn.getStats().num_incoming_streams_created);

        conn.streams.closeStream(first);
        _ = conn.streams.flushMaxStreams(true).?;
        try std.testing.expectEqual(@as(u64, 4), conn.getStats().num_incoming_streams_created);
        try std.testing.expectEqual(@as(u64, 0), conn.getStats().num_outgoing_streams_created);
    }
}

test "streams a peer opens, abandons and asks more of between two sends do not pile up" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var x = "x".*;
    var opened: u64 = 0;
    for (0..100) |_| {
        while (opened < conn.streams.max_incoming_bidi_streams) : (opened += 1) {
            const id = opened * 4;
            try conn.processFrame(&.{ .stream = .{ .stream_id = id, .offset = 0, .length = 1, .data = &x, .fin = false } }, .application, 0);
            try conn.processFrame(&.{ .stop_sending = .{ .stream_id = id, .error_code = 0 } }, .application, 0);
            try conn.processFrame(&.{ .reset_stream = .{ .stream_id = id, .error_code = 0, .final_size = 1 } }, .application, 0);
        }
        try conn.processFrame(&.{ .streams_blocked_bidi = opened }, .application, 0);
    }
    try std.testing.expect(conn.streams.streams.count() < 200);

    // Our RESET_STREAMs settle them, and it may go on.
    for (0..2) |_| {
        conn.queueFlowControlUpdates();
        while (conn.pending_frames.pop()) |_| {}
        conn.streams.drainDisposalQueue();
    }
    try std.testing.expectEqual(@as(u32, 0), conn.streams.streams.count());
    try std.testing.expectEqual(opened + 10, conn.streams.max_incoming_bidi_streams);
}

test "STREAMS_BLOCKED on uni streams grants uni credit" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(4, 4);
    conn.streams.consumed_uni_streams = 2;

    try conn.processFrame(&.{ .streams_blocked_uni = 4 }, .application, 0);
    try std.testing.expectEqual(@as(u64, 6), conn.pending_frames.pop().?.max_streams_uni);
}

test "RESET_STREAM opens a uni stream we had not heard of" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    // The peer's STREAM frames were all lost; the reset is the first we see it.
    try conn.processFrame(&.{ .reset_stream = .{
        .stream_id = 2,
        .error_code = 3,
        .final_size = 500,
    } }, .application, 0);

    try std.testing.expect(conn.streams.recv_streams.get(2) != null);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 500), conn.conn_flow_ctrl.base.bytes_read);
    conn.streams.releaseRecvStream(2);
    try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_uni_streams);
}

test "RESET_STREAM beyond MAX_STREAMS is a protocol violation" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(2, 2);

    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .reset_stream = .{
        .stream_id = 2 + 5 * 4,
        .error_code = 3,
        .final_size = 10,
    } }, .application, 0));
}

// RFC 9000 §3.2: with its first packet lost or late, a stream may be named by
// any of these before a byte of it arrives, and none is sent again.
test "the peer's bidi stream is opened by whichever frame names it first, within our limit" {
    const frames = [_]Frame{
        .{ .reset_stream = .{ .stream_id = 4, .error_code = 7, .final_size = 500 } },
        .{ .stop_sending = .{ .stream_id = 4, .error_code = 7 } },
        .{ .max_stream_data = .{ .stream_id = 4, .max = 1 << 30 } },
        .{ .stream_data_blocked = .{ .stream_id = 4, .limit = 0 } },
    };
    for (frames) |f| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.streams.setMaxIncomingStreams(1, 1);
        try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&f, .application, 0));
        try std.testing.expectEqual(@backingInt(TransportError.stream_limit_error), conn.local_err.?.code);
    }
    for (frames) |f| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.streams.setMaxIncomingStreams(2, 2);
        conn.streams.peer_initial_max_stream_data_bidi_local = 1000;
        try conn.processFrame(&f, .application, 0);
        try std.testing.expect(conn.streams.getStream(0) != null); // §3.2: and every lower one

        const s = conn.streams.getStream(4) orelse return error.TestUnexpectedResult;
        switch (f) {
            .reset_stream => {
                try std.testing.expectEqual(@as(?u64, 7), s.recv.reset_err);
                try std.testing.expectEqual(@as(u64, 500), conn.conn_flow_ctrl.base.highest_received);
            },
            .stop_sending => try std.testing.expectEqual(@as(?u64, 7), s.send.reset_err),
            .max_stream_data => try std.testing.expectEqual(@as(u64, 1 << 30), s.send.send_window),
            else => {},
        }
        // Late: what the frame said still holds.
        var x = "x".*;
        try conn.processFrame(&.{ .stream = .{ .stream_id = 4, .offset = 0, .length = 1, .data = &x, .fin = false } }, .application, 0);
        try std.testing.expectEqual(s, conn.streams.getStream(4).?);
        const data = s.recv.read();
        defer if (data) |d| std.testing.allocator.free(d);
        try std.testing.expectEqual(f == .reset_stream, data == null);
    }
}

// RFC 9000 §21.7: reaching the reassembly cap ends the connection rather than
// dropping data, so the peer learns instead of stalling on a stream we stopped
// buffering.
test "a stream past the reassembly cap closes the connection" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var payload = [_]u8{'x'};
    // Peer-initiated bidi stream with a hole at 0, so nothing ever drains and
    // every frame lands as its own run.
    var i: u64 = 0;
    while (i < limits.max_reassembly_chunks) : (i += 1) {
        try conn.processFrame(&.{ .stream = .{
            .stream_id = 0,
            .offset = i * 2 + 2,
            .length = payload.len,
            .fin = false,
            .data = &payload,
        } }, .application, 0);
    }

    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .stream = .{
        .stream_id = 0,
        .offset = 4000,
        .length = payload.len,
        .fin = false,
        .data = &payload,
    } }, .application, 0));
    try std.testing.expectEqual(
        @as(u64, @backingInt(TransportError.internal_error)),
        conn.local_err.?.code,
    );
}

// Uni streams reach the sorter down a different path than bidi ones, so the
// cap needs its own cover here.
test "a uni stream past the reassembly cap closes the connection" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var payload = [_]u8{'x'};
    var i: u64 = 0;
    while (i < limits.max_reassembly_chunks) : (i += 1) {
        try conn.processFrame(&.{ .stream = .{
            .stream_id = 2,
            .offset = i * 2 + 2,
            .length = payload.len,
            .fin = false,
            .data = &payload,
        } }, .application, 0);
    }

    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .stream = .{
        .stream_id = 2,
        .offset = 4000,
        .length = payload.len,
        .fin = false,
        .data = &payload,
    } }, .application, 0));
    try std.testing.expectEqual(
        @as(u64, @backingInt(TransportError.internal_error)),
        conn.local_err.?.code,
    );
}

// RFC 9000 §7.5: exceeding the CRYPTO buffer is a MUST-close, and the peer is
// still unauthenticated when it happens.
test "CRYPTO past the buffer ceiling closes the connection" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    var payload = [_]u8{'x'};
    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .crypto = .{
        .offset = limits.max_crypto_stream_offset,
        .data = &payload,
    } }, .application, 0));
    try std.testing.expectEqual(
        @as(u64, @backingInt(TransportError.crypto_buffer_exceeded)),
        conn.local_err.?.code,
    );
}

/// What the control-frame queue held for one stream. Drains the queue.
const PendingForStream = struct { reset_final_size: ?u64 = null, reset_reliable_size: ?u64 = null, blocked_limit: ?u64 = null };

fn drainPendingFor(conn: *Connection, stream_id: u64) PendingForStream {
    var out: PendingForStream = .{};
    while (conn.pending_frames.pop()) |f| {
        switch (f) {
            .reset_stream => |rs| if (rs.stream_id == stream_id) {
                out.reset_final_size = rs.final_size;
                out.reset_reliable_size = rs.reliable_size;
            },
            .stream_data_blocked => |sdb| if (sdb.stream_id == stream_id) {
                out.blocked_limit = sdb.limit;
            },
            else => {},
        }
    }
    return out;
}

test "RESET_STREAM reports the bytes sent as its final size, not the bytes written" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const s = try conn.streams.openBidiStream();
    try s.send.writeData(&@as([100]u8, @splat('x')));
    _ = s.send.popStreamFrame(40).?;
    s.send.reset(5);
    conn.queueFlowControlUpdates();

    try std.testing.expectEqual(@as(?u64, 40), drainPendingFor(&conn, s.stream_id).reset_final_size);
}

test "a reset uni stream sends RESET_STREAM" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const ss = try conn.streams.openUniStream();
    try ss.writeData("hello");
    _ = ss.popStreamFrame(100).?;
    ss.reset(9);
    conn.queueFlowControlUpdates();

    try std.testing.expectEqual(@as(?u64, 5), drainPendingFor(&conn, ss.stream_id).reset_final_size);
}

test "a uni stream blocked on MAX_STREAM_DATA sends STREAM_DATA_BLOCKED" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    conn.streams.setPeerInitialMaxStreamData(1000, 1000, 4);

    const ss = try conn.streams.openUniStream();
    try ss.writeData("0123456789");
    _ = ss.popStreamFrame(100).?;
    conn.queueFlowControlUpdates();

    try std.testing.expectEqual(@as(?u64, 4), drainPendingFor(&conn, ss.stream_id).blocked_limit);
}

test "STOP_SENDING on a uni stream we opened stops it and keeps the connection" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const ss = try conn.streams.openUniStream();
    try ss.writeData("hello");
    try conn.processFrame(&.{ .stop_sending = .{ .stream_id = ss.stream_id, .error_code = 9 } }, .application, 0);

    try std.testing.expect(conn.local_err == null);
    try std.testing.expectEqual(@as(?u64, 9), ss.peer_stop_sending);
    try std.testing.expectEqual(@as(?u64, 9), ss.reset_err);
}

/// Pop `ss`'s next STREAM frame and record it as sent in a 1-RTT packet, the
/// way the packer does. Returns the packet number.
fn sendStreamFrameOf(conn: *Connection, ss: *stream_mod.SendStream) !u64 {
    const f = ss.popStreamFrame(1 << 16).?.stream;
    var pkt: ack_handler.SentPacket = .{
        .pn = conn.pkt_handler.nextPacketNumber(.application),
        .time_sent = 0,
        .size = 100,
        .ack_eliciting = true,
        .in_flight = true,
        .enc_level = .application,
    };
    pkt.addStreamFrame(.{ .stream_id = f.stream_id, .offset = f.offset, .length = f.length, .fin = f.fin });
    try conn.pkt_handler.onPacketSent(pkt);
    return pkt.pn;
}

fn ackPacket(conn: *Connection, pn: u64) !void {
    try conn.processFrame(&.{ .ack = .{ .largest_ack = pn, .ack_delay = 0, .first_ack_range = 0 } }, .application, std.time.ns_per_s);
}

test "an ACK Delay no clock could produce is clamped, not overflowed" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    // The ACK a client can send before any key exchange, naming our first Initial.
    for ([_]u64{ 1 << 52, (1 << 62) - 1 }) |delay| {
        const pn = conn.pkt_handler.nextPacketNumber(.initial);
        try conn.pkt_handler.onPacketSent(.{ .pn = pn, .time_sent = 0, .size = 1200, .ack_eliciting = true, .in_flight = true, .enc_level = .initial });
        try conn.processFrame(&.{ .ack = .{ .largest_ack = pn, .ack_delay = delay, .first_ack_range = 0 } }, .initial, std.time.ns_per_s);
    }
    try std.testing.expect(conn.pkt_handler.rtt_stats.has_measurement);
}

test "ACK_FREQUENCY: a delay of 2^14 ms or more, or under our min_ack_delay, is PROTOCOL_VIOLATION" {
    // draft-ietf-quic-ack-frequency 4. The largest was capped instead.
    const limit: u64 = (1 << 14) * 1000;
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.local_params.min_ack_delay = 1000;
    try conn.processFrame(&.{ .ack_frequency = .{ .sequence_number = 0, .ack_eliciting_threshold = 2, .request_max_ack_delay = limit - 1, .reordering_threshold = 1 } }, .application, 0);
    try std.testing.expectEqual(@as(i64, limit - 1) * 1000, conn.pkt_handler.recv[2].max_ack_delay_ns);

    for ([_]u64{ limit, 1 << 60, 999 }) |delay| {
        var refused = testConnection(std.testing.allocator);
        defer refused.deinit();
        refused.local_params.min_ack_delay = 1000;
        try std.testing.expectError(error.ProtocolViolation, refused.processFrame(&.{ .ack_frequency = .{ .sequence_number = 0, .ack_eliciting_threshold = 2, .request_max_ack_delay = delay, .reordering_threshold = 1 } }, .application, 0));
    }
}

test "ACK_FREQUENCY: ours to accept once we advertise min_ack_delay, whatever the peer advertised" {
    // draft-ietf-quic-ack-frequency 3: the parameter says what its sender
    // accepts. A peer without one of its own was refused.
    const af: Frame = .{ .ack_frequency = .{ .sequence_number = 0, .ack_eliciting_threshold = 9, .request_max_ack_delay = 30_000, .reordering_threshold = 1 } };
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.local_params.min_ack_delay = 1000;
    try conn.processFrame(&af, .application, 0);
    try std.testing.expectEqual(@as(u32, 10), conn.pkt_handler.recv[2].ack_eliciting_threshold);
    try std.testing.expectEqual(30 * std.time.ns_per_ms, conn.pkt_handler.recv[2].max_ack_delay_ns);

    var unadvertised = testConnection(std.testing.allocator);
    defer unadvertised.deinit();
    unadvertised.peer_params = .{ .min_ack_delay = 1000 };
    try std.testing.expectError(error.ProtocolViolation, unadvertised.processFrame(&af, .application, 0));
}

test "ACK_FREQUENCY: a peer with a min_ack_delay is asked for fewer ACKs, held as long as ours" {
    const ms = std.time.ns_per_ms;
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.requestAckFrequency();
    conn.peer_params = .{ .max_ack_delay = 40 };
    conn.requestAckFrequency();
    try std.testing.expectEqual(@as(?frame_mod.PendingControlFrame, null), conn.pending_frames.pop());
    try std.testing.expectEqual(@as(u64, 0), conn.ack_freq_send_seq);

    conn.peer_params.?.min_ack_delay = 1000;
    conn.pkt_handler.rtt_stats.max_ack_delay = 40 * ms;
    conn.requestAckFrequency();
    const af = conn.pending_frames.pop().?.ack_frequency;
    try std.testing.expectEqual(@as(u64, 0), af.sequence_number);
    try std.testing.expectEqual(ACK_FREQUENCY_THRESHOLD, af.ack_eliciting_threshold);
    try std.testing.expectEqual(@as(u64, 40_000), af.request_max_ack_delay);
    try std.testing.expectEqual(@as(u64, 1), af.reordering_threshold);
    try std.testing.expectEqual(40 * ms, conn.pkt_handler.rtt_stats.max_ack_delay);

    // Ours is longer: the peer is asked for it, and the PTO allows for it.
    conn.local_params.max_ack_delay = 43;
    conn.requestAckFrequency();
    try std.testing.expectEqual(@as(u64, 43_000), conn.pending_frames.pop().?.ack_frequency.request_max_ack_delay);
    try std.testing.expectEqual(43 * ms, conn.pkt_handler.rtt_stats.max_ack_delay);
}

test "ACK_FREQUENCY: a lost one is asked again, with the next sequence number" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.peer_params = .{ .max_ack_delay = 25, .min_ack_delay = 1000 };
    conn.requestAckFrequency();
    const sent = conn.pending_frames.pop().?;
    try loseControlFrames(&conn, &.{sent});
    var again: ?frame_mod.PendingControlFrame = null;
    while (conn.pending_frames.pop()) |f| {
        if (f == .ack_frequency) again = f;
    }
    try std.testing.expectEqual(@as(u64, 1), again.?.ack_frequency.sequence_number);
    try std.testing.expectEqual(sent.ack_frequency.request_max_ack_delay, again.?.ack_frequency.request_max_ack_delay);
}

test "transport parameters: a min_ack_delay above the max_ack_delay is TRANSPORT_PARAMETER_ERROR" {
    // draft-ietf-quic-ack-frequency 3; one is in µs, the other in ms.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var tp: transport_params.TransportParams = .{ .initial_source_connection_id = .init(conn.peer_initial_scid[0..conn.peer_initial_scid_len]), .max_ack_delay = 25, .min_ack_delay = 25_000 };
    try conn.validatePeerTransportParams(&tp);
    tp.min_ack_delay = 25_001;
    try std.testing.expectError(error.TransportParameterError, conn.validatePeerTransportParams(&tp));
}

test "transport parameters: a preferred_address from a server that uses no connection ID is refused" {
    // RFC 9000 §18.2.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.is_server = false;
    const tp: transport_params.TransportParams = .{
        .original_destination_connection_id = .init(conn.odcid_buf[0..conn.odcid_len]),
        .initial_source_connection_id = .init(conn.peer_initial_scid[0..conn.peer_initial_scid_len]),
        .preferred_address = .{ .ipv4_addr = .{ 127, 0, 0, 1 }, .ipv4_port = 443, .cid_len = 8 },
    };
    try conn.validatePeerTransportParams(&tp);
    conn.dcid_len = 0;
    try std.testing.expectError(error.TransportParameterError, conn.validatePeerTransportParams(&tp));
}

test "the peer's transport parameters are kept only once they hold up" {
    // An ACK shifts by ack_delay_exponent: past 63 there is no such shift.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    const tp: transport_params.TransportParams = .{ .initial_source_connection_id = .init(conn.peer_initial_scid[0..conn.peer_initial_scid_len]), .ack_delay_exponent = 64 };
    try std.testing.expectError(error.TransportParameterError, conn.applyPeerParams(tp));
    try std.testing.expect(conn.peer_params == null);
}

test "0-RTT: a replayed packet is processed once" {
    // RFC 9000 12.3. 0-RTT is the packet an on-path attacker can replay.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.datagrams_enabled = true;
    conn.local_params.max_datagram_frame_size = 1200;
    const cid = conn.scid[0..conn.scid_len];
    const server_keys = try quic_crypto.deriveInitialKeyMaterial(cid, conn.version, true);
    const client_keys = try quic_crypto.deriveInitialKeyMaterial(cid, conn.version, false);
    conn.early_data_open = server_keys[0];

    var packer = packet_packer.PacketPacker.init(std.testing.allocator, false, "cli12345", cid, conn.version);
    var handler = ack_handler.PacketHandler.init(std.testing.allocator);
    defer handler.deinit();
    var crypto_mgr = crypto_stream.CryptoStreamManager.init(std.testing.allocator);
    defer crypto_mgr.deinit();
    var streams = stream_mod.StreamsMap.init(std.testing.allocator, false);
    defer streams.deinit();
    var pending: frame_mod.PendingFrameQueue = .{};
    var dq: DatagramQueue = .{};
    defer dq.deinitQueue(std.testing.allocator);
    try std.testing.expect(dq.push(std.testing.allocator, "once"));
    var buf: [1500]u8 = undefined;
    const n = try packer.packCoalesced(&buf, &handler, &crypto_mgr, &streams, &pending, null, &client_keys[1], null, null, 0, &dq, false);
    try std.testing.expect(n > 0);

    const from = conn.paths[0].peer_addr;
    for (0..3) |_| {
        var copy = buf; // header protection is removed in place
        conn.handleDatagram(copy[0..n], .{ .to = from, .from = from, .datagram_size = n });
    }
    try std.testing.expectEqual(@as(usize, 1), conn.datagram_recv_queue.count);
}

test "a replayed 1-RTT packet does not keep the connection alive" {
    // RFC 9000 10.1: only a packet processed successfully restarts the idle timer.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.state = .connected;
    const cid = conn.scid[0..conn.scid_len];
    try conn.pkt_num_spaces[2].setupInitial(cid, conn.version, true);
    const client_keys = try quic_crypto.deriveInitialKeyMaterial(cid, conn.version, false);

    var packer = packet_packer.PacketPacker.init(std.testing.allocator, false, "cli12345", cid, conn.version);
    var handler = ack_handler.PacketHandler.init(std.testing.allocator);
    defer handler.deinit();
    var crypto_mgr = crypto_stream.CryptoStreamManager.init(std.testing.allocator);
    defer crypto_mgr.deinit();
    var streams = stream_mod.StreamsMap.init(std.testing.allocator, false);
    defer streams.deinit();
    var pending: frame_mod.PendingFrameQueue = .{};
    pending.push(.ping);
    var buf: [1500]u8 = undefined;
    const n = try packer.packCoalesced(&buf, &handler, &crypto_mgr, &streams, &pending, null, null, null, &client_keys[1], 0, null, false);
    try std.testing.expect(n > 0);

    const from = conn.paths[0].peer_addr;
    var copy = buf;
    conn.handleDatagram(copy[0..n], .{ .to = from, .from = from, .datagram_size = n });
    const first = conn.last_packet_received_time;
    sys.test_clock.? += 10 * std.time.ns_per_s;
    copy = buf;
    conn.handleDatagram(copy[0..n], .{ .to = from, .from = from, .datagram_size = n });
    try std.testing.expectEqual(first, conn.last_packet_received_time);
}

test "a packet that comes after its keys were dropped is not held" {
    // Nothing would replay it, and its 32 KB buffer stayed as long as the
    // connection did.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.state = .connected;
    const from = conn.paths[0].peer_addr;
    const seal = (try quic_crypto.deriveInitialKeyMaterial("dropped", conn.version, true))[1];
    var buf: [1500]u8 = undefined;
    const n = try testServerInitial(&conn, &buf, conn.version, &seal);
    conn.handleDatagram(buf[0..n], .{ .to = from, .from = from, .datagram_size = n });
    try std.testing.expect(conn.undecryptable.held == null);
}

test "a peer's close reason outlives the packet it came in" {
    // The frame's reason is a view of the receive buffer, reused by the next datagram.
    for ([_]bool{ false, true }) |app| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        var reason = "going away\r\n".*;
        const f: Frame = if (app)
            .{ .application_close = .{ .error_code = 7, .reason = &reason } }
        else
            .{ .connection_close = .{ .error_code = 7, .frame_type = 0, .reason = &reason } };
        try conn.processFrame(&f, .application, 0);
        @memset(&reason, 0);
        try std.testing.expectEqualStrings("going away\r\n", conn.local_err.?.reason());
    }
}

test "a HANDSHAKE_DONE behind a CONNECTION_CLOSE doesn't bring the connection back" {
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try connectInto(conn, std.testing.allocator, "example.com", .{}, null, null);
    defer conn.deinit();
    const from = conn.paths[0].peer_addr;
    var buf: [100]u8 = undefined;
    const n = try testPacketToward(conn, .one_rtt, "\x1c\x00\x00\x00" ++ "\x1e", &buf);
    conn.handleDatagram(buf[0..n], .{ .to = from, .from = from, .datagram_size = n });
    try std.testing.expectEqual(State.draining, conn.state);
}

test "a datagram handler that closes the connection is not called again" {
    const Handler = struct {
        conn: *Connection,
        calls: usize = 0,
        fn onDatagram(_: []const u8, ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            self.conn.close(7, "");
        }
    };
    for ([_]packet.PacketType{ .one_rtt, .zero_rtt }) |kind| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.local_params.max_datagram_frame_size = 1200;
        var handler: Handler = .{ .conn = &conn };
        conn.datagram_recv_callback = Handler.onDatagram;
        conn.datagram_recv_ctx = &handler;
        const from = conn.paths[0].peer_addr;
        var buf: [100]u8 = undefined;
        const n = try testPacketToward(&conn, kind, "\x31\x03one" ++ "\x31\x03two", &buf);
        conn.handleDatagram(buf[0..n], .{ .to = from, .from = from, .datagram_size = n });
        try std.testing.expectEqual(@as(usize, 1), handler.calls);
    }
}

/// A packet to `conn` with `frames` in it as they are: a peer may put together
/// what our packer never would. 1-RTT, or 0-RTT to a server.
fn testPacketToward(conn: *Connection, kind: packet.PacketType, frames: []const u8, out: []u8) !usize {
    _ = try testPingToward(conn, out); // sets the keys
    const cid = conn.scid[0..conn.scid_len];
    const seal = if (conn.is_server)
        (try quic_crypto.deriveInitialKeyMaterial(cid, conn.version, false))[1]
    else
        (try quic_crypto.deriveInitialKeyMaterial(cid, conn.version, true))[1];
    var w: std.Io.Writer = .fixed(out);
    if (kind == .zero_rtt) {
        conn.state = .handshake;
        conn.handshake_confirmed = false;
        conn.early_data_open = conn.pkt_num_spaces[2].crypto_open;
        try w.writeByte(0xd0);
        try w.writeInt(u32, conn.version, .big);
        try w.writeByte(@intCast(cid.len));
        try w.writeAll(cid);
        try w.writeByte(0); // no SCID
        try w.writeInt(u16, 0x4000 | @as(u16, @intCast(1 + frames.len + 16)), .big);
    } else {
        try w.writeByte(0x40);
        try w.writeAll(cid);
    }
    try w.writeByte(0); // packet number
    const head = w.buffered().len;
    const n = head + seal.encryptPayload(0, out[0..head], frames, out[head..]);
    seal.applyHeaderProtection(out[0..n], head - 1, 1);
    return n;
}

/// Sets `conn` up to open 1-RTT packets under keys derived from its SCID,
/// and seals a PING-only one to it from the peer's side.
fn testPingToward(conn: *Connection, out: []u8) !usize {
    return testFrameToward(conn, .ping, out);
}

/// The same with `frame` in it rather than a PING.
fn testFrameToward(conn: *Connection, frame: frame_mod.PendingControlFrame, out: []u8) !usize {
    var outs = [_][]u8{out};
    var lens: [1]usize = undefined;
    try testFramesToward(conn, frame, &outs, &lens);
    return lens[0];
}

fn testPingsToward(conn: *Connection, outs: [][]u8, lens: []usize) !void {
    return testFramesToward(conn, .ping, outs, lens);
}

/// Several packets, numbered in order, each carrying `frame`.
fn testFramesToward(conn: *Connection, frame: frame_mod.PendingControlFrame, outs: [][]u8, lens: []usize) !void {
    conn.state = .connected;
    conn.handshake_confirmed = true;
    const cid = conn.scid[0..conn.scid_len];
    if (conn.is_server)
        try conn.pkt_num_spaces[2].setupInitial(cid, conn.version, true)
    else
        try conn.pkt_num_spaces[2].setupInitial(cid, conn.version, false);
    const seal = if (conn.is_server)
        (try quic_crypto.deriveInitialKeyMaterial(cid, conn.version, false))[1]
    else
        (try quic_crypto.deriveInitialKeyMaterial(cid, conn.version, true))[1];
    var packer = packet_packer.PacketPacker.init(std.testing.allocator, !conn.is_server, "peer1234", cid, conn.version);
    var handler = ack_handler.PacketHandler.init(std.testing.allocator);
    defer handler.deinit();
    var crypto_mgr = crypto_stream.CryptoStreamManager.init(std.testing.allocator);
    defer crypto_mgr.deinit();
    var streams = stream_mod.StreamsMap.init(std.testing.allocator, !conn.is_server);
    defer streams.deinit();
    for (outs, lens) |out, *len| {
        var pending: frame_mod.PendingFrameQueue = .{};
        pending.push(frame);
        len.* = try packer.packCoalesced(out, &handler, &crypto_mgr, &streams, &pending, null, null, null, &seal, 0, null, false);
    }
}

test "migration: a client drops packets from a server address it does not know" {
    // RFC 9000 9: clients initiate migration; a server's packets from
    // elsewhere are someone else's.
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try connectInto(conn, std.testing.allocator, "example.com", .{}, null, null);
    defer conn.deinit();
    const server = makeIpv4Addr(192, 0, 2, 1, 443);
    const elsewhere = makeIpv4Addr(198, 51, 100, 9, 443);
    conn.paths[0].peer_addr = server;
    conn.path_initialized = true;

    var buf: [1500]u8 = undefined;
    const n = try testPingToward(conn, &buf);
    conn.handleDatagram(buf[0..n], .{ .to = conn.paths[0].local_addr, .from = elsewhere, .datagram_size = n });
    try std.testing.expect(sockaddrEql(&server, &conn.paths[conn.active_path_idx].peer_addr));
    try std.testing.expectEqual(@as(?u64, null), conn.pkt_handler.recv[2].largest_received);
}

test "a preferred address is one the socket reaches, and not where the server is already" {
    // RFC 9000 §9.6. The IPv6 one had no family, and a socket for both took
    // no plain IPv4 one: nothing sent to either ever left.
    const zeroes: [10]u8 = @splat(0);
    const both: transport_params.PreferredAddress = .{
        .ipv4_addr = .{ 203, 0, 113, 5 },
        .ipv4_port = 4433,
        .ipv6_addr = .{ 0x20, 0x01, 0x0d, 0xb8, 0 } ++ zeroes ++ .{5},
        .ipv6_port = 4434,
    };
    var only_v6 = both;
    only_v6.ipv4_addr = @splat(0);
    only_v6.ipv4_port = 0;
    const v4 = makeIpv4Addr(203, 0, 113, 5, 4433);
    const mapped = makeIpv6Addr(zeroes ++ .{ 0xff, 0xff, 203, 0, 113, 5 }, 4433);
    const v6 = makeIpv6Addr(both.ipv6_addr, 4434);
    const other_v4 = makeIpv4Addr(192, 0, 2, 1, 443);
    const other_mapped = makeIpv6Addr(zeroes ++ .{ 0xff, 0xff, 192, 0, 2, 1 }, 443);
    const other_v6 = makeIpv6Addr(.{ 0x20, 0x01, 0x0d, 0xb8, 0 } ++ zeroes ++ .{9}, 443);

    const Case = struct { pref: *const transport_params.PreferredAddress = &both, from: posix.sockaddr.storage, to: ?posix.sockaddr.storage };
    for ([_]Case{
        .{ .from = other_v4, .to = v4 },
        .{ .from = other_v6, .to = v6 },
        .{ .from = other_mapped, .to = mapped },
        .{ .from = v4, .to = null },
        .{ .from = v6, .to = mapped },
        .{ .from = mapped, .to = v6 },
        .{ .pref = &only_v6, .from = other_v4, .to = null },
        .{ .pref = &only_v6, .from = other_mapped, .to = v6 },
    }, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const got = preferredFrom(c.pref, &c.from);
        try std.testing.expectEqual(c.to == null, got == null);
        if (got) |*g| try std.testing.expect(sockaddrEql(&c.to.?, g));
    }
}

test "migration: our disable_active_migration holds, and a new port is asked first" {
    var buf: [1500]u8 = undefined;
    const client = makeIpv4Addr(192, 0, 2, 7, 5000);
    // We said no migration: a packet from a new address moves nothing.
    {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.paths[0] = NetworkPath.init(makeIpv4Addr(0, 0, 0, 0, 443), client, true);
        conn.path_initialized = true;
        conn.local_params.disable_active_migration = true;
        const n = try testPingToward(&conn, &buf);
        conn.handleDatagram(buf[0..n], .{ .to = conn.paths[0].local_addr, .from = makeIpv4Addr(203, 0, 113, 5, 6000), .datagram_size = n });
        try std.testing.expect(sockaddrEql(&client, conn.peerAddress()));
        try std.testing.expect(!conn.paths[1].wanted and !conn.paths[1].validator.due);
    }
    // A port change is a new address too (RFC 9000 9.3): not trusted unchecked.
    {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.paths[0] = NetworkPath.init(makeIpv4Addr(0, 0, 0, 0, 443), client, true);
        conn.path_initialized = true;
        conn.paths[0].is_validated = true;
        const n = try testPingToward(&conn, &buf);
        const new_port = makeIpv4Addr(192, 0, 2, 7, 5001);
        conn.handleDatagram(buf[0..n], .{ .to = conn.paths[0].local_addr, .from = new_port, .datagram_size = n });
        try std.testing.expect(sockaddrEql(&client, conn.peerAddress()));
        const candidate = &conn.paths[1];
        try std.testing.expect(sockaddrEql(&new_port, &candidate.peer_addr));
        try std.testing.expect(candidate.wanted and candidate.validator.due and !candidate.is_validated);
        // One that only asks doesn't take its place.
        try conn.followPeer(&.{ .to = conn.paths[0].local_addr, .from = makeIpv4Addr(192, 0, 2, 7, 5002), .datagram_size = 1200 }, false, @splat(1), 0);
        try std.testing.expect(sockaddrEql(&new_port, &candidate.peer_addr));
    }
}

test "migration: a reordered older packet from another address moves nothing" {
    // RFC 9000 9.3: only the highest-numbered non-probing packet migrates.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    const client = makeIpv4Addr(192, 0, 2, 7, 5000);
    conn.paths[0] = NetworkPath.init(makeIpv4Addr(0, 0, 0, 0, 443), client, true);
    conn.path_initialized = true;
    var a: [1500]u8 = undefined;
    var b: [1500]u8 = undefined;
    var outs = [_][]u8{ &a, &b };
    var lens: [2]usize = undefined;
    try testPingsToward(&conn, &outs, &lens);
    conn.handleDatagram(b[0..lens[1]], .{ .to = conn.paths[0].local_addr, .from = client, .datagram_size = lens[1] });
    conn.handleDatagram(a[0..lens[0]], .{ .to = conn.paths[0].local_addr, .from = makeIpv4Addr(198, 51, 100, 3, 7000), .datagram_size = lens[0] });
    try std.testing.expect(sockaddrEql(&client, &conn.paths[conn.active_path_idx].peer_addr));
}

test "a datagram counts for the address it came from, and only there" {
    // RFC 9000 §8.1: what a server may send an unproven address is three
    // times what that address sent. Someone else's datagrams earn it nothing.
    const here = makeIpv4Addr(0, 0, 0, 0, 443);
    const client = makeIpv4Addr(192, 0, 2, 7, 5000);
    const other = makeIpv4Addr(203, 0, 113, 5, 6000);
    var buf: [1500]u8 = undefined;
    for ([_]enum { handshaking, closing, no_keys }{ .handshaking, .closing, .no_keys }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.paths[0] = NetworkPath.init(here, client, true);
        conn.path_initialized = true;
        const n = try testPingToward(&conn, &buf);
        conn.handshake_confirmed = false;
        switch (case) {
            .handshaking => {},
            .closing => conn.close(0, ""),
            .no_keys => conn.pkt_num_spaces[2] = .{},
        }
        var copy = buf;
        conn.handleDatagram(copy[0..n], .{ .to = here, .from = other, .datagram_size = n });
        try std.testing.expectEqual(@as(u64, 0), conn.paths[0].bytes_received);
        copy = buf;
        conn.handleDatagram(copy[0..n], .{ .to = here, .from = client, .datagram_size = n });
        try std.testing.expectEqual(n, conn.paths[0].bytes_received);
    }

    // One that says the peer has moved counts for where it says it is.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.paths[0] = NetworkPath.init(here, client, true);
    conn.path_initialized = true;
    const n = try testPingToward(&conn, &buf);
    conn.handleDatagram(buf[0..n], .{ .to = here, .from = other, .datagram_size = n });
    try std.testing.expect(sockaddrEql(&other, &conn.paths[1].peer_addr));
    try std.testing.expectEqual(n, conn.paths[1].bytes_received);
    try std.testing.expectEqual(@as(u64, 0), conn.paths[0].bytes_received);
    try std.testing.expectEqual(n, conn.getStats().bytes_received);
    // Counted still, once another takes that path's place.
    conn.replacePath(&conn.paths[1], std.mem.zeroes(NetworkPath));
    try std.testing.expectEqual(n, conn.getStats().bytes_received);
}

test "a packet held for its keys keeps the address it came from" {
    // Anyone can send to our CID during the handshake: junk held first must
    // not make the client's own packet look as if it had moved there.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    const here = makeIpv4Addr(0, 0, 0, 0, 443);
    const client = makeIpv4Addr(192, 0, 2, 7, 5000);
    const other = makeIpv4Addr(203, 0, 113, 5, 6000);
    conn.paths[0] = NetworkPath.init(here, client, true);
    conn.path_initialized = true;
    var buf: [1500]u8 = undefined;
    const n = try testPingToward(&conn, &buf);
    conn.state = .handshake;
    var junk: [64]u8 = @splat(0xaa);
    junk[0] = 0x40;
    @memcpy(junk[1..][0..conn.scid_len], conn.scid[0..conn.scid_len]);
    conn.handleDatagram(&junk, .{ .to = here, .from = other, .datagram_size = junk.len });
    conn.handleDatagram(buf[0..n], .{ .to = here, .from = client, .datagram_size = n });
    try std.testing.expectEqual(@as(u8, 2), conn.undecryptable.count);

    // As if the client's Finished had come.
    conn.state = .connected;
    conn.paths[0].is_validated = true;
    conn.pending_replay_undecryptable = true;
    conn.drainUndecryptableIfPending();
    try std.testing.expect(conn.pkt_handler.recv[2].largest_received != null);
    try std.testing.expect(sockaddrEql(&client, &conn.paths[conn.active_path_idx].peer_addr));
}

test "PMTUD probes wait for the path to be validated" {
    // A probe skipped the 3x amplification budget the rest of send() obeys.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var buf: [1500]u8 = undefined;
    _ = try testPingToward(&conn, &buf); // installs 1-RTT keys
    try conn.pkt_num_spaces[2].setupInitial(conn.scid[0..conn.scid_len], conn.version, true);
    conn.path_initialized = true;
    conn.paths[0].is_validated = false;
    conn.paths[0].bytes_received = 100;
    conn.mtu_discoverer.start();
    const n = try conn.send(&buf);
    try std.testing.expect(n <= 300);
}

test "a PATH_CHALLENGE flood takes one queue slot, and DATA_BLOCKED is still answered" {
    // Each challenge queued its own PATH_RESPONSE until the queue was full
    // and everything else pushed was dropped.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    for (0..300) |i| {
        var data: [8]u8 = @splat(0);
        std.mem.writeInt(u64, &data, i, .big);
        try conn.followPeer(&.{ .to = conn.paths[0].local_addr, .from = conn.paths[0].peer_addr, .datagram_size = 0 }, false, data, 0);
    }
    try std.testing.expect(conn.pending_frames.len <= 1);
    try std.testing.expect(conn.pending_frames.hasRoomFor(8));
    var last: [8]u8 = @splat(0);
    std.mem.writeInt(u64, &last, 299, .big);
    try std.testing.expectEqual(last, conn.pending_frames.pop().?.path_response);

    try conn.processFrame(&.{ .data_blocked = 0 }, .application, 0);
    try std.testing.expect(conn.pending_frames.pop().? == .max_data);
}

test "Retry: one with no token, our own DCID, or a token too long is discarded" {
    // RFC 9000 17.2.5.2. The long token used to commit the new DCID first.
    var long_token: [1100]u8 = @splat(0x7a);
    var cases = [_]struct { scid: []const u8, token: []u8 }{
        .{ .scid = "retry-scid", .token = &.{} },
        .{ .scid = "", .token = long_token[0..8] }, // filled in with our DCID
        .{ .scid = "retry-scid", .token = &long_token },
    };
    for (&cases, 0..) |*c, i| {
        const conn = try std.testing.allocator.create(Connection);
        defer std.testing.allocator.destroy(conn);
        try connectInto(conn, std.testing.allocator, "example.com", .{}, null, null);
        defer conn.deinit();
        const odcid = conn.odcid_buf[0..conn.odcid_len];
        if (i == 1) c.scid = odcid;
        var scid_copy: [20]u8 = undefined;
        @memcpy(scid_copy[0..c.scid.len], c.scid);

        var buf: [1500]u8 = undefined;
        var fbs = io.fixedBufferStream(&buf);
        try packet.retry(.{ .version = conn.version, .packet_type = .initial, .dcid = odcid, .scid = conn.scid[0..conn.scid_len] }, scid_copy[0..c.scid.len], c.token, &fbs);
        var rfbs = io.fixedBufferStream(buf[0..fbs.seek]);
        const h = try packet.Header.parse(&rfbs, 0);
        try conn.handleRetryPacket(&h, buf[0..fbs.seek]);
        try std.testing.expect(!conn.retry_received);
        try std.testing.expectEqualSlices(u8, odcid, conn.dcid[0..conn.dcid_len]);
    }
}

/// The tokens in the Initials `conn` sends now, each one whole.
fn expectInitialsCarry(conn: *Connection, token: []const u8) !void {
    var sent: usize = 0;
    var buf: [1500]u8 = undefined;
    while (true) : (sent += 1) {
        const n = try conn.send(&buf);
        if (n == 0) break;
        var fbs = io.fixedBufferStream(buf[0..n]);
        const h = try packet.Header.parse(&fbs, 0);
        try std.testing.expectEqualSlices(u8, token, h.token orelse &.{});
    }
    try std.testing.expect(sent > 0);
    // All of the ClientHello went with it.
    try std.testing.expect(!conn.crypto_streams.getStream(0).hasData());
}

test "Retry: a token is echoed whatever its length, as long as the ClientHello fits beside it" {
    // Over 256 bytes the Retry was discarded, so there was no connecting to
    // a server with long ones.
    var token: [1000]u8 = @splat(0x7a);
    var scid = "retry-scid".*;
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try connectInto(conn, std.testing.allocator, "example.com", .{}, null, null);
    defer conn.deinit();
    var buf: [1500]u8 = undefined;
    _ = try conn.send(&buf);

    var fbs = io.fixedBufferStream(&buf);
    try packet.retry(.{ .version = conn.version, .packet_type = .initial, .dcid = conn.odcid_buf[0..conn.odcid_len], .scid = conn.scid[0..conn.scid_len] }, &scid, &token, &fbs);
    const addr = makeIpv4Addr(192, 0, 2, 9, 4433);
    conn.handleDatagram(buf[0..fbs.seek], .{ .to = addr, .from = addr, .datagram_size = fbs.seek });
    try std.testing.expect(conn.retry_received);
    try expectInitialsCarry(conn, &token);
}

noinline fn overwriteStack() void {
    var junk: [64 * 1024]u8 = undefined;
    @memset(&junk, 0xaa);
    std.mem.doNotOptimizeAway(&junk);
}

test "connect: the token goes out as given, wherever the connection has moved to since" {
    // It was a slice of the connection, which connect() returns by value:
    // what lay on the stack by then went out in its place.
    const long: [1100]u8 = @splat('x');
    for ([_][]const u8{ "TOKEN-FROM-LAST-TIME", long[0..1000] }) |token| {
        var conn = try connect(std.testing.allocator, "example.com", .{}, null, token);
        defer conn.deinit();
        overwriteStack();
        try expectInitialsCarry(&conn, token);
    }
    // Cut to fit, it was no token any more.
    var conn = try connect(std.testing.allocator, "example.com", .{}, null, &long);
    defer conn.deinit();
    try expectInitialsCarry(&conn, "");
}

test "a connection that can't be made leaves nothing behind" {
    const attempts = struct {
        const tls_conf: tls13.TlsConfig = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{}, .skip_cert_verify = true };

        fn asClient(alloc: std.mem.Allocator) !void {
            const conn = try std.testing.allocator.create(Connection);
            defer std.testing.allocator.destroy(conn);
            try connectInto(conn, alloc, "example.com", .{}, tls_conf, "a token");
            conn.deinit();
        }

        fn asServer(alloc: std.mem.Allocator) !void {
            const conn = try std.testing.allocator.create(Connection);
            defer std.testing.allocator.destroy(conn);
            const cid: [8]u8 = @splat(0x0d);
            const addr = makeIpv4Addr(192, 0, 2, 7, 5000);
            try Connection.acceptInto(conn, alloc, .{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &cid, .scid = &cid }, addr, addr, true, .{}, tls_conf, null, null);
            conn.deinit();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, attempts.asClient, .{});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, attempts.asServer, .{});
}

test "what a peer sends is never an error of ours in the log" {
    // The test runner fails the run for anything logged as one.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    const from = conn.paths[0].peer_addr;
    var buf: [100]u8 = undefined;
    // A 0-RTT packet that doesn't open, any number of times.
    var n = try testPacketToward(&conn, .zero_rtt, "\x01\x00\x00\x00", &buf);
    buf[n - 1] ^= 1;
    conn.handleDatagram(buf[0..n], .{ .to = from, .from = from, .datagram_size = n });
    try std.testing.expect(!conn.isClosed());
    // A frame type there is none of, once.
    n = try testPacketToward(&conn, .one_rtt, "\x3f\x00\x00\x00", &buf);
    conn.handleDatagram(buf[0..n], .{ .to = from, .from = from, .datagram_size = n });
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.frame_encoding_error)), conn.local_err.?.code);
}

test "a server keeps the first SCID its peer proved, and checks initial_source_connection_id against it" {
    // RFC 9000 7.2, 7.3. Any later Initial that decrypted replaced it.
    const odcid: [8]u8 = @splat(0x0d);
    const first: [8]u8 = @splat(0xa1);
    const other: [8]u8 = @splat(0xb2);
    const addr = makeIpv4Addr(192, 0, 2, 7, 5000);
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try Connection.acceptInto(conn, std.testing.allocator, .{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &odcid, .scid = &first }, addr, addr, true, .{}, null, null, null);
    defer conn.deinit();

    const seal = (try quic_crypto.deriveInitialKeyMaterial(&odcid, conn.version, false))[1];
    // One handler: the second packet is numbered after the first, not a duplicate.
    var handler = ack_handler.PacketHandler.init(std.testing.allocator);
    defer handler.deinit();
    var crypto_mgr = crypto_stream.CryptoStreamManager.init(std.testing.allocator);
    defer crypto_mgr.deinit();
    var streams = stream_mod.StreamsMap.init(std.testing.allocator, false);
    defer streams.deinit();
    for ([_][]const u8{ &first, &other }) |scid| {
        var packer = packet_packer.PacketPacker.init(std.testing.allocator, false, scid, &odcid, conn.version);
        var pending: frame_mod.PendingFrameQueue = .{};
        pending.push(.ping);
        var buf: [1500]u8 = undefined;
        const n = try packer.packCoalesced(&buf, &handler, &crypto_mgr, &streams, &pending, &seal, null, null, null, 0, null, false);
        conn.handleDatagram(buf[0..n], .{ .to = addr, .from = addr, .datagram_size = n });
    }
    try std.testing.expectEqualSlices(u8, &first, conn.dcid[0..conn.dcid_len]);

    var tp: transport_params.TransportParams = .{ .initial_source_connection_id = .init(&other) };
    try std.testing.expectError(error.TransportParameterError, conn.validatePeerTransportParams(&tp));
    tp.initial_source_connection_id = .init(&first);
    try conn.validatePeerTransportParams(&tp);
}

test "NEW_CONNECTION_ID from a peer that uses no connection ID is PROTOCOL_VIOLATION" {
    // RFC 9000 §19.15. Taken, it would have us send to an ID where the peer
    // looks for none.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.dcid_len = 0;
    conn.peer_cid_pool.setInitial(&.{});
    var cid: [8]u8 = @splat(0xab);
    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 1, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(1) } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.protocol_violation)), conn.local_err.?.code);
}

test "NEW_CONNECTION_ID past our active_connection_id_limit is CONNECTION_ID_LIMIT_ERROR" {
    // RFC 9000 5.1.1. The pool silently dropped what did not fit instead.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var cid: [8]u8 = @splat(0xab);
    // The handshake DCID is one; seq 1 makes two, our limit.
    try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 1, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(1) } }, .application, 0);
    try std.testing.expect(conn.local_err == null);
    cid[0] = 0xac;
    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 2, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(2) } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.connection_id_limit_error)), conn.local_err.?.code);
}

test "RETIRE_CONNECTION_ID for a CID never issued, or the one it came on, is PROTOCOL_VIOLATION" {
    // RFC 9000 19.16.
    {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .retire_connection_id = .{ .seq_num = 50 } }, .application, 0));
    }
    {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.path_initialized = true;
        conn.local_cid_pool.registerInitialCid(conn.scid[0..conn.scid_len], null);
        var buf: [1500]u8 = undefined;
        const n = try testFrameToward(&conn, .{ .retire_connection_id = 0 }, &buf);
        conn.handleDatagram(buf[0..n], .{ .to = conn.paths[0].local_addr, .from = conn.paths[0].peer_addr, .datagram_size = n });
        try std.testing.expectEqual(@as(u64, @backingInt(TransportError.protocol_violation)), conn.local_err.?.code);
    }
}

test "CRYPTO data past the ClientHello at the Initial level is PROTOCOL_VIOLATION" {
    // RFC 9001 4.1.3. TLS read it as the next handshake message, as if it
    // had come at the Handshake level: Initial keys are public, so anyone
    // could splice messages into the handshake.
    const kp = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generate(std.testing.io);
    const secret = kp.secret_key.toBytes();
    const cert = kp.public_key.toUncompressedSec1();
    const chain = [_][]const u8{&cert};
    const addr = makeIpv4Addr(192, 0, 2, 7, 5000);
    const odcid: [8]u8 = @splat(0x0d);
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try Connection.acceptInto(conn, std.testing.allocator, .{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &odcid, .scid = &odcid }, addr, addr, true, .{}, .{
        .cert_chain_der = &chain,
        .private_key_bytes = &secret,
        .alpn = &[_][]const u8{"h3"},
    }, null, null);
    defer conn.deinit();

    var client = tls13.Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
    }, .{ .initial_source_connection_id = .init(&odcid) });
    _ = try client.step();
    var data: [2048]u8 = undefined;
    const hello = client.out_buf[0..client.out_len];
    @memcpy(data[0..hello.len], hello);
    // A Finished that belongs at the Handshake level, sent at Initial.
    const fake = [_]u8{ 0x14, 0, 0, 32 } ++ @as([32]u8, @splat(0x5a));
    @memcpy(data[hello.len..][0..fake.len], &fake);
    try conn.processFrame(&.{ .crypto = .{ .offset = 0, .data = data[0 .. hello.len + fake.len] } }, .initial, 0);
    try conn.advanceHandshake();
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.protocol_violation)), conn.local_err.?.code);
}

test "a ClientHello that doesn't offer TLS 1.3 is answered with protocol_version" {
    const addr = makeIpv4Addr(192, 0, 2, 7, 5000);
    const odcid: [8]u8 = @splat(0x0d);
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    const config: tls13.TlsConfig = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} };
    try Connection.acceptInto(conn, std.testing.allocator, .{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &odcid, .scid = &odcid }, addr, addr, true, .{}, config, null, null);
    defer conn.deinit();

    var client = tls13.Tls13Handshake.initClient(config, .{ .initial_source_connection_id = .init(&odcid) });
    _ = try client.step();
    const hello = client.out_buf[0..client.out_len];
    const versions = std.mem.indexOf(u8, hello, &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 }).?;
    hello[versions + 6] = 0x03; // TLS 1.2
    try conn.processFrame(&.{ .crypto = .{ .offset = 0, .data = hello } }, .initial, 0);
    try conn.advanceHandshake();
    try std.testing.expectEqual(0x0100 + 70, conn.local_err.?.code);
}

test "a NewSessionTicket that can't be parsed, or is too long to be, closes the connection" {
    const T = struct { nst: []const u8, code: u64 };
    for ([_]T{
        .{ .nst = &.{ 4, 0, 0, 3, 0, 0, 0 }, .code = 0x0100 + 50 }, // decode_error
        .{ .nst = &.{ 4, 1, 0, 0 }, .code = 0x0d }, // CRYPTO_BUFFER_EXCEEDED
    }) |t| {
        const conn = try std.testing.allocator.create(Connection);
        defer std.testing.allocator.destroy(conn);
        try connectInto(conn, std.testing.allocator, "localhost", .{}, .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} }, null);
        defer conn.deinit();
        conn.tls13_hs.?.state = .connected;
        conn.state = .connected;
        conn.handshake_confirmed = true;
        try conn.processFrame(&.{ .crypto = .{ .offset = 0, .data = @constCast(t.nst) } }, .application, 0);
        try conn.advanceHandshake();
        try std.testing.expectEqual(t.code, if (conn.local_err) |e| e.code else 0);
    }
}

test "session tickets that come faster than TLS has room for are all read" {
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try connectInto(conn, std.testing.allocator, "localhost", .{}, .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} }, null);
    defer conn.deinit();
    conn.tls13_hs.?.state = .connected;
    conn.tls13_hs.?.key_schedule.computed_app = true;
    conn.state = .connected;
    conn.handshake_confirmed = true;

    // Forty of 500 bytes: header, lifetime, age_add, no nonce, the ticket, no
    // extensions. Each lives a second longer than the one before.
    const len = 500;
    var tickets: [40 * len]u8 = @splat(0xaa);
    for (0..40) |i| {
        const nst = tickets[i * len ..][0..len];
        std.mem.writeInt(u32, nst[0..4], 4 << 24 | (len - 4), .big);
        std.mem.writeInt(u32, nst[4..8], @intCast(1 + i), .big);
        @memset(nst[8..13], 0);
        std.mem.writeInt(u16, nst[13..15], len - 4 - 9 - 2 - 2, .big);
        @memset(nst[len - 2 ..], 0);
    }
    const first = len - 1; // all but a byte of one
    try conn.processFrame(&.{ .crypto = .{ .offset = 0, .data = tickets[0..first] } }, .application, 0);
    try conn.advanceHandshake();
    // The rest with its beginning last, so that all of it can be read at once.
    const room = limits.max_crypto_stream_offset;
    try conn.processFrame(&.{ .crypto = .{ .offset = first + 1, .data = tickets[first + 1 ..][0 .. room - 1] } }, .application, 0);
    try conn.processFrame(&.{ .crypto = .{ .offset = first, .data = tickets[first..][0..1] } }, .application, 0);
    try conn.advanceHandshake();
    try conn.processFrame(&.{ .crypto = .{ .offset = first + room, .data = tickets[first + room ..] } }, .application, 0);
    try conn.advanceHandshake();
    try std.testing.expectEqual(null, conn.local_err);
    try std.testing.expectEqual(40, conn.session_ticket.?.lifetime);
}

test "connecting under a name or protocol that can't be asked for is an error" {
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    const long: [256]u8 = @splat('a');
    const config: tls13.TlsConfig = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} };
    try std.testing.expectError(error.InvalidServerName, connectInto(conn, std.testing.allocator, &long, .{}, config, null));
    var no_protocol = config;
    no_protocol.alpn = &.{""};
    try std.testing.expectError(error.InvalidAlpn, connectInto(conn, std.testing.allocator, "localhost", .{}, no_protocol, null));
}

test "deinit leaves none of a connection's keys in memory" {
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try connectInto(conn, std.testing.allocator, "localhost", .{}, null, null);
    const secret: [32]u8 = @splat(0x5e);
    var open: quic_crypto.Open = .{ .key = secret, .hp_key = secret, .nonce = @splat(0) };
    open.prepareCtx();
    var seal: quic_crypto.Seal = .{ .key = secret, .hp_key = secret, .nonce = @splat(0) };
    seal.prepareCtx();
    for (&conn.pkt_num_spaces) |*space| {
        space.crypto_open = open;
        space.crypto_seal = seal;
    }
    conn.early_data_open = open;
    conn.early_data_seal = seal;
    conn.key_update = .init(secret, secret, secret, secret);
    conn.exporter_secret = secret;
    conn.session_ticket = .{ .psk = secret };
    conn.remembered_params = .{ .psk = secret };
    conn.deinit();
    try std.testing.expectEqual(null, std.mem.indexOf(u8, std.mem.asBytes(conn), secret[0..16]));
}

test "handing CRYPTO data to TLS takes no memory" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const addr = makeIpv4Addr(192, 0, 2, 7, 5000);
    const odcid: [8]u8 = @splat(0x0d);
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try Connection.acceptInto(conn, failing.allocator(), .{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &odcid, .scid = &odcid }, addr, addr, true, .{}, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &.{},
    }, null, null);
    defer conn.deinit();

    // Two pieces of a ClientHello of 4 KB, in one buffer larger than both.
    var hello: [600]u8 = @splat(0x01);
    hello[1..4].* = .{ 0, 0x10, 0 };
    try conn.processFrame(&.{ .crypto = .{ .offset = 0, .data = hello[0..400] } }, .initial, 0);
    try conn.processFrame(&.{ .crypto = .{ .offset = 400, .data = hello[400..] } }, .initial, 0);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try conn.advanceHandshake();
    const hs = conn.tls13_hs.?;
    try std.testing.expectEqualSlices(u8, &hello, hs.in_buf[hs.in_offset..hs.in_len]);
}

test "frames the RFCs rule out: an empty NEW_TOKEN, an unadvertised DATAGRAM, a reset of a stream never opened" {
    {
        // RFC 9000 19.7.
        const conn = try std.testing.allocator.create(Connection);
        defer std.testing.allocator.destroy(conn);
        try connectInto(conn, std.testing.allocator, "example.com", .{}, null, null);
        defer conn.deinit();
        try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .new_token = &.{} }, .application, 0));
        try std.testing.expectEqual(@as(u64, @backingInt(TransportError.frame_encoding_error)), conn.local_err.?.code);
    }
    {
        // RFC 9221 3: we never advertised max_datagram_frame_size.
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        var d = "hi".*;
        try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .datagram_with_length = .{ .data = &d } }, .application, 0));
        try std.testing.expectEqual(@as(u64, @backingInt(TransportError.protocol_violation)), conn.local_err.?.code);
    }
    {
        // RFC 9000 19.4: stream 1 is ours (server-initiated bidi) and unopened.
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .reset_stream = .{ .stream_id = 1, .error_code = 0, .final_size = 0 } }, .application, 0));
        try std.testing.expectEqual(@as(u64, @backingInt(TransportError.stream_state_error)), conn.local_err.?.code);
    }
}

test "a uni stream is reclaimed once its FIN is acked" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const ss = try conn.streams.openUniStream();
    const id = ss.stream_id;
    try ss.writeData("hello");
    ss.close();
    const pn = try sendStreamFrameOf(&conn, ss);

    // Sent is not received: a lost FIN would need the buffer back.
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.send_streams.get(id) != null);

    try ackPacket(&conn, pn);
    conn.streams.drainDisposalQueue();
    try std.testing.expectEqual(@as(u32, 0), conn.streams.send_streams.count());
}

test "a reset uni stream is reclaimed once its RESET_STREAM is queued" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    // One we reset, one the peer stopped.
    const ours = try conn.streams.openUniStream();
    const theirs = try conn.streams.openUniStream();
    try ours.writeData("hello");
    try theirs.writeData("hello");
    ours.reset(9);
    try conn.processFrame(&.{ .stop_sending = .{ .stream_id = theirs.stream_id, .error_code = 7 } }, .application, 0);

    // Until RESET_STREAM is out, the stream is the only record that it is owed.
    conn.streams.drainDisposalQueue();
    try std.testing.expectEqual(@as(u32, 2), conn.streams.send_streams.count());

    conn.queueFlowControlUpdates();
    conn.streams.drainDisposalQueue();
    try std.testing.expectEqual(@as(u32, 0), conn.streams.send_streams.count());
}

test "a pinned uni stream outlives the peer's STOP_SENDING" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const ss = try conn.streams.openUniStream();
    ss.pinned = true;
    try conn.processFrame(&.{ .stop_sending = .{ .stream_id = ss.stream_id, .error_code = 7 } }, .application, 0);
    conn.queueFlowControlUpdates();
    conn.streams.drainDisposalQueue();

    try std.testing.expectEqual(@as(?*stream_mod.SendStream, ss), conn.streams.send_streams.get(ss.stream_id));
}

test "a closed bidi stream is reclaimed when its last byte is acked after the close" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    // Both FINs cross and the send pass marks the stream closed; only then
    // does the ACK for our last byte arrive.
    var req = "GET".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = req.len, .data = &req, .fin = true } }, .application, 0);
    const s = conn.streams.getStream(0).?;
    try s.send.writeData("response");
    s.send.close();
    const pn = try sendStreamFrameOf(&conn, &s.send);

    conn.queueFlowControlUpdates();
    conn.streams.drainDisposalQueue();
    try std.testing.expect(s.closed_for_gc);
    try std.testing.expect(conn.streams.getStream(0) != null);

    try ackPacket(&conn, pn);
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.getStream(0) == null);
}

test "RESET_STREAM repeated on a bidi stream counts it against MAX_STREAMS once" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var x = "x".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = 1, .data = &x, .fin = false } }, .application, 0);
    try conn.processFrame(&.{ .stop_sending = .{ .stream_id = 0, .error_code = 0 } }, .application, 0);
    for (0..50) |_| try conn.processFrame(&.{ .reset_stream = .{ .stream_id = 0, .error_code = 0, .final_size = 1 } }, .application, 0);
    try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_bidi_streams);
}

test "a bidi stream the peer resets is reclaimed once our side is done, in either order" {
    var x = "GET".*;
    // Our FIN acked, then the peer's reset.
    {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.streams.setMaxIncomingStreams(10, 10);
        try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = x.len, .data = &x, .fin = false } }, .application, 0);
        const s = conn.streams.getStream(0).?;
        try s.send.writeData("response");
        s.send.close();
        try ackPacket(&conn, try sendStreamFrameOf(&conn, &s.send));
        try conn.processFrame(&.{ .reset_stream = .{ .stream_id = 0, .error_code = 0, .final_size = x.len } }, .application, 0);

        conn.queueFlowControlUpdates();
        conn.streams.drainDisposalQueue();
        try std.testing.expect(conn.streams.getStream(0) == null);
        try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_bidi_streams);
    }
    // The peer's reset, then ours.
    {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.streams.setMaxIncomingStreams(10, 10);
        try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = x.len, .data = &x, .fin = false } }, .application, 0);
        try conn.processFrame(&.{ .reset_stream = .{ .stream_id = 0, .error_code = 0, .final_size = x.len } }, .application, 0);
        conn.streams.getStream(0).?.send.reset(0);

        conn.queueFlowControlUpdates();
        conn.streams.drainDisposalQueue();
        try std.testing.expect(conn.streams.getStream(0) == null);
        try std.testing.expectEqual(@as(u64, 1), conn.streams.consumed_bidi_streams);
    }
}

test "a reset stream lets go of the data it buffered" {
    // Its connection credit comes back at once, so the memory must too.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    var data: [1000]u8 = @splat(0xab);
    for ([_]u64{ 0, 2 }) |id| {
        try conn.processFrame(&.{ .stream = .{ .stream_id = id, .offset = 1, .length = data.len, .data = &data, .fin = false } }, .application, 0);
        try conn.processFrame(&.{ .reset_stream = .{ .stream_id = id, .error_code = 0, .final_size = 1 + data.len } }, .application, 0);
    }
    try std.testing.expectEqual(@as(usize, 0), conn.streams.getStream(0).?.recv.sorter.chunks.items.len);
    try std.testing.expectEqual(@as(usize, 0), conn.streams.recv_streams.get(2).?.sorter.chunks.items.len);
}

test "a stream we reset lets go of what it had queued, though the peer's half stays open" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    const s = try conn.streams.getOrCreateStream(0);
    try s.send.writeData("sent, unsent");
    const pn = try sendStreamFrameOf(&conn, &s.send);
    s.send.reset(7);
    conn.queueFlowControlUpdates();
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.getStream(0) == s);
    try std.testing.expectEqual(@as(usize, 0), s.send.write_buffer.capacity);
    try ackPacket(&conn, pn); // what was in flight still may be
}

test "a bidi stream whose FIN arrives ahead of a hole outlives our acked FIN" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    // The request's tail and FIN overtake its head.
    var tail = "world".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 5, .length = tail.len, .data = &tail, .fin = true } }, .application, 0);
    const s = conn.streams.getStream(0).?;
    try s.send.writeData("response");
    s.send.close();
    const pn = try sendStreamFrameOf(&conn, &s.send);
    try ackPacket(&conn, pn);
    conn.queueFlowControlUpdates();
    conn.streams.drainDisposalQueue();
    try std.testing.expect(!s.closed_for_gc);
    try std.testing.expect(conn.streams.getStream(0) != null);

    // The head's retransmission still finds the stream, and completes it.
    var head = "hello".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = head.len, .data = &head, .fin = false } }, .application, 0);
    try std.testing.expect(s.closed_for_gc);
    var body: [10]u8 = undefined;
    var n: usize = 0;
    while (s.recv.read()) |d| {
        @memcpy(body[n..][0..d.len], d);
        n += d.len;
        std.testing.allocator.free(d);
    }
    try std.testing.expectEqualStrings("helloworld", body[0..n]);
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.getStream(0) == null);
}

test "a PTO with only a uni stream's tail in flight resends the tail" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const now: i64 = @intCast(sys.nanoTimestamp());
    conn.state = .connected;
    conn.handshake_confirmed = true;
    conn.last_packet_received_time = now;
    conn.last_packet_sent_time = now;

    // The tail went out long ago, and no later ACK will declare it lost.
    const ss = try conn.streams.openUniStream();
    try ss.writeData("tail");
    ss.close();
    _ = try sendStreamFrameOf(&conn, ss);

    try conn.onTimeout();
    try std.testing.expect(ss.hasRetransmitData());
}

test "a PTO probe resends a uni stream's unacked tail" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    conn.handshake_confirmed = true;

    const ss = try conn.streams.openUniStream();
    try ss.writeData("hello");
    ss.close();
    _ = ss.popStreamFrame(100).?;
    try std.testing.expect(!ss.hasRetransmitData());

    try std.testing.expect(conn.queueStreamPtoRetransmissions());
    try std.testing.expect(ss.hasRetransmitData());
}

test "late frames for a local stream we reclaimed are dropped, not a STREAM_STATE_ERROR" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const id = (try conn.streams.openBidiStream()).stream_id;
    _ = conn.streams.queueDisposal(id);
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.getStream(id) == null);

    // Our ACK of the peer's FIN was lost, so it retransmits; STOP_SENDING and
    // MAX_STREAM_DATA can cross the reclamation the same way.
    var payload = "late".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = id, .offset = 0, .length = payload.len, .data = &payload, .fin = true } }, .application, 0);
    try conn.processFrame(&.{ .stop_sending = .{ .stream_id = id, .error_code = 1 } }, .application, 0);
    try conn.processFrame(&.{ .max_stream_data = .{ .stream_id = id, .max = 1 << 20 } }, .application, 0);
    try std.testing.expect(conn.local_err == null);
}

test "frames naming a local stream never opened are a STREAM_STATE_ERROR" {
    var payload = "x".*;
    // Server-initiated bidi 1 and uni 3; testConnection has opened neither.
    const frames = [_]Frame{
        .{ .stream = .{ .stream_id = 1, .offset = 0, .length = 1, .data = &payload, .fin = false } },
        .{ .stop_sending = .{ .stream_id = 3, .error_code = 1 } },
        .{ .max_stream_data = .{ .stream_id = 3, .max = 100 } },
    };
    for (&frames) |*f| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        try std.testing.expectError(error.ProtocolViolation, conn.processFrame(f, .application, 0));
    }
}

test "sendCapacity counts bytes written on every stream against MAX_DATA" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    conn.conn_flow_ctrl.base.send_window = 1000;

    const a = try conn.streams.openUniStream();
    const b = try conn.streams.openBidiStream();
    try a.writeData(&@as([300]u8, @splat('a')));
    try b.send.writeData(&@as([500]u8, @splat('b')));
    try std.testing.expectEqual(@as(u64, 200), conn.sendCapacity());
    try std.testing.expectEqual(@as(?u64, 200), conn.streamSendCapacity(a.stream_id));

    // Sending spends credit the write already counted.
    _ = a.popStreamFrame(100).?;
    try std.testing.expectEqual(@as(u64, 200), conn.sendCapacity());

    // A write past it is buffered, not refused.
    try b.send.writeData(&@as([400]u8, @splat('b')));
    try std.testing.expectEqual(@as(u64, 0), conn.sendCapacity());

    try conn.processFrame(&.{ .max_data = 2000 }, .application, 0);
    try std.testing.expectEqual(@as(u64, 800), conn.sendCapacity());
}

test "streamSendCapacity is bounded by MAX_STREAM_DATA and ends with the stream" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    conn.streams.setPeerInitialMaxStreamData(1000, 1000, 64);
    conn.conn_flow_ctrl.base.send_window = 1 << 20;

    const ss = try conn.streams.openUniStream();
    try ss.writeData(&@as([40]u8, @splat('x')));
    try std.testing.expectEqual(@as(?u64, 24), conn.streamSendCapacity(ss.stream_id));

    try conn.processFrame(&.{ .max_stream_data = .{ .stream_id = ss.stream_id, .max = 100 } }, .application, 0);
    try std.testing.expectEqual(@as(?u64, 60), conn.streamSendCapacity(ss.stream_id));

    ss.close();
    try std.testing.expectEqual(@as(?u64, 0), conn.streamSendCapacity(ss.stream_id));
    try std.testing.expectEqual(@as(?u64, null), conn.streamSendCapacity(ss.stream_id + 4));
}

test "a reset gives back the credit its unsent bytes had claimed" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    conn.conn_flow_ctrl.base.send_window = 1000;

    const ss = try conn.streams.openUniStream();
    try ss.writeData(&@as([600]u8, @splat('x')));
    _ = ss.popStreamFrame(100).?;
    try std.testing.expectEqual(@as(u64, 400), conn.sendCapacity());

    // Only what went out stays spent; that is the final size RESET_STREAM names.
    try conn.processFrame(&.{ .stop_sending = .{ .stream_id = ss.stream_id, .error_code = 1 } }, .application, 0);
    try std.testing.expectEqual(@as(u64, 900), conn.sendCapacity());

    // Nothing written after the reset can go, so none of it counts.
    try ss.writeData("late");
    try std.testing.expectEqual(@as(u64, 900), conn.sendCapacity());
}

test "a handshake-space PTO with nothing to resend still probes" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    const now: i64 = @intCast(sys.nanoTimestamp());
    conn.state = .connected;
    conn.handshake_confirmed = false;
    conn.last_packet_received_time = now;
    conn.last_packet_sent_time = now;

    // Initial space: an ack-eliciting packet went out long ago and was acked,
    // so nothing is in flight and there is nothing queued to resend.
    const initial = &conn.pkt_handler.sent[@backingInt(ack_handler.EncLevel.initial)];
    initial.last_ack_eliciting_sent_time = now - 10 * std.time.ns_per_s;

    try conn.onTimeout();

    // Without a probe, last_ack_eliciting_sent_time never moves, the deadline
    // stays expired, and this fires again on every tick forever.
    const f = conn.pending_frames.pop();
    try std.testing.expect(f != null);
    try std.testing.expect(f.? == .ping);
}

test "an application PTO with only a control frame in flight still probes" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    const now: i64 = @intCast(sys.nanoTimestamp());
    conn.state = .connected;
    conn.handshake_confirmed = true;
    conn.last_packet_received_time = now;
    conn.last_packet_sent_time = now;

    // Credit a blocked peer is waiting for went out long ago and was lost.
    // Nothing else is in flight, so only a probe's ACK can declare it lost.
    var pkt: ack_handler.SentPacket = .{
        .pn = conn.pkt_handler.nextPacketNumber(.application),
        .time_sent = now - 10 * std.time.ns_per_s,
        .size = 40,
        .ack_eliciting = true,
        .in_flight = true,
        .enc_level = .application,
    };
    pkt.control_frames[0] = .{ .max_stream_data = 0 };
    pkt.control_frame_count = 1;
    try conn.pkt_handler.onPacketSent(pkt);

    try conn.onTimeout();
    var pinged = false;
    while (conn.pending_frames.pop()) |f| pinged = pinged or f == .ping;
    try std.testing.expect(pinged);
}

test "an ACK for a packet number never sent is a PROTOCOL_VIOLATION" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    // Two packets sent: 0 and 1. Acking 1 is fine, acking 2 is not.
    _ = conn.pkt_handler.nextPacketNumber(.application);
    _ = conn.pkt_handler.nextPacketNumber(.application);
    try conn.processFrame(&.{ .ack = .{ .largest_ack = 1, .ack_delay = 0, .first_ack_range = 1 } }, .application, 0);
    try std.testing.expect(conn.local_err == null);

    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .ack = .{ .largest_ack = 2, .ack_delay = 0, .first_ack_range = 0 } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.protocol_violation)), conn.local_err.?.code);
}

test "an ACK_ECN for a packet number never sent is a PROTOCOL_VIOLATION" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();

    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .ack_ecn = .{
        .largest_ack = 0,
        .ack_delay = 0,
        .first_ack_range = 0,
        .ecn_ect0 = 0,
        .ecn_ect1 = 0,
        .ecn_ce = 0,
    } }, .initial, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.protocol_violation)), conn.local_err.?.code);
}

test "STREAM data past a bidi stream's window is a FLOW_CONTROL_ERROR" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    conn.streams.local_max_stream_data_bidi_remote = 100;

    var ok: [100]u8 = @splat('a');
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = ok.len, .data = &ok, .fin = false } }, .application, 0);

    var over = [_]u8{'b'};
    try std.testing.expectError(error.FlowControlError, conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 100, .length = 1, .data = &over, .fin = false } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.flow_control_error)), conn.local_err.?.code);
}

test "STREAM data past a uni stream's window is a FLOW_CONTROL_ERROR" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    conn.streams.local_max_stream_data_uni = 100;

    // A far offset alone is enough: no byte below it has to arrive first.
    var over = [_]u8{'b'};
    try std.testing.expectError(error.FlowControlError, conn.processFrame(&.{ .stream = .{ .stream_id = 2, .offset = 100, .length = 1, .data = &over, .fin = false } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.flow_control_error)), conn.local_err.?.code);
}

test "RESET_STREAM with a final size past the stream window is a FLOW_CONTROL_ERROR" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    conn.streams.local_max_stream_data_uni = 100;

    try std.testing.expectError(error.FlowControlError, conn.processFrame(&.{ .reset_stream = .{ .stream_id = 2, .error_code = 0, .final_size = 101 } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.flow_control_error)), conn.local_err.?.code);
}

test "a peer uni stream keeps getting MAX_STREAM_DATA past its initial window" {
    const alloc = std.testing.allocator;
    var conn = testConnection(alloc);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    // The peer honours both windows, as a real one would; if we never raise
    // them it runs out of credit below `total` and the test fails.
    var stream_max: u64 = conn.streams.local_max_stream_data_uni;
    var conn_max: u64 = conn.conn_flow_ctrl.base.receive_window;
    const total: u64 = 3 * 1024 * 1024;
    var chunk: [1200]u8 = @splat('u');
    var off: u64 = 0;
    var read_total: u64 = 0;
    while (off < total) {
        const limit = @min(stream_max, conn_max);
        if (off >= limit) return error.TestUnexpectedResult; // stalled
        const n: usize = @intCast(@min(chunk.len, limit - off, total - off));
        try conn.processFrame(&.{ .stream = .{ .stream_id = 2, .offset = off, .length = n, .data = chunk[0..n], .fin = false } }, .application, 0);
        off += n;

        const rs = conn.streams.recv_streams.get(2).?;
        while (rs.read()) |d| {
            read_total += d.len;
            alloc.free(d);
        }
        conn.queueFlowControlUpdates();
        while (conn.pending_frames.pop()) |f| switch (f) {
            .max_stream_data => |m| if (m.stream_id == 2) {
                stream_max = @max(stream_max, m.max);
            },
            .max_data => |m| conn_max = @max(conn_max, m),
            else => {},
        };
    }
    try std.testing.expectEqual(total, read_total);
    try std.testing.expect(stream_max > conn.streams.local_max_stream_data_uni);
}

test "a MAX_STREAMS below the one before it withdraws nothing" {
    // RFC 9000 §19.11: reordering delivers an old one late.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    for ([_]u64{ 100, 1 }) |max| {
        try conn.processFrame(&.{ .max_streams_bidi = max }, .application, 0);
        try conn.processFrame(&.{ .max_streams_uni = max }, .application, 0);
    }
    try std.testing.expectEqual(@as(u64, 100), conn.streams.max_bidi_streams);
    try std.testing.expectEqual(@as(u64, 100), conn.streams.max_uni_streams);
}

test "an error code no frame can carry goes out as the largest that fits" {
    const top: u64 = (1 << 62) - 1;
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var buf: [1500]u8 = undefined;
    _ = try testPingToward(&conn, &buf); // installs 1-RTT keys
    conn.paths[0].is_validated = true;
    conn.streams.setMaxStreams(4, 4);
    conn.streams.setMaxIncomingStreams(4, 4);

    const s = try conn.openStream();
    s.send.reset(std.math.maxInt(u64));
    s.recv.stopSending(std.math.maxInt(u64));
    const at = try conn.openStream();
    try at.send.writeData("held back until this is acknowledged");
    at.send.resetAt(std.math.maxInt(u64), 4);
    try std.testing.expectEqual(top, s.send.reset_err.?);
    try std.testing.expectEqual(top, s.recv.stop_sending_err.?);
    try std.testing.expectEqual(top, at.send.reset_pending.?);

    conn.close(std.math.maxInt(u64), "");
    try std.testing.expectEqual(top, conn.local_err.?.code);
    try std.testing.expect(try conn.send(&buf) > 0);
    try std.testing.expect(conn.close_pkt_len > 0);
}

test "a closing server keeps to the amplification limit, and resends its close whole" {
    for ([_]bool{ false, true }) |validated| {
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        try conn.pkt_num_spaces[0].setupInitial(conn.scid[0..conn.scid_len], conn.version, true);
        try conn.crypto_streams.getStream(0).writeData(&@as([2000]u8, @splat(0xcc)));
        conn.paths[0].is_validated = validated;
        conn.paths[0].bytes_received = 100;
        conn.closeWithTransportError(0x0a, 0, "bye");

        var out: [1500]u8 = undefined;
        const n = try conn.send(&out);
        try std.testing.expect(n > 0);
        if (!validated) try std.testing.expect(n <= 300);
        var first: [1500]u8 = undefined;
        @memcpy(first[0..n], out[0..n]);

        conn.paths[0].bytes_received += 3000;
        conn.needs_close_retransmit = true;
        const m = try conn.send(&out);
        try std.testing.expectEqualSlices(u8, first[0..n], out[0..m]);
    }
}

test "a closing connection resends its close with exponential backoff, not per packet" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.paths[0].is_validated = true;
    conn.close(0, "");
    // As if the first CONNECTION_CLOSE already went out.
    conn.close_pkt_len = 32;
    @memset(conn.close_pkt_buf[0..32], 0xcc);

    var header: packet.Header = .{
        .version = protocol.SUPPORTED_VERSIONS[0],
        .packet_type = .one_rtt,
        .dcid = &.{},
        .scid = &.{},
    };
    var junk: [8]u8 = @splat(0);
    var out: [1500]u8 = undefined;
    var resent: usize = 0;
    var i: usize = 0;
    while (i < 100) : (i += 1) {
        var fbs = io.fixedBufferStream(&junk);
        try conn.recv(&header, &fbs, .{ .to = undefined, .from = undefined });
        if (try conn.send(&out) > 0) resent += 1;
    }
    // Packets 1, 2, 4, ..., 64.
    try std.testing.expectEqual(@as(usize, 7), resent);
}

/// Record `frames` as carried by a packet sent now, then send and ack three
/// more so packet-threshold loss detection declares the first one lost.
fn loseControlFrames(conn: *Connection, frames: []const frame_mod.PendingControlFrame) !void {
    const now: i64 = 1_000_000_000;
    var lost: ack_handler.SentPacket = .{
        .pn = conn.pkt_handler.nextPacketNumber(.application),
        .time_sent = now,
        .size = 100,
        .ack_eliciting = true,
        .in_flight = true,
        .enc_level = .application,
    };
    for (frames) |f| {
        lost.control_frames[lost.control_frame_count] = ack_handler.SentControlFrame.from(f).?;
        lost.control_frame_count += 1;
    }
    try conn.pkt_handler.onPacketSent(lost);
    var i: usize = 0;
    while (i < 3) : (i += 1) {
        try conn.pkt_handler.onPacketSent(.{
            .pn = conn.pkt_handler.nextPacketNumber(.application),
            .time_sent = now,
            .size = 100,
            .ack_eliciting = true,
            .in_flight = true,
            .enc_level = .application,
        });
    }
    const largest = conn.pkt_handler.next_pn[@backingInt(ack_handler.EncLevel.application)] - 1;
    try conn.processFrame(&.{ .ack = .{ .largest_ack = largest, .ack_delay = 0, .first_ack_range = 2 } }, .application, now + 1_000_000);
}

test "a lost RESET_STREAM is rebuilt from its record after the uni stream is freed" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    const ss = try conn.streams.openUniStream();
    const id = ss.stream_id;
    try ss.writeData("hello");
    _ = ss.popStreamFrame(100).?;
    ss.reset(9);
    conn.queueFlowControlUpdates();
    var queued: ?frame_mod.PendingControlFrame = null;
    while (conn.pending_frames.pop()) |f| {
        if (f == .reset_stream) queued = f;
    }
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.send_streams.get(id) == null);

    try loseControlFrames(&conn, &.{queued.?});
    try std.testing.expectEqual(@as(?u64, 5), drainPendingFor(&conn, id).reset_final_size);
}

test "a lost MAX_STREAM_DATA is resent at the current window, not the lost one" {
    const alloc = std.testing.allocator;
    var conn = testConnection(alloc);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    conn.streams.local_max_stream_data_uni = 1000;

    var data: [1000]u8 = @splat('x');
    try conn.processFrame(&.{ .stream = .{ .stream_id = 2, .offset = 0, .length = data.len, .data = &data, .fin = false } }, .application, 0);
    const rs = conn.streams.recv_streams.get(2).?;
    while (rs.read()) |d| alloc.free(d);
    conn.queueFlowControlUpdates();
    var lost_frame: ?frame_mod.PendingControlFrame = null;
    while (conn.pending_frames.pop()) |f| {
        if (f == .max_stream_data) lost_frame = f;
    }
    try std.testing.expectEqual(@as(u64, 2000), lost_frame.?.max_stream_data.max);
    rs.receive_window = 2500; // raised again meanwhile

    try loseControlFrames(&conn, &.{lost_frame.?});
    var resent: ?u64 = null;
    while (conn.pending_frames.pop()) |f| {
        if (f == .max_stream_data) resent = f.max_stream_data.max;
    }
    try std.testing.expectEqual(@as(?u64, 2500), resent);
}

test "a lost STOP_SENDING is not resent once the stream's final size is known" {
    const alloc = std.testing.allocator;
    var conn = testConnection(alloc);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var data: [10]u8 = @splat('x');
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = data.len, .data = &data, .fin = false } }, .application, 0);
    const stop: frame_mod.PendingControlFrame = .{ .stop_sending = .{ .stream_id = 0, .error_code = 3 } };

    try loseControlFrames(&conn, &.{stop});
    var count: usize = 0;
    while (conn.pending_frames.pop()) |f| {
        if (f == .stop_sending) count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), count);

    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 10, .length = 0, .data = &.{}, .fin = true } }, .application, 0);
    try loseControlFrames(&conn, &.{stop});
    while (conn.pending_frames.pop()) |f| try std.testing.expect(f != .stop_sending);
}

test "a lost NEW_TOKEN is made again only for a validated address" {
    // Lost while the client sends from someone else's address, it vouched for
    // that one: 27x what a new connection spoofed from there sent went to it.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    for ([_]bool{ true, false }) |validated| {
        conn.paths[0].is_validated = validated;
        try loseControlFrames(&conn, &.{.{ .new_token = .{} }});
        var tokens: usize = 0;
        while (conn.pending_frames.pop()) |f| tokens += @intFromBool(f == .new_token);
        try std.testing.expectEqual(@as(usize, @intFromBool(validated)), tokens);
    }
}

test "a RESET_STREAM that finds the queue full is queued on a later pass" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    while (conn.pending_frames.hasRoomFor(1)) conn.pending_frames.push(.{ .path_challenge = @splat(0) });
    const s = try conn.streams.openBidiStream();
    s.send.reset(4);
    conn.queueFlowControlUpdates();
    try std.testing.expect(!s.send.reset_stream_sent);

    _ = conn.pending_frames.pop();
    conn.queueFlowControlUpdates();
    try std.testing.expect(s.send.reset_stream_sent);
    try std.testing.expectEqual(@as(?u64, 0), drainPendingFor(&conn, s.stream_id).reset_final_size);
}

test "a full window of unread in-order data is not mistaken for reassembly gaps" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    conn.conn_flow_ctrl.base.receive_window = 16 << 20;

    // What a paused consumer leaves behind: 5000 frames, far more than the
    // gap cap, none of them out of order.
    var payload: [1200]u8 = @splat('x');
    var i: u64 = 0;
    while (i < 5000) : (i += 1) {
        try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = i * payload.len, .length = payload.len, .fin = false, .data = &payload } }, .application, 0);
    }
    try std.testing.expect(conn.local_err == null);
}

test "a paused stream's window arriving reordered is not mistaken for reassembly gaps" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    conn.conn_flow_ctrl.base.receive_window = 16 << 20;

    // 5000 frames, each delayed by up to 32 slots of jitter; none lost.
    const n = 5000;
    var order: [n]struct { idx: u64, arrival: u64 } = undefined;
    var prng = std.Random.DefaultPrng.init(0x6a697474);
    const rand = prng.random();
    for (&order, 0..) |*o, k| o.* = .{ .idx = k, .arrival = k + rand.uintLessThan(u64, 32) };
    std.mem.sort(@TypeOf(order[0]), &order, {}, struct {
        fn lt(_: void, a: @TypeOf(order[0]), b: @TypeOf(order[0])) bool {
            return a.arrival < b.arrival;
        }
    }.lt);

    var payload: [1200]u8 = undefined;
    for (order) |o| {
        const offset = o.idx * payload.len;
        for (&payload, offset..) |*b, k| b.* = @intCast(k % 251);
        try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = offset, .length = payload.len, .fin = false, .data = &payload } }, .application, 0);
    }
    try std.testing.expect(conn.local_err == null);

    const s = conn.streams.getStream(0).?;
    var got: u64 = 0;
    while (s.recv.read()) |chunk| {
        defer std.testing.allocator.free(chunk);
        for (chunk, got..) |v, k| try std.testing.expectEqual(@as(u8, @intCast(k % 251)), v);
        got += chunk.len;
    }
    try std.testing.expectEqual(@as(u64, n * payload.len), got);
}

test "NEW_CONNECTION_ID: a new CID does not replace the DCID in use" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var before: [20]u8 = undefined;
    const before_len = conn.packer.dcid_len;
    @memcpy(before[0..before_len], conn.packer.dcid_buf[0..before_len]);
    var cid: [8]u8 = @splat(0xcd);
    try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 1, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(0) } }, .application, 0);
    try std.testing.expectEqualSlices(u8, before[0..before_len], conn.packer.dcid_buf[0..conn.packer.dcid_len]);
    try std.testing.expectEqual(@as(u64, 0), conn.dcid_seq);

    // Retiring seq 0 is what moves us.
    var cid2: [8]u8 = @splat(0xef);
    try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 2, .retire_prior_to = 1, .conn_id = &cid2, .stateless_reset_token = @splat(0) } }, .application, 0);
    try std.testing.expectEqualSlices(u8, &cid, conn.packer.dcid_buf[0..conn.packer.dcid_len]);
    try std.testing.expectEqual(@as(u64, 1), conn.dcid_seq);
}

test "NEW_CONNECTION_ID: a late copy of the one in use leaves it in use" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var cid: [8]u8 = @splat(0xab);
    // Retiring the first moves us to it.
    const frame: Frame = .{ .new_connection_id = .{ .seq_num = 1, .retire_prior_to = 1, .conn_id = &cid, .stateless_reset_token = @splat(0) } };
    for (0..2) |_| {
        try conn.processFrame(&frame, .application, 0);
        try std.testing.expectEqual(@as(u64, 1), conn.dcid_seq);
        try std.testing.expectEqualSlices(u64, &.{0}, conn.retiring_cids.items);
        try std.testing.expectEqual(@as(usize, 1), conn.peer_cid_pool.count());
        try std.testing.expect(conn.peer_cid_pool.get(1).?.in_use);
    }
}

test "NEW_CONNECTION_ID: a late copy of one given back is given back again" {
    // RFC 9000 §19.15. Back in the pool, it would be used after the peer had
    // forgotten it.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var cid: [8]u8 = @splat(0xab);
    const frame: Frame = .{ .new_connection_id = .{ .seq_num = 1, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(0) } };
    try conn.processFrame(&frame, .application, 0);
    // The ID of a path that came to nothing.
    conn.paths[1].dcid_seq = conn.peer_cid_pool.consumeUnused().?.seq_num;
    conn.replacePath(&conn.paths[1], std.mem.zeroes(NetworkPath));
    for (0..2) |_| {
        try std.testing.expectEqualSlices(u64, &.{1}, conn.retiring_cids.items);
        try std.testing.expect(!conn.peer_cid_pool.contains(1));
        conn.onRetireCidAcked(1);
        try conn.processFrame(&frame, .application, 0);
    }
    try std.testing.expect(conn.local_err == null);
}

test "NEW_CONNECTION_ID: a huge Retire Prior To retires only the CIDs we hold" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var cid: [8]u8 = @splat(0xab);
    const top: u64 = (1 << 62) - 1;
    try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = top, .retire_prior_to = top, .conn_id = &cid, .stateless_reset_token = @splat(0) } }, .application, 0);
    try std.testing.expect(conn.local_err == null);
    try std.testing.expectEqual(top, conn.active_cid_seq);
    // Only the handshake DCID (seq 0) was ever issued to us.
    try std.testing.expectEqualSlices(u64, &.{0}, conn.retiring_cids.items);
    try std.testing.expectEqual(@as(usize, 0), conn.control_retry.items.len);
    try std.testing.expectEqual(@as(u8, 1), conn.pending_frames.len);
    try std.testing.expect(conn.peer_cid_pool.contains(top));
}

test "NEW_CONNECTION_ID: unacked retirements past twice the limit close the connection" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    var cid: [8]u8 = @splat(0xab);
    const limit = conn.local_params.active_connection_id_limit;
    try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 100, .retire_prior_to = 100, .conn_id = &cid, .stateless_reset_token = @splat(0) } }, .application, 0);
    // Late CIDs below Retire Prior To are retired on arrival; a retransmit
    // of one is not retired twice.
    var seq: u64 = 1;
    while (seq < 2 * limit) : (seq += 1) {
        try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = seq, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(0) } }, .application, 0);
        try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = seq, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(0) } }, .application, 0);
    }
    try std.testing.expect(conn.local_err == null);
    try std.testing.expectEqual(@as(usize, @intCast(2 * limit)), conn.retiring_cids.items.len);

    // An ACK frees a slot.
    conn.onRetireCidAcked(0);
    try conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 50, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(0) } }, .application, 0);
    try std.testing.expect(conn.local_err == null);

    try std.testing.expectError(error.ProtocolViolation, conn.processFrame(&.{ .new_connection_id = .{ .seq_num = 51, .retire_prior_to = 0, .conn_id = &cid, .stateless_reset_token = @splat(0) } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.connection_id_limit_error)), conn.local_err.?.code);
}

test "rotateLocalCids: a fresh set under the new server id, retiring every earlier CID" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.peer_params = .{ .active_connection_id_limit = 8 };
    conn.local_cid_pool.registerInitialCid(conn.scid[0..conn.scid_len], null);
    // What the handshake hands out: the peer's limit, held to half the pool.
    while (conn.local_cid_pool.liveCount() < conn.wantedLocalCids()) _ = conn.issueLocalCid().?;
    try std.testing.expectEqual(LocalCidPool.issue_limit, conn.local_cid_pool.activeCount());
    while (conn.pending_frames.pop()) |_| {}

    var lb: quic_lb.Config = .{ .config_id = 0, .server_id_len = 1, .nonce_len = 6 };
    lb.server_id[0] = 7;
    try std.testing.expect(conn.rotateLocalCids(lb));

    const first: u64 = LocalCidPool.issue_limit;
    try std.testing.expectEqual(first, conn.local_cid_pool.retire_prior_to);
    var announced: usize = 0;
    while (conn.pending_frames.pop()) |f| {
        const ncid = f.new_connection_id;
        try std.testing.expect(ncid.seq_num >= first);
        try std.testing.expectEqual(first, ncid.retire_prior_to);
        var id: [1]u8 = undefined;
        try std.testing.expect(quic_lb.extractServerId(&lb, ncid.cid_buf[0..ncid.cid_len], &id));
        try std.testing.expectEqual(@as(u8, 7), id[0]);
        announced += 1;
    }
    try std.testing.expectEqual(LocalCidPool.issue_limit, announced);
    // The old ones route until the peer retires them; it may not pick them.
    try std.testing.expectEqual(2 * LocalCidPool.issue_limit, conn.local_cid_pool.activeCount());
    try std.testing.expectEqual(LocalCidPool.issue_limit, conn.local_cid_pool.liveCount());

    // Their retirement asks for no replacement: the peer holds a full set.
    conn.packer.cid_seq_sent = first; // popped above rather than sent
    conn.current_dcid_seq = first;
    for (0..first) |seq| try conn.processFrame(&.{ .retire_connection_id = .{ .seq_num = seq } }, .application, 0);
    try std.testing.expect(conn.pending_frames.pop() == null);
    try std.testing.expectEqual(LocalCidPool.issue_limit, conn.local_cid_pool.activeCount());
}

test "rotateLocalCids: a lost NEW_CONNECTION_ID the rotation retired is not sent again" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.local_cid_pool.registerInitialCid(conn.scid[0..conn.scid_len], null);
    const old = conn.issueLocalCid().?.seq_num;
    while (conn.pending_frames.pop()) |_| {}
    try std.testing.expect(conn.rotateLocalCids(null));
    while (conn.pending_frames.pop()) |_| {}

    var pkt: ack_handler.SentPacket = .{ .pn = 0, .time_sent = 0, .size = 0, .ack_eliciting = true, .in_flight = true, .enc_level = .application };
    pkt.control_frames[0] = .{ .new_connection_id = old };
    pkt.control_frame_count = 1;
    conn.requeueLostControlFrames(&pkt);
    try std.testing.expect(conn.pending_frames.pop() == null);
}

test "connection flow control: the window bounds the sum over streams" {
    const alloc = std.testing.allocator;
    var conn = testConnection(alloc);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(100, 100);
    const win = conn.conn_flow_ctrl.base.receive_window;
    const buf = try alloc.alloc(u8, @intCast(win / 2));
    defer alloc.free(buf);
    @memset(buf, 'z');

    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = buf.len, .data = buf, .fin = false } }, .application, 0);
    try conn.processFrame(&.{ .stream = .{ .stream_id = 4, .offset = 0, .length = buf.len, .data = buf, .fin = false } }, .application, 0);
    // A retransmission of counted bytes charges nothing.
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = buf.len, .data = buf, .fin = false } }, .application, 0);
    try std.testing.expectEqual(win, conn.conn_flow_ctrl.base.highest_received);
    try std.testing.expect(conn.local_err == null);

    // Each stream is well inside its own window, but the sum is not.
    try std.testing.expectError(error.FlowControlError, conn.processFrame(&.{ .stream = .{ .stream_id = 8, .offset = 0, .length = 1, .data = buf[0..1], .fin = false } }, .application, 0));
    try std.testing.expectEqual(@as(u64, @backingInt(TransportError.flow_control_error)), conn.local_err.?.code);
}

test "connection flow control: MAX_DATA is granted for data read, not data received" {
    const alloc = std.testing.allocator;
    var conn = testConnection(alloc);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(100, 100);
    const win = conn.conn_flow_ctrl.base.receive_window;
    const buf = try alloc.alloc(u8, @intCast(win));
    defer alloc.free(buf);
    @memset(buf, 'z');

    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = buf.len, .data = buf, .fin = false } }, .application, 0);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(win, conn.conn_flow_ctrl.base.receive_window);
    try std.testing.expectEqual(@as(u64, 0), conn.conn_flow_ctrl.base.bytes_read);

    const rs = &conn.streams.getStream(0).?.recv;
    while (rs.read()) |d| alloc.free(d);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(win, conn.conn_flow_ctrl.base.bytes_read);
    try std.testing.expect(conn.conn_flow_ctrl.base.receive_window > win);
}

test "connection flow control: a repeated RESET_STREAM counts its final size once" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var payload = "0123456789".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = payload.len, .data = &payload, .fin = false } }, .application, 0);
    const reset: Frame = .{ .reset_stream = .{ .stream_id = 0, .error_code = 1, .final_size = 1000 } };
    try conn.processFrame(&reset, .application, 0);
    try conn.processFrame(&reset, .application, 0);
    conn.queueFlowControlUpdates();
    conn.queueFlowControlUpdates();

    try std.testing.expectEqual(@as(u64, 1000), conn.conn_flow_ctrl.base.highest_received);
    try std.testing.expectEqual(@as(u64, 1000), conn.conn_flow_ctrl.base.bytes_read);
}

/// The control frames queued, by kind. Drains the queue.
const Queued = struct { reset_stream: u8 = 0, stop_sending: u8 = 0, stream_data_blocked: u8 = 0, max_stream_data: u8 = 0 };

fn drainQueued(conn: *Connection) Queued {
    var q: Queued = .{};
    while (conn.pending_frames.pop()) |f| switch (f) {
        .reset_stream => q.reset_stream += 1,
        .stop_sending => q.stop_sending += 1,
        .stream_data_blocked => q.stream_data_blocked += 1,
        .max_stream_data => q.max_stream_data += 1,
        else => {},
    };
    return q;
}

test "flow control scan: streams are walked only once one raises a flag" {
    // State set behind the stream methods' backs is not looked for.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    const s = try conn.streams.openBidiStream();
    conn.queueFlowControlUpdates();
    s.send.reset_err = 5;
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u8, 0), drainQueued(&conn).reset_stream);

    (try conn.streams.openBidiStream()).recv.stopSending(7);
    conn.queueFlowControlUpdates();
    const q = drainQueued(&conn);
    try std.testing.expectEqual(@as(u8, 1), q.stop_sending);
    try std.testing.expectEqual(@as(u8, 1), q.reset_stream);
    try std.testing.expect(!conn.streams.send_ledger.?.frames_due);
}

test "flow control scan: each send-side frame coming due brings the next scan" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    // Our bidi streams get 4 bytes of window, our uni ones none.
    conn.streams.setPeerInitialMaxStreamData(1000, 4, 0);
    const bidi = try conn.streams.openBidiStream();
    const uni = try conn.streams.openUniStream();
    conn.queueFlowControlUpdates();

    // A write with the window already reached.
    try uni.writeData("x");
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u8, 1), drainQueued(&conn).stream_data_blocked);

    // A send reaching the window with bytes left.
    try bidi.send.writeData("0123456789");
    _ = bidi.send.popStreamFrame(100).?;
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u8, 1), drainQueued(&conn).stream_data_blocked);

    // Our reset, and the one a peer's STOP_SENDING makes.
    bidi.send.reset(1);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u8, 1), drainQueued(&conn).reset_stream);
    try conn.processFrame(&.{ .stop_sending = .{ .stream_id = uni.stream_id, .error_code = 2 } }, .application, 0);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u8, 1), drainQueued(&conn).reset_stream);
}

test "flow control scan: each receive-side credit brings the next scan" {
    const alloc = std.testing.allocator;
    var conn = testConnection(alloc);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    conn.streams.local_max_stream_data_bidi_remote = 100;
    const fc = &conn.conn_flow_ctrl.base;
    var data: [100]u8 = @splat('d');

    // A read past a quarter of the window.
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 0, .length = 80, .data = data[0..80], .fin = false } }, .application, 0);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 0), fc.bytes_read);
    const rs = &conn.streams.getStream(0).?.recv;
    while (rs.read()) |d| alloc.free(d);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 80), fc.bytes_read);
    try std.testing.expectEqual(@as(u8, 1), drainQueued(&conn).max_stream_data);

    // The same on a stream we opened.
    conn.streams.setMaxStreams(10, 10);
    conn.streams.local_max_stream_data_bidi_local = 100;
    const ours = try conn.streams.openBidiStream();
    try conn.processFrame(&.{ .stream = .{ .stream_id = ours.stream_id, .offset = 0, .length = 80, .data = data[0..80], .fin = false } }, .application, 0);
    conn.queueFlowControlUpdates();
    while (ours.recv.read()) |d| alloc.free(d);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 160), fc.bytes_read);
    try std.testing.expectEqual(@as(u8, 1), drainQueued(&conn).max_stream_data);

    // Bytes read and kept, as HTTP/3 keeps a frame, then let go of.
    try conn.processFrame(&.{ .stream = .{ .stream_id = 0, .offset = 80, .length = 100, .data = &data, .fin = false } }, .application, 0);
    const kept = rs.read().?;
    defer alloc.free(kept);
    rs.retained += kept.len;
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 160), fc.bytes_read);
    rs.release(kept.len);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 260), fc.bytes_read);
    try std.testing.expectEqual(@as(u8, 1), drainQueued(&conn).max_stream_data);

    // A peer's reset hands back its final size.
    try conn.processFrame(&.{ .stream = .{ .stream_id = 4, .offset = 0, .length = 10, .data = data[0..10], .fin = false } }, .application, 0);
    conn.queueFlowControlUpdates();
    try conn.processFrame(&.{ .reset_stream = .{ .stream_id = 4, .error_code = 1, .final_size = 30 } }, .application, 0);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 290), fc.bytes_read);

    // A stream reclaimed with bytes never read hands those back.
    try conn.processFrame(&.{ .stream = .{ .stream_id = 8, .offset = 0, .length = 20, .data = data[0..20], .fin = true } }, .application, 0);
    conn.queueFlowControlUpdates();
    const done = conn.streams.getStream(8).?;
    done.send.close();
    _ = done.send.popStreamFrame(100).?;
    try done.send.onAck(0, 0, true);
    conn.streams.closeIfDone(done);
    conn.streams.drainDisposalQueue();
    try std.testing.expect(conn.streams.getStream(8) == null);
    conn.queueFlowControlUpdates();
    try std.testing.expectEqual(@as(u64, 310), fc.bytes_read);
}

test "a STOP_SENDING that finds the queue full is queued on a later pass" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);

    while (conn.pending_frames.hasRoomFor(1)) conn.pending_frames.push(.{ .path_challenge = @splat(0) });
    const s = try conn.streams.openBidiStream();
    s.recv.stopSending(4);
    conn.queueFlowControlUpdates();
    try std.testing.expect(!s.recv.stop_sending_sent);

    _ = conn.pending_frames.pop();
    conn.queueFlowControlUpdates();
    try std.testing.expect(s.recv.stop_sending_sent);
}

/// A server Initial carrying a PING to `conn`'s client, labelled `version` and
/// sealed with `seal`.
fn testServerInitial(conn: *Connection, buf: []u8, version: u32, seal: *const quic_crypto.Seal) !usize {
    const server_scid: [8]u8 = @splat(0x5c);
    var handler = ack_handler.PacketHandler.init(std.testing.allocator);
    defer handler.deinit();
    var crypto_mgr = crypto_stream.CryptoStreamManager.init(std.testing.allocator);
    defer crypto_mgr.deinit();
    var streams = stream_mod.StreamsMap.init(std.testing.allocator, true);
    defer streams.deinit();
    var packer = packet_packer.PacketPacker.init(std.testing.allocator, true, &server_scid, conn.scid[0..conn.scid_len], version);
    var pending: frame_mod.PendingFrameQueue = .{};
    pending.push(.ping);
    return packer.packCoalesced(buf, &handler, &crypto_mgr, &streams, &pending, seal, null, null, null, 0, null, false);
}

test "a client moves to QUIC v2 only for a packet that opens under v2's keys" {
    // The long header's version switched it before anything decrypted, so
    // one spoofed packet left the server's real Initials undecryptable.
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try connectInto(conn, std.testing.allocator, "example.com", .{ .enable_v2 = true }, null, null);
    defer conn.deinit();
    const odcid = conn.odcid_buf[0..conn.odcid_len];
    const addr = makeIpv4Addr(192, 0, 2, 9, 4433);
    var buf: [1500]u8 = undefined;

    const v1_seal = (try quic_crypto.deriveInitialKeyMaterial(odcid, protocol.QUIC_V1, true))[1];
    var n = try testServerInitial(conn, &buf, protocol.QUIC_V2, &v1_seal);
    conn.handleDatagram(buf[0..n], .{ .to = addr, .from = addr, .datagram_size = n });
    try std.testing.expectEqual(protocol.QUIC_V1, conn.version);

    const v2_seal = (try quic_crypto.deriveInitialKeyMaterial(odcid, protocol.QUIC_V2, true))[1];
    n = try testServerInitial(conn, &buf, protocol.QUIC_V2, &v2_seal);
    conn.handleDatagram(buf[0..n], .{ .to = addr, .from = addr, .datagram_size = n });
    try std.testing.expectEqual(protocol.QUIC_V2, conn.version);
}

test "a client closes when the server's Chosen Version isn't the one its packets negotiated" {
    // RFC 9368 4: TLS authenticates the Chosen Version, not the long header,
    // which makes it the check on a forged Version field. It was never made.
    const conn = try std.testing.allocator.create(Connection);
    defer std.testing.allocator.destroy(conn);
    try connectInto(conn, std.testing.allocator, "example.com", .{ .enable_v2 = true }, null, null);
    defer conn.deinit();
    const odcid = conn.odcid_buf[0..conn.odcid_len];
    const addr = makeIpv4Addr(192, 0, 2, 9, 4433);
    var buf: [1500]u8 = undefined;
    const v2_seal = (try quic_crypto.deriveInitialKeyMaterial(odcid, protocol.QUIC_V2, true))[1];
    const n = try testServerInitial(conn, &buf, protocol.QUIC_V2, &v2_seal);
    conn.handleDatagram(buf[0..n], .{ .to = addr, .from = addr, .datagram_size = n });
    try std.testing.expectEqual(protocol.QUIC_V2, conn.version);

    var tp: transport_params.TransportParams = .{
        .initial_source_connection_id = .init(conn.peer_initial_scid[0..conn.peer_initial_scid_len]),
        .original_destination_connection_id = .init(odcid),
        .version_info_chosen = protocol.QUIC_V2,
    };
    try conn.validatePeerTransportParams(&tp);
    tp.version_info_chosen = protocol.QUIC_V1;
    try std.testing.expectError(error.VersionNegotiationError, conn.validatePeerTransportParams(&tp));
    try std.testing.expectEqual(@backingInt(TransportError.version_negotiation_error), conn.local_err.?.code);
}

test "a connection still in its handshake after handshake_timeout closes" {
    // Only the 30 s idle timeout ended one, and a peer that kept the
    // handshake trickling along could hold it open for good.
    const alloc = std.testing.allocator;
    const addr = makeIpv4Addr(192, 0, 2, 7, 5000);
    const odcid: [8]u8 = @splat(0x0d);
    const client = try alloc.create(Connection);
    defer alloc.destroy(client);
    try connectInto(client, alloc, "example.com", .{}, null, null);
    defer client.deinit();
    const server = try alloc.create(Connection);
    defer alloc.destroy(server);
    try Connection.acceptInto(server, alloc, .{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &odcid, .scid = &odcid }, addr, addr, true, .{}, null, null, null);
    defer server.deinit();

    const now: i64 = @intCast(sys.nanoTimestamp());
    for ([_]*Connection{ client, server }) |c| {
        // Begun 11 s ago, and heard from just now.
        c.creation_time = now - 11 * std.time.ns_per_s;
        c.last_packet_received_time = now;
        c.last_packet_sent_time = now;
        try std.testing.expect(c.nextTimeoutNs().? <= c.creation_time + 10 * std.time.ns_per_s);
        try c.onTimeout();
        try std.testing.expectEqual(State.terminated, c.state);
    }

    // A finished handshake is past it.
    const done = try alloc.create(Connection);
    defer alloc.destroy(done);
    try connectInto(done, alloc, "example.com", .{}, null, null);
    defer done.deinit();
    done.state = .connected;
    done.creation_time = now - 11 * std.time.ns_per_s;
    try done.onTimeout();
    try std.testing.expectEqual(State.connected, done.state);
}

test "a half-open connection ends at its handshake deadline, closing or not" {
    // Closing lasts 3x PTO, and that follows when the peer acknowledges: two
    // packets kept a connection 98 s that had 10 s for its handshake.
    const s: i64 = std.time.ns_per_s;
    const start = 1_000 * s;
    defer sys.test_clock = null;
    const addr = makeIpv4Addr(192, 0, 2, 7, 5000);
    const odcid: [8]u8 = @splat(0x0d);
    for ([_]bool{ false, true }) |peer_closes| {
        sys.test_clock = start;
        const conn = try std.testing.allocator.create(Connection);
        defer std.testing.allocator.destroy(conn);
        try Connection.acceptInto(conn, std.testing.allocator, .{ .packet_type = .initial, .version = protocol.SUPPORTED_VERSIONS[0], .dcid = &odcid, .scid = &odcid }, addr, addr, true, .{}, null, null, null);
        defer conn.deinit();

        sys.test_clock = start + 9 * s;
        conn.pkt_handler.rtt_stats.updateRtt(9 * s, 0, false);
        if (peer_closes) {
            try conn.processFrame(&.{ .connection_close = .{ .error_code = 0, .frame_type = 0, .reason = &.{} } }, .initial, start + 9 * s);
        } else conn.closeWithTransportError(0x0a, 0, "");
        try std.testing.expectEqual(start + 10 * s, conn.nextTimeoutNs().?);
        sys.test_clock = start + 10 * s;
        try conn.onTimeout();
        try std.testing.expectEqual(State.terminated, conn.state);
    }
}

test "a silent connection, or a closed one, is gone in 3 minutes whatever its peer's timing" {
    // Both wait 3x PTO: one ACK an hour late kept a silent connection for
    // days, a packet of ours still in flight, and a closed one for hours.
    const s: i64 = std.time.ns_per_s;
    const start = 10_000 * s;
    defer sys.test_clock = null;
    for ([_]bool{ false, true }) |closed| {
        sys.test_clock = start;
        var conn = testConnection(std.testing.allocator);
        defer conn.deinit();
        conn.state = .connected;
        conn.handshake_confirmed = true;
        conn.last_packet_received_time = start;
        conn.pkt_handler.rtt_stats.updateRtt(3600 * s, 0, true);
        conn.pkt_handler.sent[2].ack_eliciting_in_flight = 1;
        conn.pkt_handler.pto_count = 5;
        if (closed) conn.close(0, "");
        try std.testing.expectEqual(start + 180 * s, conn.nextTimeoutNs().?);
        sys.test_clock = start + 181 * s;
        try conn.onTimeout();
        try std.testing.expectEqual(State.terminated, conn.state);
    }
}

test "client anti-deadlock: once its Initial is acknowledged, one padded probe per PTO" {
    // RFC 9002 6.2.2.1 and A.9: with nothing in flight the client sends a
    // single ack-eliciting padded Initial, not the acknowledged ClientHello
    // again.
    const alloc = std.testing.allocator;
    const start: i64 = 1_000 * std.time.ns_per_s;
    sys.test_clock = start;
    defer sys.test_clock = null;
    const client = try alloc.create(Connection);
    defer alloc.destroy(client);
    // Twenty seconds of handshake: past the handshake limit, which isn't under test.
    try connectInto(client, alloc, "localhost", .{ .max_idle_timeout = 300_000, .handshake_timeout = 0 }, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &.{"hq-interop"},
        .server_name = "localhost",
        .skip_cert_verify = true,
    }, null);
    defer client.deinit();
    client.paths[0].peer_addr = makeIpv4Addr(127, 0, 0, 1, 4433);
    client.paths[0].local_addr = makeIpv4Addr(127, 0, 0, 1, 40000);

    var buf: [1500]u8 = undefined;
    while ((try client.send(&buf)) > 0) {}

    // The server acknowledges every Initial it got, and says nothing more.
    const largest = client.pkt_handler.sent[0].largest_sent.?;
    try client.processFrame(&.{ .ack = .{ .largest_ack = largest, .ack_delay = 0, .first_ack_range = largest } }, .initial, start);
    client.last_packet_received_time = start;

    var bursts: usize = 0;
    var total: usize = 0;
    var now = start;
    while (now - start < 20 * std.time.ns_per_s) : (now += std.time.ns_per_ms) {
        sys.test_clock = now;
        try client.onTimeout();
        var burst: usize = 0;
        while (true) {
            const n = try client.send(&buf);
            if (n == 0) break;
            try std.testing.expect(n >= 1200);
            burst += 1;
        }
        if (burst == 0) continue;
        bursts += 1;
        total += burst;
        // The first probe: one datagram. Later PTOs may send two (6.2.4).
        try std.testing.expect(burst <= if (bursts == 1) @as(usize, 1) else 2);
    }
    try std.testing.expect(bursts >= 2);
    try std.testing.expect(total <= 16);
}

test "both ends advertise reset_stream_at" {
    // WebTransport draft-16 §3.1 has both send it; xquic refused our server
    // without it (WT_REQUIREMENTS_NOT_MET) before sending a CONNECT.
    var conn = try connect(std.testing.allocator, "example.com", .{}, null, null);
    defer conn.deinit();
    try std.testing.expect(conn.local_params.reset_stream_at);
}

test "a RESET_STREAM_AT is read up to its Reliable Size before the reset shows" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    var head = "ab".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 2, .offset = 0, .length = head.len, .data = &head, .fin = false } }, .application, 0);
    try conn.processFrame(&.{ .reset_stream = .{ .stream_id = 2, .error_code = 3, .final_size = 9, .reliable_size = 4 } }, .application, 0);
    const rs = conn.streams.getRecvStream(2).?;
    try std.testing.expect(rs.reset_err == null);
    const a = rs.read().?;
    std.testing.allocator.free(a);

    var tail = "cd".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = 2, .offset = 2, .length = tail.len, .data = &tail, .fin = false } }, .application, 0);
    const b = rs.read().?;
    std.testing.allocator.free(b);
    try std.testing.expectEqual(@as(?u64, 3), rs.reset_err);
}

test "a reset keeps its Reliable Size only for a peer that takes RESET_STREAM_AT" {
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    for ([_]bool{ false, true }) |takes| {
        conn.peer_params = .{ .reset_stream_at = takes };
        const s = try conn.streams.openBidiStream();
        try s.send.writeData("hdr");
        s.send.send_offset = 3;
        try s.send.onAck(0, 3, false);
        s.send.resetAt(4, 3);
        conn.queueFlowControlUpdates();
        try std.testing.expectEqual(@as(?u64, if (takes) 3 else 0), drainPendingFor(&conn, s.stream_id).reset_reliable_size);
    }
}

test "a RESET_STREAM_AT's stream waits for its ACK, and a loss resends it whole" {
    // Recorded by stream id alone, to keep every sent packet's record small.
    var conn = testConnection(std.testing.allocator);
    defer conn.deinit();
    conn.streams.setMaxStreams(10, 10);
    conn.peer_params = .{ .reset_stream_at = true };
    const ss = try conn.streams.openUniStream();
    const id = ss.stream_id;
    try ss.writeData("hdr" ++ "body");
    ss.send_offset = 7;
    try ss.onAck(0, 3, false);
    ss.resetAt(4, 3);
    conn.queueFlowControlUpdates();
    const sent = while (conn.pending_frames.pop()) |f| {
        if (f == .reset_stream) break f;
    } else return error.NoReset;
    try std.testing.expect(!ss.isDisposable());

    var pkt: ack_handler.SentPacket = .{ .pn = 0, .size = 0, .time_sent = 0, .ack_eliciting = true, .in_flight = true, .enc_level = .application };
    pkt.control_frames[0] = ack_handler.SentControlFrame.from(sent).?;
    pkt.control_frame_count = 1;
    try std.testing.expectEqual(@as(u64, id), pkt.control_frames[0].reset_stream_at);
    while (conn.pending_frames.pop()) |_| {}
    conn.requeueLostControlFrames(&pkt);
    const again = conn.pending_frames.pop().?.reset_stream;
    try std.testing.expectEqual(@as(u64, 3), again.reliable_size);
    try std.testing.expectEqual(@as(u64, 7), again.final_size);
    try std.testing.expectEqual(@as(u64, 4), again.error_code);

    conn.onResetAtAcked(id);
    try std.testing.expect(ss.isDisposable());
}
