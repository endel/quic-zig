const std = @import("std");
const limits = @import("../quic/limits.zig");
const testing = std.testing;
const assert = std.debug.assert;
const huffman = @import("huffman.zig");

/// A single HTTP header field (name-value pair).
pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

/// QPACK static table entry.
const StaticEntry = struct {
    name: []const u8,
    value: []const u8,
};

// QPACK static table (RFC 9204 Appendix A) — 99 entries, indices 0..98.
const static_table = [_]StaticEntry{
    .{ .name = ":authority", .value = "" }, // 0
    .{ .name = ":path", .value = "/" }, // 1
    .{ .name = "age", .value = "0" }, // 2
    .{ .name = "content-disposition", .value = "" }, // 3
    .{ .name = "content-length", .value = "0" }, // 4
    .{ .name = "cookie", .value = "" }, // 5
    .{ .name = "date", .value = "" }, // 6
    .{ .name = "etag", .value = "" }, // 7
    .{ .name = "if-modified-since", .value = "" }, // 8
    .{ .name = "if-none-match", .value = "" }, // 9
    .{ .name = "last-modified", .value = "" }, // 10
    .{ .name = "link", .value = "" }, // 11
    .{ .name = "location", .value = "" }, // 12
    .{ .name = "referer", .value = "" }, // 13
    .{ .name = "set-cookie", .value = "" }, // 14
    .{ .name = ":method", .value = "CONNECT" }, // 15
    .{ .name = ":method", .value = "DELETE" }, // 16
    .{ .name = ":method", .value = "GET" }, // 17
    .{ .name = ":method", .value = "HEAD" }, // 18
    .{ .name = ":method", .value = "OPTIONS" }, // 19
    .{ .name = ":method", .value = "POST" }, // 20
    .{ .name = ":method", .value = "PUT" }, // 21
    .{ .name = ":scheme", .value = "http" }, // 22
    .{ .name = ":scheme", .value = "https" }, // 23
    .{ .name = ":status", .value = "103" }, // 24
    .{ .name = ":status", .value = "200" }, // 25
    .{ .name = ":status", .value = "304" }, // 26
    .{ .name = ":status", .value = "404" }, // 27
    .{ .name = ":status", .value = "503" }, // 28
    .{ .name = "accept", .value = "*/*" }, // 29
    .{ .name = "accept", .value = "application/dns-message" }, // 30
    .{ .name = "accept-encoding", .value = "gzip, deflate, br" }, // 31
    .{ .name = "accept-ranges", .value = "bytes" }, // 32
    .{ .name = "access-control-allow-headers", .value = "cache-control" }, // 33
    .{ .name = "access-control-allow-headers", .value = "content-type" }, // 34
    .{ .name = "access-control-allow-origin", .value = "*" }, // 35
    .{ .name = "cache-control", .value = "max-age=0" }, // 36
    .{ .name = "cache-control", .value = "max-age=2592000" }, // 37
    .{ .name = "cache-control", .value = "max-age=604800" }, // 38
    .{ .name = "cache-control", .value = "no-cache" }, // 39
    .{ .name = "cache-control", .value = "no-store" }, // 40
    .{ .name = "cache-control", .value = "public, max-age=31536000" }, // 41
    .{ .name = "content-encoding", .value = "br" }, // 42
    .{ .name = "content-encoding", .value = "gzip" }, // 43
    .{ .name = "content-type", .value = "application/dns-message" }, // 44
    .{ .name = "content-type", .value = "application/javascript" }, // 45
    .{ .name = "content-type", .value = "application/json" }, // 46
    .{ .name = "content-type", .value = "application/x-www-form-urlencoded" }, // 47
    .{ .name = "content-type", .value = "image/gif" }, // 48
    .{ .name = "content-type", .value = "image/jpeg" }, // 49
    .{ .name = "content-type", .value = "image/png" }, // 50
    .{ .name = "content-type", .value = "text/css" }, // 51
    .{ .name = "content-type", .value = "text/html; charset=utf-8" }, // 52
    .{ .name = "content-type", .value = "text/plain" }, // 53
    .{ .name = "content-type", .value = "text/plain;charset=utf-8" }, // 54
    .{ .name = "range", .value = "bytes=0-" }, // 55
    .{ .name = "strict-transport-security", .value = "max-age=31536000" }, // 56
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains" }, // 57
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains; preload" }, // 58
    .{ .name = "vary", .value = "accept-encoding" }, // 59
    .{ .name = "vary", .value = "origin" }, // 60
    .{ .name = "x-content-type-options", .value = "nosniff" }, // 61
    .{ .name = "x-xss-protection", .value = "1; mode=block" }, // 62
    .{ .name = ":status", .value = "100" }, // 63
    .{ .name = ":status", .value = "204" }, // 64
    .{ .name = ":status", .value = "206" }, // 65
    .{ .name = ":status", .value = "302" }, // 66
    .{ .name = ":status", .value = "400" }, // 67
    .{ .name = ":status", .value = "403" }, // 68
    .{ .name = ":status", .value = "421" }, // 69
    .{ .name = ":status", .value = "425" }, // 70
    .{ .name = ":status", .value = "500" }, // 71
    .{ .name = "accept-language", .value = "" }, // 72
    .{ .name = "access-control-allow-credentials", .value = "FALSE" }, // 73
    .{ .name = "access-control-allow-credentials", .value = "TRUE" }, // 74
    .{ .name = "access-control-allow-headers", .value = "*" }, // 75
    .{ .name = "access-control-allow-methods", .value = "get" }, // 76
    .{ .name = "access-control-allow-methods", .value = "get, post, options" }, // 77
    .{ .name = "access-control-allow-methods", .value = "options" }, // 78
    .{ .name = "access-control-expose-headers", .value = "content-length" }, // 79
    .{ .name = "access-control-request-headers", .value = "content-type" }, // 80
    .{ .name = "access-control-request-method", .value = "get" }, // 81
    .{ .name = "access-control-request-method", .value = "post" }, // 82
    .{ .name = "alt-svc", .value = "clear" }, // 83
    .{ .name = "authorization", .value = "" }, // 84
    .{ .name = "content-security-policy", .value = "script-src 'none'; object-src 'none'; base-uri 'none'" }, // 85
    .{ .name = "early-data", .value = "1" }, // 86
    .{ .name = "expect-ct", .value = "" }, // 87
    .{ .name = "forwarded", .value = "" }, // 88
    .{ .name = "if-range", .value = "" }, // 89
    .{ .name = "origin", .value = "" }, // 90
    .{ .name = "purpose", .value = "prefetch" }, // 91
    .{ .name = "server", .value = "" }, // 92
    .{ .name = "timing-allow-origin", .value = "*" }, // 93
    .{ .name = "upgrade-insecure-requests", .value = "1" }, // 94
    .{ .name = "user-agent", .value = "" }, // 95
    .{ .name = "x-forwarded-for", .value = "" }, // 96
    .{ .name = "x-frame-options", .value = "deny" }, // 97
    .{ .name = "x-frame-options", .value = "sameorigin" }, // 98
};

/// Find the best static table match for a header.
/// Returns (index, name_and_value_match).
fn findStaticMatch(name: []const u8, value: []const u8) ?struct { index: u8, full_match: bool } {
    var name_match_idx: ?u8 = null;

    for (static_table, 0..) |entry, i| {
        if (std.mem.eql(u8, entry.name, name)) {
            if (std.mem.eql(u8, entry.value, value)) {
                return .{ .index = @intCast(i), .full_match = true };
            }
            if (name_match_idx == null) {
                name_match_idx = @intCast(i);
            }
        }
    }

    if (name_match_idx) |idx| {
        return .{ .index = idx, .full_match = false };
    }
    return null;
}

/// Encode a QPACK integer with the given prefix bit count.
/// RFC 9204 Section 4.1.1 (same as HPACK integer encoding).
fn encodeInteger(buf: []u8, pos: *usize, value: u64, prefix_bits: u4, first_byte: u8) !void {
    assert(prefix_bits >= 1);
    assert(prefix_bits <= 8);
    const max_prefix: u8 = @intCast((@as(u16, 1) << prefix_bits) - 1);

    if (value < max_prefix) {
        try putByte(buf, pos, first_byte | @as(u8, @intCast(value)));
    } else {
        try putByte(buf, pos, first_byte | max_prefix);
        var remaining = value - max_prefix;
        while (remaining >= 128) {
            try putByte(buf, pos, @as(u8, @intCast(remaining & 0x7f)) | 0x80);
            remaining >>= 7;
        }
        try putByte(buf, pos, @as(u8, @intCast(remaining)));
    }
}

fn putByte(buf: []u8, pos: *usize, byte: u8) !void {
    if (pos.* >= buf.len) return error.BufferTooSmall;
    buf[pos.*] = byte;
    pos.* += 1;
}

/// Copies a header name or value in at `pos`. Both are peer-sized on a
/// proxy, so neither is bounded by anything but this check.
fn putBytes(buf: []u8, pos: *usize, s: []const u8) !void {
    if (pos.* > buf.len or s.len > buf.len - pos.*) return error.BufferTooSmall;
    @memcpy(buf[pos.*..][0..s.len], s);
    pos.* += s.len;
}

/// Decode a QPACK integer with the given prefix bit count.
fn decodeInteger(data: []const u8, pos: *usize, prefix_bits: u4) !usize {
    if (pos.* >= data.len) return error.BufferTooShort;

    assert(prefix_bits >= 1);
    assert(prefix_bits <= 8);
    const max_prefix: u8 = @intCast((@as(u16, 1) << prefix_bits) - 1);
    var value: usize = data[pos.*] & max_prefix;
    pos.* += 1;

    if (value < max_prefix) return value;

    // RFC 7541 5.1 puts no bound on the continuation run, so a peer picks how
    // long it is: ten bytes of 0x80 overflow the shift, and more overflow the
    // accumulator. Both are reachable from any HTTP/3 peer.
    var shift: u8 = 0;
    while (pos.* < data.len) {
        const b = data[pos.*];
        pos.* += 1;
        if (shift >= @bitSizeOf(usize)) return error.IntegerTooLarge;
        const add = std.math.shlExact(usize, @as(usize, b & 0x7f), @intCast(shift)) catch
            return error.IntegerTooLarge;
        value = std.math.add(usize, value, add) catch return error.IntegerTooLarge;
        if (b & 0x80 == 0) return value;
        shift += 7;
    }
    return error.BufferTooShort;
}

/// Encode a string literal (no Huffman encoding).
fn encodeString(buf: []u8, pos: *usize, s: []const u8) !void {
    // Length prefix with H=0 (no Huffman), 7-bit prefix
    try encodeInteger(buf, pos, s.len, 7, 0x00);
    try putBytes(buf, pos, s);
}

/// Decode a string literal (plain or Huffman-encoded).
/// Huffman-decoded strings are written into `scratch` at `scratch_pos.*`,
/// which advances so each string gets its own stable slice.
fn decodeString(data: []const u8, pos: *usize, scratch: []u8, scratch_pos: *usize) ![]const u8 {
    if (pos.* >= data.len) return error.BufferTooShort;
    const is_huffman = (data[pos.*] & 0x80) != 0;

    const len = try decodeInteger(data, pos, 7);
    // Subtract rather than add: `len` is an unchecked wire varint.
    if (len > data.len - pos.*) return error.BufferTooShort;

    const raw = data[pos.*..][0..len];
    pos.* += len;
    return stashString(raw, is_huffman, scratch, scratch_pos);
}

/// `decodeString` for an encoder-stream instruction: a string longer than
/// the table could ever hold fails now rather than being waited for.
fn decodeInstructionString(data: []const u8, pos: *usize, scratch: []u8, scratch_pos: *usize) ![]const u8 {
    var peek = pos.*;
    const len = try decodeInteger(data, &peek, 7);
    if (len > DynamicTable.MAX_CAPACITY) return error.EntryTooLarge;
    return decodeString(data, pos, scratch, scratch_pos);
}

/// Copy a string's wire bytes into `scratch` at `scratch_pos.*`, Huffman
/// decoding them straight into the remaining space, and advance past it.
/// The copy outlives the caller's data buffer, which may be reused.
fn stashString(raw: []const u8, is_huffman: bool, scratch: []u8, scratch_pos: *usize) ![]const u8 {
    const dst = scratch[scratch_pos.*..];
    const n = if (is_huffman)
        huffman.decode(raw, dst) catch |err| switch (err) {
            error.OutputBufferTooSmall => return error.BufferTooSmall,
            else => return error.InvalidEncoding,
        }
    else blk: {
        if (raw.len > dst.len) return error.BufferTooSmall;
        @memcpy(dst[0..raw.len], raw);
        break :blk raw.len;
    };
    assert(n <= dst.len);
    scratch_pos.* += n;
    return dst[0..n];
}

/// RFC 9114 4.2.2's measure of a field section, counted down as it decodes:
/// each field line costs its name and value plus 32 bytes. Strings decode
/// only into what is left, so an oversized section stops at the field that
/// crosses the limit — before copying the rest, or expanding a Huffman
/// string past it.
const SectionBudget = struct {
    left: usize,

    fn take(self: *SectionBudget, n: usize) error{FieldSectionTooLarge}!void {
        if (n > self.left) return error.FieldSectionTooLarge;
        self.left -= n;
    }

    /// `decodeString`, charged.
    fn string(self: *SectionBudget, data: []const u8, pos: *usize, scratch: []u8, scratch_pos: *usize) ![]const u8 {
        const s = decodeString(data, pos, self.room(scratch, scratch_pos.*), scratch_pos) catch |err| switch (err) {
            error.BufferTooSmall => return error.FieldSectionTooLarge,
            else => |e| return e,
        };
        assert(s.len <= self.left);
        self.left -= s.len;
        return s;
    }

    /// `stashString`, charged.
    fn stash(self: *SectionBudget, raw: []const u8, is_huffman: bool, scratch: []u8, scratch_pos: *usize) ![]const u8 {
        const s = stashString(raw, is_huffman, self.room(scratch, scratch_pos.*), scratch_pos) catch |err| switch (err) {
            error.BufferTooSmall => return error.FieldSectionTooLarge,
            else => |e| return e,
        };
        assert(s.len <= self.left);
        self.left -= s.len;
        return s;
    }

    /// Scratch up to where the budget runs out. Every byte stashed is
    /// charged, so this never reaches past the end of `scratch`.
    fn room(self: *const SectionBudget, scratch: []u8, scratch_pos: usize) []u8 {
        assert(scratch_pos <= scratch.len);
        assert(self.left <= scratch.len - scratch_pos);
        return scratch[0 .. scratch_pos + self.left];
    }
};

// ── Dynamic Table (RFC 9204 §3.2) ──────────────────────────────────────

/// Entry overhead per RFC 9204 §3.2.1: name.len + value.len + 32.
const ENTRY_OVERHEAD: usize = 32;

/// A view of one dynamic table entry. The slices point into the table's
/// arena and stay valid until that entry is evicted.
pub const DynEntry = struct {
    name: []const u8,
    value: []const u8,

    pub fn entrySize(self: DynEntry) usize {
        return self.name.len + self.value.len + ENTRY_OVERHEAD;
    }
};

/// Compute entry size from name/value slices.
fn computeEntrySize(name: []const u8, value: []const u8) usize {
    return name.len + value.len + ENTRY_OVERHEAD;
}

/// FIFO dynamic table (RFC 9204 §3.2).
///
/// Names and values live in one arena sized to the capacity we are willing
/// to advertise, indexed by a ring of small descriptors. The protocol bounds
/// total content by the negotiated capacity — `insert` enforces it — so the
/// arena cannot overflow, and there is no per-entry size limit beyond what
/// the capacity itself implies.
pub const DynamicTable = struct {
    /// Also the arena size: content can never exceed the capacity.
    pub const MAX_CAPACITY: usize = limits.qpack_table_capacity;
    /// An entry costs at least ENTRY_OVERHEAD, so this many is the most the
    /// capacity can ever hold.
    const MAX_ENTRIES: usize = @divFloor(MAX_CAPACITY, ENTRY_OVERHEAD);

    comptime {
        assert(MAX_ENTRIES > 0);
        // Desc holds name and value lengths in 16 bits.
        assert(MAX_CAPACITY <= std.math.maxInt(u16));
    }

    const Desc = struct {
        off: u32 = 0,
        name_len: u16 = 0,
        value_len: u16 = 0,
    };

    arena: [MAX_CAPACITY]u8 = undefined,
    descs: [MAX_ENTRIES]Desc = undefined,
    /// Bytes of arena consumed. Live content is always [tail.off, used).
    used: usize = 0,
    count: usize = 0, // current entry count
    size: usize = 0, // current size in bytes, per RFC accounting
    capacity: usize = 0, // max size in bytes (from SETTINGS)
    insert_count: u64 = 0, // total insertions ever (absolute index base)

    /// Descriptor slot the next insert takes. Derived rather than tracked:
    /// only insert advances it, in lockstep with insert_count.
    fn headIndex(self: *const DynamicTable) usize {
        return @intCast(self.insert_count % MAX_ENTRIES);
    }

    fn tailIndex(self: *const DynamicTable) usize {
        assert(self.count <= MAX_ENTRIES);
        return (self.headIndex() + MAX_ENTRIES - self.count) % MAX_ENTRIES;
    }

    fn entryAt(self: *const DynamicTable, ring_idx: usize) DynEntry {
        const d = self.descs[ring_idx];
        assert(@as(usize, d.off) + d.name_len + d.value_len <= self.used);
        return .{
            .name = self.arena[d.off..][0..d.name_len],
            .value = self.arena[d.off + d.name_len ..][0..d.value_len],
        };
    }

    /// Set the capacity, evicting entries if needed. A peer asking for more
    /// than we sized the arena for is clamped, not trusted.
    pub fn setCapacity(self: *DynamicTable, cap: usize) void {
        self.capacity = @min(cap, MAX_CAPACITY);
        while (self.size > self.capacity and self.count > 0) {
            self.evict();
        }
    }

    /// Slide the live entries back to the start of the arena. They are always
    /// contiguous — insertion only ever appends, eviction only ever drops the
    /// oldest — so this is one move plus an offset fixup.
    fn compact(self: *DynamicTable) void {
        assert(self.count > 0);
        const tail = self.tailIndex();
        const base = self.descs[tail].off;
        if (base == 0) return;
        assert(base <= self.used);
        const live = self.used - base;
        @memmove(self.arena[0..live], self.arena[base..][0..live]);
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const idx = (tail + i) % MAX_ENTRIES;
            self.descs[idx].off -= base;
        }
        self.used = live;
    }

    /// Insert a new entry, evicting oldest-first to make room.
    ///
    /// `name` and `value` may point into this table's own arena: the encoder
    /// stream's Duplicate and Insert With Name Reference both name an entry
    /// already in it (RFC 9204 4.3.4, 4.3.2). So they are staged out before
    /// anything moves — otherwise the copy below either overlaps its source,
    /// or reads from where `compact()` has just moved the entry away from,
    /// which puts one peer-chosen entry's bytes under another's name.
    pub fn insert(self: *DynamicTable, name: []const u8, value: []const u8) !void {
        const entry_size = computeEntrySize(name, value);
        if (entry_size > self.capacity) return error.EntryTooLarge;

        const content = name.len + value.len;
        if (content > MAX_CAPACITY) return error.EntryTooLarge;

        var staged: [MAX_CAPACITY]u8 = undefined;
        @memcpy(staged[0..name.len], name);
        @memcpy(staged[name.len..][0..value.len], value);

        while (self.size + entry_size > self.capacity and self.count > 0) {
            self.evict();
        }
        if (self.count == 0) assert(self.size == 0);
        assert(self.size + entry_size <= self.capacity);

        if (self.used + content > MAX_CAPACITY) self.compact();

        const off: u32 = @intCast(self.used);
        if (off + content > self.arena.len) return error.EntryTooLarge;
        @memcpy(self.arena[off..][0..content], staged[0..content]);

        // Before insert_count moves — headIndex() is derived from it.
        self.descs[self.headIndex()] = .{
            .off = off,
            .name_len = @intCast(name.len),
            .value_len = @intCast(value.len),
        };
        self.used += content;
        self.count += 1;
        self.size += entry_size;
        self.insert_count += 1;
        assert(self.count <= MAX_ENTRIES);
        assert(self.used <= MAX_CAPACITY);
    }

    /// Evict the oldest entry (tail of the FIFO). Arena space is reclaimed
    /// lazily by `compact`.
    fn evict(self: *DynamicTable) void {
        if (self.count == 0) return;
        const tail = self.tailIndex();
        const entry_size = self.entryAt(tail).entrySize();
        assert(self.size >= entry_size);
        self.size -= entry_size;
        self.count -= 1;
        if (self.count == 0) self.used = 0;
    }

    /// Get entry by absolute index (0 = first ever inserted).
    /// Returns null if the entry has been evicted or not yet inserted.
    pub fn get(self: *const DynamicTable, abs_idx: u64) ?DynEntry {
        if (self.count == 0) return null;
        assert(self.count <= self.insert_count);
        const oldest = self.insert_count - self.count;
        if (abs_idx < oldest or abs_idx >= self.insert_count) return null;

        const offset_from_newest = self.insert_count - 1 - abs_idx;
        const ring_idx = (self.headIndex() + MAX_ENTRIES - 1 - @as(usize, @intCast(offset_from_newest))) % MAX_ENTRIES;
        return self.entryAt(ring_idx);
    }

    /// Get entry by relative index from a given base.
    /// RFC 9204 §3.2.3: relative index = base - absolute_index - 1
    pub fn getRelative(self: *const DynamicTable, base: u64, rel_idx: u64) ?DynEntry {
        return self.get(relativeToAbsolute(base, rel_idx) orelse return null);
    }
};

/// RFC 9204 3.2.5: relative index `rel` counts back from `base`.
fn relativeToAbsolute(base: u64, rel: u64) ?u64 {
    if (rel >= base) return null;
    return base - rel - 1;
}

/// Encode Required Insert Count per RFC 9204 §4.5.1.
fn encodeRequiredInsertCount(ric: u64, max_entries: u64) u64 {
    if (ric == 0) return 0;
    return (ric % (2 * max_entries)) + 1;
}

/// Decode Required Insert Count per RFC 9204 §4.5.1.
fn decodeRequiredInsertCount(encoded: u64, max_entries: u64, total_insert_count: u64) !u64 {
    if (encoded == 0) return 0;
    if (max_entries == 0) return error.InvalidRIC;

    const full_range = 2 * max_entries;
    if (encoded > full_range) return error.InvalidRIC;

    const max_value = total_insert_count + max_entries;
    const max_wrapped = @divFloor(max_value, full_range) * full_range;
    var ric = max_wrapped + encoded - 1;

    if (ric > max_value) {
        if (ric < full_range) return error.InvalidRIC;
        ric -= full_range;
    }
    if (ric == 0) return error.InvalidRIC;
    return ric;
}

// ── QPACK Encoder (RFC 9204 §4.1) ─────────────────────────────────────

/// Widest encoded field section prefix: two prefixed integers.
const PREFIX_RESERVE: usize = 20;

/// An upper bound on the encoded size of `headers`: a literal name and
/// value plus two worst-case integer prefixes per line.
pub fn maxEncodedLen(headers: []const Header) usize {
    var n: usize = PREFIX_RESERVE;
    for (headers) |h| n += h.name.len + h.value.len + 24;
    return n;
}

/// A static-only QPACK encoder: static-table references and literals, never
/// the dynamic table. Every block carries Required Insert Count 0, so the
/// peer never blocks on one and nothing is sent on the encoder stream.
///
/// A dynamic-table encoder must fix Base before inserting, keep entries a
/// block still references from being evicted, and stay within the peer's
/// SETTINGS_QPACK_BLOCKED_STREAMS and acknowledgements. Until that exists,
/// referencing the table at all gives peers that keep one the wrong headers.
pub const QpackEncoder = struct {
    /// A decoder-stream instruction cut off at the end of the last read.
    /// Each is a single prefixed integer, so it fits.
    pending: PendingInstruction(MAX_INTEGER_LEN) = .{},

    /// Encode `headers` into a header block. Returns the number of bytes
    /// written to `buf`; `maxEncodedLen(headers)` bytes always suffice.
    pub fn encode(_: *QpackEncoder, headers: []const Header, buf: []u8) !usize {
        return encodeHeaders(headers, buf);
    }

    /// Process the peer decoder's instructions (RFC 9204 4.4), as they arrive
    /// on the stream: an instruction split across reads is held until the
    /// rest comes. With nothing ever inserted or referenced, Section
    /// Acknowledgment and Insert Count Increment both acknowledge state we
    /// never created: 4.4.1 and 4.4.3 make that a QPACK_DECODER_STREAM_ERROR.
    pub fn processDecoderInstruction(self: *QpackEncoder, data: []const u8) !void {
        return self.pending.feed(data, self, processDecoderInstructions);
    }

    fn processDecoderInstructions(_: *QpackEncoder, data: []const u8) !usize {
        var pos: usize = 0;
        while (pos < data.len) {
            const start = pos;
            const first = data[pos];
            const n = if (first & 0x80 != 0) decodeInteger(data, &pos, 7) else decodeInteger(data, &pos, 6);
            _ = n catch |err| switch (err) {
                error.BufferTooShort => return start,
                else => return err,
            };
            assert(pos > start);
            // Only Stream Cancellation (01XXXXXX) is valid for us; see above.
            if (first & 0xc0 != 0x40) return error.QpackDecoderStreamError;
        }
        return pos;
    }
};

/// Longest QPACK prefixed integer we accept: a prefix byte plus enough
/// continuation bytes for a usize (`decodeInteger` rejects longer).
const MAX_INTEGER_LEN: usize = 1 + @divFloor(@bitSizeOf(usize) + 6, 7);

/// Holds the incomplete instruction at the end of one read of a QPACK
/// stream, so the next read continues it. Instructions are processed only
/// once complete, and one longer than `cap` bytes is an error.
fn PendingInstruction(comptime cap: usize) type {
    return struct {
        buf: [cap]u8 = undefined,
        len: usize = 0,

        const Self = @This();

        /// Run `process` over `data` (after anything held back). `process`
        /// returns how many bytes it consumed, stopping before an instruction
        /// it could not finish; that tail is kept for the next call.
        fn feed(self: *Self, data: []const u8, ctx: anytype, comptime process: anytype) !void {
            assert(self.len <= cap);
            var rest = data;
            if (self.len > 0) {
                const held = self.len;
                const take = @min(rest.len, cap - held);
                @memcpy(self.buf[held..][0..take], rest[0..take]);
                self.len += take;
                const used = try process(ctx, self.buf[0..self.len]);
                if (used == 0) {
                    // Still incomplete; everything we were given is held.
                    if (take < rest.len or self.len == cap) return error.InstructionTooLarge;
                    return;
                }
                // Held bytes are a prefix of one instruction, so `used` covers them.
                assert(used > held);
                assert(used <= self.len);
                self.len = 0;
                rest = rest[used - held ..];
            }
            const used = try process(ctx, rest);
            assert(used <= rest.len);
            const tail = rest[used..];
            if (tail.len >= cap) return error.InstructionTooLarge;
            @memcpy(self.buf[0..tail.len], tail);
            self.len = tail.len;
        }
    };
}

// ── QPACK Decoder (RFC 9204 §4.2) ─────────────────────────────────────

/// Enough scratch for one header block's decoded names and values.
pub const SCRATCH_SIZE = 16384;

pub const QpackDecoder = struct {
    dynamic: DynamicTable = .{},
    max_capacity: usize = 0,
    /// Bytes the current read's inserts may still copy into the table.
    insert_budget: usize = 0,
    instruction_buf: [4096]u8 = undefined,
    instruction_len: usize = 0,
    /// An encoder-stream instruction cut off at the end of the last read.
    /// Room for an entry the size of the whole table plus its integers.
    pending: PendingInstruction(MAX_ENCODER_INSTRUCTION) = .{},

    /// Name and value together are bounded by the table (RFC 9204 3.2.1).
    const MAX_ENCODER_INSTRUCTION = DynamicTable.MAX_CAPACITY + 2 * MAX_INTEGER_LEN;

    /// Set the capacity our SETTINGS advertise: the most the encoder may ask
    /// for, and what Required Insert Count wraps at.
    pub fn setCapacity(self: *QpackDecoder, cap: usize) void {
        self.max_capacity = cap;
        // Don't set dynamic table capacity yet — wait for encoder's Set Capacity instruction
    }

    /// Decode a QPACK header block, resolving dynamic table references.
    /// Returns the number of headers decoded.
    /// Decoded `Header` names/values are copied into `scratch` and point there;
    /// they stay valid only until the next decode using the same buffer.
    ///
    /// `scratch.len` is also the limit on the section's size as RFC 9114
    /// 4.2.2 measures it, name and value plus 32 bytes per field: past it,
    /// `error.FieldSectionTooLarge`, and past `headers_buf.len` fields,
    /// `error.TooManyHeaders`. Both stop decoding where the limit is
    /// crossed, and both are the message's fault rather than the table's.
    pub fn decode(
        self: *QpackDecoder,
        data: []const u8,
        headers_buf: []Header,
        scratch: []u8,
        stream_id: u64,
    ) !usize {
        return decodeBlock(self, data, headers_buf, scratch, stream_id);
    }

    /// Resolve a field line's dynamic reference. RFC 9204 4.5.1: an entry at
    /// or past the block's Required Insert Count is a decompression failure,
    /// even if the table already holds it.
    fn fieldRef(self: *const QpackDecoder, ric: u64, abs_idx: ?u64) !DynEntry {
        const abs = abs_idx orelse return error.InvalidIndex;
        if (abs >= ric) return error.InvalidIndex;
        return self.dynamic.get(abs) orelse error.InvalidIndex;
    }

    /// Process encoder instructions from the encoder stream, as they arrive:
    /// an instruction split across reads is held until the rest comes.
    pub fn processEncoderInstruction(self: *QpackDecoder, data: []const u8) !void {
        // A one-byte Duplicate or name reference can copy a whole entry, so
        // a read may insert only in proportion to its size, plus one table
        // for an instruction it completes.
        self.insert_budget = data.len *| 64 + DynamicTable.MAX_CAPACITY;
        return self.pending.feed(data, self, processEncoderInstructions);
    }

    fn insert(self: *QpackDecoder, name: []const u8, value: []const u8) !void {
        const n = name.len + value.len;
        if (n > self.insert_budget) return error.ExcessiveLoad;
        self.insert_budget -= n;
        try self.dynamic.insert(name, value);
    }

    /// Apply every complete instruction in `data`; returns the bytes they
    /// span. Nothing is applied from an instruction that is cut short.
    fn processEncoderInstructions(self: *QpackDecoder, data: []const u8) !usize {
        var pos: usize = 0;
        // Staging for one instruction's name/value: both are copied into the
        // dynamic table before the iteration ends, so nothing outlives it and
        // the position rewinds each time. An entry too large to stage here is
        // also too large for the table (insert would return EntryTooLarge).
        var scratch: [limits.qpack_table_capacity]u8 = undefined;
        var scratch_pos: usize = 0;

        while (pos < data.len) {
            scratch_pos = 0;
            const start = pos;
            self.processOneEncoderInstruction(data, &pos, &scratch, &scratch_pos) catch |err| switch (err) {
                error.BufferTooShort => return start,
                else => return err,
            };
            assert(pos > start);
            assert(scratch_pos <= scratch.len);
        }
        assert(pos == data.len);
        return pos;
    }

    fn processOneEncoderInstruction(self: *QpackDecoder, data: []const u8, pos_ptr: *usize, scratch: []u8, scratch_pos: *usize) !void {
        assert(pos_ptr.* < data.len);
        const first = data[pos_ptr.*];
        if (first & 0x80 != 0) {
            // Insert with Name Reference: 1TNNNNNN
            const is_static = (first & 0x40) != 0;
            const name_idx = try decodeInteger(data, pos_ptr, 6);
            const value = try decodeInstructionString(data, pos_ptr, scratch, scratch_pos);

            var name: []const u8 = undefined;
            if (is_static) {
                if (name_idx >= static_table.len) return error.InvalidIndex;
                name = static_table[name_idx].name;
            } else {
                // RFC 9204 4.3.2: relative to the insert count, not absolute.
                const entry = self.dynamic.getRelative(self.dynamic.insert_count, name_idx) orelse return error.InvalidIndex;
                name = entry.name;
            }
            try self.insert(name, value);
        } else if (first & 0xc0 == 0x40) {
            // Insert with Literal Name: 01HXXXXX
            const is_name_huffman = (first & 0x20) != 0;
            const name_len = try decodeInteger(data, pos_ptr, 5);
            if (name_len > DynamicTable.MAX_CAPACITY) return error.EntryTooLarge;
            if (name_len > data.len - pos_ptr.*) return error.BufferTooShort;

            const raw_name = data[pos_ptr.*..][0..name_len];
            pos_ptr.* += name_len;
            const value = try decodeInstructionString(data, pos_ptr, scratch, scratch_pos);
            const name = if (is_name_huffman)
                try stashString(raw_name, true, scratch, scratch_pos)
            else
                raw_name;
            try self.insert(name, value);
        } else if (first & 0xe0 == 0x00) {
            // Duplicate: 000XXXXX — 5-bit relative index (RFC 9204 4.3.4)
            const idx = try decodeInteger(data, pos_ptr, 5);
            const entry = self.dynamic.getRelative(self.dynamic.insert_count, idx) orelse return error.InvalidIndex;
            try self.insert(entry.name, entry.value);
        } else {
            // Set Dynamic Table Capacity: 001XXXXX — 5-bit capacity
            const cap = try decodeInteger(data, pos_ptr, 5);
            if (cap > self.max_capacity) return error.CapacityExceeded;
            self.dynamic.setCapacity(cap);
        }
    }

    /// Emit a Header Acknowledgment decoder instruction.
    fn emitHeaderAck(self: *QpackDecoder, stream_id: u64) void {
        var pos = self.instruction_len;
        if (pos + 8 > self.instruction_buf.len) return;
        // Header Ack: 1XXXXXXX — 7-bit stream ID
        // No room: the ack is dropped, as it is above.
        encodeInteger(&self.instruction_buf, &pos, stream_id, 7, 0x80) catch return;
        assert(pos > self.instruction_len);
        self.instruction_len = pos;
    }

    /// Emit a Stream Cancellation (RFC 9204 4.4.2) for a stream whose field
    /// sections will not all be decoded, so the encoder stops waiting on
    /// their acknowledgements and can evict what they reference.
    pub fn cancelStream(self: *QpackDecoder, stream_id: u64) void {
        var pos = self.instruction_len;
        if (pos + 8 > self.instruction_buf.len) return;
        // Stream Cancellation: 01XXXXXX — 6-bit stream ID
        // No room: the cancellation is dropped, as it is above.
        encodeInteger(&self.instruction_buf, &pos, stream_id, 6, 0x40) catch return;
        assert(pos > self.instruction_len);
        self.instruction_len = pos;
    }

    /// Get pending decoder instructions and clear the buffer.
    pub fn getInstructions(self: *QpackDecoder) []const u8 {
        assert(self.instruction_len <= self.instruction_buf.len);
        const result = self.instruction_buf[0..self.instruction_len];
        self.instruction_len = 0;
        return result;
    }
};

/// `QpackDecoder.decode`, for a connection that may have no decoder yet: one
/// is made only when the peer's encoder stream first sends something, and
/// until then a block can only use the static table and literals.
pub fn decodeBlock(
    dec: ?*QpackDecoder,
    data: []const u8,
    headers_buf: []Header,
    scratch: []u8,
    stream_id: u64,
) !usize {
    if (data.len < 2) return error.BufferTooShort;

    var pos: usize = 0;

    // Decode Required Insert Count
    const encoded_ric = try decodeInteger(data, &pos, 8);

    // Decode Delta Base; a multi-byte RIC can use up the whole block.
    if (pos >= data.len) return error.BufferTooShort;
    const sign_bit = (data[pos] & 0x80) != 0;
    const delta_base = try decodeInteger(data, &pos, 7);

    // Compute RIC and Base
    var ric: u64 = 0;
    var base: u64 = 0;
    if (encoded_ric > 0) {
        // No decoder means nothing was ever inserted: no block may need one.
        const d = dec orelse return error.InvalidIndex;
        // RFC 9204 4.5.1.1: from the capacity we advertised, not the
        // encoder's current one.
        const max_entries = @divFloor(d.max_capacity, ENTRY_OVERHEAD);
        ric = try decodeRequiredInsertCount(encoded_ric, max_entries, d.dynamic.insert_count);
        if (sign_bit) {
            // RFC 9204 4.5.1.2: Base = RIC - DeltaBase - 1 must not go negative.
            if (delta_base >= ric) return error.InvalidBase;
            base = ric - delta_base - 1;
        } else {
            base = std.math.add(u64, ric, delta_base) catch return error.InvalidBase;
        }
    }
    if (ric > 0) assert(dec != null);

    var count: usize = 0;
    var st: DecodeBlockState = .{
        .dec = dec,
        .data = data,
        .pos = pos,
        .scratch = scratch,
        .budget = .{ .left = scratch.len },
        .ric = ric,
        .base = base,
    };

    while (st.pos < data.len) {
        if (count >= headers_buf.len) return error.TooManyHeaders;
        try st.budget.take(ENTRY_OVERHEAD);

        const pos_before = st.pos;
        if (try decodeBlockField(&st, &headers_buf[count])) count += 1;
        assert(st.pos > pos_before);
    }
    assert(st.pos == data.len);
    assert(st.scratch_pos <= scratch.len);

    // Emit Header Acknowledgment if we used dynamic refs
    if (ric > 0) {
        dec.?.emitHeaderAck(stream_id);
    }

    return count;
}

/// Where `decodeBlock` is in a field section, and what its references
/// resolve against.
const DecodeBlockState = struct {
    dec: ?*const QpackDecoder,
    data: []const u8,
    pos: usize,
    scratch: []u8,
    scratch_pos: usize = 0,
    budget: SectionBudget,
    ric: u64,
    base: u64,
};

/// Decode the field line at `st.pos` into `out`. False if the line produced
/// no field.
fn decodeBlockField(st: *DecodeBlockState, out: *Header) !bool {
    const data = st.data;
    const scratch = st.scratch;
    const first = data[st.pos];

    if (first & 0xc0 == 0xc0) {
        // Indexed static: 11NNNNNN
        const index = try decodeInteger(data, &st.pos, 6);
        if (index >= static_table.len) return error.InvalidIndex;
        const e = static_table[index];
        // One byte on the wire and no scratch: only the budget bounds these.
        try st.budget.take(e.name.len + e.value.len);
        out.* = .{ .name = e.name, .value = e.value };
    } else if (first & 0xc0 == 0x80) {
        // Indexed dynamic: 10NNNNNN (T=0, relative index from base)
        const rel_idx = try decodeInteger(data, &st.pos, 6);
        const entry = try (st.dec orelse return error.InvalidIndex).fieldRef(st.ric, relativeToAbsolute(st.base, rel_idx));
        // Copy name/value from dynamic entry into scratch
        const name = try st.budget.stash(entry.name, false, scratch, &st.scratch_pos);
        const value = try st.budget.stash(entry.value, false, scratch, &st.scratch_pos);
        out.* = .{ .name = name, .value = value };
    } else if (first & 0xc0 == 0x40) {
        try decodeBlockFieldNameRef(st, first, out);
    } else if (first & 0xe0 == 0x20) {
        // Literal with literal name: 001NHNNN
        const is_name_huffman = (first & 0x08) != 0;
        const name_len = try decodeInteger(data, &st.pos, 3);
        if (name_len > data.len - st.pos) return error.BufferTooShort;
        const name = try st.budget.stash(data[st.pos..][0..name_len], is_name_huffman, scratch, &st.scratch_pos);
        st.pos += name_len;
        const value = try st.budget.string(data, &st.pos, scratch, &st.scratch_pos);
        out.* = .{ .name = name, .value = value };
    } else if (first & 0xf0 == 0x10) {
        // Post-base indexed: 0001NNNN
        const post_idx = try decodeInteger(data, &st.pos, 4);
        const entry = try (st.dec orelse return error.InvalidIndex).fieldRef(st.ric, std.math.add(u64, st.base, post_idx) catch null);
        const name = try st.budget.stash(entry.name, false, scratch, &st.scratch_pos);
        const value = try st.budget.stash(entry.value, false, scratch, &st.scratch_pos);
        out.* = .{ .name = name, .value = value };
    } else if (first & 0xf0 == 0x00) {
        // Literal with post-base name ref: 0000NNNN
        const post_idx = try decodeInteger(data, &st.pos, 3);
        const entry = try (st.dec orelse return error.InvalidIndex).fieldRef(st.ric, std.math.add(u64, st.base, post_idx) catch null);
        const name = try st.budget.stash(entry.name, false, scratch, &st.scratch_pos);
        const value = try st.budget.string(data, &st.pos, scratch, &st.scratch_pos);
        out.* = .{ .name = name, .value = value };
    } else {
        st.pos += 1;
        return false;
    }
    return true;
}

fn decodeBlockFieldNameRef(st: *DecodeBlockState, first: u8, out: *Header) !void {
    assert(first & 0xc0 == 0x40);
    const data = st.data;
    const scratch = st.scratch;
    // Literal Field Line with Name Reference: 01NTNNNN (RFC 9204 §4.5.4)
    // N = never-indexed (bit 5), T = table type (bit 4): 1=static, 0=dynamic
    const is_static = (first & 0x10) != 0;
    if (is_static) {
        const index = try decodeInteger(data, &st.pos, 4);
        if (index >= static_table.len) return error.InvalidIndex;
        try st.budget.take(static_table[index].name.len);
        const value = try st.budget.string(data, &st.pos, scratch, &st.scratch_pos);
        out.* = .{
            .name = static_table[index].name,
            .value = value,
        };
    } else {
        const rel_idx = try decodeInteger(data, &st.pos, 4);
        const entry = try (st.dec orelse return error.InvalidIndex).fieldRef(st.ric, relativeToAbsolute(st.base, rel_idx));
        const name = try st.budget.stash(entry.name, false, scratch, &st.scratch_pos);
        const value = try st.budget.string(data, &st.pos, scratch, &st.scratch_pos);
        out.* = .{ .name = name, .value = value };
    }
}

/// Encode HTTP headers into a QPACK header block (static-only, no Huffman).
/// Returns the number of bytes written.
pub fn encodeHeaders(headers: []const Header, buf: []u8) !usize {
    var pos: usize = 0;

    // Required Insert Count = 0, Delta Base = 0 (static-only mode)
    // Encoded as two bytes: 0x00 0x00
    if (buf.len < 2) return error.BufferTooSmall;
    buf[0] = 0x00;
    buf[1] = 0x00;
    pos = 2;

    for (headers) |h| {
        if (findStaticMatch(h.name, h.value)) |match| {
            if (match.full_match) {
                // Indexed field line (static): 1TNNNNNN, T=1 for static
                // Pattern: 11NNNNNN (6-bit index)
                try encodeInteger(buf, &pos, match.index, 6, 0xc0);
            } else {
                // Literal with name reference (static): 0101NNNN
                // 4-bit index prefix, T=1 for static
                try encodeInteger(buf, &pos, match.index, 4, 0x50);
                try encodeString(buf, &pos, h.value);
            }
        } else {
            // Literal with literal name: 001NHNNN
            // N=0 (allow indexing), H=0 (no Huffman for name), 3-bit name length prefix
            // Name length is encoded in the first byte's lower 3 bits
            try encodeInteger(buf, &pos, h.name.len, 3, 0x20);
            try putBytes(buf, &pos, h.name);
            // Value length + value (7-bit prefix, H=0)
            try encodeString(buf, &pos, h.value);
        }
    }

    assert(pos >= 2);
    assert(pos <= buf.len);
    return pos;
}

/// Decode a QPACK header block into headers, resolving static-table
/// references only. Returns the number of headers decoded.
///
/// Names/values are copied into `scratch` and point there; they stay valid
/// only until the next decode using the same buffer. Size it `SCRATCH_SIZE`.
pub fn decodeHeaders(data: []const u8, headers_buf: []Header, scratch: []u8) !usize {
    if (data.len < 2) return error.BufferTooShort;

    var pos: usize = 0;
    var scratch_pos: usize = 0;

    // Required Insert Count — accept any value (we ignore dynamic table refs)
    _ = try decodeInteger(data, &pos, 8);

    // Delta Base (sign bit + value) — accept any value
    _ = try decodeInteger(data, &pos, 7);

    var count: usize = 0;

    while (pos < data.len) {
        if (count >= headers_buf.len) return error.TooManyHeaders;

        const pos_before = pos;
        if (try decodeHeadersField(data, &pos, scratch, &scratch_pos, &headers_buf[count])) {
            count += 1;
        }
        assert(pos > pos_before);
    }
    assert(pos == data.len);
    assert(scratch_pos <= scratch.len);

    return count;
}

/// Decode the field line at `pos` into `out`. False if it was skipped.
fn decodeHeadersField(
    data: []const u8,
    pos: *usize,
    scratch: []u8,
    scratch_pos: *usize,
    out: *Header,
) !bool {
    const first = data[pos.*];

    if (first & 0xc0 == 0xc0) {
        // Indexed field line (static): 11NNNNNN
        const index = try decodeInteger(data, pos, 6);
        if (index >= static_table.len) return error.InvalidIndex;
        out.* = .{
            .name = static_table[index].name,
            .value = static_table[index].value,
        };
        return true;
    } else if (first & 0xc0 == 0x40) {
        // Literal Field Line with Name Reference: 01NTNNNN (RFC 9204 §4.5.4)
        // N = never-indexed (bit 5), T = table type (bit 4): 1=static, 0=dynamic
        const is_static = (first & 0x10) != 0;
        const index = try decodeInteger(data, pos, 4);
        const value = try decodeString(data, pos, scratch, scratch_pos);
        if (is_static) {
            if (index >= static_table.len) return error.InvalidIndex;
            out.* = .{
                .name = static_table[index].name,
                .value = value,
            };
            return true;
        }
        // Dynamic refs (T=0): skip — value already consumed above
    } else if (first & 0xe0 == 0x20) {
        // Literal with literal name: 001NHNNN
        // H bit (bit 3) indicates Huffman for name, 3-bit name length prefix
        const is_name_huffman = (first & 0x08) != 0;
        const name_len = try decodeInteger(data, pos, 3);
        if (name_len > data.len - pos.*) return error.BufferTooShort;
        const name = try stashString(data[pos.*..][0..name_len], is_name_huffman, scratch, scratch_pos);
        pos.* += name_len;
        const value = try decodeString(data, pos, scratch, scratch_pos);
        out.* = .{
            .name = name,
            .value = value,
        };
        return true;
    } else if (first & 0x80 == 0x80) {
        // Indexed field line: 1TNNNNNN
        // T=0: dynamic table reference — skip (consume the integer)
        // T=1 already handled above (0xc0 check)
        _ = try decodeInteger(data, pos, 6);
    } else if (first & 0xf0 == 0x10) {
        // Post-base indexed (dynamic): 0001NNNN — skip
        _ = try decodeInteger(data, pos, 4);
    } else if (first & 0xf0 == 0x00) {
        // Literal with post-base name ref (dynamic): 0000NNNN — skip
        _ = try decodeInteger(data, pos, 3);
        _ = try decodeString(data, pos, scratch, scratch_pos);
    } else {
        // Unknown encoding pattern — skip byte
        pos.* += 1;
    }
    return false;
}

// Tests

// Tests run sequentially and never hold header slices across calls.
var test_scratch: [SCRATCH_SIZE]u8 = undefined;

test "decodeInteger rejects a continuation run that overflows" {
    // 0x7f opens a 7-bit-prefix integer at its maximum; every 0x80 after it
    // asks for another 7 bits, and the peer decides how many it sends.
    var data: [32]u8 = undefined;
    data[0] = 0x7f;
    @memset(data[1..], 0x80);

    var pos: usize = 0;
    try testing.expectError(error.IntegerTooLarge, decodeInteger(&data, &pos, 7));
}

test "encodeHeaders reports a buffer too small for the headers" {
    const headers = [_]Header{.{ .name = "x-custom", .value = "0123456789" }};
    var buf: [8]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, encodeHeaders(&headers, &buf));
}

test "QPACK: encode and decode indexed header" {
    var buf: [256]u8 = undefined;
    const headers = [_]Header{
        .{ .name = ":method", .value = "GET" }, // static index 17
        .{ .name = ":path", .value = "/" }, // static index 1
        .{ .name = ":scheme", .value = "https" }, // static index 23
    };

    const encoded_len = try encodeHeaders(&headers, &buf);
    try testing.expect(encoded_len > 2);

    var decoded: [16]Header = undefined;
    const count = try decodeHeaders(buf[0..encoded_len], &decoded, &test_scratch);
    try testing.expectEqual(@as(usize, 3), count);
    try testing.expectEqualStrings(":method", decoded[0].name);
    try testing.expectEqualStrings("GET", decoded[0].value);
    try testing.expectEqualStrings(":path", decoded[1].name);
    try testing.expectEqualStrings("/", decoded[1].value);
    try testing.expectEqualStrings(":scheme", decoded[2].name);
    try testing.expectEqualStrings("https", decoded[2].value);
}

test "QPACK: encode name reference with literal value" {
    var buf: [256]u8 = undefined;
    const headers = [_]Header{
        .{ .name = ":authority", .value = "example.com" }, // index 0, name match only
    };

    const encoded_len = try encodeHeaders(&headers, &buf);

    var decoded: [8]Header = undefined;
    const count = try decodeHeaders(buf[0..encoded_len], &decoded, &test_scratch);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqualStrings(":authority", decoded[0].name);
    try testing.expectEqualStrings("example.com", decoded[0].value);
}

test "QPACK: encode literal name and value" {
    var buf: [256]u8 = undefined;
    const headers = [_]Header{
        .{ .name = "x-custom", .value = "foobar" }, // no static match
    };

    const encoded_len = try encodeHeaders(&headers, &buf);

    var decoded: [8]Header = undefined;
    const count = try decodeHeaders(buf[0..encoded_len], &decoded, &test_scratch);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqualStrings("x-custom", decoded[0].name);
    try testing.expectEqualStrings("foobar", decoded[0].value);
}

test "QPACK: full GET request" {
    var buf: [512]u8 = undefined;
    const headers = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "user-agent", .value = "quic-zig/1.0" },
    };

    const encoded_len = try encodeHeaders(&headers, &buf);

    var decoded: [16]Header = undefined;
    const count = try decodeHeaders(buf[0..encoded_len], &decoded, &test_scratch);
    try testing.expectEqual(@as(usize, 5), count);

    try testing.expectEqualStrings(":method", decoded[0].name);
    try testing.expectEqualStrings("GET", decoded[0].value);
    try testing.expectEqualStrings(":scheme", decoded[1].name);
    try testing.expectEqualStrings("https", decoded[1].value);
    try testing.expectEqualStrings(":authority", decoded[2].name);
    try testing.expectEqualStrings("localhost", decoded[2].value);
    try testing.expectEqualStrings(":path", decoded[3].name);
    try testing.expectEqualStrings("/", decoded[3].value);
    try testing.expectEqualStrings("user-agent", decoded[4].name);
    try testing.expectEqualStrings("quic-zig/1.0", decoded[4].value);
}

test "QPACK: full 200 response" {
    var buf: [512]u8 = undefined;
    const headers = [_]Header{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "text/plain" },
        .{ .name = "content-length", .value = "5" },
    };

    const encoded_len = try encodeHeaders(&headers, &buf);

    var decoded: [16]Header = undefined;
    const count = try decodeHeaders(buf[0..encoded_len], &decoded, &test_scratch);
    try testing.expectEqual(@as(usize, 3), count);
    try testing.expectEqualStrings(":status", decoded[0].name);
    try testing.expectEqualStrings("200", decoded[0].value);
    try testing.expectEqualStrings("content-type", decoded[1].name);
    try testing.expectEqualStrings("text/plain", decoded[1].value);
    try testing.expectEqualStrings("content-length", decoded[2].name);
    try testing.expectEqualStrings("5", decoded[2].value);
}

test "QPACK: static table has 99 entries" {
    try testing.expectEqual(@as(usize, 99), static_table.len);
}

test "QPACK: integer encoding edge cases" {
    // Test encoding values that require multi-byte integer representation
    var buf: [16]u8 = undefined;
    var pos: usize = 0;

    // Value 63 with 6-bit prefix (exactly at boundary)
    try encodeInteger(&buf, &pos, 63, 6, 0xc0);
    try testing.expectEqual(@as(usize, 2), pos); // needs continuation

    // Decode it back
    var dpos: usize = 0;
    const val = try decodeInteger(&buf, &dpos, 6);
    try testing.expectEqual(@as(usize, 63), val);
}

// ── Dynamic Table Tests ────────────────────────────────────────────────

test "DynamicTable: insert and lookup" {
    var dt = DynamicTable{};
    dt.setCapacity(4096);

    try dt.insert(":authority", "example.com");
    try testing.expectEqual(@as(u64, 1), dt.insert_count);
    try testing.expectEqual(@as(usize, 1), dt.count);

    // Absolute index 0
    const entry = dt.get(0).?;
    try testing.expectEqualStrings(":authority", entry.name);
    try testing.expectEqualStrings("example.com", entry.value);
}

test "DynamicTable: multiple inserts and relative indexing" {
    var dt = DynamicTable{};
    dt.setCapacity(4096);

    try dt.insert(":authority", "example.com"); // abs 0
    try dt.insert("user-agent", "quic-zig/1.0"); // abs 1
    try dt.insert("content-type", "text/plain"); // abs 2

    try testing.expectEqual(@as(usize, 3), dt.count);

    // Relative from base=3: rel 0 = abs 2, rel 1 = abs 1, rel 2 = abs 0
    const e0 = dt.getRelative(3, 0).?;
    try testing.expectEqualStrings("content-type", e0.name);

    const e1 = dt.getRelative(3, 1).?;
    try testing.expectEqualStrings("user-agent", e1.name);

    const e2 = dt.getRelative(3, 2).?;
    try testing.expectEqualStrings(":authority", e2.name);
}

test "DynamicTable: eviction on capacity" {
    var dt = DynamicTable{};
    // Small capacity: only room for ~1-2 entries
    // ":authority" (10) + "example.com" (11) + 32 = 53 bytes
    dt.setCapacity(100);

    try dt.insert(":authority", "example.com"); // 53 bytes, abs 0
    try testing.expectEqual(@as(usize, 1), dt.count);

    try dt.insert("user-agent", "test"); // 10+4+32=46 bytes, abs 1
    // Total would be 53+46=99, fits in 100
    try testing.expectEqual(@as(usize, 2), dt.count);

    try dt.insert("x-custom", "value"); // 8+5+32=45 bytes, abs 2
    // 99+45=144 > 100, so oldest (abs 0) evicted, then 46+45=91 <= 100
    try testing.expectEqual(@as(usize, 2), dt.count);
    // abs 0 should be evicted
    try testing.expect(dt.get(0) == null);
    // abs 1 and 2 should exist
    try testing.expect(dt.get(1) != null);
    try testing.expect(dt.get(2) != null);
}

test "DynamicTable: entrySize calculation" {
    try testing.expectEqual(@as(usize, 42), computeEntrySize(":authority", ""));
    try testing.expectEqual(@as(usize, 53), computeEntrySize(":authority", "example.com"));
}

test "RIC: encode and decode roundtrip" {
    // maxEntries = 4096 / 32 = 128
    const max_entries: u64 = 128;

    // RIC = 0
    try testing.expectEqual(@as(u64, 0), encodeRequiredInsertCount(0, max_entries));

    // RIC = 1
    const encoded1 = encodeRequiredInsertCount(1, max_entries);
    try testing.expectEqual(@as(u64, 2), encoded1); // (1 % 256) + 1 = 2
    const decoded1 = try decodeRequiredInsertCount(encoded1, max_entries, 1);
    try testing.expectEqual(@as(u64, 1), decoded1);

    // RIC = 10
    const encoded10 = encodeRequiredInsertCount(10, max_entries);
    const decoded10 = try decodeRequiredInsertCount(encoded10, max_entries, 10);
    try testing.expectEqual(@as(u64, 10), decoded10);
}

test "QpackEncoder: repeated and new fields decode against a peer's dynamic table" {
    // A peer decoder that keeps a table, already holding entries of its own.
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    try decoder.processEncoderInstruction(&[_]u8{ 0x45, 'x', '-', 'n', 'e', 'w', 0x03, 'o', 'l', 'd' });

    var encoder = QpackEncoder{};
    const blocks = [_][]const Header{
        &.{
            .{ .name = "content-type", .value = "foo/bar" },
            .{ .name = "content-type", .value = "foo/bar" },
            .{ .name = "x-new", .value = "zzz" },
        },
        &.{
            .{ .name = "x-a", .value = &@as([100]u8, @splat('a')) },
            .{ .name = "x-b", .value = &@as([100]u8, @splat('b')) },
            .{ .name = "x-a", .value = &@as([100]u8, @splat('a')) },
        },
    };
    for (blocks) |headers| {
        var buf: [512]u8 = undefined;
        const len = try encoder.encode(headers, &buf);
        // Required Insert Count 0 and Delta Base 0: no dynamic references.
        try testing.expectEqualSlices(u8, &.{ 0x00, 0x00 }, buf[0..2]);

        var decoded: [8]Header = undefined;
        const count = try decoder.decode(buf[0..len], &decoded, &test_scratch, 0);
        try testing.expectEqual(headers.len, count);
        for (headers, decoded[0..count]) |want, got| {
            try testing.expectEqualStrings(want.name, got.name);
            try testing.expectEqualStrings(want.value, got.value);
        }
    }
    // Nothing for the decoder to acknowledge.
    try testing.expectEqual(@as(usize, 0), decoder.getInstructions().len);
}

test "QpackEncoder: acknowledgements of state it never created are errors" {
    var encoder = QpackEncoder{};
    // Stream Cancellation is fine: the peer may cancel any stream.
    try encoder.processDecoderInstruction(&[_]u8{0x44});
    // Section Acknowledgment for stream 4, Insert Count Increment of 1.
    try testing.expectError(error.QpackDecoderStreamError, encoder.processDecoderInstruction(&[_]u8{0x84}));
    try testing.expectError(error.QpackDecoderStreamError, encoder.processDecoderInstruction(&[_]u8{0x01}));
}

test "QpackDecoder: decode with dynamic refs" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    // Insert With Name Reference, static :authority (0) and user-agent (95).
    try decoder.processEncoderInstruction(&[_]u8{0xc0} ++ [_]u8{16} ++ "test.example.com");
    try decoder.processEncoderInstruction(&[_]u8{ 0xff, 95 - 63, 12 } ++ "quic-zig/1.0");

    // RIC 2 (encoded 3), Base 2: static :method GET, then relative 1 and 0.
    var decoded: [16]Header = undefined;
    const count = try decoder.decode(&[_]u8{ 0x03, 0x00, 0xd1, 0x81, 0x80 }, &decoded, &test_scratch, 4);
    try testing.expectEqual(@as(usize, 3), count);
    try testing.expectEqualStrings(":method", decoded[0].name);
    try testing.expectEqualStrings("GET", decoded[0].value);
    try testing.expectEqualStrings(":authority", decoded[1].name);
    try testing.expectEqualStrings("test.example.com", decoded[1].value);
    try testing.expectEqualStrings("user-agent", decoded[2].name);
    try testing.expectEqualStrings("quic-zig/1.0", decoded[2].value);

    // Section Acknowledgment for stream 4.
    try testing.expectEqualSlices(u8, &.{0x84}, decoder.getInstructions());
}

test "QpackDecoder: process Set Capacity instruction" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096); // local max

    // Encoder sends Set Capacity: 001XXXXX with value 2048
    var instr_buf: [16]u8 = undefined;
    var pos: usize = 0;
    try encodeInteger(&instr_buf, &pos, 2048, 5, 0x20);

    try decoder.processEncoderInstruction(instr_buf[0..pos]);
    try testing.expectEqual(@as(usize, 2048), decoder.dynamic.capacity);
}

test "decodeHeaders: truncated prefix" {
    // Only 1 byte — prefix requires ≥2 bytes (RIC + Delta Base)
    var decoded: [4]Header = undefined;
    const r0 = decodeHeaders(&[_]u8{}, &decoded, &test_scratch);
    try testing.expectError(error.BufferTooShort, r0);

    const r1 = decodeHeaders(&[_]u8{0x00}, &decoded, &test_scratch);
    try testing.expectError(error.BufferTooShort, r1);
}

test "decodeHeaders: invalid static index" {
    // Indexed static (11NNNNNN) with index 99 is invalid (table is 0..98).
    // Encoding: prefix 0x00 0x00, then 11_111111 (=0x3f, index 63+continuation)
    // so we build one directly with a 6-bit value == 99 (valid range end),
    // and another with 100 (invalid).
    var decoded: [4]Header = undefined;

    // index = 100: 11 prefix + 6-bit 0x3f=63 + continuation byte 100-63=37
    const bad = [_]u8{ 0x00, 0x00, 0xff, 37 };
    try testing.expectError(error.InvalidIndex, decodeHeaders(&bad, &decoded, &test_scratch));
}

test "decodeHeaders: truncated literal value length" {
    // 001NHNNN literal-with-literal-name: 001_0_0001 name_len=1,
    // then claim name="x", then value length varint truncated.
    var decoded: [4]Header = undefined;
    // 7-bit length prefix continuation marker with no following byte:
    const bad = [_]u8{ 0x00, 0x00, 0x21, 'x', 0xff };
    const r = decodeHeaders(&bad, &decoded, &test_scratch);
    try testing.expect(std.meta.isError(r));
}

test "decodeHeaders: TooManyHeaders when buffer too small" {
    // Encode 5 headers but decode with a 3-slot buffer.
    var encode_buf: [256]u8 = undefined;
    const headers = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":status", .value = "200" },
    };
    const enc_len = try encodeHeaders(&headers, &encode_buf);

    var decoded: [3]Header = undefined;
    try testing.expectError(error.TooManyHeaders, decodeHeaders(encode_buf[0..enc_len], &decoded, &test_scratch));
}

test "QpackDecoder: Insert Count Increment of 0 is a stream error" {
    // RFC 9204 §4.4.3: decoder MUST treat increment=0 as QPACK_DECODER_STREAM_ERROR.
    // processDecoderInstruction is on the encoder side (it processes messages FROM
    // the peer's decoder). Instruction 00xxxxxx with value 0 = 0x00.
    var encoder = QpackEncoder{};
    try testing.expectError(
        error.QpackDecoderStreamError,
        encoder.processDecoderInstruction(&[_]u8{0x00}),
    );
}

test "QpackDecoder: Set Capacity above local max is rejected" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(1024); // local max = 1024

    // Encoder instruction "Set Dynamic Table Capacity" with value 2048:
    // 001 prefix, 5-bit prefix = 31 marker, then continuation for 2048-31=2017.
    var buf: [16]u8 = undefined;
    var pos: usize = 0;
    try encodeInteger(&buf, &pos, 2048, 5, 0x20);

    try testing.expectError(
        error.CapacityExceeded,
        decoder.processEncoderInstruction(buf[0..pos]),
    );
}

test "QpackDecoder: invalid dynamic name reference" {
    // Decoder with empty dynamic table. Encode a field-line that references
    // dynamic-name index 0 (which doesn't exist).
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);

    // Prefix: RIC=1 (encoded via encodeRIC), Delta Base=0. We need a block
    // whose RIC decode advances past the table. Forge a block claiming RIC=0
    // (so dynamic refs fail), then literal-with-dynamic-name-ref (01N0NNNN),
    // index 0, value="x".
    // bytes: 0x00 (RIC=0), 0x00 (delta base=0), 0x40 (01 000000 → dynamic ref idx 0),
    // then value string: 0x01 'x'
    const bad = [_]u8{ 0x00, 0x00, 0x40, 0x01, 'x' };
    var out: [4]Header = undefined;
    try testing.expectError(error.InvalidIndex, decoder.decode(&bad, &out, &test_scratch, 0));
}

test "decodeHeaders: empty block (prefix only)" {
    // Valid: RIC=0, Delta Base=0, no fields → 0 headers.
    var decoded: [4]Header = undefined;
    const count = try decodeHeaders(&[_]u8{ 0x00, 0x00 }, &decoded, &test_scratch);
    try testing.expectEqual(@as(usize, 0), count);
}

test "decodeHeaders: literal with zero-length name and value" {
    // 001_0_0000 → literal name, H=0, name_len=0; then value length=0.
    // Encoded: prefix (00,00) + 0x20 (literal name, len=0) + 0x00 (value len=0).
    var decoded: [4]Header = undefined;
    const input = [_]u8{ 0x00, 0x00, 0x20, 0x00 };
    const count = try decodeHeaders(&input, &decoded, &test_scratch);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqualStrings("", decoded[0].name);
    try testing.expectEqualStrings("", decoded[0].value);
}

test "DynamicTable: setCapacity(0) evicts everything" {
    var dt = DynamicTable{};
    dt.setCapacity(4096);
    try dt.insert(":authority", "example.com");
    try dt.insert("user-agent", "quic-zig/1.0");
    try testing.expectEqual(@as(usize, 2), dt.count);

    dt.setCapacity(0);
    try testing.expectEqual(@as(usize, 0), dt.count);
    try testing.expectEqual(@as(usize, 0), dt.size);
}

test "DynamicTable: insert entry larger than capacity fails" {
    var dt = DynamicTable{};
    dt.setCapacity(64); // small

    // 50-byte name+value+32 = 82 > 64 → EntryTooLarge
    const big_name = &@as([40]u8, @splat('x'));
    try testing.expectError(
        error.EntryTooLarge,
        dt.insert(big_name, "value"),
    );
}

test "DynamicTable: capacity is the only size limit" {
    var dt = DynamicTable{};
    dt.setCapacity(DynamicTable.MAX_CAPACITY);

    // Names and values used to be capped at 128 and 512 bytes by their inline
    // buffers, so a long-but-legal header could not be indexed at all.
    const long_name = &@as([200]u8, @splat('x'));
    const long_value = &@as([600]u8, @splat('v'));
    try dt.insert(long_name, long_value);
    const e = dt.get(0).?;
    try testing.expectEqualStrings(long_name, e.name);
    try testing.expectEqualStrings(long_value, e.value);

    // What does not fit in the capacity is still rejected.
    try testing.expectError(error.EntryTooLarge, dt.insert("n", &@as([DynamicTable.MAX_CAPACITY]u8, @splat('v'))));
}

test "DynamicTable: arena is reused as entries are evicted" {
    var dt = DynamicTable{};
    dt.setCapacity(DynamicTable.MAX_CAPACITY);

    // Churn far more content than the arena holds, forcing repeated eviction
    // and compaction, and check the survivors stay intact throughout.
    var buf: [64]u8 = undefined;
    var i: usize = 0;
    while (i < 500) : (i += 1) {
        const name = try std.fmt.bufPrint(&buf, "header-{d}", .{i});
        var vbuf: [200]u8 = undefined;
        const value = try std.fmt.bufPrint(&vbuf, "value-{d}-{s}", .{ i, &@as([100]u8, @splat('p')) });
        try dt.insert(name, value);

        // The newest entry must always read back exactly.
        const newest = dt.get(dt.insert_count - 1).?;
        try testing.expectEqualStrings(name, newest.name);
        try testing.expectEqualStrings(value, newest.value);
        try testing.expect(dt.size <= dt.capacity);
        try testing.expect(dt.used <= DynamicTable.MAX_CAPACITY);
    }

    // Every entry still counted must decode to something well-formed.
    const oldest = dt.insert_count - dt.count;
    var k = oldest;
    while (k < dt.insert_count) : (k += 1) {
        const e = dt.get(k).?;
        try testing.expect(std.mem.startsWith(u8, e.name, "header-"));
        try testing.expect(std.mem.startsWith(u8, e.value, "value-"));
    }
}

test "DynamicTable: capacity beyond the arena is clamped, not trusted" {
    var dt = DynamicTable{};
    dt.setCapacity(1 << 30);
    try testing.expectEqual(DynamicTable.MAX_CAPACITY, dt.capacity);

    // Filling a clamped table must not run past the descriptor ring.
    var i: usize = 0;
    while (i < DynamicTable.MAX_CAPACITY / 32 + 50) : (i += 1) {
        dt.insert("n", "v") catch break;
        try testing.expect(dt.count <= DynamicTable.MAX_CAPACITY / 32);
    }
}

test "an encoder-stream Duplicate copies an entry out of the arena it writes to" {
    // RFC 9204 4.3.4: Duplicate names an entry the table already holds, so
    // insert() is handed a slice of the arena it is about to write into. Here
    // the duplicate does not fit alongside the original, so inserting it
    // evicts the original first — and the arena offset resets to where the
    // bytes being read from live. Source and destination are then the same
    // address, which is an aliasing @memcpy and, once compaction is in play,
    // one entry's bytes filed under another's name.
    var dec = QpackDecoder{};
    dec.setCapacity(4096);

    // Set Dynamic Table Capacity (001XXXXX, 5-bit prefix) to 41 — exactly one
    // "name"/"value" entry, 9 bytes of content plus the RFC's 32 of overhead.
    try dec.processEncoderInstruction(&[_]u8{ 0x20 | 31, 10 });
    try testing.expectEqual(@as(usize, 41), dec.dynamic.capacity);

    // Insert With Literal Name: 01H0NNNN, 5-bit name length, then a string.
    try dec.processEncoderInstruction(&[_]u8{
        0x40 | 4, 'n', 'a', 'm', 'e',
        5,        'v', 'a', 'l', 'u',
        'e',
    });
    try testing.expectEqual(@as(usize, 1), dec.dynamic.count);

    // Duplicate the newest entry, repeatedly — each one evicts the one it copies.
    for (0..4) |_| {
        try dec.processEncoderInstruction(&[_]u8{0x00});

        const newest = dec.dynamic.get(dec.dynamic.insert_count - 1) orelse
            return error.TestUnexpectedResult;
        try testing.expectEqualStrings("name", newest.name);
        try testing.expectEqualStrings("value", newest.value);
    }
    try testing.expectEqual(@as(u64, 5), dec.dynamic.insert_count);
}

test "QpackEncoder: header blocks past 4 KiB round-trip" {
    var encoder = QpackEncoder{};
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);

    var headers: [100]Header = undefined;
    headers[0] = .{ .name = ":status", .value = "200" };
    headers[1] = .{ .name = "cookie", .value = &@as([6000]u8, @splat('a')) };
    headers[2] = .{ .name = "set-cookie", .value = &@as([3000]u8, @splat('b')) };
    for (headers[3..]) |*h| h.* = .{ .name = "x-filler", .value = "some value" };

    const buf = try testing.allocator.alloc(u8, maxEncodedLen(&headers));
    defer testing.allocator.free(buf);
    const len = try encoder.encode(&headers, buf);
    try testing.expect(len > 9000);

    var decoded: [128]Header = undefined;
    const count = try decoder.decode(buf[0..len], &decoded, &test_scratch, 0);
    try testing.expectEqual(headers.len, count);
    for (headers, decoded[0..count]) |want, got| {
        try testing.expectEqualStrings(want.name, got.name);
        try testing.expectEqualStrings(want.value, got.value);
    }
}

// Encoder instructions for a decoder whose peer has set a 4096-byte table.
const set_capacity_4096 = [_]u8{ 0x3f, 0xe1, 0x1f };

test "QpackDecoder: a literal name length near usize max is rejected, not wrapped" {
    // 001NHNNN with a name length of maxInt(usize): pos + len would wrap.
    const block = [_]u8{ 0x00, 0x00, 0x27, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
    var decoder = QpackDecoder{};
    var out: [8]Header = undefined;
    try testing.expectError(error.BufferTooShort, decoder.decode(&block, &out, &test_scratch, 0));
    try testing.expectError(error.BufferTooShort, decodeHeaders(&block, &out, &test_scratch));
}

test "QpackDecoder: an encoder-stream literal name length near usize max is rejected" {
    // 01HXXXXX Insert With Literal Name, same wrapping length.
    const instr = [_]u8{ 0x5f, 0xe0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    try testing.expectError(error.EntryTooLarge, decoder.processEncoderInstruction(&instr));
}

test "QpackDecoder: encoder instructions split at every byte are applied once complete" {
    // Set Capacity, Insert With Literal Name, Insert With static Name
    // Reference (:authority) with a two-byte value length, Duplicate.
    const long_value = &@as([200]u8, @splat('v'));
    const stream = set_capacity_4096 ++
        [_]u8{ 0x43, 'k', 'e', 'y', 0x05 } ++ "value".* ++
        [_]u8{ 0xc0, 0x7f, 200 - 127 } ++ long_value.* ++
        [_]u8{0x00};
    // Stream offsets at which each insert completes.
    const done_at = [_]usize{ 3 + 10, 3 + 10 + 3 + 200, stream.len };

    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    for (0..stream.len) |i| {
        try decoder.processEncoderInstruction(stream[i..][0..1]);
        var want: u64 = 0;
        for (done_at) |d| if (i + 1 >= d) {
            want += 1;
        };
        try testing.expectEqual(want, decoder.dynamic.insert_count);
    }
    try testing.expectEqualStrings("key", decoder.dynamic.get(0).?.name);
    try testing.expectEqualStrings("value", decoder.dynamic.get(0).?.value);
    try testing.expectEqualStrings(":authority", decoder.dynamic.get(1).?.name);
    try testing.expectEqualStrings(long_value, decoder.dynamic.get(1).?.value);
    try testing.expectEqualStrings(long_value, decoder.dynamic.get(2).?.value);

    // Split in two anywhere, the same table results.
    for (1..stream.len) |cut| {
        var d = QpackDecoder{};
        d.setCapacity(4096);
        try d.processEncoderInstruction(stream[0..cut]);
        try d.processEncoderInstruction(stream[cut..]);
        try testing.expectEqual(@as(u64, 3), d.dynamic.insert_count);
    }
}

test "QpackDecoder: a split instruction that outgrows the table is rejected before it arrives" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    // Insert With Literal Name, name length 5000: two bytes in, already too large.
    try testing.expectError(error.EntryTooLarge, decoder.processEncoderInstruction(&[_]u8{ 0x5f, 0xe9, 0x26 }));
}

test "QpackEncoder: decoder instructions split at every byte" {
    var encoder = QpackEncoder{};
    // Stream Cancellation for stream 200 (6-bit prefix, then 137 = 0x89 0x01).
    for ([_]u8{ 0x7f, 0x89, 0x01 }) |b| try encoder.processDecoderInstruction(&[_]u8{b});
    try testing.expectEqual(@as(usize, 0), encoder.pending.len);
    // A Section Acknowledgment is still an error, once complete.
    try encoder.processDecoderInstruction(&[_]u8{0xff});
    try testing.expectError(error.QpackDecoderStreamError, encoder.processDecoderInstruction(&[_]u8{0x01}));
}

test "QpackDecoder: a negative Delta Base reaching below zero is rejected" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    try decoder.processEncoderInstruction(&[_]u8{ 0x41, 'n', 0x01, 'v' });
    var out: [8]Header = undefined;
    // RIC 1 (encoded 2), sign set, Delta Base 1: Base = 1 - 1 - 1.
    try testing.expectError(error.InvalidBase, decoder.decode(&[_]u8{ 0x02, 0x81, 0xd1 }, &out, &test_scratch, 0));
    // Delta Base 0 is the smallest legal negative one: Base = 0.
    const n = try decoder.decode(&[_]u8{ 0x02, 0x80, 0x10 }, &out, &test_scratch, 0);
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqualStrings("n", out[0].name);
    try testing.expectEqualStrings("v", out[0].value);
}

test "QpackDecoder: a Delta Base or post-base index that overflows is rejected" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    try decoder.processEncoderInstruction(&[_]u8{ 0x41, 'n', 0x01, 'v' });
    var out: [8]Header = undefined;

    // RIC 1, positive Delta Base of maxInt(u64).
    const big_base = [_]u8{ 0x02, 0x7f, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0xc0 | 17 };
    try testing.expectError(error.InvalidBase, decoder.decode(&big_base, &out, &test_scratch, 0));

    // RIC 1, Base 1, post-base index of maxInt(u64): Base + index wraps to 0.
    const big_post = [_]u8{ 0x02, 0x00, 0x1f, 0xf0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
    try testing.expectError(error.InvalidIndex, decoder.decode(&big_post, &out, &test_scratch, 0));
}

test "QpackDecoder: a reference at or past Required Insert Count is rejected" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    try decoder.processEncoderInstruction(&[_]u8{ 0x41, 'a', 0x01, '1' });
    try decoder.processEncoderInstruction(&[_]u8{ 0x41, 'b', 0x01, '2' });
    var out: [8]Header = undefined;
    // RIC 1, Base 1, post-base index 0 = absolute 1: in the table, but not
    // covered by the block's Required Insert Count.
    try testing.expectError(error.InvalidIndex, decoder.decode(&[_]u8{ 0x02, 0x00, 0x10 }, &out, &test_scratch, 0));
}

test "QpackDecoder: Required Insert Count wraps at the advertised capacity, not the current one" {
    // RFC 9204 4.5.1.1: MaxEntries comes from the capacity we advertised. The
    // encoder's smaller table made a valid prefix decode wrong, or not at all.
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&[_]u8{ 0x3f, 0x61 }); // capacity 128: 4 entries
    for (0..9) |i| {
        try decoder.processEncoderInstruction(&[_]u8{ 0x41, 'a' + @as(u8, @intCast(i)), 0x01, '1' });
    }
    var out: [8]Header = undefined;
    // RIC 9 encodes as 9 % (2 * 128) + 1; Base 9, relative 0 = the ninth insert.
    try testing.expectEqual(@as(usize, 1), try decoder.decode(&[_]u8{ 0x0a, 0x00, 0x80 }, &out, &test_scratch, 0));
    try testing.expectEqualStrings("i", out[0].name);
}

test "QpackDecoder: one-byte Duplicates can't each cost a table's worth of copying" {
    // A Duplicate of a near-capacity entry copied it whole, so a thousand
    // bytes of encoder stream bought megabytes of memcpy.
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    var big: [4000]u8 = undefined;
    var pos: usize = 0;
    big[0] = 0x41;
    big[1] = 'n';
    pos = 2;
    try encodeInteger(&big, &pos, 3900, 7, 0);
    @memset(big[pos..][0..3900], 'v');
    try decoder.processEncoderInstruction(big[0 .. pos + 3900]);

    const dups: [1000]u8 = @splat(0x00);
    try testing.expectError(error.ExcessiveLoad, decoder.processEncoderInstruction(&dups));
    // A few, as an encoder refreshing entries sends them, are fine.
    var d2 = QpackDecoder{};
    d2.setCapacity(4096);
    try d2.processEncoderInstruction(&set_capacity_4096);
    try d2.processEncoderInstruction(big[0 .. pos + 3900]);
    try d2.processEncoderInstruction(dups[0..1]);
}

test "QpackDecoder: a prefix without its Delta Base byte is rejected" {
    var decoder = QpackDecoder{};
    var out: [8]Header = undefined;
    // A two-byte Required Insert Count uses up the block.
    try testing.expectError(error.BufferTooShort, decoder.decode(&[_]u8{ 0xff, 0x01 }, &out, &test_scratch, 0));
}

test "QpackDecoder: encoder-stream name references and Duplicate index relatively" {
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    try decoder.processEncoderInstruction(&[_]u8{ 0x41, 'a', 0x01, '1' }); // abs 0
    try decoder.processEncoderInstruction(&[_]u8{ 0x41, 'b', 0x01, '2' }); // abs 1

    // Insert With Name Reference, dynamic, relative 1 = abs 0 ("a").
    try decoder.processEncoderInstruction(&[_]u8{ 0x80 | 1, 0x01, '3' });
    const named = decoder.dynamic.get(2).?;
    try testing.expectEqualStrings("a", named.name);
    try testing.expectEqualStrings("3", named.value);

    // Duplicate relative 2 = abs 0 ("a: 1").
    try decoder.processEncoderInstruction(&[_]u8{0x02});
    const dup = decoder.dynamic.get(3).?;
    try testing.expectEqualStrings("a", dup.name);
    try testing.expectEqualStrings("1", dup.value);

    // Relative 4 is past the oldest entry.
    try testing.expectError(error.InvalidIndex, decoder.processEncoderInstruction(&[_]u8{0x04}));
}

test "QpackDecoder: Huffman strings decoding past 4 KiB fit in scratch" {
    const cookie = "session=" ++ &@as([5000]u8, @splat('a'));
    const name = "x-" ++ &@as([4200]u8, @splat('n'));
    var block: [SCRATCH_SIZE]u8 = undefined;
    var pos: usize = 2;
    block[0] = 0x00;
    block[1] = 0x00;

    var huff: [8192]u8 = undefined;
    // Literal with static name ref (cookie = 5), Huffman value.
    var n = try huffman.encode(cookie, &huff);
    try encodeInteger(&block, &pos, 5, 4, 0x50);
    try encodeInteger(&block, &pos, n, 7, 0x80);
    try putBytes(&block, &pos, huff[0..n]);
    // Literal with literal name, Huffman name and plain value.
    n = try huffman.encode(name, &huff);
    try encodeInteger(&block, &pos, n, 3, 0x28);
    try putBytes(&block, &pos, huff[0..n]);
    try encodeString(&block, &pos, "v");

    var out: [4]Header = undefined;
    var decoder = QpackDecoder{};
    try testing.expectEqual(@as(usize, 2), try decoder.decode(block[0..pos], &out, &test_scratch, 0));
    try testing.expectEqualStrings("cookie", out[0].name);
    try testing.expectEqualStrings(cookie, out[0].value);
    try testing.expectEqualStrings(name, out[1].name);
    try testing.expectEqualStrings("v", out[1].value);

    try testing.expectEqual(@as(usize, 2), try decodeHeaders(block[0..pos], &out, &test_scratch));
    try testing.expectEqualStrings(cookie, out[0].value);
    try testing.expectEqualStrings(name, out[1].name);

    // A section larger than the scratch it decodes into is too large.
    var small: [4096]u8 = undefined;
    try testing.expectError(error.FieldSectionTooLarge, decoder.decode(block[0..pos], &out, &small, 0));
}

test "QpackDecoder: references to one large entry stop at the field section limit" {
    // FoxIO's "header accordion": one 4 KiB insert, then one-byte references
    // that each copy the whole entry out.
    var decoder = QpackDecoder{};
    decoder.setCapacity(4096);
    try decoder.processEncoderInstruction(&set_capacity_4096);
    var insert: [4100]u8 = undefined;
    var ipos: usize = 0;
    try encodeInteger(&insert, &ipos, 1, 5, 0x40);
    try putByte(&insert, &ipos, 'x');
    try encodeString(&insert, &ipos, &@as([4000]u8, @splat('a')));
    try decoder.processEncoderInstruction(insert[0..ipos]);

    // RIC 1, Base 1, then Indexed Field Line relative 0 over and over.
    var block: [2 + 1000]u8 = undefined;
    block[0] = 0x02;
    block[1] = 0x00;
    @memset(block[2..], 0x80);
    var out: [1000]Header = undefined;
    // Four copies are 4 * (1 + 4000 + 32) = 16132 bytes; a fifth crosses SCRATCH_SIZE.
    try testing.expectEqual(@as(usize, 4), try decoder.decode(block[0..6], &out, &test_scratch, 0));
    try testing.expectError(error.FieldSectionTooLarge, decoder.decode(block[0..7], &out, &test_scratch, 0));
    try testing.expectError(error.FieldSectionTooLarge, decoder.decode(&block, &out, &test_scratch, 0));
}

test "QpackDecoder: each field line costs its name, its value and 32 bytes" {
    // Static index 58 is one byte on the wire and needs no scratch, so only
    // the RFC 9114 4.2.2 measure can bound a section of them.
    const e = static_table[58];
    const fit = SCRATCH_SIZE / (e.name.len + e.value.len + ENTRY_OVERHEAD);
    var block: [2 + fit + 1]u8 = undefined;
    block[0] = 0x00;
    block[1] = 0x00;
    @memset(block[2..], 0xc0 | 58);
    var out: [fit + 1]Header = undefined;
    var decoder = QpackDecoder{};
    try testing.expectEqual(fit, try decoder.decode(block[0 .. 2 + fit], &out, &test_scratch, 0));
    try testing.expectError(error.FieldSectionTooLarge, decoder.decode(&block, &out, &test_scratch, 0));
}

test "QpackDecoder: a literal is not decoded past the field section limit" {
    var decoder = QpackDecoder{};
    var out: [4]Header = undefined;
    var block: [512]u8 = undefined;
    block[0] = 0x00;
    block[1] = 0x00;

    // Plain: "x" and 80 bytes fit 100 bytes of scratch, not with the 32.
    var pos: usize = 2;
    try encodeInteger(&block, &pos, 1, 3, 0x20);
    try putByte(&block, &pos, 'x');
    try encodeString(&block, &pos, &@as([80]u8, @splat('v')));
    var scratch: [150]u8 = undefined;
    try testing.expectError(error.FieldSectionTooLarge, decoder.decode(block[0..pos], &out, scratch[0..100], 0));
    try testing.expectEqual(@as(usize, 1), try decoder.decode(block[0..pos], &out, scratch[0..113], 0));

    // Huffman: 200 bytes from 125 on the wire. Decoding stops where the
    // budget does, short of the end of the scratch.
    var huff: [256]u8 = undefined;
    const n = try huffman.encode(&@as([200]u8, @splat('a')), &huff);
    pos = 2;
    try encodeInteger(&block, &pos, 0, 4, 0x50); // :authority
    try encodeInteger(&block, &pos, n, 7, 0x80);
    try putBytes(&block, &pos, huff[0..n]);
    @memset(&scratch, 0xee);
    try testing.expectError(error.FieldSectionTooLarge, decoder.decode(block[0..pos], &out, &scratch, 0));
    const left = scratch.len - ENTRY_OVERHEAD - ":authority".len;
    try testing.expect(std.mem.allEqual(u8, scratch[left..], 0xee));
}
