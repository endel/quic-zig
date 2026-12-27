const std = @import("std");
const Allocator = std.mem.Allocator;
const testing = std.testing;

const flow_control = @import("flow_control.zig");
const Frame = @import("frame.zig").Frame;
const limits = @import("limits.zig");
const ranges = @import("ranges.zig");
const MAX_VARINT = @import("packet.zig").MAX_VARINT;

/// Stream ID encoding per RFC 9000 Section 2.1:
///   Bit 0: initiator (0 = client, 1 = server)
///   Bit 1: directionality (0 = bidirectional, 1 = unidirectional)
pub const StreamType = enum(u2) {
    client_bidi = 0b00,
    server_bidi = 0b01,
    client_uni = 0b10,
    server_uni = 0b11,
};

/// Returns the type of a stream from its ID.
pub fn streamType(stream_id: u64) StreamType {
    return @fromBackingInt(@intCast(@as(u2, @truncate(stream_id))));
}

/// Returns true if the stream is bidirectional.
pub fn isBidi(stream_id: u64) bool {
    return (stream_id & 0x02) == 0;
}

/// Returns true if the stream was initiated by the client.
pub fn isClient(stream_id: u64) bool {
    return (stream_id & 0x01) == 0;
}

/// Returns true if the stream was locally initiated.
pub fn isLocal(stream_id: u64, is_server: bool) bool {
    const server_initiated = (stream_id & 0x01) != 0;
    return server_initiated == is_server;
}

/// Gap-based frame sorter for out-of-order reassembly of stream data.
/// Tracks received byte ranges and returns contiguous data starting from read_pos.
pub const FrameSorter = struct {
    /// One buffered run of stream bytes.
    pub const Chunk = struct {
        offset: u64,
        data: []const u8,
        /// The allocation behind `data` when it has room to grow at either
        /// end; empty when it is exactly `data`.
        buf: []u8 = &.{},

        fn end(self: Chunk) u64 {
            return self.offset + self.data.len;
        }

        fn allocation(self: Chunk) []u8 {
            return if (self.buf.len > 0) self.buf else @constCast(self.data);
        }

        /// Room in front of `data`.
        fn head(self: Chunk) usize {
            return @intFromPtr(self.data.ptr) - @intFromPtr(self.allocation().ptr);
        }
    };

    /// A piece that abuts a neighbouring chunk is merged into it up to this
    /// size instead of kept on its own. Unread contiguous data — a paused
    /// consumer, a window's worth in flight, reordered or not — then costs a
    /// handful of chunks rather than one per frame: adjacent chunks always
    /// sum past it, so a contiguous run of n bytes holds at most
    /// 2n / MAX_COALESCED + 1 chunks.
    ///
    /// At the allocator's largest pooled size: past it every chunk is its own
    /// mmap, faulted in and unmapped again within one read.
    const MAX_COALESCED: usize = 32 * 1024;

    /// Chunk slots a drained sorter keeps; in-order delivery never needs more.
    const RETAINED_CHUNKS: usize = 64;

    allocator: Allocator,

    /// Buffered data chunks, sorted ascending by offset and never overlapping.
    /// Sorted order is what keeps overlap resolution to a binary-search probe
    /// of the neighbouring run; a hash map has to scan every chunk instead,
    /// which goes quadratic under the reordering of RFC 9000 21.7.
    chunks: std.ArrayList(Chunk),

    /// Next offset to be read by the application.
    read_pos: u64 = 0,

    /// The final offset (set when FIN is received).
    fin_offset: ?u64 = null,

    /// Highest byte offset ever buffered. Maintained incrementally to avoid
    /// scanning all chunks on every push().
    highest_buffered: u64 = 0,

    /// Neighbouring chunks that do not abut: the holes between them. The
    /// reassembly cap is on holes, not chunks, since contiguous data costs
    /// chunks too (see MAX_COALESCED).
    breaks: usize = 0,

    pub fn init(allocator: Allocator) FrameSorter {
        return .{
            .allocator = allocator,
            .chunks = .empty,
        };
    }

    pub fn deinit(self: *FrameSorter) void {
        for (self.chunks.items) |c| self.allocator.free(c.allocation());
        self.chunks.deinit(self.allocator);
    }

    /// Copies up to `out.len` contiguous bytes from the read position into
    /// `out` without consuming them; returns how many there were.
    pub fn peek(self: *const FrameSorter, out: []u8) usize {
        var n: usize = 0;
        var pos = self.read_pos;
        for (self.chunks.items) |c| {
            if (n == out.len or c.offset > pos) break;
            if (c.end() <= pos) continue;
            const skip: usize = @intCast(pos - c.offset);
            const take = @min(out.len - n, c.data.len - skip);
            @memcpy(out[n..][0..take], c.data[skip..][0..take]);
            n += take;
            pos += take;
        }
        return n;
    }

    /// Frees the buffered data, keeping the offsets it reached.
    pub fn discard(self: *FrameSorter) void {
        for (self.chunks.items) |c| self.allocator.free(c.allocation());
        self.chunks.clearAndFree(self.allocator);
        self.breaks = 0;
    }

    /// Index of the first chunk ending after `pos`, or `items.len` if none is.
    fn lowerBound(self: *const FrameSorter, pos: u64) usize {
        var lo: usize = 0;
        var hi: usize = self.chunks.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.chunks.items[mid].end() <= pos) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// Holes in the buffered data: between chunks, plus the one in front of
    /// the first chunk when it starts past `read_pos`.
    pub fn holes(self: *const FrameSorter) usize {
        const items = self.chunks.items;
        return self.breaks + @intFromBool(items.len > 0 and items[0].offset > self.read_pos);
    }

    /// RFC 9000 21.7: a peer that withholds every other byte pins one chunk
    /// per hole, so the tracking structure needs a ceiling of its own.
    fn checkHoles(self: *const FrameSorter) error{TooManyChunks}!void {
        if (self.holes() > limits.max_reassembly_chunks) return error.TooManyChunks;
    }

    /// Chunks are non-empty, sorted, disjoint, at or past `read_pos`, and
    /// `breaks` matches a full recount. For tests and the fuzzer.
    pub fn isConsistent(self: *const FrameSorter) bool {
        const items = self.chunks.items;
        var n: usize = 0;
        for (items, 0..) |c, k| {
            if (c.data.len == 0 or c.offset < self.read_pos) return false;
            if (c.end() > self.highest_buffered) return false;
            if (k > 0) {
                if (items[k - 1].end() > c.offset) return false;
                if (items[k - 1].end() != c.offset) n += 1;
            }
        }
        return n == self.breaks;
    }

    /// Breaks between chunks from `from` through the last chunk starting at or
    /// before `upto`.
    fn breaksIn(self: *const FrameSorter, from: usize, upto: u64) usize {
        const items = self.chunks.items;
        var n: usize = 0;
        var m = from + 1;
        while (m < items.len and items[m].offset <= upto) : (m += 1) {
            if (items[m - 1].end() != items[m].offset) n += 1;
        }
        return n;
    }

    /// Return the highest byte offset buffered (or read_pos if no chunks).
    pub fn highestReceived(self: *const FrameSorter) u64 {
        return @max(self.read_pos, self.highest_buffered);
    }

    /// Push received data at the given offset.
    pub fn push(self: *FrameSorter, offset: u64, data: []const u8, fin: bool) !void {
        if (fin) {
            const new_fin = offset + data.len;
            // RFC 9000 §4.5: final size cannot change once known, nor fall
            // below data already received
            if (self.fin_offset) |existing| {
                if (existing != new_fin) return error.FinalSizeError;
            } else if (new_fin < self.highestReceived()) return error.FinalSizeError;
            self.fin_offset = new_fin;
        }

        // RFC 9000 §4.5: data cannot exceed known final size
        if (self.fin_offset) |fs| {
            if (offset + data.len > fs) return error.FinalSizeError;
        }

        if (data.len == 0) return;

        // Skip data that's already been read
        if (offset + data.len <= self.read_pos) return;

        // Trim data that partially overlaps with already-read region
        var effective_offset = offset;
        var effective_data = data;
        if (offset < self.read_pos) {
            const skip = self.read_pos - offset;
            effective_data = data[@intCast(skip)..];
            effective_offset = self.read_pos;
        }

        // Fast path for the dominant receive case: new STREAM data appends at
        // or beyond the highest byte ever buffered. It cannot overlap an
        // existing chunk, and sorts after every one already held.
        if (effective_offset >= self.highest_buffered) {
            var gap = false;
            if (self.chunks.items.len > 0) {
                const last = &self.chunks.items[self.chunks.items.len - 1];
                if (last.end() == effective_offset and last.data.len + effective_data.len <= MAX_COALESCED) {
                    try self.growChunk(last, effective_data);
                    self.highest_buffered = last.end();
                    return;
                }
                gap = last.end() != effective_offset;
            }
            if (gap) try self.checkHolesPlusOne();
            const owned = try self.allocator.dupe(u8, effective_data);
            errdefer self.allocator.free(owned);
            try self.chunks.append(self.allocator, .{ .offset = effective_offset, .data = owned });
            self.highest_buffered = effective_offset + owned.len;
            if (gap) self.breaks += 1;
            return;
        }

        // Chunks are sorted and disjoint, so only the run starting at the first
        // chunk ending past us can overlap this data.
        const new_end = effective_offset + effective_data.len;
        var i = self.lowerBound(effective_offset);

        // Everything this push can change lies between the chunk before the
        // overlap and the first one starting past it; recount breaks there.
        const span_lo: u64 = if (i > 0) self.chunks.items[i - 1].offset else effective_offset;
        const span_hi: u64 = blk: {
            var k = i;
            while (k < self.chunks.items.len and self.chunks.items[k].offset <= new_end) k += 1;
            break :blk if (k < self.chunks.items.len) self.chunks.items[k].offset else std.math.maxInt(u64);
        };
        const breaks_before = self.breaksIn(self.lowerBound(span_lo), span_hi);

        while (i < self.chunks.items.len and self.chunks.items[i].offset < new_end) {
            const existing = self.chunks.items[i];

            // Already held in full.
            if (existing.offset <= effective_offset and existing.end() >= new_end) return;

            // Existing covers our front: keep it, advance past it.
            if (existing.offset <= effective_offset and existing.end() > effective_offset) {
                const skip: usize = @intCast(existing.end() - effective_offset);
                effective_offset = existing.end();
                effective_data = effective_data[skip..];
                if (effective_data.len == 0) return;
                i += 1;
                continue;
            }

            // Existing covers our tail: keep it, and only our part before it.
            // Cutting ours costs nothing; cutting it would copy up to a whole
            // chunk per frame.
            if (existing.offset < new_end and existing.end() > new_end) {
                effective_data = effective_data[0..@intCast(existing.offset - effective_offset)];
                break;
            }

            // Existing lies wholly inside the new data.
            self.allocator.free(existing.allocation());
            _ = self.chunks.orderedRemove(i);
        }

        const inserted = self.insertMerged(i, effective_offset, effective_data);

        // Recount even on failure: a merge can fail halfway, after its first
        // half landed.
        const end_offset = effective_offset + effective_data.len;
        if (end_offset > self.highest_buffered) self.highest_buffered = end_offset;
        self.breaks = self.breaks - breaks_before + self.breaksIn(self.lowerBound(span_lo), span_hi);
        try inserted;
        // Past the cap the data stays buffered; the error closes the connection.
        try self.checkHoles();
    }

    fn checkHolesPlusOne(self: *const FrameSorter) error{TooManyChunks}!void {
        if (self.holes() + 1 > limits.max_reassembly_chunks) return error.TooManyChunks;
    }

    /// Insert `data` at index `i`, merging it into whichever neighbours it
    /// abuts while the result stays within MAX_COALESCED. Filling a hole
    /// joins the runs on both sides, so the chunk count tracks real holes
    /// rather than the order frames happened to arrive in.
    ///
    /// The smaller side is copied into the larger, which grows at either end,
    /// so a merge costs about what it adds: a hole filled a byte at a time
    /// from the back does not recopy the chunk behind it for each byte.
    fn insertMerged(self: *FrameSorter, i: usize, offset: u64, data: []const u8) !void {
        const items = self.chunks.items;
        const end = offset + data.len;
        const prev: ?*Chunk = if (i > 0 and items[i - 1].end() == offset and
            items[i - 1].data.len + data.len <= MAX_COALESCED) &items[i - 1] else null;
        const next: ?*Chunk = if (i < items.len and items[i].offset == end) &items[i] else null;

        if (prev) |p| {
            const n = next orelse return self.growChunk(p, data);
            if (p.data.len + data.len + n.data.len > MAX_COALESCED) return self.growChunk(p, data);
            if (p.data.len >= n.data.len) {
                try self.growChunk(p, data);
                try self.growChunk(p, n.data);
                self.allocator.free(n.allocation());
                _ = self.chunks.orderedRemove(i);
            } else {
                try self.prependChunk(n, data);
                try self.prependChunk(n, p.data);
                self.allocator.free(p.allocation());
                _ = self.chunks.orderedRemove(i - 1);
            }
            return;
        }
        if (next) |n| {
            if (data.len + n.data.len <= MAX_COALESCED) return self.prependChunk(n, data);
        }
        const owned = try self.allocator.dupe(u8, data);
        errdefer self.allocator.free(owned);
        try self.chunks.insert(self.allocator, i, .{ .offset = offset, .data = owned });
    }

    /// Append `bytes` to `c`, doubling its allocation as needed.
    fn growChunk(self: *FrameSorter, c: *Chunk, bytes: []const u8) !void {
        const head = c.head();
        const len = c.data.len;
        const need = head + len + bytes.len;
        var buf = c.allocation();
        if (need > buf.len) {
            const new_cap = @min(@max(need, buf.len * 2), head + MAX_COALESCED);
            buf = try self.allocator.realloc(buf, new_cap);
        }
        @memcpy(buf[head + len .. need], bytes);
        c.data = buf[head..need];
        c.buf = buf;
    }

    /// Put `bytes` in front of `c`, doubling the room there as needed.
    fn prependChunk(self: *FrameSorter, c: *Chunk, bytes: []const u8) !void {
        const head = c.head();
        const len = c.data.len;
        var buf = c.allocation();
        var start: usize = undefined;
        if (bytes.len <= head) {
            start = head - bytes.len;
        } else {
            const total = bytes.len + len;
            const size = @min(2 * total, MAX_COALESCED);
            const grown = try self.allocator.alloc(u8, size);
            start = size - total;
            @memcpy(grown[start + bytes.len ..][0..len], c.data);
            self.allocator.free(buf);
            buf = grown;
        }
        @memcpy(buf[start..][0..bytes.len], bytes);
        c.offset -= bytes.len;
        c.data = buf[start..][0 .. bytes.len + len];
        c.buf = buf;
    }

    /// Pop the next contiguous chunk of data from the read position.
    /// Returns null if there's no data available at the current read position,
    /// or no memory to hand it out in: `hasReadable` tells which.
    pub fn pop(self: *FrameSorter) ?[]const u8 {
        if (!self.hasReadable()) return null;
        const first = &self.chunks.items[0];

        // The caller frees what we return, so it must be a whole allocation:
        // the bytes are moved to its front, and it is shrunk in place where
        // it can be.
        const mem = first.allocation();
        var readable = first.data[@intCast(self.read_pos - first.offset)..];
        const out: []const u8 = out: {
            // Half or less of it can't be shrunk in place: a size class down.
            if (readable.len > mem.len / 2) {
                if (mem.ptr != readable.ptr) std.mem.copyForwards(u8, mem[0..readable.len], readable);
                if (mem.len == readable.len or self.allocator.resize(mem, readable.len)) break :out mem[0..readable.len];
                readable = mem[0..readable.len];
                first.* = .{ .offset = self.read_pos, .data = readable, .buf = mem };
            }
            const copy = self.allocator.dupe(u8, readable) catch return null;
            self.allocator.free(mem);
            break :out copy;
        };

        self.read_pos += out.len;
        if (self.chunks.items.len > 1 and self.read_pos != self.chunks.items[1].offset) self.breaks -= 1;
        _ = self.chunks.orderedRemove(0);
        // A reordering burst can leave room for up to a thousand holes' worth
        // of chunks; hand it back once drained.
        if (self.chunks.items.len == 0 and self.chunks.capacity > RETAINED_CHUNKS) {
            self.chunks.clearAndFree(self.allocator);
        }
        return out;
    }

    /// Bytes at the read position have arrived.
    fn hasReadable(self: *const FrameSorter) bool {
        if (self.chunks.items.len == 0) return false;
        // Sorted and disjoint: only the first chunk can hold read_pos, and one
        // starting past it means the gap in front is still open.
        const first = self.chunks.items[0];
        return first.offset <= self.read_pos and first.end() > self.read_pos;
    }

    /// Drops the next `n` bytes, which `peek` found at the read position.
    pub fn consume(self: *FrameSorter, n: usize) void {
        var left = n;
        while (left > 0) {
            const first = &self.chunks.items[0];
            const skip: usize = @intCast(self.read_pos - first.offset);
            const take = @min(left, first.data.len - skip);
            left -= take;
            self.read_pos += take;
            if (skip + take < first.data.len) {
                first.buf = first.allocation();
                first.data = first.data[skip + take ..];
                first.offset = self.read_pos;
                return;
            }
            if (self.chunks.items.len > 1 and first.end() != self.chunks.items[1].offset) self.breaks -= 1;
            self.allocator.free(first.allocation());
            _ = self.chunks.orderedRemove(0);
        }
    }

    /// Check if all data has been received (FIN reached and all data consumed).
    /// Every byte up to the final size has arrived, read or not.
    pub fn isFullyReceived(self: *const FrameSorter) bool {
        const fin = self.fin_offset orelse return false;
        return self.holes() == 0 and self.highestReceived() >= fin;
    }

    pub fn isComplete(self: *const FrameSorter) bool {
        if (self.fin_offset) |fin| {
            return self.read_pos >= fin;
        }
        return false;
    }

    /// Where the bytes that have arrived without a gap end, read or not.
    pub fn contiguousEnd(self: *const FrameSorter) u64 {
        var end = self.read_pos;
        for (self.chunks.items) |c| {
            if (c.offset > end) break;
            end = @max(end, c.end());
        }
        return end;
    }
};

/// Fraction of receive window that triggers a MAX_STREAM_DATA update.
const STREAM_WINDOW_UPDATE_FRACTION: u64 = 4; // send update when 1/4 consumed

/// A QUIC receive stream.
pub const ReceiveStream = struct {
    stream_id: u64,
    sorter: FrameSorter,

    /// Final offset (set when FIN received).
    fin_received: bool = false,

    /// Error code from RESET_STREAM.
    reset_err: ?u64 = null,

    /// A RESET_STREAM_AT not yet in effect: its first `reliable` bytes are
    /// still delivered, and `reset_err` set once they have been read.
    reset_at: ?struct { err: u64, reliable: u64 } = null,

    /// Error code for STOP_SENDING frame to send to peer.
    stop_sending_err: ?u64 = null,

    /// Whether the STOP_SENDING frame has been queued.
    stop_sending_sent: bool = false,

    /// Whether all data has been read.
    finished: bool = false,

    /// Set once the consumer will not read again: it was handed the FIN or
    /// the reset, or wants none of the stream. Reclamation waits on this rather
    /// than on `finished`: the protocol layers keep per-stream state keyed by
    /// ID (H3 critical streams, WT buffers) and `finished` flips inside their
    /// own read, before they have delivered it.
    released: bool = false,

    /// A bidi stream whose consumer paused it, and comes back for the rest;
    /// see `StreamsMap.holdRecvStream`. A peer's uni stream always waits for
    /// `released`.
    held: bool = false,

    /// Already on the disposal queue, and counted against MAX_STREAMS.
    disposal_queued: bool = false,

    /// Receive-side flow control. `receive_window` is the highest offset we
    /// have allowed the peer (RFC 9000 4.1) and is enforced on every frame;
    /// `receive_window_size` is the increment MAX_STREAM_DATA re-grants as
    /// data is read, zero for a stream nothing configured, which never
    /// re-grants.
    bytes_read: u64 = 0,
    receive_window: u64 = std.math.maxInt(u64),
    receive_window_size: u64 = 0,

    /// Bytes a consumer has read out but still holds in a buffer of its own
    /// (an HTTP/3 frame not yet taken by the application). Flow control
    /// credits only what was read and then let go, so the peer is held to a
    /// window of what the application actually took.
    retained: u64 = 0,

    /// Connection-level flow control (RFC 9000 4.1): the highest offset, or
    /// final size, this stream has charged against MAX_DATA, and how much of
    /// that has been handed back as consumed or abandoned.
    conn_counted: u64 = 0,
    conn_credited: u64 = 0,

    /// The offset up to which its WebTransport session has given the peer's
    /// credit back. That layer's to keep; nothing here reads it.
    session_credited: u64 = 0,

    /// The connection's; null for a stream built outside a StreamsMap.
    ledger: ?*SendLedger = null,

    pub fn init(allocator: Allocator, stream_id: u64) ReceiveStream {
        return .{
            .stream_id = stream_id,
            .sorter = FrameSorter.init(allocator),
        };
    }

    pub fn initWithWindow(allocator: Allocator, stream_id: u64, window: u64) ReceiveStream {
        return .{
            .stream_id = stream_id,
            .sorter = FrameSorter.init(allocator),
            .receive_window = window,
            .receive_window_size = window,
        };
    }

    pub fn deinit(self: *ReceiveStream) void {
        self.sorter.deinit();
    }

    /// Handle an incoming STREAM frame.
    pub fn handleStreamFrame(self: *ReceiveStream, offset: u64, data: []const u8, fin: bool) !void {
        if (self.ledger) |l| l.arrivals += 1;
        if (offset + data.len > self.receive_window) return error.FlowControlError;
        if (self.reset_err != null) return; // Ignore data after reset
        if (fin) self.fin_received = true;
        try self.sorter.push(offset, data, fin);
    }

    /// Handle a RESET_STREAM frame.
    /// Returns FinalSizeError if final_size conflicts with known data.
    pub fn handleResetStream(self: *ReceiveStream, error_code: u64, final_size: u64) !void {
        return self.handleResetStreamAt(error_code, final_size, 0);
    }

    /// Handle a RESET_STREAM_AT frame (draft-ietf-quic-reliable-stream-reset):
    /// a reset that still delivers the first `reliable_size` bytes. It takes
    /// effect once those are read, and at once when they already were.
    pub fn handleResetStreamAt(self: *ReceiveStream, error_code: u64, final_size: u64, reliable_size: u64) !void {
        if (self.ledger) |l| l.arrivals += 1;
        // RFC 9000 §4.5: final size cannot change once known
        if (self.sorter.fin_offset) |existing| {
            if (existing != final_size) return error.FinalSizeError;
        }
        // RFC 9000 §4.5: final size cannot be less than data already received
        if (final_size < self.sorter.highestReceived()) return error.FinalSizeError;
        if (final_size > self.receive_window) return error.FlowControlError;
        // §5.2: a repeat may lower the Reliable Size, and changes nothing else.
        if (self.reset_at) |p| if (p.err != error_code) return error.StreamStateError;
        if (self.reset_err != null) return;

        self.sorter.fin_offset = final_size;
        const reliable = if (self.reset_at) |p| @min(p.reliable, reliable_size) else reliable_size;
        if (reliable > self.bytes_read) {
            self.reset_at = .{ .err = error_code, .reliable = reliable };
            return;
        }
        self.resetNow(error_code);
    }

    fn resetNow(self: *ReceiveStream, error_code: u64) void {
        self.reset_at = null;
        self.reset_err = error_code;
        if (self.ledger) |l| l.arrivals += 1;
        // Never read now, and its connection credit is handed back at once.
        self.sorter.discard();
        self.creditDue();
    }

    /// The next contiguous bytes, up to `out.len`, left unread.
    pub fn peek(self: *const ReceiveStream, out: []u8) usize {
        if (self.reset_err != null) return 0;
        return self.sorter.peek(out);
    }

    /// Reads past the next `n` bytes, which `peek` returned, without
    /// handing them to anyone.
    pub fn consume(self: *ReceiveStream, n: usize) void {
        if (n == 0 or self.reset_err != null) return;
        self.sorter.consume(n);
        self.advance(n);
    }

    /// `n` more bytes left the stream for whoever reads it.
    fn advance(self: *ReceiveStream, n: usize) void {
        self.bytes_read += n;
        self.creditDue();
        // §5: what arrived past the Reliable Size may go up too.
        if (self.reset_at) |p| if (self.bytes_read >= p.reliable) self.resetNow(p.err);
    }

    /// Read contiguous data from the stream.
    /// Returns the data slice or null if no data is available.
    pub fn read(self: *ReceiveStream) ?[]const u8 {
        if (self.reset_err != null) return null;

        const data = self.sorter.pop();
        if (data) |d| {
            self.advance(d.len);
        } else if (self.sorter.isComplete()) {
            self.finished = true;
        } else if (self.sorter.hasReadable()) {
            if (self.ledger) |l| l.short_of_memory = true;
        }
        return data;
    }

    /// The peer can send nothing more: the FIN and every byte before it have
    /// arrived. A FIN alone is not enough while a hole before it is open —
    /// the retransmission filling it still has to find the stream.
    pub fn allReceived(self: *const ReceiveStream) bool {
        return self.finished or (self.reset_err == null and self.sorter.isFullyReceived());
    }

    /// A RESET_STREAM_AT is pending and every byte it still delivers has
    /// arrived: like a FIN with nothing missing, the peer sends no more.
    pub fn reliablyReceived(self: *const ReceiveStream) bool {
        const p = self.reset_at orelse return false;
        return self.sorter.contiguousEnd() >= p.reliable;
    }

    /// Bytes the consumer has read and let go of.
    pub fn consumed(self: *const ReceiveStream) u64 {
        return self.bytes_read -| self.retained;
    }

    /// Let go of `n` bytes the consumer read and kept (`retained`).
    pub fn release(self: *ReceiveStream, n: usize) void {
        self.retained -|= n;
        self.creditDue();
    }

    fn creditDue(self: *ReceiveStream) void {
        if (self.ledger) |l| l.credit_due = true;
    }

    /// Connection credit newly earned since the last call: what the consumer
    /// has read, or everything charged once the peer has reset the stream
    /// (its unread data will never be read).
    pub fn takeConnCredit(self: *ReceiveStream) u64 {
        const upto = if (self.reset_err != null) self.conn_counted else @min(self.consumed(), self.conn_counted);
        if (upto <= self.conn_credited) return 0;
        const n = upto - self.conn_credited;
        self.conn_credited = upto;
        return n;
    }

    /// Connection credit still held by this stream, returned when it is freed.
    fn connCreditLeft(self: *const ReceiveStream) u64 {
        return self.conn_counted -| self.conn_credited;
    }

    /// Check if a MAX_STREAM_DATA update should be sent.
    /// Returns the new window offset, or null if no update needed.
    pub fn getWindowUpdate(self: *ReceiveStream) ?u64 {
        if (self.receive_window_size == 0) return null; // no flow control configured
        if (self.fin_received) return null; // no point updating after FIN

        // Send update when consumed portion exceeds threshold
        const threshold = self.receive_window_size / STREAM_WINDOW_UPDATE_FRACTION;
        if (self.consumed() + threshold > self.receive_window) {
            const new_window = self.consumed() + self.receive_window_size;
            if (new_window > self.receive_window) {
                self.receive_window = new_window;
                return new_window;
            }
        }
        return null;
    }

    /// Request that the peer stop sending on this stream (sends STOP_SENDING).
    pub fn stopSending(self: *ReceiveStream, error_code: u64) void {
        self.stop_sending_err = @min(error_code, MAX_VARINT);
        if (self.ledger) |l| l.frames_due = true;
    }

    /// Its consumer has yet to take what is left, the end included.
    fn isHeld(self: *const ReceiveStream) bool {
        return self.held and !self.released and self.reset_err == null and self.stop_sending_err == null;
    }

    /// Over: whoever reads the stream has let go of it, and the peer has said
    /// where it ends, by a FIN or a reset. Bytes still missing then have nobody
    /// to go to; their frames are dropped like those of any stream already
    /// freed. A STOP_SENDING asked for goes out first.
    pub fn isDisposable(self: *const ReceiveStream) bool {
        if (!self.released) return false;
        if (self.reset_err != null) return true;
        return self.sorter.fin_offset != null and (self.stop_sending_err == null or self.stop_sending_sent);
    }
};

/// Maximum number of retransmit ranges per SendStream.
const MAX_RETRANSMIT_RANGES: usize = 16;

/// A range of stream data that needs to be retransmitted.
const RetransmitRange = struct {
    offset: u64,
    length: u64,
    fin: bool,
};

/// Stream bytes committed against the peer's MAX_DATA: everything written to
/// any stream, less what a reset abandoned unsent. That is what connection
/// credit will have been spent on once the buffers drain, so it says how far
/// ahead of the credit an application is before any of it goes out.
///
/// Shared by pointer because `writeData` is reached without the map, and
/// heap-allocated so the pointer survives a move of the owning connection.
pub const SendLedger = struct {
    committed: u64 = 0,
    /// Stream bytes the peer has acknowledged, on every stream.
    acked: u64 = 0,
    /// Raised by streams, which are reached without the map, for the
    /// connection's next send: a RESET_STREAM, STOP_SENDING or
    /// STREAM_DATA_BLOCKED may be due (`frames_due`), or receive window was
    /// freed for MAX_DATA and MAX_STREAM_DATA (`credit_due`). While a flag is
    /// down, that send doesn't walk every stream looking for it.
    frames_due: bool = false,
    credit_due: bool = false,
    /// A stream may have bytes or a FIN to pack: raised on a write, a close,
    /// a loss or a wider window, lowered by a packer walk that finds nothing
    /// to send.
    send_due: bool = false,
    /// What the peer has sent for its streams and ours, counted: STREAM,
    /// RESET_STREAM and STOP_SENDING frames, and resets that took effect with
    /// the last byte before them read. See `Walk.idle_at`.
    arrivals: u64 = 0,
    /// There was no memory to hand out what has arrived. Nothing would bring
    /// its reader back, so the connection closes with its next send.
    short_of_memory: bool = false,
    /// Send buffers that streams drained or finished with, for the next one
    /// to grow past `SPARE_MIN`. Most allocators hand out a buffer that size
    /// straight from the kernel (std's smp_allocator maps anything of 64 KiB
    /// or more), so streams growing and freeing their own would fault in
    /// fresh pages and unmap them again for every burst they send.
    spares: [MAX_SPARES][]u8 = @splat(&.{}),
    spare_count: usize = 0,

    pub const MAX_SPARES = 2;
    /// Smaller buffers come cheaply from any allocator's size classes.
    pub const SPARE_MIN: usize = 64 * 1024;
    /// Larger ones are rare enough not to keep around.
    pub const SPARE_MAX: usize = 1024 * 1024;

    /// A spare of at least `len` bytes, or null.
    fn takeSpare(self: *SendLedger, len: usize) ?[]u8 {
        for (self.spares[0..self.spare_count], 0..) |b, i| {
            if (b.len < len) continue;
            self.spare_count -= 1;
            self.spares[i] = self.spares[self.spare_count];
            return b;
        }
        return null;
    }

    /// Keep `buf` for a later stream; false when it isn't wanted.
    fn giveSpare(self: *SendLedger, buf: []u8) bool {
        if (buf.len < SPARE_MIN or buf.len > SPARE_MAX or self.spare_count == MAX_SPARES) return false;
        self.spares[self.spare_count] = buf;
        self.spare_count += 1;
        return true;
    }

    pub fn freeSpares(self: *SendLedger, allocator: Allocator) void {
        for (self.spares[0..self.spare_count]) |b| allocator.free(b);
        self.spare_count = 0;
    }
};

/// A QUIC send stream.
pub const SendStream = struct {
    stream_id: u64,
    allocator: Allocator,

    /// Data buffered for sending. Indexed relative to `buf_base`, not by
    /// absolute stream offset — use bufferedAt().
    write_buffer: std.ArrayList(u8),

    /// Stream offset of `write_buffer.items[0]`. Bytes below it were
    /// acknowledged and dropped; no send path can ask for them again.
    buf_base: u64 = 0,

    /// Current write offset (total bytes written).
    write_offset: u64 = 0,

    /// Next offset to be sent.
    send_offset: u64 = 0,

    /// Highest contiguous offset acknowledged by the peer.
    /// Used by PTO to determine what needs retransmission — data between
    /// ack_offset and write_offset may not have been received.
    ack_offset: u64 = 0,

    /// STREAM frame ACKs can arrive out of order because packet ACK ranges are
    /// not equivalent to contiguous stream-byte delivery. Track acknowledged
    /// byte ranges and only advance ack_offset through a contiguous prefix.
    acked_ranges: ranges.RangeSet,

    /// Maximum data the peer allows us to send on this stream.
    send_window: u64 = std.math.maxInt(u64),

    // Track the limit at which we last sent STREAM_DATA_BLOCKED (avoid duplicates)
    blocked_at: ?u64 = null,

    /// RFC 9218 priority: urgency (0=highest, 7=lowest, default 3).
    urgency: u3 = 3,

    /// RFC 9218 priority: incremental streams are interleaved round-robin.
    /// RFC 9218 §4.2: the default is non-incremental (sequential). Protocol
    /// adapters that want round-robin multiplexing (WebTransport, HTTP/0.9)
    /// opt in explicitly at their stream-open boundary.
    incremental: bool = false,

    /// WebTransport sendOrder: higher values transmitted first. When set,
    /// takes precedence over RFC 9218 urgency for scheduling.
    send_order: ?i64 = null,

    /// Carries what the peer may be waiting for before it reads any further:
    /// the flow control capsules of a WebTransport session. It goes ahead of
    /// every other bidi stream, and may spend the connection credit these
    /// leave (`BaseFlowController.kept`).
    signals: bool = false,

    /// How much of the stream its WebTransport session counts against the
    /// peer's credit. That layer's to keep; nothing here reads it.
    session_charged: u64 = 0,

    /// Whether FIN has been queued.
    fin_queued: bool = false,

    /// Set when an ACK covered the frame that carried our FIN. The FIN is not a
    /// byte, so `ack_offset` never reaches past the last one and cannot say this.
    fin_acked: bool = false,

    /// Whether FIN has been sent.
    fin_sent: bool = false,

    /// Whether the stream has been reset.
    reset_err: ?u64 = null,

    /// Code from a STOP_SENDING the peer sent us. `reset_err` is also set so the
    /// send side stops, but that field carries local intent too — only this one
    /// says the peer asked. WebTransport reports it as a distinct event.
    peer_stop_sending: ?u64 = null,
    /// The event loop has told its handler about `peer_stop_sending`.
    stop_sending_reported: bool = false,

    /// The connection's; null for a stream built outside a StreamsMap.
    ledger: ?*SendLedger = null,

    /// Whether a RESET_STREAM frame has been queued for sending.
    reset_stream_sent: bool = false,

    /// The Reliable Size the reset carries: RESET_STREAM_AT when non-zero.
    reliable_size: u64 = 0,

    /// The error code of a resetAt() waiting for its `reliable_size` bytes
    /// to be acknowledged.
    reset_pending: ?u64 = null,

    /// A RESET_STREAM_AT went out and is not acknowledged yet: its loss is
    /// resent from this stream, which stays until then.
    reset_at_unacked: bool = false,

    /// Never reclaimed, whatever its state. For streams a protocol layer
    /// writes through a pointer it keeps for the whole connection: H3's
    /// control and QPACK streams, which a peer's STOP_SENDING would otherwise
    /// reset and free out from under it.
    pinned: bool = false,

    /// Already on the disposal queue; see `Stream.disposal_queued`.
    disposal_queued: bool = false,

    /// Retransmission queue: ranges of data that were lost and need resending.
    retransmit_ranges: [MAX_RETRANSMIT_RANGES]RetransmitRange = undefined,
    retransmit_count: u8 = 0,

    /// Whether a FIN that was previously sent was lost and needs retransmission.
    fin_lost: bool = false,

    /// One of ours past the peer's MAX_STREAMS: nothing of it may go out yet.
    /// Only `StreamsMap.restartOwn` finds any.
    past_limit: bool = false,

    /// Set for a stream whose wait on its peer is timed; see `waited`.
    wait: ?Wait = null,

    /// `acked` is what `waited` last saw the peer add to, at `since_ms`.
    pub const Wait = struct { acked: u64 = std.math.maxInt(u64), since_ms: i64 = 0 };

    pub fn init(allocator: Allocator, stream_id: u64) SendStream {
        return .{
            .stream_id = stream_id,
            .allocator = allocator,
            .write_buffer = .empty,
            .acked_ranges = ranges.RangeSet.init(allocator),
        };
    }

    pub fn deinit(self: *SendStream) void {
        self.acked_ranges.deinit();
        self.releaseBuffer();
    }

    /// Give the buffer to the connection's spares, or free it.
    pub fn releaseBuffer(self: *SendStream) void {
        if (self.ledger) |l| if (l.giveSpare(self.write_buffer.allocatedSlice())) {
            self.write_buffer = .empty;
            return;
        };
        self.write_buffer.deinit(self.allocator);
        self.write_buffer = .empty;
    }

    /// Write data to the stream. Buffers it for later sending. Fails with
    /// `error.StreamFinished` after `close`, whose FIN fixed the stream's size:
    /// a peer closes the connection over a byte past it (RFC 9000 §4.5). Dropped
    /// once the stream is reset: §3.1 lets nothing follow RESET_STREAM.
    pub fn writeData(self: *SendStream, data: []const u8) !void {
        if (self.resetRequested()) return;
        if (self.fin_queued) return error.StreamFinished;
        try self.room(data.len, false);
        self.write_buffer.appendSliceAssumeCapacity(data);
        self.write_offset += data.len;
        if (self.ledger) |l| {
            l.committed += data.len;
            l.send_due = true;
        }
        // Written past the window: STREAM_DATA_BLOCKED.
        if (self.send_offset >= self.send_window) self.framesDue();
    }

    /// Room for exactly `extra` more bytes: for a stream whose whole
    /// length is known as it opens.
    pub fn reserve(self: *SendStream, extra: usize) !void {
        return self.room(extra, true);
    }

    /// Room for the next `extra` bytes written, which then can't fail.
    pub fn ensureRoom(self: *SendStream, extra: usize) !void {
        return self.room(extra, false);
    }

    /// `exact` grows to the size asked and no further; a stream written
    /// as it goes grows ahead of its writes instead.
    fn room(self: *SendStream, extra: usize, exact: bool) !void {
        // Reuse the acked prefix before growing, so streaming that fits the
        // current capacity never reallocates.
        if (self.write_buffer.items.len + extra > self.write_buffer.capacity) {
            const prefix = self.ackedPrefix();
            if (prefix > 0 and prefix >= self.write_buffer.items.len - prefix) self.dropPrefix(prefix);
        }
        const new_total = self.write_buffer.items.len + extra;
        if (new_total > self.write_buffer.capacity and new_total >= SendLedger.SPARE_MIN) {
            if (self.ledger) |l| if (l.takeSpare(new_total)) |mem| {
                const items = self.write_buffer.items;
                @memcpy(mem[0..items.len], items);
                self.write_buffer.deinit(self.allocator);
                self.write_buffer = .{ .items = mem[0..items.len], .capacity = mem.len, .pointer_stability = .{} };
            };
        }
        if (exact) return self.write_buffer.ensureTotalCapacityPrecise(self.allocator, new_total);
        // Once the stream has buffered more than a few small writes, jump
        // capacity to 4 KiB in one shot. Avoids the 8→16→32→… realloc cascade
        // for streaming workloads (measured 2-5× faster on multi-write patterns)
        // while leaving small one-shot writes on the default growth path.
        const jump = self.write_buffer.capacity < 4096 and new_total > 256;
        try self.write_buffer.ensureTotalCapacity(self.allocator, if (jump) @max(new_total, 4096) else new_total);
    }

    /// Drop the acknowledged prefix once it is worth the memmove. Without this
    /// a stream holds every byte it ever sent until it closes, so one long
    /// transfer holds the whole transfer.
    const COMPACT_THRESHOLD: usize = 64 * 1024;

    /// Capacity a stream keeps once a burst has drained. Past it, capacity is
    /// handed back once every byte written has been acked, so one burst does
    /// not pin its high-water mark for the stream's lifetime.
    pub const RETAINED_CAPACITY: usize = 64 * 1024;

    /// Buffered bytes the peer has acknowledged.
    fn ackedPrefix(self: *const SendStream) usize {
        // Clamped: ack_offset should never pass write_offset, but the value
        // comes from a peer's ACK ranges and the subtraction below would
        // underflow rather than fail politely.
        return @intCast(@min(self.ack_offset - self.buf_base, self.write_buffer.items.len));
    }

    fn compactAcked(self: *SendStream) void {
        const prefix = self.ackedPrefix();
        const live = self.write_buffer.items.len - prefix;
        // Only once the burst is over. Shrinking while bytes were still in
        // flight, whenever they fell under a quarter of the capacity, gave a
        // writer that refills between two marks a shrink and a regrow per
        // refill: routez keeps an HTTP/3 response between 64 and 256 KiB
        // buffered, and a 1 MB one spent a third of its time reallocating and
        // faulting in the fresh pages.
        if (live == 0 and self.fin_queued) {
            // Nothing more can be written, and all of it is acknowledged.
            self.buf_base += prefix;
            self.releaseBuffer();
            return;
        }
        if (live == 0 and self.write_buffer.capacity > RETAINED_CAPACITY) {
            // Between bursts the connection holds the buffer for the next
            // one, this stream's or another's: shrinking would unmap it, and
            // the refill fault a fresh one in.
            if (self.ledger) |l| if (l.giveSpare(self.write_buffer.allocatedSlice())) {
                self.buf_base += prefix;
                self.write_buffer = .empty;
                return;
            };
            if (self.shrinkTo(prefix, RETAINED_CAPACITY)) return;
        }
        if (prefix < COMPACT_THRESHOLD) return;
        // Move no more than we discard, so the copying is amortised O(1) per
        // byte. A flat threshold alone is quadratic against an application that
        // writes ahead: an 8 MB write acked in 64 KB steps memmoves ~512 MB and
        // costs two thirds of bulk throughput.
        if (prefix < live) return;
        self.dropPrefix(prefix);
    }

    fn dropPrefix(self: *SendStream, prefix: usize) void {
        const items = self.write_buffer.items;
        const live = items.len - prefix;
        @memmove(items[0..live], items[prefix..]);
        self.write_buffer.items.len = live;
        self.buf_base += prefix;
    }

    /// Move the bytes past `prefix` into a fresh `new_cap` allocation. False
    /// when that allocation fails; the buffer is then left as it was.
    fn shrinkTo(self: *SendStream, prefix: usize, new_cap: usize) bool {
        const live = self.write_buffer.items[prefix..];
        const mem = self.allocator.alloc(u8, new_cap) catch return false;
        @memcpy(mem[0..live.len], live);
        self.write_buffer.deinit(self.allocator);
        self.write_buffer = .{ .items = mem[0..live.len], .capacity = new_cap, .pointer_stability = .{} };
        self.buf_base += prefix;
        return true;
    }

    /// The buffered bytes at `offset`, at most `max_len` of them. Empty when
    /// the offset names data that has been acknowledged and dropped, or data
    /// the application has not written yet.
    fn bufferedAt(self: *const SendStream, offset: u64, max_len: u64) []const u8 {
        if (offset < self.buf_base) return &.{};
        const rel: usize = @intCast(offset - self.buf_base);
        const items = self.write_buffer.items;
        if (rel >= items.len) return &.{};
        return items[rel..][0..@intCast(@min(max_len, items.len - rel))];
    }

    /// Close the stream (queue FIN). A reset stream has its end already.
    pub fn close(self: *SendStream) void {
        if (self.resetRequested()) return;
        self.fin_queued = true;
        if (self.ledger) |l| l.send_due = true;
    }

    /// Update the acknowledged offset when a packet carrying stream frames is
    /// ACKed. `fin` is the flag the acked frame was sent with.
    pub fn onAck(self: *SendStream, offset: u64, length: u64, fin: bool) !void {
        if (fin) self.fin_acked = true;
        if (length == 0) {
            return;
        }
        const end = offset + length;
        if (end <= self.ack_offset) {
            return;
        }
        if (self.ledger) |l| l.acked += length;

        try self.acked_ranges.addRange(@max(offset, self.ack_offset), end - 1);
        while (true) {
            var advanced = false;
            for (self.acked_ranges.getRanges()) |range| {
                if (range.start <= self.ack_offset and self.ack_offset <= range.end) {
                    self.ack_offset = range.end + 1;
                    self.acked_ranges.removeBelow(self.ack_offset);
                    advanced = true;
                    break;
                }
            }
            if (!advanced) {
                break;
            }
        }
        self.trimRetransmitRangesBelow(self.ack_offset);
        self.send_offset = @max(self.send_offset, self.ack_offset);
        if (self.reset_pending) |err| if (self.ack_offset >= self.reliable_size) self.resetNow(err);
        self.compactAcked();
    }

    /// Cancel the stream with an error code (sends RESET_STREAM).
    pub fn reset(self: *SendStream, error_code: u64) void {
        self.reliable_size = 0;
        self.resetNow(error_code);
    }

    /// The peer wants no more of it (STOP_SENDING): reset with the code it gave.
    pub fn peerStopped(self: *SendStream, error_code: u64) void {
        self.reset(error_code);
        self.peer_stop_sending = error_code;
        if (self.ledger) |l| l.arrivals += 1;
    }

    /// Reset, still delivering the first `reliable` bytes (RESET_STREAM_AT,
    /// draft-ietf-quic-reliable-stream-reset §5). Those are guaranteed by
    /// holding the reset back until the peer has acknowledged them, which
    /// spares the send paths a partly reset stream; nothing more is taken
    /// meanwhile, and nothing past them goes out that hasn't already. The
    /// connection writes the Reliable Size only to a peer that advertised
    /// reset_stream_at; asking for one without, a caller only delays its reset.
    pub fn resetAt(self: *SendStream, error_code: u64, reliable: u64) void {
        if (self.resetRequested()) return;
        self.reliable_size = @min(reliable, self.write_offset);
        if (self.ack_offset >= self.reliable_size) return self.resetNow(error_code);
        self.reset_pending = @min(error_code, MAX_VARINT);

        const end = @max(self.send_offset, self.reliable_size);
        if (end == self.write_offset) return;
        if (self.ledger) |l| l.committed -= self.write_offset - end;
        self.write_buffer.items.len -= @intCast(self.write_offset - end);
        self.write_offset = end;
        self.fin_queued = false; // it would call what is left the whole
    }

    /// Reset, or a reset waiting on its Reliable Size: nothing more goes in.
    pub fn resetRequested(self: *const SendStream) bool {
        return self.reset_err != null or self.reset_pending != null;
    }

    fn resetNow(self: *SendStream, error_code: u64) void {
        // The unsent tail will never spend connection credit: RESET_STREAM
        // names send_offset as the final size.
        if (self.reset_err == null) {
            if (self.ledger) |l| l.committed -= self.write_offset - self.send_offset;
        }
        self.reset_pending = null;
        self.reset_err = @min(error_code, MAX_VARINT); // or its frame could not be written
        self.framesDue();
    }

    /// How long the stream is in the end, as things stand: all that is
    /// written, but once it is reset only what was sent.
    pub fn finalSize(self: *const SendStream) u64 {
        return if (self.reset_err != null) self.send_offset else self.write_offset;
    }

    /// Bytes written and not yet sent, whatever holds them back.
    pub fn unsent(self: *const SendStream) u64 {
        if (self.reset_err != null) return 0;
        return self.write_offset -| self.send_offset;
    }

    /// How long, at `now_ms`, the peer has taken nothing while some of this
    /// stream is unsent: null when none is, or `wait` isn't set. What it
    /// acknowledges counts: of this stream once only its own window holds it
    /// back, else of any, as others may go first. Each call compares with
    /// the one before.
    pub fn waited(self: *SendStream, now_ms: i64) ?i64 {
        const w = if (self.wait) |*w| w else return null;
        if (self.unsent() == 0) return null;
        const at_window = self.send_offset >= self.send_window and self.ack_offset >= self.send_offset;
        const acked = if (at_window) self.ack_offset else self.ledger.?.acked;
        if (acked != w.acked) w.* = .{ .acked = acked, .since_ms = now_ms };
        return now_ms - w.since_ms;
    }

    fn framesDue(self: *SendStream) void {
        if (self.ledger) |l| l.frames_due = true;
    }

    /// As if nothing of it had been sent, with `window` to send it in.
    fn restart(self: *SendStream, window: u64) void {
        // A reset one won't send again what had gone out.
        if (self.reset_err != null) if (self.ledger) |l| {
            l.committed -= self.send_offset;
        };
        self.send_offset = 0;
        self.send_window = window;
        self.blocked_at = null;
        self.fin_sent = false;
        self.fin_lost = false;
        self.retransmit_count = 0;
    }

    /// Update the send window from a MAX_STREAM_DATA frame.
    pub fn updateSendWindow(self: *SendStream, new_max: u64) void {
        if (new_max > self.send_window) {
            self.send_window = new_max;
            self.blocked_at = null;
            if (self.ledger) |l| l.send_due = true;
        }
    }

    /// Bytes MAX_STREAM_DATA still admits past what is already written. Zero
    /// once the stream is reset or its FIN is queued: nothing more can go.
    pub fn sendCredit(self: *const SendStream) u64 {
        if (self.resetRequested() or self.fin_queued) return 0;
        return self.send_window -| self.write_offset;
    }

    // Check if we should send STREAM_DATA_BLOCKED. Returns the limit if yes.
    // STREAM_DATA_BLOCKED is advisory; emit once per blocked limit and re-arm
    // when MAX_STREAM_DATA advances the send window.
    pub fn shouldSendBlocked(self: *SendStream) ?u64 {
        if (self.send_offset >= self.send_window and self.hasData() and self.blocked_at != self.send_window) {
            self.blocked_at = self.send_window;
            return self.send_window;
        }
        return null;
    }

    /// Queue a range of stream data for retransmission (called when a packet is declared lost).
    pub fn queueRetransmit(self: *SendStream, offset_in: u64, length_in: u64, fin: bool) void {
        if (self.reset_err != null) return;
        if (self.ledger) |l| l.send_due = true;

        // If FIN was in the lost packet, mark it for retransmission
        if (fin) {
            self.fin_lost = true;
            self.fin_sent = false; // Allow FIN to be re-sent
        }

        // Don't queue zero-length ranges (unless it was a FIN-only frame, handled above)
        if (length_in == 0) return;

        // A lost packet can carry bytes a later ACK already covered, and those
        // bytes are gone from the buffer. Resending them would be waste even if
        // they were still there.
        var offset = offset_in;
        var length = length_in;
        if (offset < self.ack_offset) {
            const skip = self.ack_offset - offset;
            if (skip >= length) return;
            offset += skip;
            length -= skip;
        }

        // Check if this range overlaps with or is adjacent to an existing retransmit range
        // and merge if possible
        for (self.retransmit_ranges[0..self.retransmit_count]) |*existing| {
            const e_end = existing.offset + existing.length;
            const n_end = offset + length;

            // Check overlap or adjacency
            if (offset <= e_end and existing.offset <= n_end) {
                const new_start = @min(existing.offset, offset);
                const new_end = @max(e_end, n_end);
                existing.offset = new_start;
                existing.length = new_end - new_start;
                if (fin) existing.fin = true;
                return;
            }
        }

        // Add as a new range if there's space
        if (self.retransmit_count < MAX_RETRANSMIT_RANGES) {
            self.retransmit_ranges[self.retransmit_count] = .{
                .offset = offset,
                .length = length,
                .fin = fin,
            };
            self.retransmit_count += 1;
        } else {
            // Queue overflow: coalesce to one broad retransmit range. Do not
            // rewind send_offset: retransmitted bytes have already consumed
            // connection-level flow-control credit and must stay on the
            // retransmit path.
            var min_offset = offset;
            var max_end = offset + length;
            var has_fin = fin;
            for (self.retransmit_ranges[0..self.retransmit_count]) |r| {
                min_offset = @min(min_offset, r.offset);
                max_end = @max(max_end, r.offset + r.length);
                if (r.fin) has_fin = true;
            }
            self.retransmit_ranges[0] = .{
                .offset = min_offset,
                .length = max_end - min_offset,
                .fin = has_fin,
            };
            self.retransmit_count = 1;
            if (has_fin) {
                self.fin_lost = true;
                self.fin_sent = false;
            }
        }
    }

    /// Check if there's data available to send (including retransmissions).
    pub fn hasData(self: *const SendStream) bool {
        // RFC 9000 §3.1: nothing follows RESET_STREAM, so unsent bytes stay unsent.
        if (self.reset_err != null) return false;
        return self.retransmit_count > 0 or
            self.fin_lost or
            self.send_offset < self.write_offset or
            (self.fin_queued and !self.fin_sent);
    }

    /// Whether a packet could carry some of it now: `hasData`, less the bytes
    /// past the peer's window.
    pub fn canSend(self: *const SendStream) bool {
        if (self.reset_err != null or self.past_limit) return false;
        if (self.hasRetransmitData()) return true;
        if (self.send_offset < self.write_offset) return self.send_offset < self.send_window;
        return self.fin_queued and !self.fin_sent;
    }

    /// Check if the next send is retransmission-only data. Retransmitted bytes
    /// were already counted against connection flow control when first sent, so
    /// packet assembly must not block them behind exhausted MAX_DATA credit.
    pub fn hasRetransmitData(self: *const SendStream) bool {
        return self.retransmit_count > 0 or self.fin_lost;
    }

    /// Check if there's data that has been sent but not yet acknowledged.
    /// Used by PTO to determine if retransmission is needed.
    pub fn hasUnackedData(self: *const SendStream) bool {
        // RESET_STREAM supersedes the data: RFC 9000 3.1 forbids sending STREAM
        // frames after it, so unacked bytes are never coming back.
        if (self.reset_err != null) return false;
        return self.ack_offset < self.write_offset or
            (self.fin_queued and !self.fin_acked);
    }

    /// Whether one of our uni streams can be removed and freed: the peer has
    /// every byte and the FIN (RFC 9000 §3.1 "Data Recvd"), or RESET_STREAM is
    /// queued. A queued RESET_STREAM carries all of its own state, so the
    /// stream holds nothing a resend of it would need. Bidi streams also wait
    /// on their receive half; see `Stream.isDisposable`.
    pub fn isDisposable(self: *const SendStream) bool {
        if (self.pinned) return false;
        if (self.reset_err != null) return self.resetSettled();
        return self.fin_acked and self.ack_offset >= self.write_offset;
    }

    /// Its reset is queued, and needs nothing more from the stream.
    pub fn resetSettled(self: *const SendStream) bool {
        return self.reset_stream_sent and !self.reset_at_unacked;
    }

    /// Pop a STREAM frame with at most max_len bytes of payload.
    /// Prioritizes retransmissions over new data.
    /// Returns null if there's nothing to send.
    pub fn popStreamFrame(self: *SendStream, max_len: u64) ?Frame {
        if (self.reset_err != null) return null;

        // Priority 1: Retransmissions
        if (self.retransmit_count > 0) {
            return self.popRetransmitFrame(max_len);
        }

        // Priority 2: FIN-only retransmission (FIN was lost but no data range to retransmit)
        if (self.fin_lost and self.retransmit_count == 0) {
            self.fin_lost = false;
            self.fin_sent = true;
            return Frame{
                .stream = .{
                    .stream_id = self.stream_id,
                    .offset = self.write_offset,
                    .length = 0,
                    .fin = true,
                    .data = @constCast(&[_]u8{}),
                },
            };
        }

        // Priority 3: New data
        return self.popNewDataFrame(max_len);
    }

    /// Pop a retransmission frame from the retransmit queue.
    fn popRetransmitFrame(self: *SendStream, max_len: u64) ?Frame {
        if (self.retransmit_count == 0) return null;

        const range = &self.retransmit_ranges[0];

        // Clamp to available buffer and max_len
        const available = self.bufferedAt(range.offset, range.length).len;
        // A retransmit range can only cover bytes already sent, which were
        // inside the window when they went out. Clamp anyway: a caller that
        // queues past send_offset would otherwise walk past MAX_STREAM_DATA,
        // since this path has no other window check.
        const window_remaining = if (self.send_window > range.offset)
            self.send_window - range.offset
        else
            0;
        const data_len = @min(available, max_len, window_remaining);

        if (data_len == 0 and !range.fin) {
            // Nothing useful to retransmit - remove this range
            self.removeRetransmitRange(0);
            return null;
        }

        // Save the original offset before modifying the range
        const frame_offset = range.offset;
        const data = self.bufferedAt(frame_offset, data_len);
        // FIN should be set if this range had FIN and we're sending all of its data
        const fin = range.fin and (frame_offset + data_len == self.write_offset);

        // Update or remove the range
        if (data_len >= range.length) {
            // Fully consumed this range
            self.removeRetransmitRange(0);
        } else {
            // Partially consumed - advance the range
            range.offset += data_len;
            range.length -= data_len;
        }

        if (fin) {
            self.fin_sent = true;
            self.fin_lost = false;
        }

        return Frame{
            .stream = .{
                .stream_id = self.stream_id,
                .offset = frame_offset,
                .length = data_len,
                .fin = fin,
                .data = @constCast(data),
            },
        };
    }

    /// Pop a new data frame (original send path).
    fn popNewDataFrame(self: *SendStream, max_len: u64) ?Frame {
        const unsent_start = self.send_offset;
        const unsent_len = self.write_offset - self.send_offset;

        if (unsent_len == 0 and !(self.fin_queued and !self.fin_sent)) {
            return null;
        }

        // Constrain by both max_len and send_window
        const window_remaining = if (self.send_window > self.send_offset)
            self.send_window - self.send_offset
        else
            0;
        const data_len = @min(unsent_len, @min(max_len, window_remaining));
        const fin = self.fin_queued and !self.fin_sent and (unsent_start + data_len == self.write_offset);

        // Don't produce useless zero-length non-FIN frames — they lack the LEN flag
        // and would cause the receiver to interpret following frame bytes as stream data
        if (data_len == 0 and !fin) return null;

        const data = self.bufferedAt(unsent_start, data_len);

        self.send_offset += data_len;
        if (fin) self.fin_sent = true;
        // Bytes left past the window: STREAM_DATA_BLOCKED.
        if (self.send_offset >= self.send_window and self.send_offset < self.write_offset) self.framesDue();

        return Frame{
            .stream = .{
                .stream_id = self.stream_id,
                .offset = unsent_start,
                .length = data_len,
                .fin = fin,
                .data = @constCast(data),
            },
        };
    }

    /// Remove a retransmit range by index, shifting remaining ranges down.
    fn removeRetransmitRange(self: *SendStream, idx: usize) void {
        if (idx >= self.retransmit_count) return;
        const count = self.retransmit_count;
        // Shift remaining ranges down
        var i = idx;
        while (i + 1 < count) : (i += 1) {
            self.retransmit_ranges[i] = self.retransmit_ranges[i + 1];
        }
        self.retransmit_count -= 1;
    }

    fn trimRetransmitRangesBelow(self: *SendStream, acked_offset: u64) void {
        var i: usize = 0;
        while (i < self.retransmit_count) {
            const end = self.retransmit_ranges[i].offset + self.retransmit_ranges[i].length;
            if (end <= acked_offset) {
                self.removeRetransmitRange(i);
                continue;
            }
            if (self.retransmit_ranges[i].offset < acked_offset) {
                self.retransmit_ranges[i].length = end - acked_offset;
                self.retransmit_ranges[i].offset = acked_offset;
            }
            i += 1;
        }
    }
};

/// A bidirectional QUIC stream combining send and receive.
pub const Stream = struct {
    stream_id: u64,
    send: SendStream,
    recv: ReceiveStream,
    /// Set when closeStream has been called for consumed stream counting.
    /// Prevents double-counting while keeping the stream in the map for retransmission.
    closed_for_gc: bool = false,

    /// Set once the stream is on the disposal queue, so the ACK path and the
    /// collectClosedStreams backstop cannot enqueue it twice.
    disposal_queued: bool = false,

    pub fn init(allocator: Allocator, stream_id: u64) Stream {
        return .{
            .stream_id = stream_id,
            .send = SendStream.init(allocator, stream_id),
            .recv = ReceiveStream.init(allocator, stream_id),
        };
    }

    pub fn deinit(self: *Stream) void {
        self.send.deinit();
        self.recv.deinit();
    }

    /// Whether the stream can be removed from the map and freed.
    ///
    /// `closed_for_gc` only means both FINs have crossed. The FIN we sent may
    /// still be lost, and PTO recovers it by resetting `send_offset` — which it
    /// cannot do once the stream is gone. Nothing is left to recover only when
    /// every byte is acknowledged and no retransmit range is outstanding.
    pub fn isDisposable(self: *const Stream) bool {
        if (!self.closed_for_gc or self.recv.isHeld()) return false;
        // A queued RESET_STREAM carries all it needs; see SendStream.isDisposable.
        if (self.send.reset_err != null) return self.send.resetSettled();
        return self.send.retransmit_count == 0 and !self.send.hasUnackedData();
    }

    /// Neither direction carries anything more: the peer's data all arrived
    /// or it reset, and our FIN went out or we reset.
    fn bothSidesDone(self: *const Stream) bool {
        const recv_done = self.recv.reset_err != null or self.recv.reliablyReceived() or
            (self.recv.fin_received and self.recv.allReceived());
        return recv_done and (self.send.fin_sent or self.send.reset_err != null);
    }
};

/// Manages all streams for a connection.
/// Looks round a map of streams for one that has something to report, and
/// stops there. It goes on from that stream the next time: started from the
/// top each time, a pass that finds something on each of n streams looks at
/// n² of them.
pub const Walk = struct {
    /// Slot of the stream to look at first.
    cursor: usize = 0,
    /// `StreamsMap.arrivals` when it last came round without a find, which
    /// makes another round pointless until that moves. Null to look anyway,
    /// for what doesn't come from the peer.
    idle_at: ?u64 = null,
    /// Streams looked at so far.
    examined: u64 = 0,

    pub fn round(self: *Walk, map: anytype) Round(@TypeOf(map.unmanaged)) {
        const cap = map.unmanaged.capacity();
        const start = if (cap == 0) 0 else self.cursor % cap;
        return .{ .walk = self, .start = start, .it = .{ .hm = &map.unmanaged, .index = @intCast(start) } };
    }

    pub fn Round(comptime Map: type) type {
        return struct {
            walk: *Walk,
            it: Map.Iterator,
            start: usize,
            wrapped: bool = false,

            /// Every stream once.
            pub fn next(self: *@This()) ?Map.Entry {
                const entry = self.it.next() orelse blk: {
                    if (self.wrapped or self.start == 0) return null;
                    self.wrapped = true;
                    self.it.index = 0;
                    break :blk self.it.next() orelse return null;
                };
                if (self.wrapped and self.it.index > self.start) return null;
                self.walk.examined += 1;
                return entry;
            }

            /// `next` gave a find, and that stream may have more to say.
            pub fn found(self: *const @This()) void {
                self.walk.cursor = self.it.index - 1;
            }
        };
    }
};

pub const StreamsMap = struct {
    allocator: Allocator,
    is_server: bool,

    /// All active streams indexed by stream ID.
    streams: std.AutoHashMap(u64, *Stream),
    /// Streams reclaimed since the maps' tombstones were last cleared; see
    /// `clearTombstones`. Cleared once it passes a quarter of the capacity:
    /// the rehash stays O(1) per stream, and most slots stay free.
    removed_since_rehash: usize = 0,

    /// Send-only streams (unidirectional, locally initiated).
    send_streams: std.AutoHashMap(u64, *SendStream),

    /// Receive-only streams (unidirectional, peer initiated).
    recv_streams: std.AutoHashMap(u64, *ReceiveStream),

    /// Created with the first stream; see `SendLedger`.
    send_ledger: ?*SendLedger = null,

    /// Next outgoing stream IDs.
    next_bidi_stream_id: u64,
    next_uni_stream_id: u64,

    /// Maximum stream counts from peer's transport parameters.
    max_bidi_streams: u64 = 0,
    max_uni_streams: u64 = 0,
    /// Whether a stream is `past_limit`.
    any_past_limit: bool = false,

    /// Peer's initial max stream data limits (from transport parameters).
    /// These set the send_window on newly created streams.
    /// "bidi_local" = peer's limit for streams THEY initiated (we send on peer-initiated bidi)
    /// "bidi_remote" = peer's limit for streams WE initiated (we send on our-initiated bidi)
    peer_initial_max_stream_data_bidi_local: u64 = std.math.maxInt(u64),
    peer_initial_max_stream_data_bidi_remote: u64 = std.math.maxInt(u64),
    peer_initial_max_stream_data_uni: u64 = std.math.maxInt(u64),

    /// Local receive window limits (our advertised limits, enforced on
    /// receipt and re-granted by MAX_STREAM_DATA). `Connection` sets them from
    /// `ConnectionConfig`; the defaults match its defaults.
    local_max_stream_data_bidi_local: u64 = 6_291_456,
    local_max_stream_data_bidi_remote: u64 = 6_291_456,
    local_max_stream_data_uni: u64 = 1_048_576,

    /// Maximum stream IDs from peer.
    max_incoming_bidi_streams: u64 = 0,
    max_incoming_uni_streams: u64 = 0,

    /// Number of open streams.
    open_bidi_streams: u64 = 0,
    open_uni_streams: u64 = 0,

    /// Number of consumed (fully closed) incoming streams, for MAX_STREAMS sliding window.
    consumed_bidi_streams: u64 = 0,
    consumed_uni_streams: u64 = 0,

    /// Last MAX_STREAMS values sent, to avoid redundant frames.
    last_sent_max_bidi: u64 = 0,
    last_sent_max_uni: u64 = 0,

    /// Initial stream limits (fixed threshold for MAX_STREAMS sliding window).
    initial_max_incoming_bidi: u64 = 0,
    initial_max_incoming_uni: u64 = 0,

    /// Round-robin index for fair scheduling of incremental streams (RFC 9218).
    rr_index: u64 = 0,

    /// Targeted disposal queue: stream IDs ready for removal. Populated by
    /// queueDisposal() at the point where a stream is known to be fully done,
    /// drained by drainDisposalQueue() once per event loop cycle. O(k) not O(n).
    /// Opening a stream makes room for it, so none is ever turned away.
    disposal_queue: std.ArrayListUnmanaged(u64) = .empty,

    /// The peer's bidi streams that are over but can't be freed yet: our FIN
    /// awaits its ACK, or our RESET_STREAM room in the queue. What bounds them
    /// is `flushMaxStreams`.
    lingering_bidi_streams: u64 = 0,

    /// Every peer-initiated bidi ID below this has been opened. RFC 9000 §3.2:
    /// using a stream ID implicitly opens every lower one of the same type, so
    /// an ID under the watermark that is absent from the map was opened and
    /// reclaimed — not one we have yet to hear about.
    next_peer_bidi_to_open: u64,

    /// Highest peer-initiated bidi stream ID that has been opened.
    /// Upper layers (WT/H3) compare this with their own "next to examine"
    /// counter to discover new streams in O(1) — same pattern as quic-go's
    /// nextStreamToAccept / nextStreamToOpen.
    highest_peer_bidi_stream_id: ?u64 = null,

    /// The uni counterparts of the two fields above. Reclaimed receive streams
    /// make the same watermark necessary: without it a retransmitted STREAM
    /// frame would rebuild a stream nothing will ever read.
    next_peer_uni_to_open: u64,
    highest_peer_uni_stream_id: ?u64 = null,

    /// Flag: set when a stream's FIN is received or sent, indicating that
    /// collectClosedStreams() needs to scan. Cleared after scan completes.
    /// Avoids O(n) scan on every send() when no streams are closing.
    needs_gc_scan: bool = false,

    /// Connection credit held by receive streams that have since been freed.
    freed_conn_credit: u64 = 0,

    pub fn init(allocator: Allocator, is_server: bool) StreamsMap {
        // Stream IDs: client bidi = 0, 4, 8, ...; server bidi = 1, 5, 9, ...
        // Client uni = 2, 6, 10, ...; server uni = 3, 7, 11, ...
        const bidi_base: u64 = if (is_server) 1 else 0;
        const uni_base: u64 = if (is_server) 3 else 2;
        // Peer-initiated IDs are the other parity from our own.
        const peer_bidi_base: u64 = if (is_server) 0 else 1;
        const peer_uni_base: u64 = if (is_server) 2 else 3;

        return .{
            .allocator = allocator,
            .is_server = is_server,
            .streams = std.AutoHashMap(u64, *Stream).init(allocator),
            .send_streams = std.AutoHashMap(u64, *SendStream).init(allocator),
            .recv_streams = std.AutoHashMap(u64, *ReceiveStream).init(allocator),
            .next_bidi_stream_id = bidi_base,
            .next_peer_bidi_to_open = peer_bidi_base,
            .next_uni_stream_id = uni_base,
            .next_peer_uni_to_open = peer_uni_base,
        };
    }

    pub fn deinit(self: *StreamsMap) void {
        // Free all stream objects
        var stream_it = self.streams.valueIterator();
        while (stream_it.next()) |s| {
            s.*.deinit();
            self.allocator.destroy(s.*);
        }
        self.streams.deinit();

        var send_it = self.send_streams.valueIterator();
        while (send_it.next()) |s| {
            s.*.deinit();
            self.allocator.destroy(s.*);
        }
        self.send_streams.deinit();

        var recv_it = self.recv_streams.valueIterator();
        while (recv_it.next()) |s| {
            s.*.deinit();
            self.allocator.destroy(s.*);
        }
        self.recv_streams.deinit();
        self.disposal_queue.deinit(self.allocator);

        if (self.send_ledger) |l| {
            l.freeSpares(self.allocator);
            self.allocator.destroy(l);
        }
    }

    /// Update the maximum stream limits from peer's transport parameters.
    pub fn setMaxStreams(self: *StreamsMap, max_bidi: u64, max_uni: u64) void {
        self.max_bidi_streams = max_bidi;
        self.max_uni_streams = max_uni;
        if (self.any_past_limit) self.releaseWithinLimit();
    }

    /// The peer refused our 0-RTT, and has nothing of the streams we opened:
    /// each starts over under the limits it gives now. One past its
    /// MAX_STREAMS, opened when a ticket allowed more, waits for the next.
    /// Unless `same_protocol` was agreed on, what they carry means nothing
    /// to the peer, and all of them are reset.
    pub fn restartOwn(self: *StreamsMap, same_protocol: bool) void {
        var it = self.streams.valueIterator();
        while (it.next()) |sp| {
            const s = sp.*;
            if (!isLocal(s.stream_id, self.is_server)) continue;
            s.send.restart(self.peer_initial_max_stream_data_bidi_remote);
            s.send.past_limit = true;
            if (same_protocol) continue;
            if (s.send.reset_err == null) s.send.reset(0);
            s.recv.resetNow(0);
        }
        var uni_it = self.send_streams.valueIterator();
        while (uni_it.next()) |sp| {
            sp.*.restart(self.peer_initial_max_stream_data_uni);
            sp.*.past_limit = true;
            if (!same_protocol and sp.*.reset_err == null) sp.*.reset(0);
        }
        self.releaseWithinLimit();
    }

    fn releaseWithinLimit(self: *StreamsMap) void {
        self.any_past_limit = false;
        var it = self.streams.valueIterator();
        while (it.next()) |sp| {
            const ss = &sp.*.send;
            ss.past_limit = ss.past_limit and ss.stream_id / 4 >= self.max_bidi_streams;
            if (ss.past_limit) self.any_past_limit = true;
        }
        var uni_it = self.send_streams.valueIterator();
        while (uni_it.next()) |sp| {
            const ss = sp.*;
            ss.past_limit = ss.past_limit and ss.stream_id / 4 >= self.max_uni_streams;
            if (ss.past_limit) self.any_past_limit = true;
        }
        if (self.send_ledger) |l| {
            l.send_due = true;
            l.frames_due = true;
        }
    }

    /// Set the peer's initial max stream data limits (from their transport
    /// parameters), also for streams already opened, as 0-RTT data under
    /// those of an earlier connection (RFC 9000 §7.4.1).
    pub fn setPeerInitialMaxStreamData(self: *StreamsMap, bidi_local: u64, bidi_remote: u64, uni: u64) void {
        self.peer_initial_max_stream_data_bidi_local = bidi_local;
        self.peer_initial_max_stream_data_bidi_remote = bidi_remote;
        self.peer_initial_max_stream_data_uni = uni;
        var it = self.streams.valueIterator();
        while (it.next()) |s| {
            if (isLocal(s.*.stream_id, self.is_server)) s.*.send.updateSendWindow(bidi_remote);
        }
        var uni_it = self.send_streams.valueIterator();
        while (uni_it.next()) |s| s.*.updateSendWindow(uni);
    }

    /// Set the maximum incoming stream limits (our advertised limits).
    pub fn setMaxIncomingStreams(self: *StreamsMap, max_bidi: u64, max_uni: u64) void {
        self.max_incoming_bidi_streams = max_bidi;
        self.max_incoming_uni_streams = max_uni;
        // Record initial limits for fixed-threshold MAX_STREAMS sliding window.
        // Also set last_sent since the initial limit is conveyed in transport params.
        if (self.initial_max_incoming_bidi == 0) {
            self.initial_max_incoming_bidi = max_bidi;
            self.last_sent_max_bidi = max_bidi;
        }
        if (self.initial_max_incoming_uni == 0) {
            self.initial_max_incoming_uni = max_uni;
            self.last_sent_max_uni = max_uni;
        }
    }

    /// Open a new bidirectional stream. Returns error if stream limit reached.
    pub fn openBidiStream(self: *StreamsMap) !*Stream {
        // MAX_STREAMS is cumulative: check total streams opened, not concurrent count
        if (self.next_bidi_stream_id / 4 >= self.max_bidi_streams) {
            return error.StreamLimitError;
        }

        const ledger = try self.sendLedger();
        try self.reserveDisposal();
        try self.streams.ensureUnusedCapacity(1);
        const s = try self.allocator.create(Stream);
        const id = self.next_bidi_stream_id;
        self.next_bidi_stream_id += 4;
        self.open_bidi_streams += 1;

        s.* = Stream.init(self.allocator, id);
        s.send.ledger = ledger;
        s.recv.ledger = ledger;
        // We initiated this stream → peer's "bidi_remote" limit applies to our sends
        s.send.send_window = self.peer_initial_max_stream_data_bidi_remote;
        // Our local receive window for streams we initiated
        s.recv.receive_window = self.local_max_stream_data_bidi_local;
        s.recv.receive_window_size = self.local_max_stream_data_bidi_local;
        self.streams.putAssumeCapacity(id, s);
        return s;
    }

    /// Open a new unidirectional send stream. Returns error if stream limit reached.
    pub fn openUniStream(self: *StreamsMap) !*SendStream {
        // MAX_STREAMS is cumulative: check total streams opened, not concurrent count
        if (self.next_uni_stream_id / 4 >= self.max_uni_streams) {
            return error.StreamLimitError;
        }

        const ledger = try self.sendLedger();
        try self.reserveDisposal();
        try self.send_streams.ensureUnusedCapacity(1);
        const s = try self.allocator.create(SendStream);
        const id = self.next_uni_stream_id;
        self.next_uni_stream_id += 4;
        self.open_uni_streams += 1;

        s.* = SendStream.init(self.allocator, id);
        s.ledger = ledger;
        s.send_window = self.peer_initial_max_stream_data_uni;
        self.send_streams.putAssumeCapacity(id, s);
        return s;
    }

    /// Get or create a stream from an incoming STREAM frame.
    pub fn getOrCreateStream(self: *StreamsMap, stream_id: u64) !*Stream {
        if (self.streams.get(stream_id)) |existing| {
            return existing;
        }

        if (isLocal(stream_id, self.is_server)) {
            // Below the watermark: ours, reclaimed, and the peer is retransmitting.
            return if (self.localNeverOpened(stream_id)) error.StreamStateError else error.StreamAlreadyClosed;
        }

        if (!isBidi(stream_id)) {
            return error.StreamStateError; // Uni streams should use recv_streams
        }

        // Below the watermark it was opened once and has since been reclaimed —
        // the peer is retransmitting data we acked just before it went away.
        // Building it again would leave a stream nothing will ever close and
        // count its close a second time against MAX_STREAMS.
        if (stream_id < self.next_peer_bidi_to_open) return error.StreamAlreadyClosed;

        // RFC 9000 §3.2: using a stream ID opens every lower one of the same
        // type. Materialising them is what makes the watermark above exact.
        // Bounded by the MAX_STREAMS credit we granted, which the caller checks
        // before we get here.
        while (self.next_peer_bidi_to_open < stream_id) _ = try self.openPeerBidiStream(self.next_peer_bidi_to_open);
        return try self.openPeerBidiStream(stream_id);
    }

    /// Build one peer-initiated bidi stream and add it to the map.
    fn openPeerBidiStream(self: *StreamsMap, stream_id: u64) !*Stream {
        const ledger = try self.sendLedger();
        try self.reserveDisposal();
        const s = try self.allocator.create(Stream);
        s.* = Stream.init(self.allocator, stream_id);
        s.send.ledger = ledger;
        s.recv.ledger = ledger;
        // Peer initiated this stream → peer's "bidi_local" limit applies to our sends
        s.send.send_window = self.peer_initial_max_stream_data_bidi_local;
        // Our local receive window for peer-initiated streams
        s.recv.receive_window = self.local_max_stream_data_bidi_remote;
        s.recv.receive_window_size = self.local_max_stream_data_bidi_remote;
        errdefer {
            s.deinit();
            self.allocator.destroy(s);
        }
        try self.streams.put(stream_id, s);
        self.next_peer_bidi_to_open = stream_id + 4;
        self.open_bidi_streams += 1;
        self.needs_gc_scan = true; // New stream will eventually need GC
        // Track highest peer-initiated bidi stream ID for O(1) discovery
        if (self.highest_peer_bidi_stream_id == null or stream_id > self.highest_peer_bidi_stream_id.?) {
            self.highest_peer_bidi_stream_id = stream_id;
        }
        return s;
    }

    /// Get or create a receive stream for an incoming unidirectional stream.
    pub fn getOrCreateRecvStream(self: *StreamsMap, stream_id: u64) !*ReceiveStream {
        if (self.recv_streams.get(stream_id)) |existing| {
            return existing;
        }

        // Below the watermark it was opened once and has since been reclaimed —
        // the peer is retransmitting data the consumer already took. Rebuilding
        // it would leave a stream nothing reads and count its FIN twice.
        if (stream_id < self.next_peer_uni_to_open) return error.StreamAlreadyClosed;

        // RFC 9000 §3.2: using a stream ID opens every lower one of the same
        // type. Materialising them is what makes the watermark above exact.
        while (self.next_peer_uni_to_open < stream_id) _ = try self.openPeerUniStream(self.next_peer_uni_to_open);
        return try self.openPeerUniStream(stream_id);
    }

    /// Build one peer-initiated receive stream and add it to the map.
    fn openPeerUniStream(self: *StreamsMap, stream_id: u64) !*ReceiveStream {
        const ledger = try self.sendLedger();
        try self.reserveDisposal();
        const s = try self.allocator.create(ReceiveStream);
        s.* = ReceiveStream.initWithWindow(self.allocator, stream_id, self.local_max_stream_data_uni);
        s.ledger = ledger;
        errdefer {
            s.deinit();
            self.allocator.destroy(s);
        }
        try self.recv_streams.put(stream_id, s);
        self.next_peer_uni_to_open = stream_id + 4;
        self.open_uni_streams += 1;
        if (self.highest_peer_uni_stream_id == null or stream_id > self.highest_peer_uni_stream_id.?) {
            self.highest_peer_uni_stream_id = stream_id;
        }
        return s;
    }

    /// The consumer leaves the rest of a bidi stream for later: it is kept,
    /// though all else of it is over, until `releaseRecvStream`, a reset or
    /// `stopSending`. Without this, what a pass brings is read in that pass or
    /// goes with the stream.
    pub fn holdRecvStream(self: *StreamsMap, stream_id: u64) void {
        const s = self.streams.get(stream_id) orelse return;
        s.recv.held = true;
        if (!s.disposal_queued or !s.recv.isHeld()) return;
        // Its last bytes came in this pass, and nothing else was left of it.
        const i = std.mem.indexOfScalar(u64, self.disposal_queue.items, stream_id).?;
        _ = self.disposal_queue.swapRemove(i);
        s.disposal_queued = false;
        if (!isLocal(stream_id, self.is_server)) self.lingering_bidi_streams += 1;
    }

    /// The consumer has taken this receive stream's FIN or reset, or wants none
    /// of it, and will not read it again. It is reclaimed, and its place given
    /// back to the peer, once the peer has ended it too. O(1) and idempotent.
    pub fn releaseRecvStream(self: *StreamsMap, stream_id: u64) void {
        if (isBidi(stream_id)) {
            const s = self.streams.get(stream_id) orelse return;
            s.recv.released = true;
            return self.disposeIfSettled(s);
        }
        const rs = self.recv_streams.get(stream_id) orelse return;
        rs.released = true;
        self.disposeRecvIfSettled(rs);
    }

    /// Get a stream by ID.
    pub fn getStream(self: *StreamsMap, stream_id: u64) ?*Stream {
        return self.streams.get(stream_id);
    }

    /// Whether a locally-initiated `stream_id` lies above every ID we have
    /// opened. RFC 9000 §19 makes a frame naming one a STREAM_STATE_ERROR. One
    /// below the watermark that is missing from the maps was opened and has
    /// since been reclaimed, and a frame for it is merely late.
    pub fn localNeverOpened(self: *const StreamsMap, stream_id: u64) bool {
        const next = if (isBidi(stream_id)) self.next_bidi_stream_id else self.next_uni_stream_id;
        return stream_id >= next;
    }

    /// The send half of any stream we can send on: a bidi stream, or our uni.
    pub fn getSendStream(self: *const StreamsMap, stream_id: u64) ?*SendStream {
        if (self.streams.get(stream_id)) |s| return &s.send;
        return self.send_streams.get(stream_id);
    }

    /// The receive half of any stream we can receive on: a bidi stream, or
    /// the peer's uni.
    pub fn getRecvStream(self: *const StreamsMap, stream_id: u64) ?*ReceiveStream {
        if (self.streams.get(stream_id)) |s| return &s.recv;
        return self.recv_streams.get(stream_id);
    }

    /// See `SendLedger.arrivals`.
    pub fn arrivals(self: *const StreamsMap) u64 {
        return if (self.send_ledger) |l| l.arrivals else 0;
    }

    /// Bytes written to every stream that will spend connection credit.
    pub fn committedSendBytes(self: *const StreamsMap) u64 {
        const l = self.send_ledger orelse return 0;
        return l.committed;
    }

    fn sendLedger(self: *StreamsMap) !*SendLedger {
        if (self.send_ledger) |l| return l;
        const l = try self.allocator.create(SendLedger);
        l.* = .{};
        self.send_ledger = l;
        return l;
    }

    /// Room on the disposal queue for every stream held, and one more.
    fn reserveDisposal(self: *StreamsMap) !void {
        const held = @as(usize, self.streams.count()) + self.send_streams.count() + self.recv_streams.count();
        try self.disposal_queue.ensureTotalCapacity(self.allocator, held + 1);
    }

    /// Maximum number of streams returned by getScheduledStreams().
    pub const MAX_SCHEDULABLE: usize = 48;

    /// Sequential streams offered as backfill behind the current one. A
    /// packet rarely holds the ends of more; ordering every waiting stream
    /// by ID, once per packet, was the packer's hottest loop.
    const MAX_BACKFILL: usize = 3;

    /// Select bidi streams to send data on, respecting both WebTransport sendOrder
    /// and RFC 9218 priority. Two tiers:
    ///   Tier 1: streams with send_order set — sorted descending (higher = more urgent).
    ///   Tier 2: streams without send_order — RFC 9218 urgency-based scheduling.
    /// A stream without a send order counts as 0, the W3C API's default: tier
    /// 2 goes between the positive send orders and the rest.
    /// Non-incremental streams at the chosen urgency go one at a time, lowest
    /// stream ID first (RFC 9218 §4); the next few follow the scheduled set,
    /// in ID order, as backfill. The packer draws from `out` in order and a
    /// stream with more to send fills the packet, so a backfill stream only
    /// gets the room left when the one ahead of it ends mid-packet. Without
    /// that, every response ended in a short packet: wasted space, and a
    /// packet GSO can't carry on past.
    /// Ahead of all this goes one that `signals`.
    /// Returns the count of streams written to `out`.
    pub fn getScheduledStreams(self: *StreamsMap, out: *[MAX_SCHEDULABLE]*Stream) usize {
        // One walk fills both tiers: send_order streams (tier 1), and the
        // RFC 9218 urgency selection among the rest (tier 2).
        var ordered_count: usize = 0;
        var min_urgency: u3 = 7;
        var urgency_count: usize = 0;
        var urgency_buf: [MAX_SCHEDULABLE]*Stream = undefined;
        // The non-incremental streams at `min_urgency` with the lowest IDs,
        // in ID order: the one whose turn it is, then its backfill.
        var sequential_count: usize = 0;
        var sequential_buf: [1 + MAX_BACKFILL]*Stream = undefined;
        var signal: ?*Stream = null;
        var it = self.streams.valueIterator();
        while (it.next()) |sp| {
            const s = sp.*;
            // closed_for_gc signals "FIN sent + peer FIN received", but FIN-sent
            // does not imply FIN-acked. Under loss, PTO resets send_offset to
            // ack_offset to retransmit unACKed data — making hasData() true even
            // though retransmit_count stays 0. So the canSend() check is the
            // authoritative signal; closed_for_gc alone must not suppress it.
            if (!s.send.canSend()) continue;
            if (s.send.signals) {
                signal = s;
                continue;
            }
            if (s.send.send_order != null) {
                if (ordered_count >= MAX_SCHEDULABLE) continue;
                out[ordered_count] = s;
                ordered_count += 1;
                continue;
            }

            if (s.send.urgency < min_urgency) {
                min_urgency = s.send.urgency;
                urgency_count = 0;
                sequential_count = 0;
            }

            if (s.send.urgency != min_urgency) continue;

            if (!s.send.incremental) {
                // Kept sorted as it fills; full, a higher ID has no place.
                var at = sequential_count;
                while (at > 0 and sequential_buf[at - 1].stream_id > s.stream_id) : (at -= 1) {}
                if (at == sequential_buf.len) continue;
                const keep: usize = @min(sequential_count, sequential_buf.len - 1);
                var k = keep;
                while (k > at) : (k -= 1) sequential_buf[k] = sequential_buf[k - 1];
                sequential_buf[at] = s;
                sequential_count = keep + 1;
            } else {
                if (urgency_count >= MAX_SCHEDULABLE) continue;
                urgency_buf[urgency_count] = s;
                urgency_count += 1;
            }
        }
        // Sort tier 1 descending by send_order (higher first)
        if (ordered_count > 1) {
            sortStreamsBySendOrder(out[0..ordered_count]);
        }

        // The first non-incremental stream takes its turn with the incremental
        // ones; the rest wait behind the whole set.
        if (sequential_count > 0 and urgency_count < MAX_SCHEDULABLE) {
            urgency_buf[urgency_count] = sequential_buf[0];
            urgency_count += 1;
        }

        // Rotate tier 2 incremental streams for fairness
        if (urgency_count > 1) {
            const rotation = self.rr_index % urgency_count;
            if (rotation > 0) {
                var tmp: [MAX_SCHEDULABLE]*Stream = undefined;
                for (0..urgency_count) |i| {
                    tmp[i] = urgency_buf[@intCast((i + rotation) % urgency_count)];
                }
                for (0..urgency_count) |i| {
                    urgency_buf[i] = tmp[i];
                }
            }
        }
        if (urgency_count > 0) self.rr_index +%= 1;

        // Tier 2 and its backfill go after the positive send orders, ahead
        // of the rest.
        const positive = for (out[0..ordered_count], 0..) |s, i| {
            if (s.send.send_order.? <= 0) break i;
        } else ordered_count;
        var behind: [MAX_SCHEDULABLE]*Stream = undefined;
        const behind_count = ordered_count - positive;
        @memcpy(behind[0..behind_count], out[positive..ordered_count]);
        var total = positive;
        for (urgency_buf[0..urgency_count]) |s| {
            if (total >= MAX_SCHEDULABLE) break;
            out[total] = s;
            total += 1;
        }
        if (sequential_count > 1) {
            for (sequential_buf[1..sequential_count]) |s| {
                if (total >= MAX_SCHEDULABLE) break;
                out[total] = s;
                total += 1;
            }
        }
        for (behind[0..behind_count]) |s| {
            if (total >= MAX_SCHEDULABLE) break;
            out[total] = s;
            total += 1;
        }
        if (signal) |s| {
            total = @min(total + 1, MAX_SCHEDULABLE);
            @memmove(out[1..total], out[0 .. total - 1]);
            out[0] = s;
        }
        return total;
    }

    /// Select uni send streams to send data on, sorted by send_order (higher first).
    /// A stream without one counts as 0, the W3C API's default.
    pub fn getScheduledUniStreams(self: *StreamsMap, out: *[MAX_SCHEDULABLE]*SendStream) usize {
        var ordered_count: usize = 0;
        var unordered_count: usize = 0;
        var unordered_buf: [MAX_SCHEDULABLE]*SendStream = undefined;

        var it = self.send_streams.valueIterator();
        while (it.next()) |s_ptr| {
            const s = s_ptr.*;
            if (!s.canSend()) continue;
            if (s.send_order != null) {
                if (ordered_count < MAX_SCHEDULABLE) {
                    out[ordered_count] = s;
                    ordered_count += 1;
                }
            } else {
                if (unordered_count < MAX_SCHEDULABLE) {
                    unordered_buf[unordered_count] = s;
                    unordered_count += 1;
                }
            }
        }

        // Sort ordered streams descending by send_order
        if (ordered_count > 1) {
            sortSendStreamsBySendOrder(out[0..ordered_count]);
        }

        // Unordered ones go between the positive send orders and the rest.
        const positive = for (out[0..ordered_count], 0..) |s, i| {
            if (s.send_order.? <= 0) break i;
        } else ordered_count;
        var behind: [MAX_SCHEDULABLE]*SendStream = undefined;
        const behind_count = ordered_count - positive;
        @memcpy(behind[0..behind_count], out[positive..ordered_count]);
        var total = positive;
        for (unordered_buf[0..unordered_count]) |s| {
            if (total >= MAX_SCHEDULABLE) break;
            out[total] = s;
            total += 1;
        }
        for (behind[0..behind_count]) |s| {
            if (total >= MAX_SCHEDULABLE) break;
            out[total] = s;
            total += 1;
        }
        return total;
    }

    /// Mark a stream as fully closed and update consumed counters.
    /// Only counts peer-initiated streams (those count against our MAX_STREAMS limit).
    /// Scan bidi streams for ones that are fully closed (both FIN sent and FIN received)
    /// and call closeStream for each. This ensures consumed_*_streams advances even when
    /// the close was never triggered by a received STREAM/RESET_STREAM frame.
    /// Backstop for closeIfDone: a stream our own reset has ended since the
    /// last send pass is credited in this one. Runs only when armed: a scan per
    /// packet was 2% of CPU on a server with responses always in flight.
    pub fn collectClosedStreams(self: *StreamsMap) void {
        if (!self.needs_gc_scan) return;
        self.needs_gc_scan = false;

        var it = self.streams.iterator();
        while (it.next()) |kv| {
            const s = kv.value_ptr.*;
            if (!s.closed_for_gc and s.bothSidesDone()) {
                s.closed_for_gc = true;
                self.closeStream(s.stream_id);
            }
            self.disposeIfSettled(s);
        }
    }

    /// Close a bidi stream once both directions are done, and reclaim it if
    /// that also settles it. Called wherever either direction finishes: the
    /// peer's last byte or reset arriving, or our FIN or reset going out.
    /// Counts the stream against MAX_STREAMS once, however often it is called.
    pub fn closeIfDone(self: *StreamsMap, s: *Stream) void {
        if (!s.closed_for_gc and s.bothSidesDone()) {
            s.closed_for_gc = true;
            self.closeStream(s.stream_id);
        }
        self.disposeIfSettled(s);
    }

    pub fn closeStream(self: *StreamsMap, stream_id: u64) void {
        const peer_initiated = !isLocal(stream_id, self.is_server);
        if (isBidi(stream_id)) {
            if (self.open_bidi_streams > 0) self.open_bidi_streams -= 1;
            if (peer_initiated) {
                self.consumed_bidi_streams += 1;
                self.lingering_bidi_streams += 1;
            }
        } else {
            if (self.open_uni_streams > 0) self.open_uni_streams -= 1;
            if (peer_initiated) self.consumed_uni_streams += 1;
        }
    }

    /// Queue a stream for removal if it is closed and fully acknowledged.
    /// O(1) and idempotent, so the ACK path can call it per acked STREAM frame.
    pub fn disposeIfSettled(self: *StreamsMap, s: *Stream) void {
        if (s.disposal_queued or !s.isDisposable()) return;
        s.disposal_queued = true;
        self.queueDisposal(s.stream_id);
        if (!isLocal(s.stream_id, self.is_server)) self.lingering_bidi_streams -|= 1;
    }

    /// The same for one of our uni streams. O(1) and idempotent.
    pub fn disposeUniIfSettled(self: *StreamsMap, ss: *SendStream) void {
        std.debug.assert(!isBidi(ss.stream_id));
        if (ss.disposal_queued or !ss.isDisposable()) return;
        ss.disposal_queued = true;
        self.queueDisposal(ss.stream_id);
    }

    /// The same for one of the peer's uni streams, called wherever either end
    /// is done with it. Counting it against MAX_STREAMS no sooner is what keeps
    /// the streams held within the window we advertised.
    pub fn disposeRecvIfSettled(self: *StreamsMap, rs: *ReceiveStream) void {
        if (rs.disposal_queued or !rs.isDisposable()) return;
        rs.disposal_queued = true;
        self.queueDisposal(rs.stream_id);
        self.closeStream(rs.stream_id);
    }

    /// Connection credit (RFC 9000 4.1) earned across all receive streams
    /// since the last call: data consumed, streams reset, streams freed.
    pub fn takeConnCredit(self: *StreamsMap) u64 {
        var n = self.freed_conn_credit;
        self.freed_conn_credit = 0;
        var it = self.streams.valueIterator();
        while (it.next()) |s| n += s.*.recv.takeConnCredit();
        var recv_it = self.recv_streams.valueIterator();
        while (recv_it.next()) |rs| n += rs.*.takeConnCredit();
        return n;
    }

    /// Queue a stream for removal, once. O(1) — called when a stream is known
    /// to be fully closed (closed_for_gc set, no pending retransmissions).
    pub fn queueDisposal(self: *StreamsMap, stream_id: u64) void {
        self.disposal_queue.appendAssumeCapacity(stream_id);
    }

    /// Drain the disposal queue: remove queued streams from the maps. O(k)
    /// where k = number of streams queued since last drain (typically 0-2).
    pub fn drainDisposalQueue(self: *StreamsMap) void {
        if (self.disposal_queue.items.len == 0) return;
        for (self.disposal_queue.items) |id| {
            if (self.streams.fetchRemove(id)) |kv| {
                var s = kv.value;
                self.freed_conn_credit += s.recv.connCreditLeft();
                s.deinit();
                self.allocator.destroy(s);
            }
            if (self.recv_streams.fetchRemove(id)) |kv| {
                var rs = kv.value;
                self.freed_conn_credit += rs.connCreditLeft();
                rs.deinit();
                self.allocator.destroy(rs);
            }
            if (self.send_streams.fetchRemove(id)) |kv| {
                var ss = kv.value;
                ss.deinit();
                self.allocator.destroy(ss);
                self.closeStream(id);
            }
        }
        if (self.freed_conn_credit > 0) if (self.send_ledger) |l| {
            l.credit_due = true;
        };
        self.removed_since_rehash += self.disposal_queue.items.len;
        if (self.removed_since_rehash > self.streams.unmanaged.capacity() / 4) {
            self.removed_since_rehash = 0;
            clearTombstones(&self.streams);
            clearTombstones(&self.recv_streams);
            clearTombstones(&self.send_streams);
        }
        self.disposal_queue.clearRetainingCapacity();
        // Spares are for streams to come while others run; an idle
        // connection keeps none.
        if (self.streams.count() == 0) if (self.send_ledger) |l| l.freeSpares(self.allocator);
    }

    /// Clear a map's tombstones, which std's HashMap never does by itself. A
    /// removal leaves one and gives the slot back to the free count, so a
    /// long-lived connection's maps, one insert and one removal per stream,
    /// never grow: they fill with tombstones, and a lookup that misses probes
    /// all of them. HTTP/3 servers ask "is this stream finished" of every
    /// stream on every poll, and that probing was the largest cost of serving
    /// small responses on a few busy connections.
    pub fn clearTombstones(map: anytype) void {
        if (map.unmanaged.capacity() > 0) map.rehash();
    }

    /// Check if MAX_STREAMS updates should be sent (sliding window pattern).
    /// Returns new limits when consumed streams reach half the current max.
    pub const MaxStreamsUpdate = struct {
        bidi: ?u64 = null,
        uni: ?u64 = null,
    };

    /// Finished streams that may await the peer's ACK beyond two windows of
    /// them. One asked for fewer ACKs (`request_ack_frequency`) owes us one for
    /// every 11 packets, and each may end a dozen streams.
    const LINGERING_SLACK: u64 = 128;

    /// Hand the peer the credit that closed streams have earned, ignoring the
    /// batching threshold. Returns the new limit, or null when there is none
    /// to give. This is what answers STREAMS_BLOCKED.
    ///
    /// A bidi stream earns it as both sides finish, a round trip before the
    /// ACK that lets us free it. Once more of them linger than a peer that
    /// acknowledges ever leaves, the credit waits for that ACK as well: one
    /// that acknowledges nothing could have us hold any number.
    pub fn flushMaxStreams(self: *StreamsMap, comptime bidi: bool) ?u64 {
        const max_incoming = if (bidi) &self.max_incoming_bidi_streams else &self.max_incoming_uni_streams;
        const consumed = if (bidi) &self.consumed_bidi_streams else &self.consumed_uni_streams;
        const last_sent = if (bidi) &self.last_sent_max_bidi else &self.last_sent_max_uni;

        if (max_incoming.* == 0 or consumed.* == 0) return null;
        if (bidi and self.lingering_bidi_streams > 2 *| self.initial_max_incoming_bidi +| LINGERING_SLACK) return null;
        const new_max = last_sent.* + consumed.*;
        if (new_max <= last_sent.*) return null;
        last_sent.* = new_max;
        max_incoming.* = new_max;
        consumed.* = 0;
        return new_max;
    }

    /// Whether the sliding window is due for a grant on its own initiative.
    /// Batching by a fixed fraction of the initial limit leaves the last
    /// partial batch ungranted, so a peer sitting at the limit gets it early.
    /// IDs go 0,4,8..., so id/4 counts them for either role.
    fn maxStreamsDue(self: *const StreamsMap, comptime bidi: bool) bool {
        const consumed = if (bidi) self.consumed_bidi_streams else self.consumed_uni_streams;
        if (consumed == 0) return false;

        const initial = if (bidi) self.initial_max_incoming_bidi else self.initial_max_incoming_uni;
        if (consumed >= @max(initial / 4, 1)) return true;

        const highest = if (bidi) self.highest_peer_bidi_stream_id else self.highest_peer_uni_stream_id;
        const max_incoming = if (bidi) self.max_incoming_bidi_streams else self.max_incoming_uni_streams;
        return if (highest) |id| (id / 4) + 1 >= max_incoming else false;
    }

    pub fn getMaxStreamsUpdates(self: *StreamsMap) MaxStreamsUpdate {
        return .{
            .bidi = if (self.maxStreamsDue(true)) self.flushMaxStreams(true) else null,
            .uni = if (self.maxStreamsDue(false)) self.flushMaxStreams(false) else null,
        };
    }
};

/// Sort bidi streams descending by send_order (higher first).
/// Stable: equal send_order preserves arrival order.
fn sortStreamsBySendOrder(streams: []*Stream) void {
    const C = struct {
        fn moreUrgent(_: void, a: *Stream, b: *Stream) bool {
            return (a.send.send_order orelse 0) > (b.send.send_order orelse 0);
        }
    };
    std.sort.insertion(*Stream, streams, {}, C.moreUrgent);
}

/// Sort uni send streams descending by send_order (higher first).
/// Stable: equal send_order preserves arrival order.
fn sortSendStreamsBySendOrder(streams: []*SendStream) void {
    const C = struct {
        fn moreUrgent(_: void, a: *SendStream, b: *SendStream) bool {
            return (a.send_order orelse 0) > (b.send_order orelse 0);
        }
    };
    std.sort.insertion(*SendStream, streams, {}, C.moreUrgent);
}

// Tests

test "Walk: goes on from the last find, and round every stream once" {
    var map = std.AutoHashMap(u64, bool).init(testing.allocator);
    defer map.deinit();
    var walk: Walk = .{};
    var empty = walk.round(&map);
    try testing.expectEqual(null, empty.next());

    const count = 100;
    for (0..count) |i| try map.put(4 * i, true);
    var finds: usize = 0;
    while (true) {
        var round = walk.round(&map);
        const has = while (round.next()) |entry| {
            if (entry.value_ptr.*) break entry.value_ptr;
        } else break;
        has.* = false;
        round.found();
        finds += 1;
    }
    try testing.expectEqual(count, finds);
    // Once for each find, once more to go on from it, and the round without one.
    try testing.expectEqual(3 * count - 1, walk.examined);

    // From the middle: each once, those before the start too.
    var seen = std.AutoHashMap(u64, void).init(testing.allocator);
    defer seen.deinit();
    walk.cursor = map.unmanaged.capacity() / 2;
    var round = walk.round(&map);
    while (round.next()) |entry| try seen.putNoClobber(entry.key_ptr.*, {});
    try testing.expectEqual(count, seen.count());
}

test "FrameSorter: in-order data" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    try sorter.push(0, "hello", false);
    try sorter.push(5, " world", true);

    // In-order frames coalesce, so one pop returns both.
    const chunk = sorter.pop();
    try testing.expect(chunk != null);
    try testing.expectEqualStrings("hello world", chunk.?);
    testing.allocator.free(chunk.?);

    try testing.expect(sorter.pop() == null);
    try testing.expect(sorter.isComplete());
}

test "FrameSorter: consume drops bytes at the read position, within a chunk and across them" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    try sorter.push(0, "hello", false);
    try sorter.push(5, " world", false);
    try sorter.push(20, "later", false);
    sorter.consume(3);
    try testing.expect(sorter.isConsistent());
    try testing.expectEqual(@as(u64, 3), sorter.read_pos);

    var seen: [16]u8 = undefined;
    try testing.expectEqualStrings("lo world", seen[0..sorter.peek(&seen)]);
    sorter.consume(4);
    try testing.expect(sorter.isConsistent());
    const rest = sorter.pop().?;
    defer testing.allocator.free(rest);
    try testing.expectEqualStrings("orld", rest);

    // Up to the gap: the chunk past it stays, and its break with it.
    sorter.consume(@intCast(11 - sorter.read_pos));
    try testing.expect(sorter.isConsistent());
    try testing.expectEqual(null, sorter.pop());
}

test "FrameSorter: out-of-order data" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    // Receive second chunk first
    try sorter.push(5, " world", false);

    // Nothing available yet (gap at offset 0)
    try testing.expect(sorter.pop() == null);

    // Receive first chunk: it fills the hole and joins the run after it.
    try sorter.push(0, "hello", false);

    const chunk = sorter.pop();
    try testing.expect(chunk != null);
    try testing.expectEqualStrings("hello world", chunk.?);
    testing.allocator.free(chunk.?);
    try testing.expect(sorter.pop() == null);
}

test "FrameSorter: sequential append fast path remains readable" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    try sorter.push(0, "hello", false);
    const first = sorter.pop().?;
    try testing.expectEqualStrings("hello", first);
    testing.allocator.free(first);

    try sorter.push(5, " ", false);
    try sorter.push(6, "world", true);
    const rest = sorter.pop().?;
    try testing.expectEqualStrings(" world", rest);
    testing.allocator.free(rest);

    try testing.expect(sorter.isComplete());
}

test "FrameSorter: out-of-order gap still accepts sequential tail" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    try sorter.push(6, "world", true);
    try sorter.push(0, "hello", false);
    try testing.expectEqual(@as(usize, 1), sorter.holes());
    try sorter.push(5, " ", false);
    try testing.expectEqual(@as(usize, 0), sorter.holes());

    const chunk = sorter.pop();
    try testing.expect(chunk != null);
    try testing.expectEqualStrings("hello world", chunk.?);
    testing.allocator.free(chunk.?);

    try testing.expect(sorter.pop() == null);
    try testing.expect(sorter.isComplete());
}

test "FrameSorter: heavy reordering reassembles in order" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    // Deliver single bytes back to front: every push lands below the
    // high-water mark, the path that used to scan the whole chunk map.
    const n: usize = 512;
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        const b = [_]u8{@intCast(i % 251)};
        try sorter.push(@intCast(i), &b, false);
    }

    var out: [n]u8 = undefined;
    var got: usize = 0;
    while (sorter.pop()) |chunk| {
        @memcpy(out[got..][0..chunk.len], chunk);
        got += chunk.len;
        testing.allocator.free(chunk);
    }
    try testing.expectEqual(n, got);
    for (out, 0..) |v, k| try testing.expectEqual(@as(u8, @intCast(k % 251)), v);
}

test "FrameSorter: unread in-order data coalesces instead of hitting the gap cap" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    // A window's worth of small in-order frames nobody reads yet.
    const n: usize = 20 * limits.max_reassembly_chunks;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const b = [_]u8{ @intCast(i % 251), @intCast((i * 7) % 251) };
        try sorter.push(i * 2, &b, false);
    }
    try testing.expect(sorter.chunks.items.len <= n * 2 / FrameSorter.MAX_COALESCED + 1);

    var got: usize = 0;
    while (sorter.pop()) |chunk| {
        for (chunk, got..) |v, k| {
            const idx = k / 2;
            const want: u8 = if (k % 2 == 0) @intCast(idx % 251) else @intCast((idx * 7) % 251);
            try testing.expectEqual(want, v);
        }
        got += chunk.len;
        testing.allocator.free(chunk);
    }
    try testing.expectEqual(n * 2, got);
}

test "FrameSorter: filling holes from the back costs what it adds" {
    var counting = std.testing.FailingAllocator.init(testing.allocator, .{});
    var sorter = FrameSorter.init(counting.allocator());
    defer sorter.deinit();
    var pattern: [FrameSorter.MAX_COALESCED]u8 = undefined;
    for (&pattern, 0..) |*b, o| b.* = @intCast(o % 251);

    // A ladder of 1-byte holes in front of a large chunk, filled back to
    // front: each fill joins a rung to the chunk behind it.
    const rungs: usize = 500;
    const big = FrameSorter.MAX_COALESCED - 2 * rungs - 8;
    try sorter.push(2 * rungs, pattern[2 * rungs ..][0..big], false);
    for (0..rungs) |j| try sorter.push(2 * j, pattern[2 * j ..][0..1], false);
    var j: usize = rungs;
    while (j > 0) {
        j -= 1;
        try sorter.push(2 * j + 1, pattern[2 * j + 1 ..][0..1], false);
    }
    try testing.expectEqual(@as(usize, 0), sorter.holes());

    // Then a run a byte at a time, backwards, each in front of what came before.
    const run_start = 2 * rungs + big;
    const n: usize = 3 * FrameSorter.MAX_COALESCED;
    var k: usize = run_start + n;
    while (k > run_start + 1) {
        k -= 1;
        try sorter.push(k, &.{@intCast(k % 251)}, false);
    }
    try sorter.push(run_start, &.{@intCast(run_start % 251)}, false);

    // Copying the chunk for every byte would take gigabytes.
    try testing.expect(counting.allocated_bytes < 8 * (run_start + n));

    var got: usize = 0;
    while (sorter.pop()) |chunk| {
        for (chunk, got..) |v, o| try testing.expectEqual(@as(u8, @intCast(o % 251)), v);
        got += chunk.len;
        counting.allocator().free(chunk);
    }
    try testing.expectEqual(run_start + n, got);
}

test "FrameSorter: a paused stream under jittered reordering keeps only its real gaps" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    // Several MB of small frames nobody reads yet, each delayed by a random
    // jitter of up to 64 frame slots, the way netem jitter reorders a flow.
    const total: usize = 4 << 20;
    const Piece = struct { offset: usize, len: usize, arrival: usize };
    var frames: std.ArrayList(Piece) = .empty;
    defer frames.deinit(testing.allocator);

    var prng = std.Random.DefaultPrng.init(0x72656f72);
    const rand = prng.random();
    var off: usize = 0;
    var slot: usize = 0;
    while (off < total) : (slot += 1) {
        const len = @min(rand.intRangeAtMost(usize, 1, 1400), total - off);
        try frames.append(testing.allocator, .{ .offset = off, .len = len, .arrival = slot + rand.uintLessThan(usize, 64) });
        // Some go out twice, the copy re-cut the way a retransmission may be.
        if (rand.uintLessThan(u8, 16) == 0) {
            const lo = off -| rand.uintLessThan(usize, 700);
            const hi = @min(off + len + rand.uintLessThan(usize, 700), total);
            try frames.append(testing.allocator, .{ .offset = lo, .len = hi - lo, .arrival = slot + rand.uintLessThan(usize, 128) });
        }
        off += len;
    }
    std.mem.sort(Piece, frames.items, {}, struct {
        fn lt(_: void, a: Piece, b: Piece) bool {
            return a.arrival < b.arrival;
        }
    }.lt);

    var payload: [2800]u8 = undefined;
    for (frames.items) |f| {
        for (payload[0..f.len], f.offset..) |*b, o| b.* = @intCast(o % 251);
        try sorter.push(f.offset, payload[0..f.len], false);
    }
    try testing.expectEqual(@as(usize, 0), sorter.holes());
    try testing.expect(sorter.chunks.items.len <= 2 * total / FrameSorter.MAX_COALESCED + 1);

    var got: usize = 0;
    while (sorter.pop()) |chunk| {
        for (chunk, got..) |v, o| try testing.expectEqual(@as(u8, @intCast(o % 251)), v);
        got += chunk.len;
        testing.allocator.free(chunk);
    }
    try testing.expectEqual(total, got);
}

test "FrameSorter: random overlaps, holes and reads match the byte stream" {
    var prng = std.Random.DefaultPrng.init(0x686f6c65);
    const rand = prng.random();
    var payload: [300]u8 = undefined;

    var trial: usize = 0;
    while (trial < 400) : (trial += 1) {
        var sorter = FrameSorter.init(testing.allocator);
        defer sorter.deinit();
        const span: usize = rand.intRangeAtMost(usize, 64, 4096);

        var read: usize = 0;
        var step: usize = 0;
        while (step < 300) : (step += 1) {
            if (rand.uintLessThan(u8, 5) == 0) {
                if (sorter.pop()) |chunk| {
                    for (chunk, read..) |v, o| try testing.expectEqual(@as(u8, @intCast(o % 251)), v);
                    read += chunk.len;
                    testing.allocator.free(chunk);
                }
            } else {
                const off = rand.uintLessThan(usize, span);
                const len = rand.intRangeAtMost(usize, 1, payload.len);
                for (payload[0..len], off..) |*b, o| b.* = @intCast(o % 251);
                try sorter.push(off, payload[0..len], false);
            }
            try testing.expect(sorter.isConsistent());
        }
    }
}

// RFC 9000 §21.7: bound the reassembly tracking structure.
test "FrameSorter: rejects more gaps than the reassembly cap" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    // The hole at 0 keeps everything buffered; each run lands past the last.
    var i: u64 = 0;
    while (i < limits.max_reassembly_chunks) : (i += 1) {
        try sorter.push(i * 2 + 2, "x", false);
    }
    try testing.expectEqual(limits.max_reassembly_chunks, sorter.chunks.items.len);
    try testing.expectError(error.TooManyChunks, sorter.push(1_000_000, "x", false));
}

// RFC 9000 §4.5: final size validation
test "FrameSorter: conflicting final size from FIN" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    try sorter.push(0, "hello", true); // fin_offset = 5
    try testing.expectEqual(@as(?u64, 5), sorter.fin_offset);

    // Different FIN offset must fail
    const err = sorter.push(0, "hi", true); // would set fin_offset = 2
    try testing.expectError(error.FinalSizeError, err);
}

test "FrameSorter: a FIN below data already received is FINAL_SIZE_ERROR" {
    // RFC 9000 4.5. Accepted, the stream delivered bytes past its end.
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();
    try sorter.push(0, &@as([1000]u8, @splat(0xab)), false);
    try testing.expectError(error.FinalSizeError, sorter.push(5, &.{}, true));
    try testing.expectError(error.FinalSizeError, sorter.push(500, "x", true));
    try sorter.push(1000, &.{}, true);
}

test "FrameSorter: data beyond final size" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    try sorter.push(0, "hello", true); // fin_offset = 5
    // Data extending past final size must fail
    const err = sorter.push(3, "xyzw", false); // offset 3 + len 4 = 7 > 5
    try testing.expectError(error.FinalSizeError, err);
}

test "ReceiveStream: RESET_STREAM final size mismatch" {
    var rs = ReceiveStream.init(testing.allocator, 1024);
    defer rs.deinit();

    try rs.handleStreamFrame(0, "data", false); // received 4 bytes
    // RESET_STREAM with final_size < already received must fail
    const err = rs.handleResetStream(0x01, 2);
    try testing.expectError(error.FinalSizeError, err);
}

test "ReceiveStream: RESET_STREAM consistent with FIN" {
    var rs = ReceiveStream.init(testing.allocator, 1024);
    defer rs.deinit();

    try rs.handleStreamFrame(0, "hello", true); // fin at offset 5
    // RESET_STREAM with same final_size should succeed
    try rs.handleResetStream(0x01, 5);
    // RESET_STREAM with different final_size must fail
    const err = rs.handleResetStream(0x02, 10);
    try testing.expectError(error.FinalSizeError, err);
}

test "ReceiveStream: read returns final chunk before finished flips" {
    var rs = ReceiveStream.init(testing.allocator, 1024);
    defer rs.deinit();

    try rs.handleStreamFrame(0, "done", true);

    const data = rs.read();
    try testing.expect(data != null);
    try testing.expectEqualStrings("done", data.?);
    try testing.expect(!rs.finished);
    testing.allocator.free(data.?);

    try testing.expect(rs.read() == null);
    try testing.expect(rs.finished);
}

test "SendStream: basic write and pop" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData("hello");
    try testing.expect(ss.hasData());

    const frame = ss.popStreamFrame(100);
    try testing.expect(frame != null);
    switch (frame.?) {
        .stream => |s| {
            try testing.expectEqual(@as(u64, 0), s.stream_id);
            try testing.expectEqual(@as(u64, 0), s.offset);
            try testing.expectEqualSlices(u8, "hello", s.data);
            try testing.expect(!s.fin);
        },
        else => unreachable,
    }
}

test "SendStream: write with FIN" {
    var ss = SendStream.init(testing.allocator, 4);
    defer ss.deinit();

    try ss.writeData("data");
    ss.close();

    const frame = ss.popStreamFrame(100);
    try testing.expect(frame != null);
    switch (frame.?) {
        .stream => |s| {
            try testing.expect(s.fin);
        },
        else => unreachable,
    }
}

test "StreamsMap: a stream there was no memory for uses up no ID" {
    var refused: usize = 0;
    for (0..12) |k| {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = k });
        var streams = StreamsMap.init(failing.allocator(), false);
        defer streams.deinit();
        streams.setMaxStreams(1, 1);
        const bidi = streams.openBidiStream() catch again: {
            failing.fail_index = std.math.maxInt(usize);
            refused += 1;
            break :again try streams.openBidiStream();
        };
        const uni = streams.openUniStream() catch again: {
            failing.fail_index = std.math.maxInt(usize);
            refused += 1;
            break :again try streams.openUniStream();
        };
        try testing.expectEqual(@as(u64, 0), bidi.stream_id);
        try testing.expectEqual(@as(u64, 2), uni.stream_id);
        try testing.expectEqual(@as(u64, 2), streams.open_bidi_streams + streams.open_uni_streams);
    }
    try testing.expect(refused > 4);
}

test "StreamsMap: open and manage streams" {
    var sm = StreamsMap.init(testing.allocator, false); // client
    defer sm.deinit();

    sm.setMaxStreams(10, 10);

    // Open a bidi stream
    const s = try sm.openBidiStream();
    try testing.expectEqual(@as(u64, 0), s.stream_id); // Client bidi: 0, 4, 8, ...

    // Open another
    const s2 = try sm.openBidiStream();
    try testing.expectEqual(@as(u64, 4), s2.stream_id);

    // Open uni stream
    const us = try sm.openUniStream();
    try testing.expectEqual(@as(u64, 2), us.stream_id); // Client uni: 2, 6, 10, ...
}

test "StreamsMap: server stream IDs" {
    var sm = StreamsMap.init(testing.allocator, true); // server
    defer sm.deinit();

    sm.setMaxStreams(10, 10);

    const s = try sm.openBidiStream();
    try testing.expectEqual(@as(u64, 1), s.stream_id); // Server bidi: 1, 5, 9, ...

    const us = try sm.openUniStream();
    try testing.expectEqual(@as(u64, 3), us.stream_id); // Server uni: 3, 7, 11, ...
}

test "streamType" {
    try testing.expectEqual(StreamType.client_bidi, streamType(0));
    try testing.expectEqual(StreamType.server_bidi, streamType(1));
    try testing.expectEqual(StreamType.client_uni, streamType(2));
    try testing.expectEqual(StreamType.server_uni, streamType(3));
    try testing.expectEqual(StreamType.client_bidi, streamType(4));
    try testing.expectEqual(StreamType.server_bidi, streamType(5));
}

test "StreamsMap: closeStream decrements open count for peer-initiated bidi" {
    // Server perspective: client-initiated bidi stream (id=0) is peer-initiated
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(10, 10);

    // Simulate peer opening a bidi stream
    _ = try sm.getOrCreateStream(0); // client bidi id=0
    try testing.expectEqual(@as(u64, 1), sm.open_bidi_streams);
    try testing.expectEqual(@as(u64, 0), sm.consumed_bidi_streams);

    // Close the stream
    sm.closeStream(0);
    try testing.expectEqual(@as(u64, 0), sm.open_bidi_streams);
    try testing.expectEqual(@as(u64, 1), sm.consumed_bidi_streams);
}

test "StreamsMap: closeStream does not count locally-initiated streams as consumed" {
    // Client perspective: client-initiated bidi stream is local
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();

    sm.setMaxStreams(10, 10);
    sm.setMaxIncomingStreams(10, 10);

    _ = try sm.openBidiStream(); // id=0 (local)
    try testing.expectEqual(@as(u64, 1), sm.open_bidi_streams);

    sm.closeStream(0);
    try testing.expectEqual(@as(u64, 0), sm.open_bidi_streams);
    // Not consumed because it's locally-initiated
    try testing.expectEqual(@as(u64, 0), sm.consumed_bidi_streams);
}

test "StreamsMap: closeStream for uni streams" {
    // Server perspective: client uni stream (id=2) is peer-initiated
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(10, 10);

    _ = try sm.getOrCreateRecvStream(2); // client uni id=2
    try testing.expectEqual(@as(u64, 1), sm.open_uni_streams);

    sm.closeStream(2);
    try testing.expectEqual(@as(u64, 0), sm.open_uni_streams);
    try testing.expectEqual(@as(u64, 1), sm.consumed_uni_streams);
}

test "StreamsMap: getMaxStreamsUpdates returns null below threshold" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(10, 10);

    // Consume 1 stream (< quarter of 10 = 2), no update should be sent
    sm.consumed_bidi_streams = 1;
    sm.consumed_uni_streams = 1;

    const update = sm.getMaxStreamsUpdates();
    try testing.expect(update.bidi == null);
    try testing.expect(update.uni == null);
}

test "StreamsMap: getMaxStreamsUpdates triggers at threshold" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(10, 10);

    // Consume 2 streams (= quarter of 10), update should trigger
    sm.consumed_bidi_streams = 2;

    const update = sm.getMaxStreamsUpdates();
    // New max = consumed(2) + max_incoming(10) = 12
    try testing.expectEqual(@as(u64, 12), update.bidi.?);
    try testing.expect(update.uni == null);

    // consumed should be reset after update
    try testing.expectEqual(@as(u64, 0), sm.consumed_bidi_streams);
    // max_incoming should be updated
    try testing.expectEqual(@as(u64, 12), sm.max_incoming_bidi_streams);
    // last_sent tracked
    try testing.expectEqual(@as(u64, 12), sm.last_sent_max_bidi);
}

test "StreamsMap: getMaxStreamsUpdates sliding window advances" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(8, 8);

    // First round: consume 2 (>= 8/4=2)
    sm.consumed_bidi_streams = 2;
    const upd1 = sm.getMaxStreamsUpdates();
    try testing.expectEqual(@as(u64, 10), upd1.bidi.?); // 2 + 8 = 10

    // After first update: max_incoming=10, consumed=0
    // Second round: consume 3 (>= 8/4=2)
    sm.consumed_bidi_streams = 3;
    const upd2 = sm.getMaxStreamsUpdates();
    try testing.expectEqual(@as(u64, 13), upd2.bidi.?); // 3 + 10 = 13

    // No redundant update if consumed hasn't reached threshold
    sm.consumed_bidi_streams = 0;
    const upd3 = sm.getMaxStreamsUpdates();
    try testing.expect(upd3.bidi == null);
}

test "StreamsMap: getMaxStreamsUpdates no duplicate sends" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(4, 0);

    sm.consumed_bidi_streams = 2;
    const upd_a = sm.getMaxStreamsUpdates();
    try testing.expect(upd_a.bidi != null);

    // Calling again without consuming more should not re-send
    const upd_b = sm.getMaxStreamsUpdates();
    try testing.expect(upd_b.bidi == null);
}

test "StreamsMap: getMaxStreamsUpdates uni direction" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(0, 6);

    sm.consumed_uni_streams = 3; // >= 6/2=3
    const update = sm.getMaxStreamsUpdates();
    try testing.expect(update.bidi == null);
    try testing.expectEqual(@as(u64, 9), update.uni.?); // 3 + 6 = 9
}

test "StreamsMap: getMaxStreamsUpdates both directions simultaneously" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(4, 6);

    sm.consumed_bidi_streams = 2;
    sm.consumed_uni_streams = 4;

    const update = sm.getMaxStreamsUpdates();
    try testing.expectEqual(@as(u64, 6), update.bidi.?);
    try testing.expectEqual(@as(u64, 10), update.uni.?);
}

test "StreamsMap: closeStream and getMaxStreamsUpdates integration" {
    // Server: client opens 4 bidi streams, we close them, MAX_STREAMS should trigger
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    sm.setMaxIncomingStreams(4, 0);

    // Client opens 4 bidi streams (ids 0, 4, 8, 12)
    _ = try sm.getOrCreateStream(0);
    _ = try sm.getOrCreateStream(4);

    try testing.expectEqual(@as(u64, 2), sm.open_bidi_streams);

    // Close both — peer-initiated so consumed increments
    sm.closeStream(0);
    sm.closeStream(4);

    try testing.expectEqual(@as(u64, 0), sm.open_bidi_streams);
    try testing.expectEqual(@as(u64, 2), sm.consumed_bidi_streams);

    // 2 >= 4/2=2, so MAX_STREAMS update should fire
    const update = sm.getMaxStreamsUpdates();
    try testing.expectEqual(@as(u64, 6), update.bidi.?); // 2 + 4 = 6
}

// Retransmission tests

test "SendStream: retransmit prioritized over new data" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    // Write 10 bytes of data
    try ss.writeData("helloworld");
    // Pop the first 5 bytes (simulating they were sent)
    const frame1 = ss.popStreamFrame(5);
    try testing.expect(frame1 != null);
    try testing.expectEqualSlices(u8, "hello", frame1.?.stream.data);
    try testing.expectEqual(@as(u64, 0), frame1.?.stream.offset);

    // Now simulate packet loss for the first 5 bytes
    ss.queueRetransmit(0, 5, false);

    // The next popStreamFrame should return the retransmitted data, not new data
    const frame2 = ss.popStreamFrame(100);
    try testing.expect(frame2 != null);
    try testing.expectEqualSlices(u8, "hello", frame2.?.stream.data);
    try testing.expectEqual(@as(u64, 0), frame2.?.stream.offset);
    try testing.expect(!frame2.?.stream.fin);

    // Now new data should be returned
    const frame3 = ss.popStreamFrame(100);
    try testing.expect(frame3 != null);
    try testing.expectEqualSlices(u8, "world", frame3.?.stream.data);
    try testing.expectEqual(@as(u64, 5), frame3.?.stream.offset);
}

test "SendStream: FIN retransmission" {
    var ss = SendStream.init(testing.allocator, 4);
    defer ss.deinit();

    try ss.writeData("data");
    ss.close();

    // Pop the frame with FIN
    const frame1 = ss.popStreamFrame(100);
    try testing.expect(frame1 != null);
    try testing.expect(frame1.?.stream.fin);
    try testing.expectEqualSlices(u8, "data", frame1.?.stream.data);
    try testing.expect(ss.fin_sent);

    // Nothing more to send
    try testing.expect(!ss.hasData());

    // Simulate packet loss - the entire frame (data + FIN) was lost
    ss.queueRetransmit(0, 4, true);

    // Should have data to send again
    try testing.expect(ss.hasData());

    // Retransmission should include FIN
    const frame2 = ss.popStreamFrame(100);
    try testing.expect(frame2 != null);
    try testing.expectEqualSlices(u8, "data", frame2.?.stream.data);
    try testing.expectEqual(@as(u64, 0), frame2.?.stream.offset);
    try testing.expect(frame2.?.stream.fin);
}

test "SendStream: FIN-only retransmission" {
    var ss = SendStream.init(testing.allocator, 4);
    defer ss.deinit();

    try ss.writeData("data");

    // Pop data first (no FIN yet)
    const frame1 = ss.popStreamFrame(100);
    try testing.expect(frame1 != null);
    try testing.expect(!frame1.?.stream.fin);

    // Close stream and pop FIN
    ss.close();
    const frame2 = ss.popStreamFrame(100);
    try testing.expect(frame2 != null);
    try testing.expect(frame2.?.stream.fin);
    try testing.expectEqual(@as(u64, 0), frame2.?.stream.length);
    try testing.expectEqual(@as(u64, 4), frame2.?.stream.offset);

    // Simulate FIN-only frame loss (zero-length range with fin=true)
    ss.queueRetransmit(4, 0, true);

    try testing.expect(ss.hasData());

    // Should retransmit just the FIN
    const frame3 = ss.popStreamFrame(100);
    try testing.expect(frame3 != null);
    try testing.expect(frame3.?.stream.fin);
    try testing.expectEqual(@as(u64, 0), frame3.?.stream.length);
    try testing.expectEqual(@as(u64, 4), frame3.?.stream.offset);
}

test "SendStream: retransmit range merging" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData("helloworldtest");
    // Send all the data
    _ = ss.popStreamFrame(100);

    // Queue two adjacent retransmit ranges - they should merge
    ss.queueRetransmit(0, 5, false); // "hello"
    ss.queueRetransmit(5, 5, false); // "world"

    // Should have merged into a single range
    try testing.expectEqual(@as(u8, 1), ss.retransmit_count);

    const frame = ss.popStreamFrame(100);
    try testing.expect(frame != null);
    try testing.expectEqual(@as(u64, 0), frame.?.stream.offset);
    try testing.expectEqual(@as(u64, 10), frame.?.stream.length);
    try testing.expectEqualSlices(u8, "helloworld", frame.?.stream.data);
}

test "SendStream: multiple retransmit ranges" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData("helloworldtest!!");
    // Send all the data
    _ = ss.popStreamFrame(100);

    // Queue two non-adjacent ranges
    ss.queueRetransmit(0, 5, false); // "hello"
    ss.queueRetransmit(10, 4, false); // "test"

    try testing.expectEqual(@as(u8, 2), ss.retransmit_count);

    // First retransmit
    const frame1 = ss.popStreamFrame(100);
    try testing.expect(frame1 != null);
    try testing.expectEqual(@as(u64, 0), frame1.?.stream.offset);
    try testing.expectEqualSlices(u8, "hello", frame1.?.stream.data);

    // Second retransmit
    const frame2 = ss.popStreamFrame(100);
    try testing.expect(frame2 != null);
    try testing.expectEqual(@as(u64, 10), frame2.?.stream.offset);
    try testing.expectEqualSlices(u8, "test", frame2.?.stream.data);

    // No more retransmits, no new data
    try testing.expect(!ss.hasData());
}

test "SendStream: retransmit ignored after reset" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData("hello");
    _ = ss.popStreamFrame(100);

    // Reset the stream
    ss.reset(0x01);

    // Queue retransmit - should be ignored
    ss.queueRetransmit(0, 5, false);
    try testing.expectEqual(@as(u8, 0), ss.retransmit_count);

    // No data to send
    try testing.expect(ss.popStreamFrame(100) == null);
}

test "SendStream: partial retransmit due to max_len" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData("helloworld");
    // Send all the data
    _ = ss.popStreamFrame(100);

    // Queue retransmit of all 10 bytes
    ss.queueRetransmit(0, 10, false);

    // Pop with max_len=5 - should get partial retransmit
    const frame1 = ss.popStreamFrame(5);
    try testing.expect(frame1 != null);
    try testing.expectEqual(@as(u64, 0), frame1.?.stream.offset);
    try testing.expectEqualSlices(u8, "hello", frame1.?.stream.data);

    // Remaining retransmit
    const frame2 = ss.popStreamFrame(100);
    try testing.expect(frame2 != null);
    try testing.expectEqual(@as(u64, 5), frame2.?.stream.offset);
    try testing.expectEqualSlices(u8, "world", frame2.?.stream.data);

    try testing.expect(!ss.hasData());
}

// Retransmit queue overflow: when MAX_RETRANSMIT_RANGES is exceeded,
// lost data is coalesced without rewinding send_offset.
test "SendStream: retransmit queue overflow coalesces ranges" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    // Write enough data to cover all ranges
    const data = &@as([2048]u8, @splat('x'));
    try ss.writeData(data);
    // Simulate having sent all data
    ss.send_offset = 2048;

    // Fill the retransmit queue with non-adjacent ranges (simulating random
    // hash-map iteration order during mass loss detection)
    var i: u8 = 0;
    while (i < MAX_RETRANSMIT_RANGES) : (i += 1) {
        // Non-adjacent: offset 0, 100, 200, ... with length 50 each (gaps of 50)
        ss.queueRetransmit(@as(u64, i) * 100, 50, false);
    }
    try testing.expectEqual(@as(u8, MAX_RETRANSMIT_RANGES), ss.retransmit_count);
    try testing.expectEqual(@as(u64, 2048), ss.send_offset);

    // Queue one more — should trigger overflow fallback
    ss.queueRetransmit(1700, 50, false);

    // After overflow: retransmit queue is coalesced, while send_offset stays at
    // the real high-water mark so flow-control credit is not double-counted.
    try testing.expectEqual(@as(u8, 1), ss.retransmit_count);
    try testing.expectEqual(@as(u64, 0), ss.retransmit_ranges[0].offset);
    try testing.expectEqual(@as(u64, 1750), ss.retransmit_ranges[0].length);
    try testing.expectEqual(@as(u64, 2048), ss.send_offset);
    try testing.expect(ss.hasRetransmitData());
}

test "SendStream: contiguous ACK advances send offset after retransmit" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    const data = &@as([100]u8, @splat('x'));
    try ss.writeData(data);
    ss.send_offset = 20;

    ss.queueRetransmit(20, 80, false);
    const retransmit = ss.popStreamFrame(100).?;
    try testing.expectEqual(@as(u64, 20), retransmit.stream.offset);
    try testing.expectEqual(@as(u64, 80), retransmit.stream.length);
    try testing.expectEqual(@as(u64, 20), ss.send_offset);

    try ss.onAck(0, 100, false);

    try testing.expectEqual(@as(u64, 100), ss.ack_offset);
    try testing.expectEqual(@as(u64, 100), ss.send_offset);
    try testing.expect(!ss.hasData());
    try testing.expect(ss.popStreamFrame(100) == null);
}

test "SendStream: ACK progress trims stale retransmit ranges" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    const data = &@as([100]u8, @splat('x'));
    try ss.writeData(data);
    ss.send_offset = 100;
    ss.queueRetransmit(0, 80, false);

    try ss.onAck(0, 32, false);

    try testing.expectEqual(@as(u8, 1), ss.retransmit_count);
    try testing.expectEqual(@as(u64, 32), ss.retransmit_ranges[0].offset);
    try testing.expectEqual(@as(u64, 48), ss.retransmit_ranges[0].length);

    try ss.onAck(32, 48, false);
    try testing.expectEqual(@as(u8, 0), ss.retransmit_count);
}

test "SendStream: shouldSendBlocked emits once per blocked limit" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    ss.send_window = 4;
    try ss.writeData("abcdefgh");
    _ = ss.popStreamFrame(16).?;

    try testing.expectEqual(@as(?u64, 4), ss.shouldSendBlocked());
    try testing.expectEqual(@as(?u64, null), ss.shouldSendBlocked());

    ss.updateSendWindow(6);
    _ = ss.popStreamFrame(16).?;
    try testing.expectEqual(@as(?u64, 6), ss.shouldSendBlocked());
}

// RFC 9218 priority scheduling tests

test "StreamsMap: getScheduledStreams returns highest priority stream" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream(); // id=0
    const s4 = try sm.openBidiStream(); // id=4

    try s0.send.writeData("low");
    s0.send.urgency = 5;

    try s4.send.writeData("high");
    s4.send.urgency = 1;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 4), out[0].stream_id);
}

test "StreamsMap: getScheduledStreams non-incremental is sequential" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    const s4 = try sm.openBidiStream();

    try s0.send.writeData("aaa");
    s0.send.urgency = 3;
    s0.send.incremental = false;

    try s4.send.writeData("bbb");
    s4.send.urgency = 3;
    s4.send.incremental = false;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    // Non-incremental: one stream at a time, lowest ID first; the next only
    // as backfill behind it.
    try testing.expectEqual(@as(usize, 2), count);
    try testing.expectEqual(@as(u64, 0), out[0].stream_id);
    try testing.expectEqual(@as(u64, 4), out[1].stream_id);
}

test "StreamsMap: non-incremental backfill comes after incremental streams, in ID order" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    // Opened in an order the map won't iterate in, with IDs 0, 4, 8, 12.
    var streams: [4]*Stream = undefined;
    for (&streams) |*st| st.* = try sm.openBidiStream();
    for (streams, [_]bool{ false, true, false, false }) |st, incremental| {
        try st.send.writeData("data");
        st.send.urgency = 3;
        st.send.incremental = incremental;
    }

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 4), count);
    // Scheduled: stream 0 (the first sequential one) and 4 (incremental), in
    // the round-robin's order; then 8 and 12 as backfill.
    const a = out[0].stream_id;
    const b = out[1].stream_id;
    try testing.expect((a == 0 and b == 4) or (a == 4 and b == 0));
    try testing.expectEqual(@as(u64, 8), out[2].stream_id);
    try testing.expectEqual(@as(u64, 12), out[3].stream_id);
}

test "StreamsMap: getScheduledStreams incremental returns all" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    const s4 = try sm.openBidiStream();

    try s0.send.writeData("aaa");
    s0.send.urgency = 2;
    s0.send.incremental = true;

    try s4.send.writeData("bbb");
    s4.send.urgency = 2;
    s4.send.incremental = true;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    // Incremental: all streams at same urgency
    try testing.expectEqual(@as(usize, 2), count);
}

test "StreamsMap: getScheduledStreams skips streams without data" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    _ = try sm.openBidiStream(); // no data

    try s0.send.writeData("data");
    s0.send.urgency = 3;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 1), count);
    try testing.expectEqual(@as(u64, 0), out[0].stream_id);
}

test "StreamsMap: a stream the peer gives no room takes nobody's turn" {
    // Four stalled downloads held every other response up, and one alone all
    // those of a lower priority.
    for ([_]usize{ 1, 4 }, [_]u3{ 0, 3 }) |stalled, urgency| {
        var sm = StreamsMap.init(testing.allocator, true);
        defer sm.deinit();
        sm.setMaxStreams(10, 10);
        for (0..stalled) |_| {
            const s = try sm.openBidiStream();
            s.send.urgency = urgency;
            s.send.send_window = 2;
            try s.send.writeData("data");
            s.send.send_offset = 2;
        }
        const s = try sm.openBidiStream();
        try s.send.writeData("data");
        var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
        try testing.expectEqual(@as(usize, 1), sm.getScheduledStreams(&out));
        try testing.expectEqual(s, out[0]);
    }

    // Uni streams, which WebTransport's datagram-like messages come by.
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();
    sm.setMaxStreams(10, StreamsMap.MAX_SCHEDULABLE + 1);
    for (0..StreamsMap.MAX_SCHEDULABLE + 1) |i| {
        const ss = try sm.openUniStream();
        if (i < StreamsMap.MAX_SCHEDULABLE) ss.send_window = 0;
        try ss.writeData("data");
    }
    var uni: [StreamsMap.MAX_SCHEDULABLE]*SendStream = undefined;
    try testing.expectEqual(@as(usize, 1), sm.getScheduledUniStreams(&uni));
}

test "StreamsMap: getScheduledStreams returns empty when no data" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    _ = try sm.openBidiStream();
    _ = try sm.openBidiStream();

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 0), count);
}

test "StreamsMap: getScheduledStreams mixed incremental and non-incremental" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    const s4 = try sm.openBidiStream();
    const s8 = try sm.openBidiStream();

    // One non-incremental + two incremental at same urgency
    try s0.send.writeData("aaa");
    s0.send.urgency = 2;
    s0.send.incremental = false;

    try s4.send.writeData("bbb");
    s4.send.urgency = 2;
    s4.send.incremental = true;

    try s8.send.writeData("ccc");
    s8.send.urgency = 2;
    s8.send.incremental = true;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    // 1 non-incremental + 2 incremental = 3
    try testing.expectEqual(@as(usize, 3), count);
}

// sendOrder scheduling tests

test "StreamsMap: send_order streams scheduled before urgency-based" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    const s4 = try sm.openBidiStream();

    // s0: urgency 0 (highest RFC 9218 priority), no send_order
    try s0.send.writeData("urgency");
    s0.send.urgency = 0;

    // s4: urgency 7 (lowest), but has send_order
    try s4.send.writeData("ordered");
    s4.send.urgency = 7;
    s4.send.send_order = 10;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 2), count);
    // send_order stream comes first (tier 1)
    try testing.expectEqual(@as(u64, 4), out[0].stream_id);
    // urgency-based stream second (tier 2)
    try testing.expectEqual(@as(u64, 0), out[1].stream_id);
}

test "StreamsMap: send_order higher value scheduled first" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    const s4 = try sm.openBidiStream();
    const s8 = try sm.openBidiStream();

    try s0.send.writeData("low");
    s0.send.send_order = -5;

    try s4.send.writeData("high");
    s4.send.send_order = 100;

    try s8.send.writeData("mid");
    s8.send.send_order = 50;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 3), count);
    try testing.expectEqual(@as(u64, 4), out[0].stream_id); // send_order=100
    try testing.expectEqual(@as(u64, 8), out[1].stream_id); // send_order=50
    try testing.expectEqual(@as(u64, 0), out[2].stream_id); // send_order=-5
}

test "StreamsMap: getScheduledUniStreams respects send_order" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const uni_a = try sm.openUniStream();
    const uni_b = try sm.openUniStream();
    const uni_c = try sm.openUniStream();

    try uni_a.writeData("low");
    uni_a.send_order = 1;

    try uni_b.writeData("high");
    uni_b.send_order = 100;

    try uni_c.writeData("none"); // no send_order

    var out: [StreamsMap.MAX_SCHEDULABLE]*SendStream = undefined;
    const count = sm.getScheduledUniStreams(&out);
    try testing.expectEqual(@as(usize, 3), count);
    // uni stream IDs for client: 2, 6, 10
    try testing.expectEqual(@as(u64, 6), out[0].stream_id); // send_order=100
    try testing.expectEqual(@as(u64, 2), out[1].stream_id); // send_order=1
    // out[2] is uni_c (no send_order, appended after ordered)
    try testing.expectEqual(@as(u64, 10), out[2].stream_id);
}

test "StreamsMap: setSendOrder dynamically changes scheduling" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    const s4 = try sm.openBidiStream();

    try s0.send.writeData("a");
    s0.send.send_order = 10;

    try s4.send.writeData("b");
    s4.send.send_order = 20;

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;

    // s4 (send_order=20) should be first
    var count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 2), count);
    try testing.expectEqual(@as(u64, 4), out[0].stream_id);

    // Dynamically change: s0 gets higher priority
    s0.send.send_order = 50;
    count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(u64, 0), out[0].stream_id);
    try testing.expectEqual(@as(u64, 4), out[1].stream_id);
}

test "StreamsMap: a stream without a send order counts as 0, ahead of a negative one" {
    // As in the W3C WebTransport API, whose sendOrder defaults to 0. Any
    // send order went ahead of none, so a relay that ranked its data
    // streams below its control streams starved them instead.
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s0 = try sm.openBidiStream();
    const s4 = try sm.openBidiStream();
    const s8 = try sm.openBidiStream();
    try s0.send.writeData("behind");
    s0.send.send_order = -1;
    try s4.send.writeData("default");
    try s8.send.writeData("ahead");
    s8.send.send_order = 1;
    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    try testing.expectEqual(@as(usize, 3), sm.getScheduledStreams(&out));
    try testing.expectEqual(@as(u64, 8), out[0].stream_id);
    try testing.expectEqual(@as(u64, 4), out[1].stream_id);
    try testing.expectEqual(@as(u64, 0), out[2].stream_id);

    const uni_a = try sm.openUniStream();
    const uni_b = try sm.openUniStream();
    try uni_a.writeData("behind");
    uni_a.send_order = -7;
    try uni_b.writeData("default");
    var uni_out: [StreamsMap.MAX_SCHEDULABLE]*SendStream = undefined;
    try testing.expectEqual(@as(usize, 2), sm.getScheduledUniStreams(&uni_out));
    try testing.expectEqual(uni_b.stream_id, uni_out[0].stream_id);
    try testing.expectEqual(uni_a.stream_id, uni_out[1].stream_id);
}

// ── Stream disposal ────────────────────────────────────────────────────

test "collectClosedStreams: marks a stream once both FINs have crossed" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s = try sm.openBidiStream();
    try testing.expectEqual(@as(u64, 1), sm.open_bidi_streams);

    s.send.fin_sent = true;
    try s.recv.handleStreamFrame(0, "", true);

    sm.needs_gc_scan = true;
    sm.collectClosedStreams();

    try testing.expect(s.closed_for_gc);
    // Locally initiated, so the open count drops but nothing is consumed.
    try testing.expectEqual(@as(u64, 0), sm.open_bidi_streams);
    try testing.expectEqual(@as(u64, 0), sm.consumed_bidi_streams);
}

fn freeSlots(map: anytype) usize {
    const m = &map.unmanaged;
    var n: usize = 0;
    for (m.metadata.?[0..m.capacity()]) |md| n += @intFromBool(md.isFree());
    return n;
}

test "reclaiming streams leaves the maps free slots to stop a lookup at" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();
    sm.setMaxStreams(1 << 20, 1 << 20);

    // A long-lived connection: a few requests in flight, thousands through.
    var id: u64 = 0;
    while (id < 4 * 20_000) : (id += 4) {
        _ = try sm.getOrCreateStream(id);
        if (id >= 4 * 8) _ = sm.queueDisposal(id - 4 * 8);
        sm.drainDisposalQueue();
    }
    try testing.expectEqual(@as(u32, 8), sm.streams.count());
    // Tombstones never give their slot back on their own: a map that only
    // saw removals would have none free, and a miss would probe all of it.
    const cap = sm.streams.unmanaged.capacity();
    try testing.expect(freeSlots(&sm.streams) >= cap - sm.streams.count() - cap / 4);
    try testing.expect(sm.getStream(1 << 40) == null);
}

test "closeIfDone: a FIN ahead of a hole keeps the stream until the hole fills" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s = try sm.getOrCreateStream(0);
    s.send.fin_sent = true;
    try s.recv.handleStreamFrame(5, "world", true);
    try testing.expect(!s.recv.allReceived());

    sm.needs_gc_scan = true;
    sm.collectClosedStreams();
    sm.drainDisposalQueue();
    try testing.expect(!s.closed_for_gc);
    try testing.expect(sm.streams.get(0) != null);
    try testing.expectEqual(@as(u64, 0), sm.consumed_bidi_streams);

    try s.recv.handleStreamFrame(0, "hello", false);
    try testing.expect(s.recv.allReceived());
    sm.closeIfDone(s); // what the connection does with the frame filling it
    try testing.expect(s.closed_for_gc);
    try testing.expectEqual(@as(u64, 1), sm.consumed_bidi_streams);

    var body: [10]u8 = undefined;
    var n: usize = 0;
    while (s.recv.read()) |d| {
        @memcpy(body[n..][0..d.len], d);
        n += d.len;
        testing.allocator.free(d);
    }
    try testing.expectEqualStrings("helloworld", body[0..n]);
}

test "collectClosedStreams: keeps an unacked stream for PTO" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s = try sm.openBidiStream();
    try s.send.writeData(&@as([1000]u8, @splat('x')));
    s.send.send_offset = 1000;
    s.send.fin_sent = true;
    try s.recv.handleStreamFrame(0, "", true);

    sm.needs_gc_scan = true;
    sm.collectClosedStreams();
    sm.drainDisposalQueue();

    try testing.expect(s.closed_for_gc);
    try testing.expect(!s.isDisposable());
    try testing.expect(sm.streams.get(s.stream_id) != null);
}

test "disposeIfSettled: reclaims a closed stream once the last byte is acked" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s = try sm.openBidiStream();
    const sid = s.stream_id;
    try s.send.writeData(&@as([100]u8, @splat('x')));
    s.send.send_offset = 100;
    s.send.fin_sent = true;
    try s.recv.handleStreamFrame(0, "", true);

    sm.needs_gc_scan = true;
    sm.collectClosedStreams();
    try testing.expect(s.closed_for_gc);

    // Before the ACK there is still data PTO could have to resend.
    sm.disposeIfSettled(s);
    sm.drainDisposalQueue();
    try testing.expect(sm.streams.get(sid) != null);

    try s.send.onAck(0, 100, true);
    sm.disposeIfSettled(s);
    sm.drainDisposalQueue();
    try testing.expect(sm.streams.get(sid) == null);
}

test "disposeIfSettled: queues each stream once" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s = try sm.openBidiStream();
    s.send.fin_sent = true;
    try s.recv.handleStreamFrame(0, "", true);
    s.closed_for_gc = true;

    sm.disposeIfSettled(s);
    sm.disposeIfSettled(s);
    sm.disposeIfSettled(s);
    try testing.expectEqual(@as(usize, 1), sm.disposal_queue.items.len);
}

test "holdRecvStream: a stream over but for its reader is kept, and holds credit back, until released" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();
    sm.setMaxIncomingStreams(10, 10);
    const s = try sm.getOrCreateStream(0);
    s.send.close();
    _ = s.send.popStreamFrame(10);
    try s.send.onAck(0, 0, true);
    try s.recv.handleStreamFrame(0, "x", true);
    sm.closeIfDone(s);

    sm.holdRecvStream(0);
    sm.drainDisposalQueue();
    try testing.expect(sm.getStream(0) != null);
    try testing.expectEqual(@as(u64, 1), sm.lingering_bidi_streams);

    sm.releaseRecvStream(0);
    sm.holdRecvStream(0); // its end taken, there is nothing to come back for
    sm.drainDisposalQueue();
    try testing.expectEqual(null, sm.getStream(0));
    try testing.expectEqual(@as(u64, 0), sm.lingering_bidi_streams);
}

test "SendStream.isDisposable: every byte and the FIN acked, or RESET_STREAM queued" {
    var ss = SendStream.init(testing.allocator, 3);
    defer ss.deinit();
    try ss.writeData(&@as([10]u8, @splat('x')));
    _ = ss.popStreamFrame(5).?;
    try ss.onAck(0, 5, false);
    try testing.expect(!ss.isDisposable()); // still open

    ss.close();
    _ = ss.popStreamFrame(100).?;
    try ss.onAck(5, 5, true);
    try testing.expect(ss.isDisposable());

    // The FIN can be acked ahead of bytes a lost packet carried.
    var gap = SendStream.init(testing.allocator, 7);
    defer gap.deinit();
    try gap.writeData(&@as([10]u8, @splat('x')));
    gap.close();
    _ = gap.popStreamFrame(5).?;
    _ = gap.popStreamFrame(100).?;
    try gap.onAck(5, 5, true);
    try testing.expect(!gap.isDisposable());

    var reset = SendStream.init(testing.allocator, 11);
    defer reset.deinit();
    try reset.writeData(&@as([10]u8, @splat('x')));
    reset.reset(1);
    try testing.expect(!reset.isDisposable()); // RESET_STREAM not out yet
    reset.reset_stream_sent = true;
    try testing.expect(reset.isDisposable());
    reset.pinned = true;
    try testing.expect(!reset.isDisposable());
}

test "drainDisposalQueue: one drain frees every stream that is done, however many" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();
    sm.setMaxStreams(1000, 1000);

    for (0..200) |i| {
        const ours = try sm.openUniStream();
        ours.reset(1);
        ours.reset_stream_sent = true;
        sm.disposeUniIfSettled(ours);

        const theirs = try sm.getOrCreateRecvStream(2 + i * 4);
        try theirs.handleStreamFrame(0, "", true);
        sm.releaseRecvStream(theirs.stream_id);

        const bidi = try sm.getOrCreateStream(i * 4);
        try bidi.recv.handleStreamFrame(0, "", true);
        bidi.send.reset(1);
        bidi.send.reset_stream_sent = true;
        sm.closeIfDone(bidi);
    }

    sm.drainDisposalQueue();
    try testing.expectEqual(@as(u32, 0), sm.send_streams.count());
    try testing.expectEqual(@as(u32, 0), sm.recv_streams.count());
    try testing.expectEqual(@as(u32, 0), sm.streams.count());
    try testing.expectEqual(@as(u64, 0), sm.open_uni_streams);
}

test "StreamsMap: a caller that never drains does not keep the GC scan armed" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(1000, 1000);

    for (0..200) |_| {
        const s = try sm.openBidiStream();
        s.send.fin_sent = true;
        try s.recv.handleStreamFrame(0, "", true);
    }

    // Two scans with no drain in between: everything settled, and nothing
    // further can be achieved until someone drains.
    sm.needs_gc_scan = true;
    sm.collectClosedStreams();
    sm.collectClosedStreams();
    try testing.expect(!sm.needs_gc_scan);
    try testing.expectEqual(@as(usize, 200), sm.disposal_queue.items.len);
}

test "getOrCreateStream: a reclaimed stream is not resurrected by a retransmit" {
    var sm = StreamsMap.init(testing.allocator, true); // server: peer bidi = 0, 4, 8
    defer sm.deinit();
    sm.setMaxStreams(10, 10);

    const s = try sm.getOrCreateStream(0);
    s.send.fin_sent = true;
    try s.recv.handleStreamFrame(0, "", true);
    s.closed_for_gc = true;
    sm.disposeIfSettled(s);
    sm.drainDisposalQueue();
    try testing.expect(sm.streams.get(0) == null);

    try testing.expectError(error.StreamAlreadyClosed, sm.getOrCreateStream(0));

    // RFC 9000 §3.2: reaching for 8 opens 4 as well, so an out-of-order frame
    // for 4 finds the stream already there rather than being turned away.
    _ = try sm.getOrCreateStream(8);
    try testing.expect(sm.streams.get(4) != null);
    _ = try sm.getOrCreateStream(4);
    try testing.expectEqual(@as(u64, 12), sm.next_peer_bidi_to_open);
}

test "SendStream: a closed stream stays unacked until the FIN itself is acked" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData(&@as([100]u8, @splat('x')));
    ss.send_offset = 100;
    ss.close();

    // Every byte acknowledged, but the peer has not confirmed the FIN.
    try ss.onAck(0, 100, false);
    try testing.expectEqual(@as(u64, 100), ss.ack_offset);
    try testing.expect(ss.hasUnackedData());

    // The FIN rode a frame of its own, so its ACK carries no bytes.
    try ss.onAck(100, 0, true);
    try testing.expect(!ss.hasUnackedData());
}

test "SendStream: a reset stream has nothing left to retransmit" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData(&@as([100]u8, @splat('x')));
    ss.send_offset = 100;
    ss.close();
    try testing.expect(ss.hasUnackedData());

    ss.reset(7);
    try testing.expect(!ss.hasUnackedData());
}

test "SendStream.waited: at a shut window its own acknowledgements count, else the connection's" {
    var map = StreamsMap.init(testing.allocator, true);
    defer map.deinit();
    map.setPeerInitialMaxStreamData(100, 0, 0);
    const data: [200]u8 = @splat('d');
    var streams: [3]*SendStream = undefined;
    for (&streams, 0..) |*ss, i| {
        ss.* = &(try map.getOrCreateStream(4 * i)).send;
        try ss.*.writeData(&data);
        try testing.expectEqual(null, ss.*.waited(0));
        ss.*.wait = .{};
    }
    const unread, const read, const behind = streams;

    _ = unread.popStreamFrame(100);
    try unread.onAck(0, 100, false);
    try testing.expectEqual(0, unread.waited(1000));
    for (2..6) |s| {
        const now: i64 = @intCast(1000 * s);
        const f = read.popStreamFrame(20).?.stream;
        try read.onAck(f.offset, f.length, false);
        try testing.expectEqual(now - 1000, unread.waited(now));
        try testing.expectEqual(0, read.waited(now));
        try testing.expectEqual(0, behind.waited(now));
    }

    // At its window's end too, but for a packet that may be lost, and wait
    // its turn to be sent again.
    _ = read.popStreamFrame(20);
    _ = behind.popStreamFrame(20);
    try behind.onAck(0, 20, false);
    for (streams, [_]i64{ 5000, 0, 0 }) |ss, ms| try testing.expectEqual(ms, ss.waited(6000));
    // Now nothing moves.
    for (streams, [_]i64{ 6000, 1000, 1000 }) |ss, ms| try testing.expectEqual(ms, ss.waited(7000));
    // More room is a start, and with all of it sent there is no wait.
    unread.updateSendWindow(200);
    try testing.expectEqual(0, unread.waited(8000));
    _ = unread.popStreamFrame(100);
    try testing.expectEqual(null, unread.waited(9000));
}

test "SendStream: a retransmit range never walks past MAX_STREAM_DATA" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData(&@as([200]u8, @splat('x')));
    ss.send_window = 100;

    // Everything the window allows goes out.
    const first = ss.popStreamFrame(1000).?;
    try testing.expectEqual(@as(u64, 100), first.stream.length);
    try testing.expect(ss.popStreamFrame(1000) == null);

    // A caller that queues the whole buffer — PTO used to pass write_offset —
    // must still not push the 100 bytes the peer has not granted.
    ss.queueRetransmit(0, 200, false);
    const rt = ss.popStreamFrame(1000).?;
    try testing.expectEqual(@as(u64, 0), rt.stream.offset);
    try testing.expectEqual(@as(u64, 100), rt.stream.length);
}

test "StreamsMap: MAX_STREAMS grants a remainder below the batch threshold" {
    var sm = StreamsMap.init(testing.allocator, true); // server: peer bidi = 0,4,8...
    defer sm.deinit();
    sm.setMaxIncomingStreams(8, 8);

    // The peer opens every stream we allowed.
    var id: u64 = 0;
    while (id < 8 * 4) : (id += 4) _ = try sm.getOrCreateStream(id);

    // One of them finishes — a remainder far below the 8/4 = 2 threshold.
    sm.consumed_bidi_streams = 1;
    const upd = sm.getMaxStreamsUpdates();
    try testing.expect(upd.bidi != null);
    try testing.expectEqual(@as(u64, 9), upd.bidi.?);

    // And it does not keep firing once the peer has room again.
    try testing.expect(sm.getMaxStreamsUpdates().bidi == null);
}

test "MAX_STREAMS: finished streams the peer leaves unacknowledged hold its credit back, ours do not" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();
    sm.setMaxStreams(1000, 1000);
    sm.setMaxIncomingStreams(10, 10);
    const answer = struct {
        fn answer(map: *StreamsMap, s: *Stream) !void {
            try s.recv.handleStreamFrame(0, "", true);
            s.send.close();
            _ = s.send.popStreamFrame(100);
            map.closeIfDone(s);
        }
    }.answer;
    for (0..500) |_| try answer(&sm, try sm.openBidiStream());

    // It opens all it may, each time it may.
    var opened: u64 = 0;
    for (0..100) |_| {
        while (opened < sm.max_incoming_bidi_streams) : (opened += 1) {
            try answer(&sm, try sm.getOrCreateStream(opened * 4));
        }
        _ = sm.getMaxStreamsUpdates();
    }
    // One asked for fewer ACKs may owe us one for 11 packets of 12 streams.
    try testing.expect(opened > 11 * 12);
    try testing.expect(opened < 200);
    try testing.expectEqual(@as(?u64, null), sm.flushMaxStreams(true)); // nor by asking

    // Its ACKs bring all of it back.
    for (0..opened) |i| {
        const s = sm.getStream(i * 4).?;
        try s.send.onAck(0, 0, true);
        sm.disposeIfSettled(s);
    }
    try testing.expectEqual(@as(?u64, opened + 10), sm.getMaxStreamsUpdates().bidi);
}

// ── Receive-stream disposal ────────────────────────────────────────────

test "releaseRecvStream: reclaims a uni stream once the consumer took the FIN" {
    var sm = StreamsMap.init(testing.allocator, true); // server: peer uni = 2,6,10...
    defer sm.deinit();

    const rs = try sm.getOrCreateRecvStream(2);
    try rs.handleStreamFrame(0, "hi", true);
    try testing.expectEqual(@as(u64, 1), sm.open_uni_streams);

    // Consumer reads the payload, then reads again to see the FIN.
    const data = rs.read().?;
    testing.allocator.free(data);
    try testing.expect(rs.read() == null);
    try testing.expect(rs.finished);

    // Finished is not enough on its own: the protocol layer may still need it.
    sm.drainDisposalQueue();
    try testing.expect(sm.recv_streams.get(2) != null);

    sm.releaseRecvStream(2);
    sm.drainDisposalQueue();
    try testing.expect(sm.recv_streams.get(2) == null);
}

test "releaseRecvStream: leaves an unfinished stream alone" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    const rs = try sm.getOrCreateRecvStream(2);
    try rs.handleStreamFrame(0, "hi", false);

    sm.releaseRecvStream(2);
    sm.drainDisposalQueue();
    try testing.expect(sm.recv_streams.get(2) != null);
    try testing.expect(rs.released);
}

test "getOrCreateRecvStream: a reclaimed uni stream is not rebuilt" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    const rs = try sm.getOrCreateRecvStream(2);
    try rs.handleStreamFrame(0, "hi", true);
    const data = rs.read().?;
    testing.allocator.free(data);
    _ = rs.read();
    sm.releaseRecvStream(2);
    sm.drainDisposalQueue();

    // A retransmit of the same frame must not resurrect it.
    try testing.expectError(error.StreamAlreadyClosed, sm.getOrCreateRecvStream(2));
}

test "getOrCreateRecvStream: opens the uni IDs skipped over" {
    var sm = StreamsMap.init(testing.allocator, true);
    defer sm.deinit();

    // RFC 9000 §3.2: using ID 10 opens 2 and 6 as well.
    _ = try sm.getOrCreateRecvStream(10);
    try testing.expect(sm.recv_streams.get(2) != null);
    try testing.expect(sm.recv_streams.get(6) != null);
    try testing.expectEqual(@as(u64, 3), sm.open_uni_streams);
    try testing.expectEqual(@as(?u64, 10), sm.highest_peer_uni_stream_id);
    try testing.expectEqual(@as(u64, 14), sm.next_peer_uni_to_open);
}

test "StreamsMap: the uni window also grants its remainder at the limit" {
    var sm = StreamsMap.init(testing.allocator, true); // server: peer uni = 2,6,10...
    defer sm.deinit();
    sm.setMaxIncomingStreams(8, 8);

    // The peer opens every uni stream we allowed.
    _ = try sm.getOrCreateRecvStream(2 + 7 * 4);
    try testing.expectEqual(@as(?u64, 30), sm.highest_peer_uni_stream_id);

    // One finishes — far below the 8/4 = 2 threshold, but the peer is stuck.
    sm.consumed_uni_streams = 1;
    const upd = sm.getMaxStreamsUpdates();
    try testing.expectEqual(@as(?u64, 9), upd.uni);
    try testing.expect(sm.getMaxStreamsUpdates().uni == null);
}

// ── Send-buffer compaction ─────────────────────────────────────────────

test "SendStream: acked bytes are dropped and later offsets stay correct" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    const chunk = &@as([32768]u8, @splat('x'));
    try ss.writeData(chunk);
    try ss.writeData(chunk);
    try ss.writeData("TAIL");

    // Send and acknowledge the first 64 KiB.
    ss.send_offset = 65536;
    try ss.onAck(0, 65536, false);

    try testing.expectEqual(@as(u64, 65536), ss.buf_base);
    try testing.expectEqual(@as(usize, 4), ss.write_buffer.items.len);

    // The tail still goes out at its true stream offset, with its true bytes.
    const f = ss.popStreamFrame(1000).?;
    try testing.expectEqual(@as(u64, 65536), f.stream.offset);
    try testing.expectEqualStrings("TAIL", f.stream.data);
}

test "SendStream: a long transfer does not grow without bound" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    // 4 MB streamed in 8 KB chunks, acknowledged as it goes.
    const chunk = &@as([8192]u8, @splat('y'));
    var sent: u64 = 0;
    while (sent < 4 * 1024 * 1024) : (sent += chunk.len) {
        try ss.writeData(chunk);
        ss.send_offset = ss.write_offset;
        try ss.onAck(sent, chunk.len, false);
    }

    try testing.expectEqual(@as(u64, 4 * 1024 * 1024), ss.write_offset);
    // Bounded by the compaction threshold, not by the size of the transfer.
    try testing.expect(ss.write_buffer.items.len <= 2 * SendStream.COMPACT_THRESHOLD);
    try testing.expect(ss.write_buffer.capacity <= 4 * SendStream.COMPACT_THRESHOLD);
}

test "SendStream: a lost packet whose bytes were since acked is not requeued" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData(&@as([200]u8, @splat('x')));
    ss.send_offset = 200;
    try ss.onAck(0, 100, false);

    // Loss detection reports the packet that first carried [0,100).
    ss.queueRetransmit(0, 100, false);
    try testing.expectEqual(@as(u8, 0), ss.retransmit_count);

    // A range straddling the ack boundary keeps only its unacked half.
    ss.queueRetransmit(50, 100, false);
    try testing.expectEqual(@as(u8, 1), ss.retransmit_count);
    try testing.expectEqual(@as(u64, 100), ss.retransmit_ranges[0].offset);
    try testing.expectEqual(@as(u64, 50), ss.retransmit_ranges[0].length);
}

test "SendStream: retransmission after compaction sends the right bytes" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData(&@as([65536]u8, @splat('a')));
    try ss.writeData("bbbbbbbbbb");
    ss.send_offset = ss.write_offset;
    try ss.onAck(0, 65536, false);
    try testing.expectEqual(@as(u64, 65536), ss.buf_base);

    ss.queueRetransmit(65536, 10, false);
    const f = ss.popStreamFrame(1000).?;
    try testing.expectEqual(@as(u64, 65536), f.stream.offset);
    try testing.expectEqualStrings("bbbbbbbbbb", f.stream.data);
}

test "SendStream: compaction survives an ack past what was written" {
    var ss = SendStream.init(testing.allocator, 0);
    defer ss.deinit();

    try ss.writeData(&@as([70000]u8, @splat('z')));
    ss.send_offset = ss.write_offset;
    // A peer that acknowledges more than we sent must not underflow the
    // buffered-length arithmetic.
    ss.ack_offset = ss.write_offset + 5000;
    ss.compactAcked();

    try testing.expectEqual(@as(usize, 0), ss.write_buffer.items.len);
    try testing.expectEqual(@as(u64, 70000), ss.buf_base);
}

/// Counts allocator calls that hand out memory and tracks the bytes held, to
/// check what a buffer retains and how often it reallocates.
const CountingAllocator = struct {
    child: Allocator,
    allocs: usize = 0,
    live: usize = 0,

    fn allocator(self: *CountingAllocator) Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = remap,
            .free = free,
        } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, a, ra) orelse return null;
        self.allocs += 1;
        self.live += len;
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(m, a, n, ra)) return false;
        self.allocs += 1;
        self.live = self.live - m.len + n;
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawRemap(m, a, n, ra) orelse return null;
        self.allocs += 1;
        self.live = self.live - m.len + n;
        return p;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(m, a, ra);
        self.live -= m.len;
    }
};

/// Writes `total` bytes in `chunk`-sized writes, sending each at once and
/// acknowledging everything more than `in_flight` bytes behind the writer.
fn streamThrough(ss: *SendStream, total: usize, chunk: usize, in_flight: usize) !void {
    var buf: [1200]u8 = undefined;
    @memset(&buf, 'w');
    var written: usize = 0;
    while (written < total) : (written += chunk) {
        const at = ss.write_offset;
        try ss.writeData(buf[0..chunk]);
        const f = ss.popStreamFrame(chunk).?;
        try testing.expectEqual(at, f.stream.offset);
        if (ss.write_offset > in_flight) {
            const upto = ss.write_offset - in_flight;
            if (upto > ss.ack_offset) try ss.onAck(ss.ack_offset, upto - ss.ack_offset, false);
        }
    }
}

test "SendStream: a burst's capacity is handed back once it is acked" {
    var ca: CountingAllocator = .{ .child = testing.allocator };
    var ss = SendStream.init(ca.allocator(), 0);
    defer ss.deinit();

    // 4 MiB written ahead of the network, then sent and acked frame by frame.
    const block = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(block);
    for (block, 0..) |*b, k| b.* = @truncate(k);
    for (0..64) |_| try ss.writeData(block);
    try testing.expect(ss.write_buffer.capacity >= 4 * 1024 * 1024);

    while (ss.popStreamFrame(1200)) |f| {
        // Shrinking must not disturb the bytes still to go.
        try testing.expectEqual(@as(u8, @truncate(f.stream.offset)), f.stream.data[0]);
        try ss.onAck(f.stream.offset, f.stream.length, false);
    }

    try testing.expectEqual(@as(u64, 4 * 1024 * 1024), ss.ack_offset);
    try testing.expectEqual(SendStream.RETAINED_CAPACITY, ss.write_buffer.capacity);
    try testing.expect(ca.live <= SendStream.RETAINED_CAPACITY + 1024);

    // Still usable at the right offsets.
    try ss.writeData("after");
    const f = ss.popStreamFrame(100).?;
    try testing.expectEqual(@as(u64, 4 * 1024 * 1024), f.stream.offset);
    try testing.expectEqualStrings("after", f.stream.data);
}

test "SendStream: steady streaming within the retained capacity does not reallocate" {
    var ca: CountingAllocator = .{ .child = testing.allocator };
    var ss = SendStream.init(ca.allocator(), 0);
    defer ss.deinit();

    try streamThrough(&ss, 1024 * 1024, 1200, 32 * 1024);
    const warm = ca.allocs;
    try streamThrough(&ss, 8 * 1024 * 1024, 1200, 32 * 1024);
    try testing.expectEqual(warm, ca.allocs);
    try testing.expect(ss.write_buffer.capacity <= 2 * SendStream.RETAINED_CAPACITY);
}

test "SendStream: steady streaming above the retained capacity does not thrash" {
    var ca: CountingAllocator = .{ .child = testing.allocator };
    var ss = SendStream.init(ca.allocator(), 0);
    defer ss.deinit();

    try streamThrough(&ss, 1024 * 1024, 1200, 256 * 1024);
    const warm = ca.allocs;
    try streamThrough(&ss, 8 * 1024 * 1024, 1200, 256 * 1024);
    try testing.expectEqual(warm, ca.allocs);
}

test "SendStream: a writer refilling between two marks does not reallocate" {
    var ca: CountingAllocator = .{ .child = testing.allocator };
    var ss = SendStream.init(ca.allocator(), 0);
    defer ss.deinit();

    // Topped up to 256 KiB whenever under 64 KiB is left unacked, as routez
    // feeds a response; sent and acked 1200 bytes at a time.
    var buf: [16 * 1024]u8 = undefined;
    @memset(&buf, 'r');
    var warm: ?usize = null;
    for (0..64) |round| {
        if (round == 4) warm = ca.allocs;
        while (ss.write_offset - ss.ack_offset < 256 * 1024) try ss.writeData(&buf);
        while (ss.write_offset - ss.ack_offset >= 64 * 1024) {
            const f = ss.popStreamFrame(1200).?;
            try ss.onAck(f.stream.offset, f.stream.length, false);
        }
    }
    try testing.expectEqual(warm.?, ca.allocs);

    // Drained, it goes back to the retained capacity.
    while (ss.popStreamFrame(1200)) |f| try ss.onAck(f.stream.offset, f.stream.length, false);
    try testing.expectEqual(SendStream.RETAINED_CAPACITY, ss.write_buffer.capacity);
}

test "StreamsMap: a finished stream's send buffer goes to the next, and leaves with the last" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(40, 40);
    var buf: [16 * 1024]u8 = undefined;
    @memset(&buf, 'r');

    // A response of 320 KiB, sent and acknowledged with its FIN.
    const first = try sm.openBidiStream();
    for (0..20) |_| try first.send.writeData(&buf);
    const big = first.send.write_buffer.allocatedSlice();
    first.send.close();
    while (first.send.popStreamFrame(1200)) |f| try first.send.onAck(f.stream.offset, f.stream.length, f.stream.fin);
    try testing.expect(first.send.fin_acked);
    try testing.expectEqual(@as(usize, 0), first.send.write_buffer.capacity);
    try testing.expectEqual(@as(usize, 1), sm.send_ledger.?.spare_count);

    // The next one takes it once past what an allocator's size classes hold.
    const next = try sm.openBidiStream();
    for (0..20) |_| try next.send.writeData(&buf);
    try testing.expectEqual(big.ptr, next.send.write_buffer.items.ptr);
    try testing.expectEqual(big.len, next.send.write_buffer.capacity);
    try testing.expectEqual(@as(usize, 0), sm.send_ledger.?.spare_count);

    // With no stream left, the connection keeps no spare.
    next.send.close();
    while (next.send.popStreamFrame(1200)) |f| try next.send.onAck(f.stream.offset, f.stream.length, f.stream.fin);
    try testing.expectEqual(@as(usize, 1), sm.send_ledger.?.spare_count);
    _ = sm.queueDisposal(first.stream_id);
    _ = sm.queueDisposal(next.stream_id);
    sm.drainDisposalQueue();
    try testing.expectEqual(@as(usize, 0), sm.send_ledger.?.spare_count);
}

test "StreamsMap: a stream drained between bursts gets its buffer back for the next" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(40, 40);
    var buf: [16 * 1024]u8 = undefined;
    @memset(&buf, 'r');

    const st = try sm.openBidiStream();
    for (0..20) |_| try st.send.writeData(&buf);
    const big = st.send.write_buffer.allocatedSlice();
    // Everything sent is acknowledged before the writer refills.
    while (st.send.popStreamFrame(1200)) |f| try st.send.onAck(f.stream.offset, f.stream.length, f.stream.fin);
    try testing.expectEqual(@as(usize, 0), st.send.write_buffer.capacity);
    try testing.expectEqual(@as(usize, 1), sm.send_ledger.?.spare_count);

    for (0..20) |_| try st.send.writeData(&buf);
    try testing.expectEqual(big.ptr, st.send.write_buffer.items.ptr);
    // Offsets carry on where they were.
    const f = st.send.popStreamFrame(1200).?;
    try testing.expectEqual(@as(u64, 20 * buf.len), f.stream.offset);
}

test "SendLedger: spares are bounded in number and size" {
    var l: SendLedger = .{};
    defer l.freeSpares(testing.allocator);
    const small = try testing.allocator.alloc(u8, SendLedger.SPARE_MIN - 1);
    defer testing.allocator.free(small);
    const huge = try testing.allocator.alloc(u8, SendLedger.SPARE_MAX + 1);
    defer testing.allocator.free(huge);
    try testing.expect(!l.giveSpare(small));
    try testing.expect(!l.giveSpare(huge));
    for (0..SendLedger.MAX_SPARES) |_| try testing.expect(l.giveSpare(try testing.allocator.alloc(u8, SendLedger.SPARE_MIN)));
    const extra = try testing.allocator.alloc(u8, SendLedger.SPARE_MIN);
    defer testing.allocator.free(extra);
    try testing.expect(!l.giveSpare(extra));
    // Only one big enough.
    try testing.expect(l.takeSpare(SendLedger.SPARE_MIN + 1) == null);
}

test "StreamsMap: backfill is the lowest IDs, however many streams wait" {
    var sm = StreamsMap.init(testing.allocator, false);
    defer sm.deinit();
    sm.setMaxStreams(40, 40);

    var streams: [20]*Stream = undefined;
    for (&streams) |*st| {
        st.* = try sm.openBidiStream();
        try st.*.send.writeData("data");
    }
    // Stream 0 is done; the lowest waiting IDs are 4, 8, 12, 16.
    _ = streams[0].send.popStreamFrame(100);

    var out: [StreamsMap.MAX_SCHEDULABLE]*Stream = undefined;
    const count = sm.getScheduledStreams(&out);
    try testing.expectEqual(@as(usize, 1 + StreamsMap.MAX_BACKFILL), count);
    for (out[0..count], 1..) |st, k| try testing.expectEqual(@as(u64, 4 * k), st.stream_id);
}

test "FrameSorter: chunk slots from a reordering burst are released once drained" {
    var sorter = FrameSorter.init(testing.allocator);
    defer sorter.deinit();

    // Every other byte first, then the rest: hundreds of chunks at once.
    const n = 500;
    var k: u64 = 1;
    while (k < 2 * n) : (k += 2) try sorter.push(k, "b", false);
    try testing.expect(sorter.chunks.capacity > FrameSorter.RETAINED_CHUNKS);
    k = 0;
    while (k < 2 * n) : (k += 2) try sorter.push(k, "a", false);
    while (sorter.pop()) |d| testing.allocator.free(d);

    try testing.expectEqual(@as(u64, 2 * n), sorter.read_pos);
    try testing.expectEqual(@as(usize, 0), sorter.chunks.capacity);
}

test "ReceiveStream: a RESET_STREAM_AT shows only once its Reliable Size is read" {
    // draft-ietf-quic-reliable-stream-reset §5: WebTransport needs the
    // stream header that names the session even from a reset stream.
    var rs = ReceiveStream.init(testing.allocator, 0);
    defer rs.deinit();
    try rs.handleStreamFrame(0, "ab", false);
    try rs.handleResetStreamAt(7, 10, 5);
    try testing.expect(rs.reset_err == null);
    const first = rs.read().?;
    try testing.expectEqualStrings("ab", first);
    testing.allocator.free(first);
    try testing.expect(rs.reset_err == null);

    try rs.handleStreamFrame(2, "cde", false);
    const rest = rs.read().?;
    try testing.expectEqualStrings("cde", rest);
    testing.allocator.free(rest);
    try testing.expectEqual(@as(?u64, 7), rs.reset_err);
    try testing.expect(rs.read() == null);
    try testing.expect(!rs.finished);
}

test "ReceiveStream: a later RESET_STREAM_AT may lower the Reliable Size, never raise it or change the code" {
    var rs = ReceiveStream.init(testing.allocator, 0);
    defer rs.deinit();
    try rs.handleStreamFrame(0, "abc", false);
    const d = rs.read().?;
    testing.allocator.free(d);
    try rs.handleResetStreamAt(7, 10, 8);
    // §5.2: a larger one, reordered, is ignored.
    try rs.handleResetStreamAt(7, 10, 9);
    try testing.expect(rs.reset_err == null);
    try testing.expectError(error.StreamStateError, rs.handleResetStreamAt(8, 10, 2));
    // Lowered below what was read, the reset takes effect at once.
    try rs.handleResetStreamAt(7, 10, 2);
    try testing.expectEqual(@as(?u64, 7), rs.reset_err);
    try testing.expectError(error.FinalSizeError, rs.handleResetStreamAt(7, 11, 0));
}

test "SendStream: a write after the FIN fails, and none of it is sent" {
    // RFC 9000 §4.5: the FIN fixed the final size, and a peer closes the
    // whole connection over a byte past it.
    var ss = SendStream.init(testing.allocator, 2);
    defer ss.deinit();
    try ss.writeData("all");
    ss.close();
    try testing.expectError(error.StreamFinished, ss.writeData("early"));
    const last = ss.popStreamFrame(1200).?.stream;
    try testing.expect(last.fin);
    try testing.expectEqual(@as(u64, 3), last.offset + last.length);
    try testing.expectError(error.StreamFinished, ss.writeData("late"));
    try testing.expect(ss.popStreamFrame(1200) == null);

    // Past a reset a write goes nowhere, whether or not a FIN came first.
    ss.reset(0);
    try ss.writeData("later");
    try testing.expectEqual(@as(u64, 3), ss.write_offset);
}

test "SendStream: resetAt sends no more than its Reliable Size, and no FIN" {
    var ledger: SendLedger = .{};
    var ss = SendStream.init(testing.allocator, 2);
    defer ss.deinit();
    ss.ledger = &ledger;
    try ss.writeData("hdr" ++ "payload");
    ss.close();
    _ = ss.popStreamFrame(1);
    ss.resetAt(9, 3);
    ss.close();
    try testing.expectEqual(3, ledger.committed); // the rest needs no connection credit
    try testing.expectEqualStrings("hdr", ss.write_buffer.items);
    try testing.expectEqualStrings("dr", ss.popStreamFrame(1200).?.stream.data);
    try testing.expect(!ss.fin_sent);
    try testing.expectEqual(null, ss.popStreamFrame(1200));
    try ss.onAck(0, 3, false);
    try testing.expectEqual(9, ss.reset_err);
    try testing.expectEqual(3, ledger.committed);
}

test "SendStream: resetAt waits for its Reliable Size to be acknowledged" {
    // §5: the sender guarantees those bytes; holding the reset back until
    // they are acked is how this one does.
    var ss = SendStream.init(testing.allocator, 2);
    defer ss.deinit();
    try ss.writeData("hdr" ++ "payload");
    ss.send_offset = 10;
    ss.resetAt(9, 3);
    try testing.expect(ss.reset_err == null);
    // Nothing more is taken once the application has reset it.
    try ss.writeData("late");
    try testing.expectEqual(@as(u64, 10), ss.write_offset);

    try ss.onAck(0, 3, false);
    try testing.expectEqual(@as(?u64, 9), ss.reset_err);
    try testing.expectEqual(@as(u64, 3), ss.reliable_size);

    // Already acknowledged: at once. A plain reset delivers nothing.
    var acked = SendStream.init(testing.allocator, 6);
    defer acked.deinit();
    try acked.writeData("hdr");
    acked.send_offset = 3;
    try acked.onAck(0, 3, false);
    acked.resetAt(4, 3);
    try testing.expectEqual(@as(?u64, 4), acked.reset_err);
    try testing.expectEqual(@as(u64, 3), acked.reliable_size);
    acked.reset(5);
    try testing.expectEqual(@as(u64, 0), acked.reliable_size);
}
