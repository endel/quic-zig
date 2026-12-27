//! What the MoQ relays hold one client to, for the sake of the others.

const std = @import("std");
const quic = @import("quic");
const Connection = quic.connection.Connection;

/// What a stream counts for in a backlog, beside its bytes: its own state,
/// which outweighs a small group.
pub const STREAM_COST: usize = 1024;

/// What waits for one client: every byte its connection can't send yet, and
/// its streams.
pub fn backlog(conn: *const Connection) u64 {
    const streams: u64 = conn.streams.streams.count() + conn.streams.send_streams.count();
    return conn.sendBufferedBytes() + streams * STREAM_COST;
}

/// How many more bidi streams the client lets us open, in WebTransport
/// session `wt_session_id` unless it speaks plain QUIC.
pub fn bidiCredit(entry: *const quic.connection_manager.ConnEntry, wt_session_id: ?u64) u64 {
    const streams = &entry.conn.streams;
    const free = streams.max_bidi_streams -| streams.next_bidi_stream_id / 4;
    const wtc = entry.wt_conn orelse return free;
    const sess = wtc.getSession(wt_session_id orelse return free) orelse return 0;
    return @min(free, (sess.fc.bidi.max_send orelse return free) -| sess.fc.bidi.opened);
}

/// Refuses session `id` if `first`, of the same connection, is still open:
/// a server that tells its clients apart by connection has room for one each.
pub fn refuseSecond(session: *quic.event_loop.Session, id: u64, first: u64) bool {
    const wtc = session.entry.wt_conn orelse return false;
    if (!wtc.sessionActive(first)) return false;
    std.debug.print("session {d} refused: session {d} is open on the same connection\n", .{ id, first });
    session.rejectSession(id, 429) catch {};
    return true;
}

/// Whether a client with `own` entries of a table all clients share may take
/// one of the `free` left. It may hold as many as are still free: one alone
/// gets half, and leaves room for the next whatever it does.
pub fn withinShare(own: usize, free: usize) bool {
    return own < free;
}

/// A free entry for client `ci`, if that is within its share. `who` is the
/// field that says whose an entry is.
pub fn claim(table: anytype, comptime who: []const u8, ci: usize) ?*std.meta.Elem(@TypeOf(table)) {
    var entry: ?*std.meta.Elem(@TypeOf(table)) = null;
    var free: usize = 0;
    var own: usize = 0;
    for (table) |*e| {
        if (!e.active) {
            free += 1;
            if (entry == null) entry = e;
        } else if (@field(e, who) == ci) own += 1;
    }
    return if (withinShare(own, free)) entry else null;
}
