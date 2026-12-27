// Media-over-QUIC Transport — IETF draft version identifiers.
//
// Since draft-15 the version is chosen by ALPN alone: on native QUIC the
// ALPN token itself, and over WebTransport the same token carried in the
// WT-Available-Protocols / WT-Protocol CONNECT headers (§3.1). There is no
// version list in SETUP. The wire codes below are only used by peers that
// still negotiate through the pre-draft-15 `moq-00` ALPN.

const std = @import("std");
const testing = std.testing;

pub const Draft = enum(u8) {
    draft_17 = 17,
    draft_18 = 18,
    draft_22 = 22,

    pub fn number(self: Draft) u8 {
        return @backingInt(self);
    }

    pub fn alpn(self: Draft) []const u8 {
        return switch (self) {
            .draft_17 => "moqt-17",
            .draft_18 => "moqt-18",
            .draft_22 => "moqt-22",
        };
    }

    // The code a pre-draft-15 peer would negotiate with. Not on the wire
    // for the drafts we speak; kept because peers log and compare it.
    pub fn wireCode(self: Draft) u64 {
        return 0xff00_0000 | @as(u64, @backingInt(self));
    }

    pub fn fromAlpn(token: []const u8) ?Draft {
        inline for (comptime std.enums.values(Draft)) |d| {
            if (std.mem.eql(u8, token, d.alpn())) return d;
        }
        return null;
    }
};

// Newest first, so a peer that speaks several picks the newest we share.
//
// Only offer what is implemented. Over raw QUIC the QUIC ALPN carries one
// token and a mismatch fails the handshake, but over WebTransport this
// list goes in WT-Available-Protocols, where the connection still succeeds
// and only the MoQ on top of it goes quiet.
pub const PREFERRED: []const Draft = &.{ .draft_22, .draft_18, .draft_17 };

/// Where the two drafts differ on the wire, in one place.
///
/// draft-18 (§10) removed `Required Request ID Delta` from every request
/// message, moved SUBSCRIBE_NAMESPACE, stopped sending PUBLISH_OK as its
/// own type, and added a FIRST_OBJECT bit to the subgroup header.
pub const Rules = struct {
    /// draft-17 only: a varint after the Request ID in every request.
    required_request_id_delta: bool,
    subscribe_namespace_code: u64,
    /// draft-18 answers PUBLISH with REQUEST_OK instead.
    publish_ok_is_own_message: bool,
    /// draft-17 only: SUBSCRIBE_NAMESPACE carries a Subscribe Options
    /// varint, because one message covered both roles.
    subscribe_namespace_options: bool,
    /// draft-18 split the other role out into its own message.
    has_subscribe_tracks: bool,
    /// draft-18 only: SUBGROUP_HEADER bit 0x40.
    subgroup_first_object_bit: bool,
    /// PUBLISH_DONE's TOO_FAR_BEHIND, which draft-18 swapped with EXPIRED.
    done_too_far_behind: u64,
    /// A requester's FIN withdraws a PUBLISH_NAMESPACE or ends a namespace
    /// subscription. Drafts 17 and 18 dropped PUBLISH_NAMESPACE_DONE and
    /// left the stream's close as the withdrawal; draft-19 (#1698) made a
    /// FIN mean only "nothing more to send", never a cancellation.
    fin_withdraws_request: bool,
    /// draft-20 replaced the length-prefixed SUBSCRIPTION_FILTER with the
    /// typed LOCATION_FILTER, keeping parameter type 0x21; draft-22 (#1913)
    /// gave it an explicit Location Filter Type.
    location_filter: bool,
    /// The answer to PUBLISH carries FORWARD, absent meaning 1, so it
    /// resumes a publication that started paused. draft-20 moved
    /// subscription parameters to REQUEST_UPDATE, which alone resumes it.
    publish_ok_sets_forward: bool,
    /// draft-18 sends a fetch object's Group and Object IDs as deltas from
    /// the prior object's; draft-17 sends them whole.
    fetch_id_deltas: bool,
    /// draft-22 (#1673, #1809) dropped joining FETCH and its Fetch Type,
    /// and carries the range in LOCATION_FILTER with an inclusive end.
    /// Before, the end was "the last Object plus 1, or 0 for the whole
    /// Group", in FETCH and FETCH_OK alike.
    fetch_range_in_filter: bool,
    /// A second subscription to a track is refused, with
    /// DUPLICATE_SUBSCRIPTION. draft-19 (#1775) allows several at once.
    one_subscription_per_track: bool,
    /// A subscription ends with its range, by PUBLISH_DONE with
    /// SUBSCRIPTION_ENDED, and a range that is already over is refused with
    /// INVALID_RANGE. Since draft-20 (#1833) it stays, to be updated.
    range_ends_subscription: bool,
    /// draft-18 (#1475): a uni stream may be padding. To draft-17 the type is
    /// unknown, which ends the session.
    padding_streams: bool,

    pub fn of(draft: Draft) Rules {
        return switch (draft) {
            .draft_17 => .{
                .required_request_id_delta = true,
                .subscribe_namespace_code = 0x11,
                .publish_ok_is_own_message = true,
                .subscribe_namespace_options = true,
                .has_subscribe_tracks = false,
                .subgroup_first_object_bit = false,
                .done_too_far_behind = 0x6,
                .fin_withdraws_request = true,
                .location_filter = false,
                .publish_ok_sets_forward = true,
                .fetch_id_deltas = false,
                .fetch_range_in_filter = false,
                .one_subscription_per_track = true,
                .range_ends_subscription = true,
                .padding_streams = false,
            },
            .draft_18 => .{
                .required_request_id_delta = false,
                .subscribe_namespace_code = 0x50,
                .publish_ok_is_own_message = false,
                .subscribe_namespace_options = false,
                .has_subscribe_tracks = true,
                .subgroup_first_object_bit = true,
                .done_too_far_behind = 0x5,
                .fin_withdraws_request = true,
                .location_filter = false,
                .publish_ok_sets_forward = true,
                .fetch_id_deltas = true,
                .fetch_range_in_filter = false,
                .one_subscription_per_track = true,
                .range_ends_subscription = true,
                .padding_streams = true,
            },
            // 19 to 21 are skipped: no peer registered with the runner
            // speaks them.
            .draft_22 => .{
                .required_request_id_delta = false,
                .subscribe_namespace_code = 0x50,
                .publish_ok_is_own_message = false,
                .subscribe_namespace_options = false,
                .has_subscribe_tracks = true,
                .subgroup_first_object_bit = true,
                .done_too_far_behind = 0x5,
                .fin_withdraws_request = false,
                .location_filter = true,
                .publish_ok_sets_forward = false,
                .fetch_id_deltas = true,
                .fetch_range_in_filter = true,
                .one_subscription_per_track = false,
                .range_ends_subscription = false,
                .padding_streams = true,
            },
        };
    }
};

// The draft this stack implements by default. draft-18 moved
// SUBSCRIBE_NAMESPACE, dropped Required Request ID from every request
// message and relaxed the varint, so it is not yet the default.
pub const DEFAULT: Draft = .draft_18;

// Fills `out` with the ALPN tokens for `drafts`, in the given order.
pub fn alpnOffer(drafts: []const Draft, out: [][]const u8) [][]const u8 {
    const n = @min(drafts.len, out.len);
    for (drafts[0..n], out[0..n]) |d, *slot| slot.* = d.alpn();
    return out[0..n];
}

// Back-compat aliases for call sites that predate the version table.
pub const DRAFT_NUMBER: u32 = @backingInt(DEFAULT);
pub const WIRE_VERSION: u64 = 0xff00_0011;
pub const ALPN: []const u8 = "moqt-17";

test "the rules table says where the drafts differ" {
    const r17 = Rules.of(.draft_17);
    const r18 = Rules.of(.draft_18);
    try testing.expect(r17.required_request_id_delta);
    try testing.expect(!r18.required_request_id_delta);
    try testing.expectEqual(@as(u64, 0x11), r17.subscribe_namespace_code);
    try testing.expectEqual(@as(u64, 0x50), r18.subscribe_namespace_code);
    try testing.expect(r17.publish_ok_is_own_message);
    try testing.expect(!r18.publish_ok_is_own_message);
    try testing.expect(!r17.subgroup_first_object_bit);
    try testing.expect(r18.subgroup_first_object_bit);
    try testing.expect(!r17.has_subscribe_tracks);
    try testing.expect(r18.has_subscribe_tracks);
}

test "alpn round-trips through the draft table" {
    try testing.expectEqualStrings("moqt-17", Draft.draft_17.alpn());
    try testing.expectEqualStrings("moqt-18", Draft.draft_18.alpn());
    try testing.expectEqual(Draft.draft_18, Draft.fromAlpn("moqt-18").?);
    try testing.expectEqual(@as(?Draft, null), Draft.fromAlpn("moqt-99"));
    try testing.expectEqual(@as(?Draft, null), Draft.fromAlpn("h3"));
}

test "wire codes match the draft numbers" {
    try testing.expectEqual(WIRE_VERSION, Draft.draft_17.wireCode());
    try testing.expectEqual(@as(u64, 0xff00_0012), Draft.draft_18.wireCode());
}

test "alpn offer is newest-first and clamps to the buffer" {
    var buf: [4][]const u8 = undefined;
    const offer = alpnOffer(PREFERRED, &buf);
    try testing.expectEqual(@as(usize, 3), offer.len);
    try testing.expectEqualStrings("moqt-22", offer[0]);
    try testing.expectEqualStrings("moqt-18", offer[1]);
    try testing.expectEqualStrings("moqt-17", offer[2]);

    var small: [1][]const u8 = undefined;
    try testing.expectEqual(@as(usize, 1), alpnOffer(PREFERRED, &small).len);
}

test "draft-22 is a row of its own" {
    const r = Rules.of(.draft_22);
    try testing.expectEqualStrings("moqt-22", Draft.draft_22.alpn());
    try testing.expect(r.location_filter);
    try testing.expect(!Rules.of(.draft_18).location_filter);
    // draft-19 (#1698): a FIN says nothing more is coming, not "withdrawn".
    try testing.expect(!r.fin_withdraws_request);
    try testing.expectEqual(@as(u64, 0x50), r.subscribe_namespace_code);
    try testing.expect(r.has_subscribe_tracks and r.subgroup_first_object_bit);
    try testing.expectEqual(Draft.draft_22, PREFERRED[0]);
}
