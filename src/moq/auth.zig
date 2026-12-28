//! Authorization tokens (draft-22 §8.9, the same in 17 and 18). One travels as
//! an option of SETUP, where it counts for the session, or as a parameter of
//! the request it is for. What its value means is between the two endpoints.
//!
//! `SetupOptions`, `Publish` and `PublishNamespace` have them in `auth_tokens`,
//! each as the structure that travels: `encode` writes one, `fromSetup` and
//! `fromRequest` read it.

const std = @import("std");
const io = @import("../io_compat.zig");
const wire = @import("wire.zig");
const testing = std.testing;

pub const Token = struct {
    /// Of IANA's "MOQT Auth Token Type". 0: whatever both ends agreed on.
    type: u64 = 0,
    value: []const u8,
};

/// A Token structure. An alias stands for a token registered under it.
pub const Structure = union(enum) {
    delete: u64,
    register: struct { alias: u64, token: Token },
    use_alias: u64,
    use_value: Token,
};

// Alias Type
const DELETE: u64 = 0x0;
const REGISTER: u64 = 0x1;
const USE_ALIAS: u64 = 0x2;
const USE_VALUE: u64 = 0x3;

pub fn encode(out: []u8, s: Structure) ![]const u8 {
    var fbs = io.fixedBufferStream(out);
    switch (s) {
        .delete, .use_alias => |alias| {
            try wire.writeVarInt(&fbs, if (s == .delete) DELETE else USE_ALIAS);
            try wire.writeVarInt(&fbs, alias);
        },
        .register => |r| {
            try wire.writeVarInt(&fbs, REGISTER);
            try wire.writeVarInt(&fbs, r.alias);
            try wire.writeVarInt(&fbs, r.token.type);
            try fbs.writeAll(r.token.value);
        },
        .use_value => |t| {
            try wire.writeVarInt(&fbs, USE_VALUE);
            try wire.writeVarInt(&fbs, t.type);
            try fbs.writeAll(t.value);
        },
    }
    return out[0..fbs.seek];
}

/// The value borrows from `bytes`. One that can't be read ends the session
/// with KEY_VALUE_FORMATTING_ERROR.
pub fn decode(bytes: []const u8) error{MalformedToken}!Structure {
    var fbs = io.fixedBufferStream(bytes);
    const kind = try number(&fbs);
    if (kind > USE_VALUE) return error.MalformedToken;
    const alias = if (kind == USE_VALUE) 0 else try number(&fbs);
    if (kind == DELETE or kind == USE_ALIAS) {
        if (fbs.seek != bytes.len) return error.MalformedToken;
        return if (kind == DELETE) .{ .delete = alias } else .{ .use_alias = alias };
    }
    const token: Token = .{ .type = try number(&fbs), .value = bytes[fbs.seek..] };
    return if (kind == REGISTER) .{ .register = .{ .alias = alias, .token = token } } else .{ .use_value = token };
}

fn number(fbs: *io.FixedBufferStream([]const u8)) error{MalformedToken}!u64 {
    return wire.readVarInt(fbs) catch error.MalformedToken;
}

// An endpoint whose SETUP has no MAX_AUTH_TOKEN_CACHE_SIZE lets its peer
// register no token. That is what the two below are for.

/// The token in an option of SETUP (§9.1.4). `AliasInSetup` ends the session
/// with PROTOCOL_VIOLATION.
pub fn fromSetup(bytes: []const u8) error{ MalformedToken, AliasInSetup }!Token {
    return switch (try decode(bytes)) {
        .use_value => |t| t,
        .register => |r| r.token, // counts as USE_VALUE where it can't be kept
        .delete, .use_alias => error.AliasInSetup,
    };
}

/// The token in a parameter of a request (§8.9). `CacheOverflow` ends the
/// session with AUTH_TOKEN_CACHE_OVERFLOW, `UnknownAlias` fails the request
/// with UNKNOWN_AUTH_TOKEN_ALIAS.
pub fn fromRequest(bytes: []const u8) error{ MalformedToken, CacheOverflow, UnknownAlias }!Token {
    return switch (try decode(bytes)) {
        .use_value => |t| t,
        .register => error.CacheOverflow,
        .delete, .use_alias => error.UnknownAlias,
    };
}

test "a Token structure reads back as it was written" {
    var buf: [64]u8 = undefined;
    for ([_]Structure{
        .{ .delete = 7 },
        .{ .register = .{ .alias = 300, .token = .{ .type = 2, .value = "secret" } } },
        .{ .use_alias = 0 },
        .{ .use_value = .{ .value = "secret" } },
        .{ .use_value = .{ .type = 1, .value = "" } },
    }) |s| try testing.expectEqualDeep(s, try decode(try encode(&buf, s)));
}

test "a Token structure that can't be read is malformed" {
    for ([_][]const u8{
        "", // no Alias Type
        "\x04\x00x", // an undefined one
        "\x03", // no Token Type
        "\x01\x05", // the same, after an alias
        "\x02", // no alias
        "\x00\x05x", // a value where none belongs
        "\x02\x05x",
        "\x03\xff", // a number cut short
    }) |bytes| try testing.expectError(error.MalformedToken, decode(bytes));
}

test "without a cache, a registered token counts in SETUP and ends the session in a request" {
    var buf: [64]u8 = undefined;
    const use = try encode(&buf, .{ .use_value = .{ .value = "secret" } });
    try testing.expectEqualStrings("secret", (try fromSetup(use)).value);
    try testing.expectEqualStrings("secret", (try fromRequest(use)).value);
    const register = try encode(&buf, .{ .register = .{ .alias = 1, .token = .{ .value = "secret" } } });
    try testing.expectEqualStrings("secret", (try fromSetup(register)).value);
    try testing.expectError(error.CacheOverflow, fromRequest(register));
    for ([_]Structure{ .{ .delete = 1 }, .{ .use_alias = 1 } }) |s| {
        const alias = try encode(&buf, s);
        try testing.expectError(error.AliasInSetup, fromSetup(alias));
        try testing.expectError(error.UnknownAlias, fromRequest(alias));
    }
}
