//! The host of a URL as the event loop's client takes it, which resolves
//! nothing itself: a numeric address and its family.

const std = @import("std");
const quic = @import("quic");
const posix = std.posix;

pub const Numeric = struct {
    buf: [45]u8 = undefined, // INET6_ADDRSTRLEN, less its NUL
    len: usize = 0,
    ipv6: bool = false,

    pub fn text(self: *const Numeric) []const u8 {
        return self.buf[0..self.len];
    }
};

/// `host` is an address or a name: the interop runner's network hands out
/// names like "relay". An address is written out anew, as one can be given at
/// any length, with zeros in front.
pub fn resolve(host: []const u8, port: u16) !Numeric {
    const storage = if (quic.sockaddr.Address.parseIp(host, port)) |a|
        quic.connection.sockaddrToStorage(&a.any)
    else |_|
        try quic.sys.resolveHost(host, port);

    var out: Numeric = .{};
    var w = std.Io.Writer.fixed(&out.buf);
    switch (storage.family) {
        posix.AF.INET => {
            const in: *const posix.sockaddr.in = @ptrCast(@alignCast(&storage));
            const b: [4]u8 = @bitCast(in.addr);
            try w.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
        },
        posix.AF.INET6 => {
            const in6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&storage));
            for (0..8) |i| {
                const group = std.mem.readInt(u16, in6.addr[i * 2 ..][0..2], .big);
                try w.print("{s}{x}", .{ if (i == 0) "" else ":", group });
            }
            out.ipv6 = true;
        },
        else => return error.UnsupportedAddressFamily,
    }
    out.len = w.end;
    return out;
}

test "a host becomes an address the client can parse, however it is written" {
    const zeros: [90]u8 = @splat('0');
    const cases = [_]struct { host: []const u8, text: []const u8, ipv6: bool }{
        .{ .host = "192.0.2.7", .text = "192.0.2.7", .ipv6 = false },
        .{ .host = "::1", .text = "0:0:0:0:0:0:0:1", .ipv6 = true },
        .{ .host = "2001:db8::ffff:ffff:ffff:ffff", .text = "2001:db8:0:0:ffff:ffff:ffff:ffff", .ipv6 = true },
        // Longer than any address needs, and still one.
        .{ .host = zeros ++ "1::1", .text = "1:0:0:0:0:0:0:1", .ipv6 = true },
    };
    for (cases) |c| {
        const got = try resolve(c.host, 443);
        try std.testing.expectEqualStrings(c.text, got.text());
        try std.testing.expectEqual(c.ipv6, got.ipv6);
        _ = try quic.sockaddr.Address.parseIp(got.text(), 443);
    }
    const local = try resolve("localhost", 443);
    try std.testing.expect(std.mem.eql(u8, local.text(), "127.0.0.1") or std.mem.eql(u8, local.text(), "0:0:0:0:0:0:0:1"));
}
