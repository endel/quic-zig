//! Sockaddr-backed IP address type, replacing the 0.15-era
//! `std.net.Address` that Zig 0.16 removed (networking moved under
//! `std.Io.net` with a pure-struct layout that's incompatible with the
//! `sendmsg`/`recvmsg`/`bind` syscall interface we use throughout).
//!
//! `Address` is an `extern union` over `posix.sockaddr` / `.in` / `.in6`
//! so we can `@ptrCast(&addr.any)` straight into syscalls. Ports are
//! stored in network byte order. Adapted from Zig 0.15.2 `std/net.zig`.
//! Cross-platform: any target exposing `std.posix.sockaddr.in` / `.in6`
//! works — no OS-specific branches below this line.

const std = @import("std");
const mem = std.mem;
const posix = std.posix;
const assert = std.debug.assert;

comptime {
    // `Address` goes to the syscalls as any of its members: they must be the
    // kernel's structs exactly, and share where the family sits.
    assert(@sizeOf(Ip4Address) == @sizeOf(posix.sockaddr.in));
    assert(@sizeOf(Ip6Address) == @sizeOf(posix.sockaddr.in6));
    assert(@sizeOf(Address) >= @sizeOf(posix.sockaddr.in6));
    assert(@offsetOf(posix.sockaddr.in, "family") == @offsetOf(posix.sockaddr, "family"));
    assert(@offsetOf(posix.sockaddr.in6, "family") == @offsetOf(posix.sockaddr, "family"));
    assert(@sizeOf(@FieldType(posix.sockaddr.in, "addr")) == 4);
    assert(@sizeOf(@FieldType(posix.sockaddr.in6, "addr")) == 16);
}

pub const IPv4ParseError = error{
    Overflow,
    InvalidEnd,
    InvalidCharacter,
    Incomplete,
    NonCanonical,
};

pub const IPv6ParseError = IPv4ParseError || error{InvalidIpv4Mapping};

pub const Address = extern union {
    any: posix.sockaddr,
    in: Ip4Address,
    in6: Ip6Address,

    pub fn parseIp(name: []const u8, port: u16) !Address {
        if (parseIp4(name, port)) |ip4| return ip4 else |err| switch (err) {
            error.Overflow,
            error.InvalidEnd,
            error.InvalidCharacter,
            error.Incomplete,
            error.NonCanonical,
            => {},
        }
        if (parseIp6(name, port)) |ip6| return ip6 else |err| switch (err) {
            error.Overflow,
            error.InvalidEnd,
            error.InvalidCharacter,
            error.Incomplete,
            error.InvalidIpv4Mapping,
            error.NonCanonical,
            => {},
        }
        return error.InvalidIPAddressFormat;
    }

    pub fn parseIp4(buf: []const u8, port: u16) IPv4ParseError!Address {
        return .{ .in = try Ip4Address.parse(buf, port) };
    }

    pub fn parseIp6(buf: []const u8, port: u16) IPv6ParseError!Address {
        return .{ .in6 = try Ip6Address.parse(buf, port) };
    }

    pub fn initIp4(addr: [4]u8, port: u16) Address {
        return .{ .in = Ip4Address.init(addr, port) };
    }

    pub fn getPort(self: Address) u16 {
        return switch (self.any.family) {
            posix.AF.INET => self.in.getPort(),
            posix.AF.INET6 => self.in6.getPort(),
            else => unreachable,
        };
    }

    pub fn getOsSockLen(self: Address) posix.socklen_t {
        return switch (self.any.family) {
            posix.AF.INET => self.in.getOsSockLen(),
            posix.AF.INET6 => self.in6.getOsSockLen(),
            else => unreachable,
        };
    }
};

pub const Ip4Address = extern struct {
    sa: posix.sockaddr.in,

    pub fn parse(buf: []const u8, port: u16) IPv4ParseError!Ip4Address {
        var result: Ip4Address = .{
            .sa = .{
                .port = mem.nativeToBig(u16, port),
                .addr = undefined,
            },
        };
        const out_ptr = mem.asBytes(&result.sa.addr);

        var x: u8 = 0;
        var index: u8 = 0;
        var saw_any_digits = false;
        var has_zero_prefix = false;
        for (buf) |c| {
            if (c == '.') {
                if (!saw_any_digits) return error.InvalidCharacter;
                if (index == 3) return error.InvalidEnd;
                assert(index < 3);
                out_ptr[index] = x;
                index += 1;
                x = 0;
                saw_any_digits = false;
                has_zero_prefix = false;
            } else if (c >= '0' and c <= '9') {
                if (c == '0' and !saw_any_digits) {
                    has_zero_prefix = true;
                } else if (has_zero_prefix) {
                    return error.NonCanonical;
                }
                saw_any_digits = true;
                x = try std.math.mul(u8, x, 10);
                x = try std.math.add(u8, x, c - '0');
            } else {
                return error.InvalidCharacter;
            }
        }
        if (index == 3 and saw_any_digits) {
            out_ptr[index] = x;
            return result;
        }
        return error.Incomplete;
    }

    pub fn init(addr: [4]u8, port: u16) Ip4Address {
        return .{
            .sa = .{
                .port = mem.nativeToBig(u16, port),
                .addr = @as(*align(1) const u32, @ptrCast(&addr)).*,
            },
        };
    }

    pub fn getPort(self: Ip4Address) u16 {
        return mem.bigToNative(u16, self.sa.port);
    }

    pub fn getOsSockLen(self: Ip4Address) posix.socklen_t {
        _ = self;
        return @sizeOf(posix.sockaddr.in);
    }
};

pub const Ip6Address = extern struct {
    sa: posix.sockaddr.in6,

    pub fn parse(buf: []const u8, port: u16) IPv6ParseError!Ip6Address {
        var result = Ip6Address{
            .sa = posix.sockaddr.in6{
                .scope_id = 0,
                .port = mem.nativeToBig(u16, port),
                .flowinfo = 0,
                .addr = undefined,
            },
        };
        var ip_slice: *[16]u8 = result.sa.addr[0..];
        var tail: [16]u8 = undefined;

        var x: u16 = 0;
        var saw_any_digits = false;
        var index: u8 = 0;
        var scope_id = false;
        var abbrv = false;
        for (buf, 0..) |c, i| {
            if (scope_id) {
                result.sa.scope_id = try parseScopeDigit(result.sa.scope_id, c);
            } else if (c == ':') {
                if (!saw_any_digits) {
                    if (abbrv) return error.InvalidCharacter;
                    if (i != 0) abbrv = true;
                    @memset(ip_slice[index..], 0);
                    ip_slice = tail[0..];
                    index = 0;
                    continue;
                }
                if (index == 14) return error.InvalidEnd;
                assert(index < 14);
                assert(index % 2 == 0);
                ip_slice[index] = @as(u8, @truncate(x >> 8));
                index += 1;
                ip_slice[index] = @as(u8, @truncate(x));
                index += 1;
                x = 0;
                saw_any_digits = false;
            } else if (c == '%') {
                if (!saw_any_digits) return error.InvalidCharacter;
                scope_id = true;
                saw_any_digits = false;
            } else if (c == '.') {
                if (!abbrv or ip_slice[0] != 0xff or ip_slice[1] != 0xff) {
                    return error.InvalidIpv4Mapping;
                }
                try parseMappedIp4(&result, buf, i);
                return result;
            } else {
                x = try parseHexDigit(x, c);
                saw_any_digits = true;
            }
        }

        if (!saw_any_digits and !abbrv) return error.Incomplete;
        if (!abbrv and index < 14) return error.Incomplete;
        parseLastGroup(&result, ip_slice, index, x);
        return result;
    }

    /// One more decimal digit of a `%scope` suffix.
    fn parseScopeDigit(scope: u32, c: u8) IPv6ParseError!u32 {
        if (c < '0' or c > '9') return error.InvalidCharacter;
        const digit = c - '0';
        const mul = @mulWithOverflow(scope, 10);
        if (mul[1] != 0) return error.Overflow;
        const add = @addWithOverflow(mul[0], digit);
        if (add[1] != 0) return error.Overflow;
        return add[0];
    }

    /// One more hex digit of a 16-bit group.
    fn parseHexDigit(x: u16, c: u8) IPv6ParseError!u16 {
        const digit = try std.fmt.charToDigit(c, 16);
        const mul = @mulWithOverflow(x, 16);
        if (mul[1] != 0) return error.Overflow;
        const add = @addWithOverflow(mul[0], digit);
        if (add[1] != 0) return error.Overflow;
        return add[0];
    }

    /// The dotted quad ending an IPv4-mapped address (`::ffff:1.2.3.4`),
    /// which starts after the last colon before `dot`.
    fn parseMappedIp4(result: *Ip6Address, buf: []const u8, dot: usize) IPv6ParseError!void {
        assert(dot < buf.len);
        // The caller saw "::", so a colon precedes the dot.
        const start_index = mem.lastIndexOfScalar(u8, buf[0..dot], ':').? + 1;
        const addr = (Ip4Address.parse(buf[start_index..], 0) catch {
            return error.InvalidIpv4Mapping;
        }).sa.addr;
        const ip_slice: *[16]u8 = result.sa.addr[0..];
        ip_slice[10] = 0xff;
        ip_slice[11] = 0xff;
        const ptr = mem.sliceAsBytes(@as(*const [1]u32, &addr)[0..]);
        ip_slice[12] = ptr[0];
        ip_slice[13] = ptr[1];
        ip_slice[14] = ptr[2];
        ip_slice[15] = ptr[3];
    }

    /// Stores the last group, and moves what followed a "::" (it was
    /// collected apart, in `ip_slice`) to the end of the address.
    fn parseLastGroup(result: *Ip6Address, ip_slice: *[16]u8, index_in: u8, x: u16) void {
        var index = index_in;
        assert(index <= 14);
        assert(index % 2 == 0);
        if (index == 14) {
            ip_slice[14] = @as(u8, @truncate(x >> 8));
            ip_slice[15] = @as(u8, @truncate(x));
        } else {
            ip_slice[index] = @as(u8, @truncate(x >> 8));
            index += 1;
            ip_slice[index] = @as(u8, @truncate(x));
            index += 1;
            @memcpy(result.sa.addr[16 - index ..][0..index], ip_slice[0..index]);
        }
    }

    pub fn getPort(self: Ip6Address) u16 {
        return mem.bigToNative(u16, self.sa.port);
    }

    pub fn getOsSockLen(self: Ip6Address) posix.socklen_t {
        _ = self;
        return @sizeOf(posix.sockaddr.in6);
    }
};
