//! The files the WebTransport interop endpoints serve and save. A session's
//! path names the directory and a request the file in it: both are the peer's.

const std = @import("std");
const lib = @import("quic");
const sys = lib.sys;
const testing = std.testing;

const MAX_FILE_SIZE: usize = 4 * 1024 * 1024; // 4MB
/// What may wait for one peer before it is refused more files: an answer
/// holds its whole file until the peer has it.
pub const max_unsent = 16 * 1024 * 1024;
const PathBuf = [std.fs.max_path_bytes]u8;

/// The path of `name` in `endpoint` under `root`, refused if it would leave
/// `root` or not fit in `out`.
fn resolve(out: *PathBuf, root: []const u8, endpoint: []const u8, name: []const u8) ![]const u8 {
    var buf: PathBuf = undefined;
    const request = std.fmt.bufPrint(&buf, "{s}/{s}", .{ endpoint, name }) catch return error.BadPathName;
    return lib.h0.resolvePath(out, root, request) orelse error.BadPathName;
}

pub fn read(alloc: std.mem.Allocator, root: []const u8, endpoint: []const u8, name: []const u8) ![]u8 {
    var buf: PathBuf = undefined;
    return sys.readFileAlloc(alloc, try resolve(&buf, root, endpoint, name), MAX_FILE_SIZE);
}

pub fn exists(root: []const u8, endpoint: []const u8, name: []const u8) bool {
    var buf: PathBuf = undefined;
    const f = sys.openFileRead(resolve(&buf, root, endpoint, name) catch return false) catch return false;
    f.close();
    return true;
}

/// Creates the endpoint's directory if it isn't there yet.
pub fn save(root: []const u8, endpoint: []const u8, name: []const u8, data: []const u8) !void {
    var buf: PathBuf = undefined;
    const path = try resolve(&buf, root, endpoint, name);
    if (std.fs.path.dirname(path)) |dir| sys.makeDir(dir) catch {};

    const file = try sys.createFile(path);
    defer file.close();
    try file.writeAll(data);
    std.log.info("saved {s} ({d} bytes)", .{ path, data.len });
}

test "a file is saved in its endpoint's directory and served from there" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [64]u8 = undefined;
    const root = try std.fmt.bufPrint(&buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    // The runner's names are slugs; a CONNECT path starts with a slash.
    try testing.expect(!exists(root, "/calm-red-fox", "wise-owl"));
    try save(root, "/calm-red-fox", "wise-owl", "data");
    try testing.expect(exists(root, "calm-red-fox", "wise-owl"));
    try save(root, "", "negotiated_protocol.txt", "data");
    for ([_][2][]const u8{ .{ "calm-red-fox", "wise-owl" }, .{ "", "negotiated_protocol.txt" } }) |f| {
        const data = try read(testing.allocator, root, f[0], f[1]);
        defer testing.allocator.free(data);
        try testing.expectEqualStrings("data", data);
    }
}

test "a name that leaves the root, or that no path can hold, is refused" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [64]u8 = undefined;
    const root = try std.fmt.bufPrint(&buf, ".zig-cache/tmp/{s}/www", .{tmp.sub_path});
    const outside = root[0 .. root.len - "/www".len];
    try save(outside, "", "priv.key", "secret");
    try save(outside, "www", "page", "");

    const long: [std.fs.max_path_bytes]u8 = @splat('a');
    for ([_][2][]const u8{
        .{ "", "../priv.key" },
        .{ "..", "priv.key" },
        .{ "./..", "priv.key" },
        .{ "ep", &long },
        .{ &long, "page" },
    }) |f| {
        try testing.expectError(error.BadPathName, read(testing.allocator, root, f[0], f[1]));
        try testing.expectError(error.BadPathName, save(root, f[0], f[1], ""));
        try testing.expect(!exists(root, f[0], f[1]));
    }
}
