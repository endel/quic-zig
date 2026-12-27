//! What the browser-facing programs read from `interop/` unless told otherwise.

const std = @import("std");
const sys = @import("quic").sys;

/// The pages `wt-browser-server` and `moq-relay` serve, to anyone who asks:
/// nothing in here is private.
pub const static_dir = "interop/browser";

/// The short-lived pair `interop/browser/generate-cert.sh` makes.
pub const cert_path = "interop/certs/browser/server.crt";
pub const key_path = "interop/certs/browser/server.key";

/// Says where a certificate comes from, if there is none at `path`.
pub fn hintIfMissing(path: []const u8) void {
    if (sys.openFileRead(path)) |f| return f.close() else |err| if (err != error.FileNotFound) return;
    std.debug.print(
        \\No certificate at {s}. interop/browser/generate-cert.sh makes a pair
        \\in interop/certs/browser; move one made earlier there from interop/browser/certs.
        \\
    , .{path});
}

test "the default certificate and key are not among the pages served" {
    for ([_][]const u8{ cert_path, key_path }) |path| {
        try std.testing.expect(!std.mem.startsWith(u8, path, static_dir ++ "/"));
    }
}
