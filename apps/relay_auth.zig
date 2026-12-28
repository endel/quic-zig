//! Who may publish what through the MoQ relays: a file of tokens, each with a
//! namespace it may publish under, or anyone.
//!
//!     # token                            namespace
//!     3b1f9c2ae07d4f6d8a5b9c0e1f2a3b4c   live/alice
//!     9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a   *
//!
//! A namespace stands for all that lies beneath it, `*` for every one. Its
//! fields are written as the relay's log has them: `%2F` is a slash that
//! belongs to one, and `%20` a space.

const std = @import("std");
const quic = @import("quic");
const sys = quic.sys;
const testing = std.testing;
const flattenNamespace = quic.moq.wire.flattenNamespace;
const Digest = [std.crypto.hash.sha2.Sha256.digest_length]u8;

/// The longest namespace the relays keep, as its key.
const MAX_KEY = 256;
const MAX_FILE = 1 << 20;

/// What the command line says of it, which has to say something: a relay that
/// started open for want of a flag would be one nobody meant to run.
pub const Choice = struct {
    file: ?[]const u8 = null,
    open: bool = false,

    pub const usage = "say who may publish: --auth FILE, for the tokens FILE lists, or --open, for anyone";

    /// Whether `arg` was one of these. `args` has what follows it.
    pub fn take(self: *Choice, arg: []const u8, args: anytype) bool {
        if (std.mem.eql(u8, arg, "--open")) {
            self.open = true;
        } else if (std.mem.eql(u8, arg, "--auth")) {
            self.file = args.next() orelse "";
        } else return false;
        return true;
    }

    /// For the relay's first lines, once it has started.
    pub fn print(self: Choice) void {
        if (self.file) |path| {
            std.debug.print("Publishing takes a token of {s}\n", .{path});
        } else std.debug.print("Anyone may publish (--open)\n", .{});
    }

    /// The file's grants, or null where anyone may publish. What is wrong is
    /// printed: the error is for the exit code.
    pub fn grants(self: Choice, alloc: std.mem.Allocator) !?Grants {
        const path = self.file orelse if (self.open) return null else "";
        if (path.len == 0 or self.open) {
            std.debug.print("{s}\n", .{usage});
            return error.NoChoice;
        }
        const text = sys.readFileAlloc(alloc, path, MAX_FILE) catch |e| {
            std.debug.print("--auth {s}: {t}\n", .{ path, e });
            return e;
        };
        defer {
            std.crypto.secureZero(u8, text);
            alloc.free(text);
        }
        var problem: Problem = .{};
        return Grants.parse(alloc, text, &problem) catch |e| {
            if (e == error.Invalid) std.debug.print("--auth {s}, line {d}: {s}\n", .{ path, problem.line, problem.what });
            return e;
        };
    }
};

/// Why a file was refused. Never quotes it: what looks wrong may be a token.
pub const Problem = struct { line: usize = 0, what: []const u8 = "" };

/// A token of the file, by its place there.
pub const Holder = u16;

/// The tokens of the file a client has shown for all of its session.
pub const Held = struct {
    tokens: [quic.moq.message.AuthTokens.MAX]Holder = undefined,
    len: usize = 0,

    pub fn add(self: *Held, who: Holder) void {
        if (self.len == self.tokens.len) return; // no SETUP has more
        self.tokens[self.len] = who;
        self.len += 1;
    }

    pub fn allows(self: *const Held, g: *const Grants, key: []const u8) bool {
        for (self.tokens[0..self.len]) |who| if (g.allows(who, key)) return true;
        return false;
    }
};

pub const Grants = struct {
    arena: std.heap.ArenaAllocator,
    /// The keys (`flattenNamespace`) each token may publish under, by the
    /// token's digest: the tokens themselves aren't kept.
    tokens: std.AutoArrayHashMapUnmanaged(Digest, std.ArrayList([]const u8)) = .empty,

    pub fn parse(alloc: std.mem.Allocator, text: []const u8, problem: *Problem) error{ Invalid, OutOfMemory }!Grants {
        var self: Grants = .{ .arena = .init(alloc) };
        errdefer self.deinit();
        const a = self.arena.allocator();
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |raw| {
            problem.line += 1;
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            var columns = std.mem.tokenizeAny(u8, line, " \t");
            const token = columns.next().?;
            const namespace = columns.next() orelse return refuse(problem, "a token needs the namespace it may publish under");
            if (columns.next() != null) return refuse(problem, "one token and one namespace to a line");
            const key = try keyOf(a, namespace, problem);
            const of = try self.tokens.getOrPutValue(a, digest(token), .empty);
            if (of.index > std.math.maxInt(Holder)) return refuse(problem, "too many tokens");
            try of.value_ptr.append(a, key);
        }
        if (self.tokens.count() == 0) return refuse(problem, "nobody could publish: no token before the end");
        return self;
    }

    pub fn deinit(self: *Grants) void {
        self.arena.deinit();
    }

    /// Null for a token the file doesn't have.
    pub fn holder(self: *const Grants, token: []const u8) ?Holder {
        return @intCast(self.tokens.getIndex(digest(token)) orelse return null);
    }

    /// Whose a moq-lite session at `path` is, by the `?jwt=` there: moq-lite
    /// has no message for a token, so moq-dev's tools put it in the URL. Null
    /// where there is none, or an empty one.
    pub fn holderOf(self: *const Grants, path: []const u8) error{UnknownToken}!?Holder {
        const query = std.mem.indexOfScalar(u8, path, '?') orelse return null;
        var params = std.mem.splitScalar(u8, path[query + 1 ..], '&');
        while (params.next()) |param| {
            const value = std.mem.cutPrefix(u8, param, "jwt=") orelse continue;
            if (value.len == 0) continue;
            var buf: [4096]u8 = undefined;
            if (value.len > buf.len) return error.UnknownToken;
            @memcpy(buf[0..value.len], value);
            const token = unescape(buf[0..value.len]) orelse return error.UnknownToken;
            return self.holder(token) orelse error.UnknownToken;
        }
        return null;
    }

    pub fn allows(self: *const Grants, who: Holder, key: []const u8) bool {
        for (self.tokens.values()[who].items) |prefix| if (std.mem.startsWith(u8, key, prefix)) return true;
        return false;
    }

    /// `allows`, for a moq-lite path.
    pub fn allowsPath(self: *const Grants, who: Holder, path: []const u8) bool {
        var parts: [MAX_KEY][]const u8 = undefined;
        var n: usize = 0;
        var fields = std.mem.splitScalar(u8, path, '/');
        while (fields.next()) |f| : (n += 1) {
            if (n == parts.len) return false;
            parts[n] = f;
        }
        var buf: [3 * MAX_KEY + 1]u8 = undefined;
        const len = flattenNamespace(parts[0..n], &buf) orelse return false;
        return self.allows(who, buf[0..len]);
    }

    fn digest(token: []const u8) Digest {
        var d: Digest = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &d, .{});
        return d;
    }

    fn refuse(problem: *Problem, what: []const u8) error{Invalid} {
        problem.what = what;
        return error.Invalid;
    }

    fn keyOf(a: std.mem.Allocator, namespace: []const u8, problem: *Problem) error{ Invalid, OutOfMemory }![]const u8 {
        if (std.mem.eql(u8, namespace, "*")) return "";
        const text = try a.dupe(u8, if (std.mem.endsWith(u8, namespace, "/")) namespace[0 .. namespace.len - 1] else namespace);
        var parts: [quic.moq.wire.MAX_TUPLE_PARTS][]const u8 = undefined;
        var n: usize = 0;
        var fields = std.mem.splitScalar(u8, text, '/');
        while (fields.next()) |f| : (n += 1) {
            if (n == parts.len) return refuse(problem, "the namespace has too many fields");
            if (f.len == 0) return refuse(problem, "a field of the namespace is empty");
            parts[n] = unescape(@constCast(f)) orelse return refuse(problem, "a % in the namespace takes two hex digits");
        }
        const key = try a.alloc(u8, MAX_KEY);
        const len = flattenNamespace(parts[0..n], key) orelse return refuse(problem, "the namespace is too long");
        return key[0..len];
    }

    fn unescape(field: []u8) ?[]const u8 {
        var len: usize = 0;
        var i: usize = 0;
        while (i < field.len) : (len += 1) {
            if (field[i] != '%') {
                field[len] = field[i];
                i += 1;
                continue;
            }
            if (i + 3 > field.len) return null;
            field[len] = std.fmt.parseInt(u8, field[i + 1 ..][0..2], 16) catch return null;
            i += 3;
        }
        return field[0..len];
    }
};

fn grantsOf(text: []const u8) !Grants {
    var problem: Problem = .{};
    return Grants.parse(testing.allocator, text, &problem);
}

fn keyFor(buf: []u8, parts: []const []const u8) []const u8 {
    return buf[0..flattenNamespace(parts, buf).?];
}

test "a token may publish under its own namespaces, and no other" {
    var g = try grantsOf("# who may publish what\n" ++
        "alices-token   live/alice\n" ++
        "alices-token   live/shared/alice/\r\n" ++
        "\n" ++
        "\tbobs-token\tlive/bob  \n" ++
        "admins-token   *\n" ++
        "odd            a%2Fb/50%25/two%20words");
    defer g.deinit();
    try testing.expectEqual(@as(?Holder, null), g.holder("somebody"));
    try testing.expectEqual(@as(?Holder, null), g.holder(""));
    try testing.expectEqual(@as(?Holder, null), g.holder("alices-toke"));
    const Case = struct { []const u8, []const []const u8, bool };
    for ([_]Case{
        .{ "alices-token", &.{ "live", "alice" }, true },
        .{ "alices-token", &.{ "live", "alice", "camera" }, true },
        .{ "alices-token", &.{ "live", "shared", "alice" }, true },
        .{ "alices-token", &.{ "live", "shared" }, false },
        // Not a field that only begins alike, nor what holds the namespace.
        .{ "alices-token", &.{ "live", "alice2" }, false },
        .{ "alices-token", &.{"live"}, false },
        .{ "alices-token", &.{"live/alice"}, false },
        .{ "alices-token", &.{ "live", "bob" }, false },
        .{ "bobs-token", &.{ "live", "bob" }, true },
        .{ "bobs-token", &.{ "live", "alice" }, false },
        .{ "admins-token", &.{ "anything", "at all" }, true },
        .{ "odd", &.{ "a/b", "50%", "two words" }, true },
        .{ "odd", &.{ "a", "b", "50%", "two words" }, false },
    }) |case| {
        const token, const parts, const allowed = case;
        var buf: [MAX_KEY]u8 = undefined;
        try testing.expectEqual(allowed, g.allows(g.holder(token).?, keyFor(&buf, parts)));
    }
}

test "a moq-lite path is held to the same namespaces" {
    var g = try grantsOf("t live/alice\nall *\np 50%25");
    defer g.deinit();
    const t = g.holder("t").?;
    for ([_][]const u8{ "live/alice", "live/alice/cam" }) |path| try testing.expect(g.allowsPath(t, path));
    for ([_][]const u8{ "", "live", "live/alice2", "live/bob", "/live/alice", "live//alice", "live%2Falice" }) |path|
        try testing.expect(!g.allowsPath(t, path));
    try testing.expect(g.allowsPath(g.holder("all").?, ""));
    try testing.expect(g.allowsPath(g.holder("p").?, "50%/x"));
}

test "a file that doesn't say who may publish what is refused, by the line and without quoting it" {
    const Case = struct { []const u8, usize };
    const long = "t " ++ @as([MAX_KEY]u8, @splat('n'));
    const deep: [33][2]u8 = @splat("n/".*);
    for ([_]Case{
        .{ "", 1 },
        .{ "# nobody yet\n", 2 },
        .{ "t live\nsecret\n", 2 },
        .{ "\n\nsecret live bob\n", 3 },
        .{ "secret live//bob", 1 },
        .{ "secret /", 1 },
        .{ "secret /live", 1 },
        .{ "secret live%2", 1 },
        .{ "secret live%zz", 1 },
        .{ long, 1 },
        .{ "t " ++ comptime std.mem.asBytes(&deep), 1 },
    }) |case| {
        var problem: Problem = .{};
        try testing.expectError(error.Invalid, Grants.parse(testing.allocator, case[0], &problem));
        try testing.expectEqual(case[1], problem.line);
        try testing.expect(problem.what.len > 0 and std.mem.indexOf(u8, problem.what, "secret") == null);
    }
}

test "running out of memory over the file leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            var problem: Problem = .{};
            var g = try Grants.parse(alloc, "a live/alice\na live/x\nb *\n", &problem);
            g.deinit();
        }
    }.run, .{});
}

/// What follows an option on the command line.
const Args = struct {
    rest: []const []const u8,

    fn next(self: *Args) ?[]const u8 {
        if (self.rest.len == 0) return null;
        defer self.rest = self.rest[1..];
        return self.rest[0];
    }
};

fn chosen(line: []const []const u8) !?Grants {
    var args: Args = .{ .rest = line };
    var choice: Choice = .{};
    while (args.next()) |arg| _ = choice.take(arg, &args);
    return choice.grants(testing.allocator);
}

test "the command line has to say who may publish, once" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&buf, ".zig-cache/tmp/{s}/tokens", .{tmp.sub_path});
    const f = try sys.createFile(path);
    try f.writeAll("t live\n");
    f.close();

    try testing.expectEqual(null, try chosen(&.{ "--port", "1", "--open" }));
    var g = (try chosen(&.{ "--auth", path })).?;
    defer g.deinit();
    try testing.expect(g.holder("t") != null);

    try testing.expectError(error.NoChoice, chosen(&.{}));
    try testing.expectError(error.NoChoice, chosen(&.{ "--auht", path }));
    try testing.expectError(error.NoChoice, chosen(&.{ "--open", "--auth", path }));
    try testing.expectError(error.FileNotFound, chosen(&.{ "--auth", "--open" }));
    try testing.expectError(error.NoChoice, chosen(&.{"--auth"}));
}
