const std = @import("std");

// Linux requires explicit libc for std.c.recvmsg; tests use it everywhere.
const need_libc: ?bool = true;

/// What every group of steps needs.
const Ctx = struct {
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
    /// Library module — shared by all apps and exposed to downstream dependencies.
    lib_mod: *std.Build.Module,
    xev_mod: *std.Build.Module,
};

/// One installed app and its `run-*` step.
const App = struct {
    name: []const u8,
    path: []const u8,
    run_step: []const u8,
    description: []const u8,
    /// Forward `zig build run-x -- args` to the binary.
    passthru: bool = false,
};

// Zig 0.16 migration: in-progress Phase 2 — libxev now supports 0.16
// (upstream commit a82a04eabb46). event_loop.zig is back on the library
// surface; non-manual apps are being restored one canary at a time.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // libxev dependency (used by event-loop-based servers)
    const xev_dep = b.dependency("libxev", .{ .target = target, .optimize = optimize });

    const lib_mod = b.addModule("quic", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = need_libc,
        .imports = &.{.{ .name = "xev", .module = xev_dep.module("xev") }},
    });

    const ctx: Ctx = .{
        .b = b,
        .target = target,
        .optimize = optimize,
        .lib_mod = lib_mod,
        .xev_mod = xev_dep.module("xev"),
    };

    // Step order here is the order `zig build -l` lists them in.
    buildManualApps(ctx);
    buildCApi(ctx);
    buildEventLoopApps(ctx);
    const moq = buildMoqApps(ctx);
    buildWebTransportApps(ctx);
    const interop = buildInteropApps(ctx);
    buildInteropBundles(ctx, interop, moq);
    buildLbAndBench(ctx);
    buildBenches(ctx);
    buildBenchKqueue(ctx);
    buildTests(ctx);
    buildFuzz(ctx);
}

/// An app executable importing the library as `quic`.
fn buildExe(ctx: Ctx, name: []const u8, path: []const u8) *std.Build.Step.Compile {
    return ctx.b.addExecutable(.{
        .name = name,
        .root_module = ctx.b.createModule(.{
            .root_source_file = ctx.b.path(path),
            .target = ctx.target,
            .optimize = ctx.optimize,
            .link_libc = need_libc,
            .imports = &.{.{ .name = "quic", .module = ctx.lib_mod }},
        }),
    });
}

/// Install `exe` and add its run step, which installs everything first.
fn buildInstallAndRun(ctx: Ctx, exe: *std.Build.Step.Compile, app: App) void {
    const b = ctx.b;
    b.installArtifact(exe);
    const run = b.addRunArtifact(exe);
    run.step.dependOn(b.getInstallStep());
    if (app.passthru) run.addPassthruArgs();
    b.step(app.run_step, app.description).dependOn(&run.step);
}

fn buildApp(ctx: Ctx, app: App) *std.Build.Step.Compile {
    const exe = buildExe(ctx, app.name, app.path);
    buildInstallAndRun(ctx, exe, app);
    return exe;
}

/// Phase 1 apps: self-contained apps that manage their own socket
/// + event loop (no libxev).
fn buildManualApps(ctx: Ctx) void {
    _ = buildApp(ctx, .{
        .name = "interop-client-manual",
        .path = "apps/interop_client_manual.zig",
        .run_step = "run-interop-client-manual",
        .description = "Run interop runner client (manual event loop)",
        .passthru = true,
    });
    _ = buildApp(ctx, .{
        .name = "interop-server-manual",
        .path = "apps/interop_server_manual.zig",
        .run_step = "run-interop-server-manual",
        .description = "Run interop runner server (manual event loop)",
    });
    _ = buildApp(ctx, .{
        .name = "wt-browser-server-manual",
        .path = "apps/wt_browser_server_manual.zig",
        .run_step = "run-wt-browser-server-manual",
        .description = "Run WebTransport browser server (manual event loop)",
    });
}

/// C API shared library
fn buildCApi(ctx: Ctx) void {
    const b = ctx.b;
    const lib_shared = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "quic-zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_api.zig"),
            .target = ctx.target,
            .optimize = ctx.optimize,
            .link_libc = need_libc,
            .imports = &.{.{ .name = "quic", .module = ctx.lib_mod }},
        }),
    });
    const lib_install = b.addInstallArtifact(lib_shared, .{});
    b.step("lib", "Build C API shared library").dependOn(&lib_install.step);
}

// ── Event-loop-based apps ─────────────────────────────────────────────
fn buildEventLoopApps(ctx: Ctx) void {
    const b = ctx.b;
    const apps = [_]App{
        .{ .name = "server", .path = "apps/server.zig", .run_step = "run-server", .description = "Run QUIC server" },
        .{ .name = "client", .path = "apps/client.zig", .run_step = "run-client", .description = "Run QUIC client", .passthru = true },
        .{ .name = "h3-client", .path = "apps/h3_client.zig", .run_step = "run-h3-client", .description = "Run H3 client", .passthru = true },
        .{ .name = "quic-server", .path = "apps/quic_server.zig", .run_step = "run-quic-server", .description = "Run raw QUIC echo server" },
        .{ .name = "tls-echo-server", .path = "apps/tls_echo_server.zig", .run_step = "run-tls-echo-server", .description = "Run the TLS 1.3 over TCP echo / HTTP server", .passthru = true },
        .{ .name = "quic-client", .path = "apps/quic_client.zig", .run_step = "run-quic-client", .description = "Run raw QUIC echo client", .passthru = true },
        .{ .name = "wt-server", .path = "apps/wt_server.zig", .run_step = "run-wt-server", .description = "Run WebTransport server" },
        .{ .name = "wt-client", .path = "apps/wt_client.zig", .run_step = "run-wt-client", .description = "Run WebTransport client" },
        .{ .name = "wt-browser-server", .path = "apps/wt_browser_server.zig", .run_step = "run-wt-browser-server", .description = "Run WebTransport browser server" },
    };
    for (apps) |app| _ = buildApp(ctx, app);

    const exe_ws_echo = buildApp(ctx, .{
        .name = "ws-echo-server",
        .path = "apps/ws_echo_server.zig",
        .run_step = "run-ws-echo-server",
        .description = "Run WebSocket + WebTransport echo server",
        .passthru = true,
    });
    // Just this binary, for tools/autobahn.sh: a full install is most of a CI run.
    b.step("ws-echo-server", "Build only ws-echo-server").dependOn(&b.addInstallArtifact(exe_ws_echo, .{}).step);
}

/// The MoQ binaries the interop images ship.
const MoqExes = struct {
    relay: *std.Build.Step.Compile,
    test_client: *std.Build.Step.Compile,
};

fn buildMoqApps(ctx: Ctx) MoqExes {
    const relay = buildApp(ctx, .{
        .name = "moq-relay",
        .path = "apps/moq_relay.zig",
        .run_step = "run-moq-relay",
        .description = "Run MoQ Transport relay (WebTransport and QUIC, plus the browser demos)",
        .passthru = true,
    });
    const apps = [_]App{
        .{ .name = "moq-server", .path = "apps/moq_server.zig", .run_step = "run-moq-server", .description = "Run MoQ Transport server (raw QUIC)", .passthru = true },
        .{ .name = "moq-lite", .path = "apps/moq_lite.zig", .run_step = "run-moq-lite", .description = "Run the moq-lite client", .passthru = true },
        .{ .name = "moq-lite-relay", .path = "apps/moq_lite_relay.zig", .run_step = "run-moq-lite-relay", .description = "Run the moq-lite relay", .passthru = true },
    };
    for (apps) |app| _ = buildApp(ctx, app);
    const test_client = buildApp(ctx, .{
        .name = "moq-test-client",
        .path = "apps/moq_test_client.zig",
        .run_step = "run-moq-test-client",
        .description = "Run the MoQ interop test client",
        .passthru = true,
    });
    _ = buildApp(ctx, .{
        .name = "moq-client",
        .path = "apps/moq_client.zig",
        .run_step = "run-moq-client",
        .description = "Run MoQ Transport client (raw QUIC)",
        .passthru = true,
    });
    return .{ .relay = relay, .test_client = test_client };
}

fn buildWebTransportApps(ctx: Ctx) void {
    const b = ctx.b;
    _ = buildApp(ctx, .{
        .name = "wt-echo-server",
        .path = "apps/wt_echo_server.zig",
        .run_step = "run-wt-echo-server",
        .description = "Run WebTransport echo server",
        .passthru = true,
    });
    _ = buildApp(ctx, .{
        .name = "wpt-server",
        .path = "apps/wpt_server.zig",
        .run_step = "run-wpt-server",
        .description = "Run WPT WebTransport test server",
        .passthru = true,
    });

    const exe_wpt_client = buildExe(ctx, "wpt-client", "apps/wpt_client.zig");
    // The scenario manifest is shared with the browser runner, so it is read
    // from its own directory rather than copied next to the app.
    exe_wpt_client.root_module.addAnonymousImport("conformance_scenarios", .{
        .root_source_file = b.path("interop/conformance/scenarios.json"),
    });
    buildInstallAndRun(ctx, exe_wpt_client, .{
        .name = "wpt-client",
        .path = "apps/wpt_client.zig",
        .run_step = "run-wpt-client",
        .description = "Run the WebTransport conformance client",
        .passthru = true,
    });
}

/// The four binaries the interop image ships.
const InteropExes = [4]*std.Build.Step.Compile;

fn buildInteropApps(ctx: Ctx) InteropExes {
    const apps = [4]App{
        .{ .name = "interop-server", .path = "apps/interop_server.zig", .run_step = "run-interop-server", .description = "Run interop runner server" },
        .{ .name = "interop-client", .path = "apps/interop_client.zig", .run_step = "run-interop-client", .description = "Run interop runner client", .passthru = true },
        .{ .name = "interop-wt-server", .path = "apps/interop_wt_server.zig", .run_step = "run-interop-wt-server", .description = "Run interop runner WebTransport server" },
        .{ .name = "interop-wt-client", .path = "apps/interop_wt_client.zig", .run_step = "run-interop-wt-client", .description = "Run interop runner WebTransport client" },
    };
    var exes: InteropExes = undefined;
    for (apps, &exes) |app, *exe| exe.* = buildApp(ctx, app);
    return exes;
}

fn buildInteropBundles(ctx: Ctx, interop: InteropExes, moq: MoqExes) void {
    const b = ctx.b;
    // The interop docker image needs these four and nothing else. Building the
    // default step there compiles all 24 apps, which is most of the image's
    // ~18 minute ReleaseSafe build.
    {
        const step = b.step("interop", "Build only the binaries the interop image ships");
        for (interop) |exe| step.dependOn(&b.addInstallArtifact(exe, .{}).step);
    }

    // Same idea for the MoQ interop image, which ships only the test client.
    {
        const step = b.step("moq-interop", "Build only the binaries the MoQ interop images ship");
        step.dependOn(&b.addInstallArtifact(moq.test_client, .{}).step);
        step.dependOn(&b.addInstallArtifact(moq.relay, .{}).step);
    }
}

fn buildLbAndBench(ctx: Ctx) void {
    _ = buildApp(ctx, .{
        .name = "quic-lb",
        .path = "apps/quic_lb.zig",
        .run_step = "run-quic-lb",
        .description = "Run QUIC load balancer",
        .passthru = true,
    });
    _ = buildApp(ctx, .{
        .name = "bench",
        .path = "apps/bench.zig",
        .run_step = "run-bench",
        .description = "Run benchmark client",
        .passthru = true,
    });
}

fn buildBenches(ctx: Ctx) void {
    const b = ctx.b;
    const target = ctx.target;

    // Crypto microbench — the primitives a handshake spends its time in.
    const exe_bench_crypto = buildExe(ctx, "bench-crypto", "tools/bench_crypto.zig");
    const run_bench_crypto = b.addRunArtifact(exe_bench_crypto);
    run_bench_crypto.addPassthruArgs();
    b.step("bench-crypto", "Benchmark the handshake's crypto primitives").dependOn(&run_bench_crypto.step);

    // In-process connection bench. It needs the virtual clock only test builds
    // have, so it's a test binary, and always ReleaseFast.
    const bench_quic = b.addTest(.{
        .name = "bench-quic",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/bench_quic.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .link_libc = need_libc,
            .imports = &.{.{ .name = "quic", .module = b.createModule(.{
                .root_source_file = b.path("src/lib.zig"),
                .target = target,
                .optimize = .ReleaseFast,
                .link_libc = need_libc,
                .imports = &.{.{ .name = "xev", .module = b.dependency("libxev", .{
                    .target = target,
                    .optimize = .ReleaseFast,
                }).module("xev") }},
            }) }},
        }),
    });
    // Run plainly: the test runner protocol would take its stdout.
    const run_bench_quic = std.Build.Step.Run.create(b, "run bench-quic");
    run_bench_quic.addArtifactArg(bench_quic);
    b.step("bench-quic", "Benchmark a connection's CPU cost per round of traffic, in process").dependOn(&run_bench_quic.step);

    // Codec microbench — pure CPU (parse/serialize loops), no sockets.
    // Used to track perf of the fixedBufferStream shim vs. std.Io native.
    _ = buildApp(ctx, .{
        .name = "bench-codec",
        .path = "apps/bench_codec.zig",
        .run_step = "run-bench-codec",
        .description = "Run codec microbench",
    });
}

/// kqueue latency benchmark (raw kqueue vs libxev) — macOS/BSD only
fn buildBenchKqueue(ctx: Ctx) void {
    const b = ctx.b;
    const os = ctx.target.result.os.tag;
    if (os != .macos and os != .freebsd) return;

    const exe_bench_kq = b.addExecutable(.{
        .name = "bench-kqueue",
        .root_module = b.createModule(.{
            .root_source_file = b.path("apps/bench_kqueue.zig"),
            .target = ctx.target,
            .optimize = ctx.optimize,
            .link_libc = need_libc,
            .imports = &.{
                .{ .name = "quic", .module = ctx.lib_mod },
                .{ .name = "xev", .module = ctx.xev_mod },
            },
        }),
    });
    buildInstallAndRun(ctx, exe_bench_kq, .{
        .name = "bench-kqueue",
        .path = "apps/bench_kqueue.zig",
        .run_step = "run-bench-kqueue",
        .description = "Run kqueue latency benchmark",
    });
}

fn buildTests(ctx: Ctx) void {
    const b = ctx.b;
    const test_filters = b.option([]const []const u8, "test-filter", "Run only tests whose name contains this") orelse &.{};
    const exe_tests = b.addTest(.{
        .filters = test_filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/test_all.zig"),
            .target = ctx.target,
            .optimize = ctx.optimize,
            .link_libc = need_libc,
            .imports = &.{.{ .name = "xev", .module = ctx.xev_mod }},
        }),
    });
    const run_tests = b.addRunArtifact(exe_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
    // Built against the `quic` module, so tested apart: the relays' routing,
    // the MoQ test client's verdicts and the C API.
    for ([_][]const u8{ "apps/moq_relay.zig", "apps/moq_lite_relay.zig", "apps/moq_test_client.zig", "src/c_api.zig" }) |app| {
        const app_tests = b.addTest(.{
            .filters = test_filters,
            .root_module = b.createModule(.{
                .root_source_file = b.path(app),
                .target = ctx.target,
                .optimize = ctx.optimize,
                .link_libc = need_libc,
                .imports = &.{.{ .name = "quic", .module = ctx.lib_mod }},
            }),
        });
        test_step.dependOn(&b.addRunArtifact(app_tests).step);
    }
}

/// Fuzz tests (smoke test: zig build fuzz)
fn buildFuzz(ctx: Ctx) void {
    const b = ctx.b;
    const exe_fuzz = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/fuzz.zig"),
            .target = ctx.target,
            .optimize = ctx.optimize,
            .link_libc = need_libc,
        }),
    });
    const run_fuzz = b.addRunArtifact(exe_fuzz);
    b.step("fuzz", "Run fuzz tests").dependOn(&run_fuzz.step);
}
