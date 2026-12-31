//! Bridge between zbc and the type engine.
//! Re-exports TypeContext + TypeResolver for use by lib.zig / main.zig.

const engine = @import("type_engine");

pub const TypeContext = engine.TypeContext;
pub const TypeResolver = engine.TypeResolver;
pub const clearToolchainCacheForTesting = engine.clearToolchainCacheForTesting;

/// Call once on the main thread before spawning any worker threads.
/// Populates the process-global toolchain cache so workers never race on it.
pub fn warmToolchain(gpa: std.mem.Allocator, io: std.Io) void {
    _ = gpa;
    _ = engine.discoverToolchain(io);
}

/// Owns a TypeContext that may or may not be initialized.
/// Eliminates the `var ok = false; defer if (ok) x.deinit()` pattern.
pub const ManagedContext = struct {
    inner: TypeContext = undefined,
    initialized: bool = false,

    pub fn tryInit(self: *ManagedContext, gpa: std.mem.Allocator, io: std.Io) void {
        self.inner.init(gpa, io) catch return;
        self.initialized = true;
    }

    pub fn get(self: *ManagedContext) ?*TypeContext {
        return if (self.initialized) &self.inner else null;
    }

    pub fn deinit(self: *ManagedContext) void {
        if (self.initialized) self.inner.deinit();
    }
};

/// Owns a TypeResolver that may or may not be initialized.
pub const ManagedResolver = struct {
    inner: TypeResolver = undefined,
    initialized: bool = false,

    pub fn tryInit(
        self: *ManagedResolver,
        ctx: *TypeContext,
        gpa: std.mem.Allocator,
        path: []const u8,
        src: [:0]const u8,
    ) void {
        self.inner.init(ctx, gpa, path, src) catch return;
        self.initialized = true;
    }

    pub fn get(self: *ManagedResolver) ?*TypeResolver {
        return if (self.initialized) &self.inner else null;
    }

    pub fn deinit(self: *ManagedResolver) void {
        if (self.initialized) self.inner.deinit();
    }
};

const std = @import("std");

// ── Branch joins ─────────────────────────────────────────────────────

const JoinCase = struct {
    expr: []const u8,
    /// What Zig 0.17 gives for `@TypeOf(expr)`, or null when Zig rejects it,
    /// so that only the context can give a type, or when the engine cannot
    /// represent the result. The answer is then unknown.
    type: ?[]const u8,
};

const join_prelude =
    \\const E = error{A};
    \\const F = error{B};
    \\const S = struct { x: u8 };
    \\const K = enum { a, b, c };
    \\const A = struct {
    \\    c: bool, d: bool, k: K, xs: []u8,
    \\    n: ?u8, eu: E!u8, fu: F!u8, enu: E!?u8,
    \\    s: []const u8, m: []u8, z: [:0]const u8, os: ?[]const u8, oz: ?[:0]const u8, es: E![]const u8,
    \\    a2: *[2]u8, a3: *const [3]u8, a2z: *const [2:0]u8, oa2: ?*[2]u8, oa3: ?*[3]u8,
    \\    p: *u32, cp: *const u32, op: ?*u32, ocp: ?*const u32, om: ?[*]u32, cptr: [*c]u32,
    \\    st: S, ost: ?S, est: E!?S, ld: c_longdouble, ed: E!f64,
    \\};
    \\
;

const join_cases = [_]JoinCase{
    // Optional pointers to arrays of different lengths.
    .{ .expr = "switch (a.k) { .a => if (a.c) null else \"aa\", else => if (a.d) null else \"bbb\" }", .type = null },
    .{ .expr = "if (a.c) (if (a.d) null else \"aa\") else (if (a.d) null else \"bbb\")", .type = null },
    .{ .expr = "if (a.c) null else if (a.d) \"aa\" else \"bbb\"", .type = "?[:0]const u8" },
    .{ .expr = "if (a.c) (if (a.d) null else \"aa\") else \"bbb\"", .type = null },
    .{ .expr = "if (a.c) (if (a.d) error.A else \"aa\") else (if (a.d) null else \"bbb\")", .type = null },
    .{ .expr = "if (a.c) (if (a.d) error.A else a.oa2) else (if (a.d) error.A else a.oa3)", .type = null },
    .{ .expr = "if (a.c) a.oa2 else a.oa3", .type = null },
    .{ .expr = "if (a.c) a.oa2 else null", .type = "?*[2]u8" },
    // Arrays, slices and sentinels.
    .{ .expr = "if (a.c) \"aa\" else \"bbb\"", .type = "[:0]const u8" },
    .{ .expr = "if (a.c) \"aa\" else a.a3", .type = "[]const u8" },
    .{ .expr = "if (a.c) a.a2 else a.a2z", .type = "*const [2]u8" },
    .{ .expr = "if (a.c) a.a2 else a.z", .type = "[]const u8" },
    .{ .expr = "if (a.c) a.os else \"aa\"", .type = "?[]const u8" },
    .{ .expr = "if (a.c) \"aa\" else a.os", .type = "?[]const u8" },
    .{ .expr = "if (a.c) a.m else a.os", .type = "?[]const u8" },
    .{ .expr = "if (a.c) a.a2 else a.oz", .type = "?[]const u8" },
    // Pointers and optional pointers.
    .{ .expr = "if (a.c) a.op else a.ocp", .type = "?*const u32" },
    .{ .expr = "if (a.c) a.op else a.cp", .type = "?*const u32" },
    .{ .expr = "if (a.c) a.p else a.ocp", .type = "?*const u32" },
    .{ .expr = "if (a.c) a.cptr else null", .type = "[*c]u32" },
    .{ .expr = "if (a.c) a.cptr else a.op", .type = "[*c]u32" },
    .{ .expr = "if (a.c) a.op else a.om", .type = null },
    .{ .expr = "if (a.c) a.p else a.om", .type = null },
    .{ .expr = "if (a.c) a.op else a.os", .type = null },
    // Error unions around optionals.
    .{ .expr = "if (a.c) error.A else a.n", .type = "error{A}!?u8" },
    .{ .expr = "if (a.c) a.n else a.eu", .type = null },
    .{ .expr = "if (a.c) a.eu else null", .type = null },
    .{ .expr = "if (a.c) a.enu else null", .type = "error{A}!?u8" },
    .{ .expr = "if (a.c) a.est else null", .type = "error{A}!?S" },
    .{ .expr = "if (a.c) a.es else null", .type = null },
    // `undefined`, `noreturn` and comptime numbers.
    .{ .expr = "if (a.c) return else null", .type = "@TypeOf(null)" },
    .{ .expr = "if (a.c) undefined else a.op", .type = "?*u32" },
    .{ .expr = "if (a.c) unreachable else if (a.d) null else \"aa\"", .type = "?*const [2:0]u8" },
    .{ .expr = "if (a.c) (if (a.d) null else 1) else a.n", .type = null },
    .{ .expr = "if (a.c) 1 else a.st.x", .type = "u8" },
    // A tuple with comptime values, and a target-dependent float.
    .{ .expr = "if (a.c) null else &.{ 1, 2 }", .type = null },
    .{ .expr = "if (a.c) a.ld else a.ed", .type = null },
    // `orelse` and `catch`.
    .{ .expr = "a.n orelse 1", .type = "u8" },
    .{ .expr = "a.n orelse return", .type = "u8" },
    .{ .expr = "a.n orelse null", .type = "?u8" },
    .{ .expr = "a.n orelse error.A", .type = "error{A}!u8" },
    .{ .expr = "a.oa2 orelse a.oa3", .type = null },
    .{ .expr = "a.ost orelse S{ .x = 1 }", .type = "S" },
    .{ .expr = "a.os orelse &.{}", .type = "[]const u8" },
    .{ .expr = "a.eu catch 1", .type = "u8" },
    .{ .expr = "a.eu catch null", .type = "?u8" },
    .{ .expr = "a.eu catch |e| switch (e) { else => return }", .type = "u8" },
    .{ .expr = "a.eu catch a.fu", .type = "error{B}!u8" },
    // Labeled blocks and loops.
    .{ .expr = "b: { if (a.c) break :b null; break :b \"aa\"; }", .type = "?*const [2:0]u8" },
    .{ .expr = "b: { if (a.c) { break :b \"aa\"; } else if (a.d) break :b \"bbb\"; break :b null; }", .type = "?[:0]const u8" },
    .{ .expr = "l: switch (a.k) { .a => null, .b => break :l \"aa\", .c => continue :l .a }", .type = "?*const [2:0]u8" },
    .{ .expr = "for (a.xs) |x| { if (x == 1) break a.op; } else null", .type = "?*u32" },
    .{ .expr = "for (a.xs) |x| { if (x == 1) break \"aa\"; } else null", .type = "?*const [2:0]u8" },
    .{ .expr = "for (a.xs) |x| { if (x == 1) break x; } else unreachable", .type = "u8" },
    .{ .expr = "while (a.c) { if (a.d) break \"aa\"; } else \"bbb\"", .type = "[:0]const u8" },
    .{ .expr = "l: while (a.c) { while (a.d) { break :l a.st; } } else null", .type = "?S" },
};

test "joined branch types match @TypeOf" {
    const gpa = std.testing.allocator;
    const src: [:0]const u8 = comptime blk: {
        var text: []const u8 = join_prelude;
        for (join_cases) |case| text = text ++ "fn f(a: A) void { _ = @TypeOf(" ++ case.expr ++ "); }\n";
        break :blk text ++ "";
    };

    var ctx: ManagedContext = .{};
    ctx.tryInit(gpa, std.testing.io);
    defer ctx.deinit();
    var resolver: ManagedResolver = .{};
    resolver.tryInit(ctx.get().?, gpa, "/zbc-branch-joins.zig", src);
    defer resolver.deinit();
    const r = resolver.get().?;
    const tree = &r.handle.tree;
    try std.testing.expectEqual(0, tree.errors.len);

    var next: usize = 0;
    var failed: usize = 0;
    for (tree.nodes.items(.tag), 0..) |tag, i| {
        if (tag != .builtin_call_two) continue;
        const operand = tree.nodeData(@enumFromInt(i)).opt_node_and_opt_node[0].unwrap().?;
        const case = join_cases[next];
        next += 1;
        const joined = try r.analyser.resolveTypeOfNode(.of(operand, r.handle));
        const actual: ?[]const u8 = if (joined) |ty| switch (ty.data) {
            .either => null,
            else => try ty.stringifyTypeOf(&r.analyser, .{ .truncate_container_decls = true }),
        } else null;
        const same = if (case.type) |want| actual != null and std.mem.eql(u8, want, actual.?) else actual == null;
        if (same) continue;
        failed += 1;
        std.debug.print("{s}\n  expected {?s}, found {?s}\n", .{ case.expr, case.type, actual });
    }
    try std.testing.expectEqual(join_cases.len, next);
    try std.testing.expectEqual(0, failed);
}
