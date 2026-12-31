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
    \\fn inferred(x: u8) !u8 { return if (x == 0) error.B else x; }
    \\const K = enum { a, b, c };
    \\const A = struct {
    \\    c: bool, d: bool, k: K, xs: []u8,
    \\    n: ?u8, eu: E!u8, fu: F!u8, enu: E!?u8,
    \\    s: []const u8, m: []u8, z: [:0]const u8, os: ?[]const u8, oz: ?[:0]const u8, es: E![]const u8,
    \\    a2: *[2]u8, a3: *const [3]u8, a2z: *const [2:0]u8, oa2: ?*[2]u8, oa3: ?*[3]u8,
    \\    p: *u32, cp: *const u32, op: ?*u32, ocp: ?*const u32, om: ?[*]u32, cptr: [*c]u32,
    \\    st: S, ost: ?S, est: E!?S, ld: c_longdouble, ed: E!f64,
    \\    ps: *S, pcs: *const S, ops: ?*S, eps: E!*S, epcs: E!*const S, ep: E!*u32,
    \\    m1: [*]u8, mz: [*:0]const u8, fp: *const fn () void, ofp: ?*const fn () void,
    \\    pp2: *[2]?*u8, pp3: *[3]?*u8, pp3z: *const [3:null]?*const u8,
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
    .{ .expr = "if (a.c) @as([]const ?*[2]u8, &.{}) else @as([]const ?*const [3]u8, &.{})", .type = null },
    .{ .expr = "if (a.c) a.z else a.a2", .type = "[]const u8" },
    .{ .expr = "if (a.c) a.m else a.z", .type = "[]const u8" },
    .{ .expr = "if (a.c) a.m1 else a.mz", .type = "[*]const u8" },
    .{ .expr = "if (a.c) a.pp3 else a.pp3z", .type = "*const [3]?*const u8" },
    .{ .expr = "if (a.c) a.pp2 else a.pp3z", .type = "[]const ?*const u8" },
    // Pointers to a container keep the const of either side.
    .{ .expr = "if (a.c) a.ps else a.pcs", .type = "*const S" },
    .{ .expr = "b: { if (a.c) break :b a.ps; break :b a.pcs; }", .type = "*const S" },
    .{ .expr = "if (a.c) a.pcs else a.ops", .type = "?*const S" },
    .{ .expr = "if (a.c) a.eps else a.epcs", .type = "error{A}!*const S" },
    .{ .expr = "a.ops orelse a.pcs", .type = "*const S" },
    // Error unions around optionals.
    .{ .expr = "if (a.c) a.ep else a.op", .type = "error{A}!?*u32" },
    .{ .expr = "if (a.c) error.A else a.n", .type = "error{A}!?u8" },
    .{ .expr = "if (a.c) a.n else a.eu", .type = null },
    .{ .expr = "if (a.c) a.eu else null", .type = null },
    .{ .expr = "if (a.c) a.enu else null", .type = "error{A}!?u8" },
    .{ .expr = "if (a.c) a.est else null", .type = "error{A}!?S" },
    .{ .expr = "if (a.c) a.es else null", .type = null },
    // Zig names the errors, `error{A,B}`; the engine keeps the set inferred.
    .{ .expr = "if (a.c) inferred(1) else a.eu", .type = "!u8" },
    .{ .expr = "if (a.c) inferred(1) else error.A", .type = "!u8" },
    // `undefined`, `noreturn` and comptime numbers.
    .{ .expr = "if (a.c) return else null", .type = "@TypeOf(null)" },
    .{ .expr = "if (a.c) undefined else a.op", .type = "?*u32" },
    .{ .expr = "if (a.c) unreachable else if (a.d) null else \"aa\"", .type = "?*const [2:0]u8" },
    .{ .expr = "if (a.c) (if (a.d) null else 1) else a.n", .type = null },
    .{ .expr = "if (a.c) 1 else a.st.x", .type = "u8" },
    // A tuple with comptime values, and a target-dependent float.
    .{ .expr = "if (a.c) null else &.{ 1, 2 }", .type = null },
    .{ .expr = "if (a.c) a.ld else a.ed", .type = null },
    // A branch whose type is unknown, or has more than one candidate.
    .{ .expr = "if (a.c) null else .{}", .type = null },
    .{ .expr = "switch (a.k) { .a => error.A, else => .{} }", .type = null },
    .{ .expr = "b: { if (a.c) break :b .{}; break :b null; }", .type = null },
    .{ .expr = "for (a.xs) |x| { if (x == 1) break .{}; } else null", .type = null },
    .{ .expr = "if (a.c) null else (if (a.d) a.op else a.os)", .type = null },
    .{ .expr = "a.n orelse (if (a.d) a.op else a.os)", .type = null },
    // Error unions whose set is no error set.
    .{ .expr = "if (a.c) @as(*E!u8, undefined) else @as(*u8!u8, undefined)", .type = null },
    .{ .expr = "b: { if (a.c) break :b @as(*noreturn!u8, undefined); break :b @as(*E!u8, undefined); }", .type = null },
    // `orelse` and `catch`.
    .{ .expr = "a.n orelse 1", .type = "u8" },
    .{ .expr = "a.n orelse return", .type = "u8" },
    .{ .expr = "a.n orelse null", .type = "?u8" },
    .{ .expr = "a.n orelse error.A", .type = "error{A}!u8" },
    .{ .expr = "a.oa2 orelse a.oa3", .type = null },
    // The right side has branches, and the engine does not resolve one of them.
    .{ .expr = "a.n orelse (if (a.c) a.n else @max(a.st.x, a.xs[0]))", .type = null },
    .{ .expr = "a.n orelse switch (a.k) { .a => a.n, else => @max(a.st.x, a.xs[0]) }", .type = null },
    .{ .expr = "a.eu catch b: { if (a.c) break :b a.n; break :b @max(a.st.x, a.xs[0]); }", .type = null },
    .{ .expr = "a.n orelse @max(a.st.x, a.xs[0])", .type = "u8" },
    .{ .expr = "a.ost orelse S{ .x = 1 }", .type = "S" },
    .{ .expr = "a.os orelse &.{}", .type = "[]const u8" },
    .{ .expr = "a.ofp orelse (if (a.c) a.fp else null)", .type = "?*const fn () void" },
    .{ .expr = "if (a.d) null else (a.ofp orelse (if (a.c) a.fp else null))", .type = "?*const fn () void" },
    .{ .expr = "null orelse a.op", .type = "?*u32" },
    .{ .expr = "null orelse a.s", .type = "[]const u8" },
    .{ .expr = "error.A catch a.n", .type = "?u8" },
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
    // Unlabeled breaks belong to the innermost loop.
    .{ .expr = "l: while (a.c) { if (a.d) break a.op; while (a.c) { break :l null; } } else null", .type = "?*u32" },
    .{ .expr = "while (a.c) while (a.d) {} else {} else 1", .type = "comptime_int" },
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
        if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(@fromBackingInt(@intCast(i)))), "@TypeOf")) continue;
        const operand = tree.nodeData(@fromBackingInt(@intCast(i))).opt_node_and_opt_node[0].unwrap().?;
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

fn expectDeclTypes(src: [:0]const u8, names: []const []const u8, want: ?[]const u8) !void {
    const gpa = std.testing.allocator;
    var ctx: ManagedContext = .{};
    ctx.tryInit(gpa, std.testing.io);
    defer ctx.deinit();
    var resolver: ManagedResolver = .{};
    resolver.tryInit(ctx.get().?, gpa, "/zbc-decl-types.zig", src);
    defer resolver.deinit();
    const r = resolver.get().?;
    const tree = &r.handle.tree;
    try std.testing.expectEqual(0, tree.errors.len);
    for (names) |name| {
        const decl = for (tree.rootDecls()) |decl| {
            const var_decl = tree.fullVarDecl(decl) orelse continue;
            if (std.mem.eql(u8, tree.tokenSlice(var_decl.ast.mut_token + 1), name)) break decl;
        } else return error.TestUnexpectedResult;
        const ty = try r.analyser.resolveTypeOfNode(.of(decl, r.handle)) orelse {
            try std.testing.expectEqual(want, null);
            continue;
        };
        try std.testing.expectEqualStrings(want orelse "unknown", try ty.stringifyTypeOf(&r.analyser, .{ .truncate_container_decls = true }));
    }
}

test "long chains give their type in either order" {
    const src = comptime blk: {
        @setEvalBranchQuota(10_000);
        var text: []const u8 =
            \\const A = struct { x: u8, fn next(a: A) A { return a; } };
            \\var a: A = undefined;
            \\const x0: u8 = 1;
            \\const T0 = u8;
            \\
        ;
        var methods: []const u8 = "a";
        for (1..61) |i| {
            text = text ++ std.fmt.comptimePrint("const x{d} = x{d};\nconst T{d} = T{d};\n", .{ i, i - 1, i, i - 1 });
            methods = methods ++ ".next()";
        }
        break :blk text ++ "const m = " ++ methods ++ ".x;\nconst t: @TypeOf(" ++ methods ++ ".x) = 1;\nvar v: T60 = 1;\n";
    };
    try expectDeclTypes(src, &.{ "x60", "x30", "x1", "m", "t", "v" }, "u8");
    try expectDeclTypes(src, &.{ "v", "t", "m", "x1", "x30", "x60" }, "u8");
}

test "an unknown join stays unknown through a declaration" {
    const src =
        \\var c = true;
        \\var x: u8 = 1;
        \\var o: ?u8 = 1;
        \\const join = if (c) o else @max(x, x);
        \\const value = o orelse join;
        \\const again = o orelse join;
        \\const typed: @TypeOf(join) = 1;
        \\
    ;
    try expectDeclTypes(src, &.{ "join", "value", "again", "typed" }, null);
    try expectDeclTypes(src, &.{ "typed", "again", "value", "join" }, null);
}
