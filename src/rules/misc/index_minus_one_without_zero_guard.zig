//! Detects array subscript expressions of the form `buf[idx - 1]` where the
//! `idx - 1` subtraction is not guarded against `idx == 0`.  When `idx` is
//! `usize` and equals zero, `idx - 1` wraps to `maxInt(usize)` —
//! an OOB trap in Debug/Safe and a silent arbitrary-memory read in
//! ReleaseFast.
//!
//! Real-world instances:
//!   - oven-sh/bun#24561 (hosted_git_info.zig): `npa_str[pi - 1]` where `pi`
//!     optional payload could be 0; fix added `pi == 0 or` guard.
//!   - oven-sh/bun#28487 (braces.zig): `self.items[self.current - 1]` when
//!     `self.current` could be 0; fix added `if (self.current > 0)` guard.
//!   - ziglang/zig#26057 (ArgIteratorWasi): `self.args[self.args.len - 1]`
//!     panics when `self.args.len == 0`; `0 - 1` wraps to `maxInt(usize)`.
//!
//! Detection (Tier 1, token walk):
//!   Form A: `[ identifier - 1 ]`                          (5 tokens)
//!   Form B: `[ identifier . identifier - 1 ]`             (7 tokens)
//!   Form C: `[ identifier . identifier . len - 1 ]`       (9 tokens)
//!   Fire at the `l_bracket` token.
//!
//! Suppression:
//!
//!   The value-range oracle (`flow/value_range.zig`, which documents its facts)
//!   answers for guards, asserts, container constants and element accesses,
//!   following the control flow.  The token checks below run alongside it.
//!
//!   1. `and`/`or` guards (`x > 0 and buf[x - 1]`, `x == 0 or buf[x - 1]`) and
//!      `c[0]` accesses (`_ = c[0]; c[c.len - 1]`) are left to the oracle: each
//!      counts only where every path to the subscript evaluates it.
//!
//!   2. If/for/while-body guard (AST pre-pass, `collectGuardedRanges`):
//!      Scans `if_simple`/`if` nodes via `tree.fullIf`:
//!      • `IDENT (> N | >= N | !=) 0` in condition → records `then_expr` range.
//!      • `IDENT == 0` in condition → records `else_expr` range.
//!      Scans `for_simple`/`for` nodes via `tree.fullFor`:
//!      • Single input `K..N` with K ≥ 1 → capture ≥ 1, records body range.
//!        Covers `for (1..n) |i| arr[i-1]` and `for (2..n) |i| arr[i-1]`.
//!      • Single input is a literal array with all values > 0 → capture > 0.
//!        Covers `inline for ([_]usize{7,6,5,4,3,2,1}) |i| arr[i-1]`.
//!      Scans `while_simple`/`while_cont`/`while` nodes via `tree.fullWhile`:
//!      • `IDENT (> N | >= N | !=) 0` in condition → records body range.
//!        Covers `while (i > 0) { arr[i - 1] }` and `while (len > 0) { arr[len-1] }`.
//!      Token-range containment is exact for all body shapes.
//!
//!   3. Assert guard (window 50): scans inside `assert(...)` for
//!      `GUARD_IDENT (> 0 | != 0 | >= N≥1)` (simple or dotted), including
//!      compound conditions (`assert(a > 0 and b.len > 0)`) and OR-short-
//!      circuit forms (`assert(x == 0 or arr[x-1] < limit)`).  The assert must
//!      dominate the subscript at token level (`assertDominates`): its own
//!      statement, its block still open at the subscript, and no reassignment
//!      of the guarded name in between.  The value-range oracle applies the
//!      same assert facts with real control flow (issue #47).
//!
//!   4. Early-exit guard (window 45): `if (GUARD == 0)` whose then-arm starts
//!      with `return`, a plain `break` or `continue` out of a loop, or
//!      a labelled exit. The guard must precede the subscript in the same
//!      statement block. A break or continue also requires the subscript to
//!      be inside the target's body. Covers `if (i == 0) continue; arr[i - 1]`.
//!      An empty-body `if (n == 0) {}` is not a guard.
//!
//!   5. Comptime context (window 5): `keyword_comptime` within 5 tokens of `[`.
//!      A comptime subscript is bounds-checked at compile time.
//!      Covers `comptime assert(fmt[fmt.len - 1] == '\n')`.
//!
//!   6. Adjacent element access: the previous statement is `const x = c[k];`,
//!      `const x = &c[k];` or `c[k] = v;`, `c` is a parameter or a field of a
//!      `Self` parameter declared as a slice without a sentinel, and neither
//!      statement can write `c` first (`collectAfterElementAccess`).
//!      Covers the last-element read in a swap-remove.
//!
//!   Checks 2-5 do not follow writes, so `value_range.Shrinks` (the oracle's
//!   own check) gates them.  An index or field counts a guard only past the
//!   last place it may have been lowered.  When `c` in `c[c.len - 1]` may have
//!   shrunk before the subscript, only the oracle and the previous-statement
//!   checks (6, 7) can suppress.
//!
//!   7. Length growth: the previous statement is `c.len += N`, N a positive
//!      integer literal (`+=` cannot wrap), and this one has no call, block,
//!      loop, `defer`, `errdefer` or `asm` (`collectAfterLengthGrowth`).

const std = @import("std");
const Ast = std.zig.Ast;

const problem_mod = @import("../../problem.zig");
const config_mod = @import("../../config.zig");
const file_cache_mod = @import("../../cache/file_cache.zig");

const tokens = @import("../../ast/tokens.zig");
const value_range = @import("../../flow/value_range.zig");
const testing = @import("../../testing.zig");

const skipNestedFn = tokens.skipNestedFn;

const Problem = problem_mod.Problem;
const Pos = problem_mod.Pos;
const R = "index-minus-one-without-zero-guard";

/// File-level context built once per source file.  All slices are stable for
/// as long as the Ast lives, so they may be used as hash-map keys.
const FileCtx = struct {
    /// callee_name → field_name: functions that guarantee returned value's
    /// `.field.len >= 1`.  Built from `assert(X.FIELD.len >= 1)` near call sites.
    callee_nonempty: std.StringHashMapUnmanaged([]const u8),

    /// Struct fields that are monotone-increasing from a positive default:
    ///   - declared with `name : type = N,` where N ≥ 1
    ///   - every assignment in the file is `obj.name = @max(...)`
    /// Such fields are always ≥ 1 at runtime.
    monotone_pos: std.StringHashMapUnmanaged(void),

    fn build(gpa: std.mem.Allocator, tree: *const Ast) !FileCtx {
        var ctx: FileCtx = .{
            .callee_nonempty = .empty,
            .monotone_pos = .empty,
        };
        errdefer ctx.deinit(gpa);
        try ctx.fillCalleeNonEmpty(gpa, tree);
        try ctx.fillMonotonePos(gpa, tree);
        return ctx;
    }

    fn deinit(self: *FileCtx, gpa: std.mem.Allocator) void {
        self.callee_nonempty.deinit(gpa);
        self.monotone_pos.deinit(gpa);
    }

    /// Detect callee → field where callee guarantees .field.len ≥ 1.
    /// Scans for `const X = CALLEE(...)` followed by `assert(X.FIELD.len (>0|>=1|!=0))`.
    fn fillCalleeNonEmpty(self: *FileCtx, gpa: std.mem.Allocator, tree: *const Ast) !void {
        const ttags = tree.tokens.items(.tag);
        const n: u32 = @intCast(tree.tokens.len);
        var i: u32 = 0;
        while (i + 4 < n) : (i += 1) {
            if (ttags[i] != .keyword_const) continue;
            if (ttags[i + 1] != .identifier) continue;
            if (ttags[i + 2] != .equal) continue;
            if (ttags[i + 3] != .identifier) continue;
            if (ttags[i + 4] != .l_paren) continue;
            const local_name = tree.tokenSlice(i + 1);
            const callee_name = tree.tokenSlice(i + 3);
            const j_end: u32 = @min(i + 80, n -| 10);
            var j = i + 5;
            while (j < j_end) : (j += 1) {
                if (ttags[j] != .identifier) continue;
                if (!std.mem.eql(u8, tree.tokenSlice(j), "assert")) continue;
                if (j + 8 >= n) break;
                if (ttags[j + 1] != .l_paren) continue;
                if (ttags[j + 2] != .identifier) continue;
                if (!std.mem.eql(u8, tree.tokenSlice(j + 2), local_name)) continue;
                if (ttags[j + 3] != .period) continue;
                if (ttags[j + 4] != .identifier) continue;
                if (ttags[j + 5] != .period) continue;
                if (ttags[j + 6] != .identifier) continue;
                if (!std.mem.eql(u8, tree.tokenSlice(j + 6), "len")) continue;
                const cmp = ttags[j + 7];
                const vt = j + 8;
                if (ttags[vt] != .number_literal) continue;
                const val = tree.tokenSlice(vt);
                const nonzero =
                    ((cmp == .angle_bracket_right or cmp == .bang_equal) and std.mem.eql(u8, val, "0")) or
                    (cmp == .angle_bracket_right_equal and std.mem.eql(u8, val, "1"));
                if (!nonzero) continue;
                const field_name = tree.tokenSlice(j + 4);
                try self.callee_nonempty.put(gpa, callee_name, field_name);
                break;
            }
        }
    }

    /// Detect struct fields that are monotone-increasing from a positive default.
    ///
    /// Phase 1 — find candidates: `FIELD : TYPE = N ,` where N ≥ 1.
    ///   Only simple single-identifier types (e.g. `usize`, `u32`) are matched.
    ///   The trailing `,` distinguishes struct fields from other `= N` patterns.
    ///
    /// Phase 2 — validate: every `. FIELD =` assignment in the file must be
    ///   followed by `@max(` (builtin).  Any other RHS disqualifies the field
    ///   (it could decrease the value below the default).
    ///
    /// Fields that pass both phases are always ≥ N ≥ 1 by induction:
    ///   base case = default N; step case = @max(expr, FIELD) ≥ FIELD ≥ N.
    fn fillMonotonePos(self: *FileCtx, gpa: std.mem.Allocator, tree: *const Ast) !void {
        const ttags = tree.tokens.items(.tag);
        const n: u32 = @intCast(tree.tokens.len);

        // Phase 1.
        var i: u32 = 0;
        while (i + 5 < n) : (i += 1) {
            if (ttags[i] != .identifier) continue;
            if (ttags[i + 1] != .colon) continue;
            if (ttags[i + 2] != .identifier) continue; // simple type (usize, u32, …)
            if (ttags[i + 3] != .equal) continue;
            if (ttags[i + 4] != .number_literal) continue;
            if (ttags[i + 5] != .comma) continue;
            const default_val = std.fmt.parseUnsigned(u64, tree.tokenSlice(i + 4), 0) catch continue;
            if (default_val < 1) continue;
            const field_name = tree.tokenSlice(i);
            try self.monotone_pos.put(gpa, field_name, {});
        }

        // Phase 2 — remove any field that has a non-@max assignment anywhere.
        var to_remove: std.ArrayListUnmanaged([]const u8) = .empty;
        defer to_remove.deinit(gpa);
        var it = self.monotone_pos.keyIterator();
        while (it.next()) |key_ptr| {
            const field_name = key_ptr.*;
            var disqualified = false;
            var j: u32 = 0;
            while (j + 2 < n) : (j += 1) {
                // Look for `. FIELD =` (field assignment expression).
                if (ttags[j] != .period) continue;
                if (ttags[j + 1] != .identifier) continue;
                if (!std.mem.eql(u8, tree.tokenSlice(j + 1), field_name)) continue;
                if (ttags[j + 2] != .equal) continue;
                // Ensure the `=` is not `==` (comparison).
                if (j + 3 < n and ttags[j + 3] == .equal) continue;
                // RHS must be `@max`.
                if (j + 3 >= n or
                    ttags[j + 3] != .builtin or
                    !std.mem.eql(u8, tree.tokenSlice(j + 3), "@max"))
                {
                    disqualified = true;
                    break;
                }
            }
            if (disqualified) try to_remove.append(gpa, field_name);
        }
        for (to_remove.items) |k| _ = self.monotone_pos.remove(k);
    }
};

/// Maps callee function name → field name for functions that guarantee the
/// returned value's `.field.len >= 1`.  Kept for type-alias clarity.

pub fn check(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    cache: *file_cache_mod.FileCache,
    config: *const config_mod.Config,
    problems: *std.ArrayListUnmanaged(Problem),
) !void {
    _ = config;
    var ctx = try FileCtx.build(gpa, tree);
    defer ctx.deinit(gpa);

    // Map identifier-reference nodes by main token so the type engine can
    // resolve an index operand to a comptime value (`bytes[max_inline_len-1]`).
    // Empty when the engine is absent.
    var ident_nodes: std.AutoHashMapUnmanaged(Ast.TokenIndex, Ast.Node.Index) = .empty;
    defer ident_nodes.deinit(gpa);
    // Subscripts proven nonempty by the statement just before them.
    var adjacent_proven: std.AutoHashMapUnmanaged(Ast.TokenIndex, void) = .empty;
    defer adjacent_proven.deinit(gpa);
    {
        var ni: u32 = 0;
        while (ni < tree.nodes.len) : (ni += 1) {
            const node: Ast.Node.Index = @enumFromInt(ni);
            if (tree.nodeTag(node) == .identifier) {
                try ident_nodes.put(gpa, tree.nodeMainToken(node), node);
            }
            var block_buf: [2]Ast.Node.Index = undefined;
            const stmts = tree.blockStatements(&block_buf, node) orelse continue;
            if (stmts.len < 2) continue;
            for (stmts[0 .. stmts.len - 1], stmts[1..]) |previous, next| {
                try collectAfterElementAccess(gpa, tree, previous, next, &adjacent_proven);
                try collectAfterLengthGrowth(gpa, tree, previous, next, &adjacent_proven);
            }
        }
    }

    var proto_buf: [1]Ast.Node.Index = undefined;
    var fns = tokens.iterFnDecls(tree);
    while (fns.next(&proto_buf)) |fn_entry| {
        try checkBody(gpa, tree, fn_entry.body, problems, &ctx, cache, &ident_nodes, &adjacent_proven);
    }
}

/// `const x = c[k];` or `c[k] = v;` only completes when `k` is in bounds, so
/// the next statement in the block sees `c.len >= 1`.  That does not hold for
/// a sentinel-terminated slice, where `c[0]` is valid at length zero, so `c`
/// must have a declared slice type with no sentinel.  Neither statement may
/// contain a call, a builtin that writes memory, `asm`, a block, a loop or a
/// `defer`: each can let `c` shrink first.  `assert(` is not counted as a call.
fn collectAfterElementAccess(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    previous: Ast.Node.Index,
    next: Ast.Node.Index,
    out: *std.AutoHashMapUnmanaged(Ast.TokenIndex, void),
) !void {
    const access = elementAccessOf(tree, previous) orelse return;
    const slice, _ = tree.nodeData(access).node_and_node;
    if (!isStraightLine(tree, previous) or !isStraightLine(tree, next)) return;

    var found: std.ArrayListUnmanaged(Ast.TokenIndex) = .empty;
    defer found.deinit(gpa);
    try findLastElementSubscripts(gpa, tree, slice, next, &found);
    if (found.items.len == 0 or !isDeclaredPlainSlice(tree, slice)) return;
    for (found.items) |t| try out.put(gpa, t, {});
}

/// After `c.len += <positive literal>`, the next statement sees `c.len >= 1`.
/// It must be straight-line: a call can shrink `c` first, and a block can too,
/// while a `defer` or `errdefer` also runs after later shrinks.
fn collectAfterLengthGrowth(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    previous: Ast.Node.Index,
    next: Ast.Node.Index,
    out: *std.AutoHashMapUnmanaged(Ast.TokenIndex, void),
) !void {
    if (tree.nodeTag(previous) != .assign_add) return;
    const lhs, const addend = tree.nodeData(previous).node_and_node;
    if (tree.nodeTag(lhs) != .field_access or tree.nodeTag(addend) != .number_literal) return;
    const amount = std.fmt.parseInt(u64, tree.getNodeSource(addend), 0) catch return;
    const slice, const field = tree.nodeData(lhs).node_and_token;
    if (amount == 0 or !std.mem.eql(u8, tree.tokenSlice(field), "len")) return;
    if (!isStraightLine(tree, next)) return;

    var found: std.ArrayListUnmanaged(Ast.TokenIndex) = .empty;
    defer found.deinit(gpa);
    try findLastElementSubscripts(gpa, tree, slice, next, &found);
    for (found.items) |t| try out.put(gpa, t, {});
}

/// The `[` of each `[ slice . len - 1 ]` in statement `stmt`.
fn findLastElementSubscripts(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    slice: Ast.Node.Index,
    stmt: Ast.Node.Index,
    found: *std.ArrayListUnmanaged(Ast.TokenIndex),
) !void {
    const tags = tree.tokens.items(.tag);
    const first = tree.firstToken(slice);
    const width = tree.lastToken(slice) - first + 1;
    const last = tree.lastToken(stmt);
    var t = tree.firstToken(stmt);
    while (t + width + 5 <= last) : (t += 1) {
        if (tags[t] != .l_bracket) continue;
        const dot = t + 1 + width;
        if (tags[dot] != .period or tags[dot + 2] != .minus or tags[dot + 4] != .r_bracket) continue;
        if (!std.mem.eql(u8, tree.tokenSlice(dot + 1), "len")) continue;
        if (!std.mem.eql(u8, tree.tokenSlice(dot + 3), "1")) continue;
        for (0..width) |i| {
            const offset: u32 = @intCast(i);
            if (!std.mem.eql(u8, tree.tokenSlice(first + offset), tree.tokenSlice(t + 1 + offset))) break;
        } else try found.append(gpa, t);
    }
}

/// The single-element access a statement performs unconditionally:
/// `const x = c[k];`, `const x = &c[k];` or `c[k] = v;`.
fn elementAccessOf(tree: *const Ast, stmt: Ast.Node.Index) ?Ast.Node.Index {
    var access: Ast.Node.Index = undefined;
    if (tree.fullVarDecl(stmt)) |decl| {
        access = decl.ast.init_node.unwrap() orelse return null;
        if (tree.nodeTag(access) == .address_of) access = tree.nodeData(access).node;
    } else if (tree.nodeTag(stmt) == .assign) {
        access, _ = tree.nodeData(stmt).node_and_node;
    } else return null;
    return if (tree.nodeTag(access) == .array_access) access else null;
}

/// Builtins that write through a pointer argument, so `callInTokens` is not enough.
const writing_builtins: std.StaticStringMap(void) = .initComptime(.{
    .{"@atomicRmw"}, .{"@atomicStore"}, .{"@cmpxchgStrong"}, .{"@cmpxchgWeak"},
    .{"@memcpy"},    .{"@memmove"},     .{"@memset"},
});

fn isStraightLine(tree: *const Ast, node: Ast.Node.Index) bool {
    const first = tree.firstToken(node);
    const last = tree.lastToken(node);
    for (tree.tokens.items(.tag)[first .. last + 1], first..) |tag, token| {
        switch (tag) {
            .l_brace, .keyword_while, .keyword_for, .keyword_defer, .keyword_errdefer, .keyword_asm => return false,
            .builtin => if (writing_builtins.has(tree.tokenSlice(@intCast(token)))) return false,
            else => {},
        }
    }
    return !value_range.callInTokens(tree, first, last + 1);
}

/// True when `slice` is a parameter, or a field of a `Self` parameter, whose
/// declared type is a slice without a sentinel.
fn isDeclaredPlainSlice(tree: *const Ast, slice: Ast.Node.Index) bool {
    const at = tree.firstToken(slice);
    switch (tree.nodeTag(slice)) {
        .identifier => {
            const type_expr = paramType(tree, at, tree.tokenSlice(at)) orelse return false;
            return isPlainSliceType(tree, type_expr, 0);
        },
        .field_access => {
            const base, const field_token = tree.nodeData(slice).node_and_token;
            if (tree.nodeTag(base) != .identifier) return false;
            var receiver = paramType(tree, at, tree.tokenSlice(at)) orelse return false;
            if (tree.fullPtrType(receiver)) |pointer| {
                if (pointer.size != .one) return false;
                receiver = pointer.ast.child_type;
            }
            // `Self` must name the container that declares the field.
            if (tree.nodeTag(receiver) != .identifier) return false;
            var buf: [2]Ast.Node.Index = undefined;
            const container = innermostContainer(tree, at, &buf) orelse return false;
            const self_init = constInit(tree, container.ast.members, tree.getNodeSource(receiver)) orelse return false;
            if (!std.mem.eql(u8, tree.getNodeSource(self_init), "@This()")) return false;
            for (container.ast.members) |member| {
                const field = tree.fullContainerField(member) orelse continue;
                if (!std.mem.eql(u8, tree.tokenSlice(field.ast.main_token), tree.tokenSlice(field_token))) continue;
                const type_expr = field.ast.type_expr.unwrap() orelse return false;
                return isPlainSliceType(tree, type_expr, 0);
            }
            return false;
        },
        else => return false,
    }
}

/// Declared type of parameter `name` of the innermost function around `at`.
fn paramType(tree: *const Ast, at: Ast.TokenIndex, name: []const u8) ?Ast.Node.Index {
    var best: ?Ast.Node.Index = null;
    var best_first: Ast.TokenIndex = 0;
    var proto_buf: [1]Ast.Node.Index = undefined;
    var fns = tokens.iterFnDecls(tree);
    while (fns.next(&proto_buf)) |entry| {
        const first = tree.firstToken(entry.body);
        if (at < first or at > tree.lastToken(entry.body) or first < best_first) continue;
        best_first = first;
        best = null;
        var params = entry.proto.iterate(tree);
        while (params.next()) |param| {
            const name_token = param.name_token orelse continue;
            if (std.mem.eql(u8, tree.tokenSlice(name_token), name)) best = param.type_expr;
        }
    }
    return best;
}

fn innermostContainer(tree: *const Ast, at: Ast.TokenIndex, buf: *[2]Ast.Node.Index) ?Ast.full.ContainerDecl {
    var best: ?Ast.Node.Index = null;
    var best_first: Ast.TokenIndex = 0;
    var i: u32 = 1;
    while (i < tree.nodes.len) : (i += 1) {
        const node: Ast.Node.Index = @enumFromInt(i);
        var scratch: [2]Ast.Node.Index = undefined;
        if (tree.fullContainerDecl(&scratch, node) == null) continue;
        const first = tree.firstToken(node);
        if (at < first or at > tree.lastToken(node) or first < best_first) continue;
        best_first = first;
        best = node;
    }
    return tree.fullContainerDecl(buf, best orelse .root);
}

fn constInit(tree: *const Ast, members: []const Ast.Node.Index, name: []const u8) ?Ast.Node.Index {
    for (members) |member| {
        const decl = tree.fullVarDecl(member) orelse continue;
        if (!std.mem.eql(u8, tree.tokenSlice(decl.ast.mut_token + 1), name)) continue;
        if (tree.tokens.items(.tag)[decl.ast.mut_token] != .keyword_const) return null;
        return decl.ast.init_node.unwrap();
    }
    return null;
}

/// `[]T`, a local or file-level alias of one, or an `if` choosing between two.
fn isPlainSliceType(tree: *const Ast, node: Ast.Node.Index, depth: u8) bool {
    if (depth > 4) return false;
    if (tree.fullPtrType(node)) |pointer| {
        return pointer.size == .slice and pointer.ast.sentinel == .none;
    }
    if (tree.fullIf(node)) |choice| {
        const otherwise = choice.ast.else_expr.unwrap() orelse return false;
        return isPlainSliceType(tree, choice.ast.then_expr, depth + 1) and
            isPlainSliceType(tree, otherwise, depth + 1);
    }
    switch (tree.nodeTag(node)) {
        .grouped_expression => return isPlainSliceType(tree, tree.nodeData(node).node_and_token[0], depth + 1),
        .identifier => {
            const name = tree.getNodeSource(node);
            var buf: [2]Ast.Node.Index = undefined;
            const container = innermostContainer(tree, tree.firstToken(node), &buf) orelse return false;
            const alias = constInit(tree, container.ast.members, name) orelse
                constInit(tree, tree.rootDecls(), name) orelse return false;
            return isPlainSliceType(tree, alias, depth + 1);
        },
        else => return false,
    }
}

fn checkBody(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    body: Ast.Node.Index,
    problems: *std.ArrayListUnmanaged(Problem),
    ctx: *const FileCtx,
    cache: *file_cache_mod.FileCache,
    ident_nodes: *const std.AutoHashMapUnmanaged(Ast.TokenIndex, Ast.Node.Index),
    adjacent_proven: *const std.AutoHashMapUnmanaged(Ast.TokenIndex, void),
) !void {
    const tags = tree.tokens.items(.tag);
    const first = tree.firstToken(body);
    const last = tree.lastToken(body);

    if (first + 4 > last) return;

    // AST pre-pass: collect token ranges of if-bodies whose condition
    // contains a zero-guard on some identifier.  Used by `isInGuardedRange`.
    var guarded = try collectGuardedRanges(gpa, tree, first, last, ctx);
    defer guarded.deinit(gpa);

    var shrinks: value_range.Shrinks = .{ .gpa = gpa, .tree = tree, .cache = cache, .body = body };
    defer shrinks.deinit();

    var t: Ast.TokenIndex = first;
    while (t + 4 <= last) : (t += 1) {
        if (tags[t] == .keyword_fn) {
            t = skipNestedFn(tags, t, last);
            continue;
        }

        if (tags[t] != .l_bracket) continue;

        // Subscript inside a `comptime` expression is evaluated at compile
        // time; any OOB would be a compile error, not a runtime panic.
        if (hasComptimeContext(tags, t)) continue;

        // Form A: `[ identifier - 1 ]`
        //   t+0: l_bracket
        //   t+1: identifier
        //   t+2: minus
        //   t+3: number_literal "1"
        //   t+4: r_bracket
        if (tags[t + 1] == .identifier and
            tags[t + 2] == .minus and
            tags[t + 3] == .number_literal and
            std.mem.eql(u8, tree.tokenSlice(t + 3), "1") and
            tags[t + 4] == .r_bracket)
        {
            const idx_name = tree.tokenSlice(t + 1);
            // Semantic: a comptime-known index can't underflow at RUNTIME — a
            // `CONST - 1` with `CONST == 0`, or an out-of-range constant
            // subscript, is a COMPILE error.  Resolve the operand's value;
            // any successful resolution ⇒ comptime-verified safe.  Covers
            // `bytes[max_inline_len - 1]` (max_inline_len a const usize).
            if (ident_nodes.get(t + 1)) |opnode| {
                if (cache.comptimeIntValueOf(opnode) != null) continue;
            }
            // A text guard counts only past the last place the index may
            // have been lowered.
            const since = try shrinks.lastBefore(idx_name, t, .scalar) orelse 0;
            if (isInGuardedRange(guarded.items, t, &.{idx_name}, since)) continue;
            if (hasAssertGuard(tags, tree, first, t, &.{idx_name}, since)) continue;
            if (hasEarlyReturnGuard(tags, tree, cache, first, last, t, &.{idx_name}, since)) continue;
            if (hasIncrementGuard(tags, tree, t, &.{idx_name}, since)) continue;
            if (hasInitToOneGuard(tags, tree, first, t, &.{idx_name}, since)) continue;
            // Sound value-range oracle: provably-nonzero index ⇒ `i - 1` cannot
            // underflow.  Catches dominating guards the token heuristics above
            // miss (cross-statement `if (i > 0) {...}`, early-return on zero,
            // positive-literal init) without their brittleness — the oracle
            // under-approximates, so it never suppresses a real underflow.
            if (value_range.provesNonzero(gpa, tree, body, idx_name, t, cache)) continue;
            try report(gpa, problems, tree, t, idx_name);
            continue;
        }

        // Form B: `[ identifier . identifier - 1 ]`
        //   t+0: l_bracket
        //   t+1: identifier
        //   t+2: period
        //   t+3: identifier
        //   t+4: minus
        //   t+5: number_literal "1"
        //   t+6: r_bracket
        if (t + 6 <= last and
            tags[t + 1] == .identifier and
            tags[t + 2] == .period and
            tags[t + 3] == .identifier and
            tags[t + 4] == .minus and
            tags[t + 5] == .number_literal and
            std.mem.eql(u8, tree.tokenSlice(t + 5), "1") and
            tags[t + 6] == .r_bracket)
        {
            const outer_name = tree.tokenSlice(t + 1);
            const idx_name = tree.tokenSlice(t + 3);
            if (adjacent_proven.contains(t)) continue;
            // `constants.X` is a comptime namespace in Zig; subscripts are safe.
            if (std.mem.eql(u8, outer_name, "constants")) continue;
            const starts = tree.tokens.items(.start);
            const field_path = tree.source[starts[t + 1] .. starts[t + 3] + idx_name.len];
            // As above.  A container that may have shrunk is left to the oracle.
            var since: Ast.TokenIndex = 0;
            if (std.mem.eql(u8, idx_name, "len")) {
                if (try shrinks.lastBefore(outer_name, t, .container) != null) {
                    if (value_range.provesNonemptyCountingAccess(gpa, tree, body, outer_name, t, cache)) continue;
                    try report(gpa, problems, tree, t, idx_name);
                    continue;
                }
            } else since = try shrinks.lastBefore(field_path, t, .scalar) orelse 0;
            if (isInGuardedRange(guarded.items, t, &.{ outer_name, idx_name }, since)) continue;
            if (hasAssertGuard(tags, tree, first, t, &.{ outer_name, idx_name }, since)) continue;
            if (hasEarlyReturnGuard(tags, tree, cache, first, last, t, &.{ outer_name, idx_name }, since)) continue;
            if (hasIncrementGuard(tags, tree, t, &.{ outer_name, idx_name }, since)) continue;
            if (hasInitToOneGuard(tags, tree, first, t, &.{ outer_name, idx_name }, since)) continue;
            if (hasPriorArithmeticGuard(tags, tree, t, &.{ outer_name, idx_name }, since)) continue;
            // Value-range oracle: when the index is `outer.len`, a dominating
            // proof that `outer` is non-empty makes `outer.len - 1` safe.
            // Any other field is a scalar, asked about by its path.
            if (std.mem.eql(u8, idx_name, "len")) {
                if (value_range.provesNonemptyCountingAccess(gpa, tree, body, outer_name, t, cache)) continue;
            } else {
                if (value_range.provesNonzero(gpa, tree, body, field_path, t, cache)) continue;
            }
            try report(gpa, problems, tree, t, idx_name);
            continue;
        }

        // Form C: `[ identifier . identifier . len - 1 ]`
        //   t+0: l_bracket
        //   t+1: identifier (recv)
        //   t+2: period
        //   t+3: identifier (field)
        //   t+4: period
        //   t+5: identifier "len"
        //   t+6: minus
        //   t+7: number_literal "1"
        //   t+8: r_bracket
        if (t + 8 <= last and
            tags[t + 1] == .identifier and
            tags[t + 2] == .period and
            tags[t + 3] == .identifier and
            tags[t + 4] == .period and
            tags[t + 5] == .identifier and
            std.mem.eql(u8, tree.tokenSlice(t + 5), "len") and
            tags[t + 6] == .minus and
            tags[t + 7] == .number_literal and
            std.mem.eql(u8, tree.tokenSlice(t + 7), "1") and
            tags[t + 8] == .r_bracket)
        {
            const recv_name = tree.tokenSlice(t + 1);
            const field_name = tree.tokenSlice(t + 3);
            if (adjacent_proven.contains(t)) continue;
            if (std.mem.eql(u8, recv_name, "constants")) continue;
            // The container path as the exact source spelling (matches the
            // oracle's source-substring keys).
            const starts = tree.tokens.items(.start);
            const path = tree.source[starts[t + 1] .. starts[t + 3] + tree.tokenSlice(t + 3).len];
            if (try shrinks.lastBefore(path, t, .container) != null) {
                if (value_range.provesNonemptyCountingAccess(gpa, tree, body, path, t, cache)) continue;
                try reportC(gpa, problems, tree, t, recv_name, field_name);
                continue;
            }
            if (isInGuardedRange(guarded.items, t, &.{ recv_name, field_name, "len" }, 0)) continue;
            if (hasAssertGuard(tags, tree, first, t, &.{ recv_name, field_name, "len" }, 0)) continue;
            if (hasEarlyReturnGuard(tags, tree, cache, first, last, t, &.{ recv_name, field_name, "len" }, 0)) continue;
            // Value-range oracle: index is `recv.field.len`; a dominating proof
            // that container `recv.field` is non-empty makes `…len - 1` safe.
            if (value_range.provesNonemptyCountingAccess(gpa, tree, body, path, t, cache)) continue;
            try reportC(gpa, problems, tree, t, recv_name, field_name);
            continue;
        }
    }
}

/// True when `keyword_comptime` appears within 5 tokens before `[`.
/// A subscript evaluated at compile time cannot cause a runtime OOB panic.
fn hasComptimeContext(tags: []const std.zig.Token.Tag, t: Ast.TokenIndex) bool {
    const window: u32 = 5;
    const start: Ast.TokenIndex = if (t >= window) t - window else 0;
    var k: Ast.TokenIndex = t;
    while (k > start) {
        k -= 1;
        if (tags[k] == .keyword_comptime) return true;
    }
    return false;
}

/// True for a decimal integer literal that is ≥ 0 (non-negative).
/// e.g. "0", "1", "42" → true.  Negative strings or non-decimal text → false.
fn isNonNegativeLiteral(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// True for a decimal integer literal that is ≥ 1 (strictly positive).
/// e.g. "1", "42" → true.  "0", negative, or non-decimal → false.
fn isPositiveLiteral(s: []const u8) bool {
    return isNonNegativeLiteral(s) and !std.mem.eql(u8, s, "0");
}

/// Returns true when a guard token sequence implying `IDENT ≥ 1` is present.
/// Specifically, checks whether the three tokens at [ident_tok, cmp_tok, val_tok]
/// form one of:
///   IDENT >  N  (N ≥ 0 → IDENT ≥ 1)
///   IDENT >= N  (N ≥ 1 → IDENT ≥ 1)
///   IDENT != 0
///   IDENT >  OTHER_IDENT  (for usize: OTHER_IDENT ≥ 0, so IDENT ≥ 1)
///   IDENT >= OTHER_IDENT  (for usize: IDENT > 0, so IDENT ≥ 1)
///   IDENT != OTHER_IDENT  (variable comparison — weaker, accepted for practicality)
fn isPositiveGuardTriple(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    ident_tok: Ast.TokenIndex,
    cmp_tok: Ast.TokenIndex,
    val_tok: Ast.TokenIndex,
) bool {
    if (tags[ident_tok] != .identifier) return false;
    if (tags[val_tok] == .number_literal) {
        const val = tree.tokenSlice(val_tok);
        return switch (tags[cmp_tok]) {
            .angle_bracket_right => isNonNegativeLiteral(val), // x > N (N≥0)
            .angle_bracket_right_equal => isPositiveLiteral(val), // x >= N (N≥1)
            .bang_equal => std.mem.eql(u8, val, "0"), // x != 0
            else => false,
        };
    }
    // Variable-vs-variable comparison: `A > B` where both are usize.
    // Since usize ≥ 0 always, A > B implies A ≥ 1.  Sound for unsigned types.
    // Also accept `A >= B` and `A != B` as positive-positional guards.
    if (tags[val_tok] == .identifier) {
        return tags[cmp_tok] == .angle_bracket_right or
            tags[cmp_tok] == .angle_bracket_right_equal or
            tags[cmp_tok] == .bang_equal;
    }
    return false;
}

/// One entry from the AST pre-pass: guard identifiers + the EXACT token range
/// of the corresponding if-body (`then_expr`).  A subscript `[` that falls
/// within [first, last] is structurally inside the if-body.
///
/// When `pair` is true, ALL names[0..n] must appear in the subscript's
/// check_names (AND semantics).  Used for dotted guards like `a.len > 0`,
/// where suppression requires the subscript to use BOTH `a` and `len`.
/// When `pair` is false, ANY matching name suffices (OR semantics).
const GuardedRange = struct {
    names: [3][]const u8,
    n: u8,
    pair: bool,
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
    /// The token of the check the range rests on: a write after it undoes it.
    guard: Ast.TokenIndex,
};

/// A guard that holds throughout, whatever is written.
const unwritable = std.math.maxInt(Ast.TokenIndex);

/// Walk all AST nodes in [body_first, body_last].
///
/// `if_simple`/`if` nodes:
///   • Condition `IDENT (> | !=) 0` → record `then_expr` range.
///   • Condition `IDENT == 0`       → record `else_expr` range.
///
/// `for_simple`/`for` nodes with a single iterable:
///   • Iterable is a range `K..N` with K ≥ 1 (e.g. `1..len`, `2..max+1`):
///     the capture variable is guaranteed ≥ 1 inside the body.
///   • Iterable is a literal array `{v1, v2, …}` where all vᵢ > 0
///     (e.g. `inline for ([_]usize{7,6,5,4,3,2,1}) |i|`):
///     the capture variable takes only positive values.
///
/// In both `for` cases the exact token range of `then_expr` (the loop body)
/// is recorded as a guarded range for the capture variable name.
fn collectGuardedRanges(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    body_first: Ast.TokenIndex,
    body_last: Ast.TokenIndex,
    ctx: *const FileCtx,
) !std.ArrayListUnmanaged(GuardedRange) {
    var out: std.ArrayListUnmanaged(GuardedRange) = .empty;
    const ttags = tree.tokens.items(.tag);
    const ntags = tree.nodes.items(.tag);

    var ni: u32 = 1;
    while (ni < tree.nodes.len) : (ni += 1) {
        const ntag = ntags[ni];
        // Early tag filter: only for/if/while nodes emit GuardedRanges.
        // Skipping firstToken/lastToken for all other nodes avoids
        // O(N_nodes × N_fns) expensive AST traversal.
        switch (ntag) {
            .for_simple, .@"for", .if_simple, .@"if",
            .while_simple, .while_cont, .@"while" => {},
            else => continue,
        }
        const node: Ast.Node.Index = @enumFromInt(ni);

        const nf = tree.firstToken(node);
        const nl = tree.lastToken(node);
        if (nf < body_first or nl > body_last) continue;

        // ── For-loop analysis ─────────────────────────────────────────────
        if (ntag == .for_simple or ntag == .@"for") {
            const fd = tree.fullFor(node) orelse continue;
            // Only handle single-iterable for-loops.
            if (fd.ast.inputs.len != 1) continue;
            const input = fd.ast.inputs[0];

            // payload_token points directly to the first capture identifier
            // (not the preceding `|`).  Skip `*` for pointer captures.
            var pt = fd.payload_token;
            if (pt < tree.tokens.len and ttags[pt] == .asterisk) pt += 1;
            if (pt >= tree.tokens.len or ttags[pt] != .identifier) continue;
            const capture = tree.tokenSlice(pt);

            const input_first = tree.firstToken(input);
            var guarded = false;

            // Case A: range `K..N` where K ≥ 1 (integer literal).
            //   Capture iterates K, K+1, …, N-1 — all ≥ 1.
            if (ttags[input_first] == .number_literal and
                input_first + 1 < tree.tokens.len and
                ttags[input_first + 1] == .ellipsis2)
            {
                const start_val = std.fmt.parseUnsigned(u64, tree.tokenSlice(input_first), 0) catch 0;
                if (start_val >= 1) guarded = true;
            }

            // Case B: literal array `{v1, v2, …}` with all vᵢ > 0.
            if (!guarded) guarded = isAllPositiveLiterals(tree, ttags, input);

            if (guarded) {
                try out.append(gpa, .{
                    .names = .{ capture, "", "" },
                    .n = 1,
                    .pair = false,
                    .first = tree.firstToken(fd.ast.then_expr),
                    .last = tree.lastToken(fd.ast.then_expr),
                    .guard = input_first,
                });
            }
            continue;
        }

        // ── While-node analysis ───────────────────────────────────────────
        // `while (IDENT > 0)`, `while (IDENT >= 1)`, `while (IDENT != 0)`
        // guarantee IDENT ≥ 1 throughout the loop body.
        // Also handles dotted: `while (a.len > 0)`.
        if (ntag == .while_simple or ntag == .while_cont or ntag == .@"while") {
            const wd = tree.fullWhile(node) orelse continue;
            const wf = tree.firstToken(wd.ast.cond_expr);
            const wl = tree.lastToken(wd.ast.cond_expr);
            const body_first_w = tree.firstToken(wd.ast.then_expr);
            const body_last_w = tree.lastToken(wd.ast.then_expr);
            var ct2 = wf;
            while (ct2 <= wl) : (ct2 += 1) {
                if (ttags[ct2] != .identifier) continue;
                // Dotted: OUTER . INNER cmp VALUE
                if (ct2 + 4 <= wl and
                    ttags[ct2 + 1] == .period and
                    ttags[ct2 + 2] == .identifier and
                    ttags[ct2 + 4] == .number_literal)
                {
                    if (isPositiveGuardTriple(ttags, tree, ct2, ct2 + 3, ct2 + 4) and
                        isJunctAtom(ttags, wf, wl + 1, ct2, .keyword_or))
                    {
                        try out.append(gpa, .{
                            .names = .{ tree.tokenSlice(ct2), tree.tokenSlice(ct2 + 2), "" },
                            .n = 2,
                            .pair = true,
                            .first = body_first_w,
                            .last = body_last_w,
                            .guard = ct2,
                        });
                        ct2 += 4;
                        continue;
                    }
                }
                // Simple: IDENT cmp VALUE
                if (ct2 + 2 <= wl and ttags[ct2 + 2] == .number_literal) {
                    if (isPositiveGuardTriple(ttags, tree, ct2, ct2 + 1, ct2 + 2) and
                        isJunctAtom(ttags, wf, wl + 1, ct2, .keyword_or))
                    {
                        try out.append(gpa, .{
                            .names = .{ tree.tokenSlice(ct2), "", "" },
                            .n = 1,
                            .pair = false,
                            .first = body_first_w,
                            .last = body_last_w,
                            .guard = ct2,
                        });
                        ct2 += 2;
                        continue;
                    }
                }
            }
            continue;
        }

        // ── If-node analysis ──────────────────────────────────────────────
        if (ntag != .if_simple and ntag != .@"if") continue;

        const ifd = tree.fullIf(node) orelse continue;
        const cf = tree.firstToken(ifd.ast.cond_expr);
        const cl = tree.lastToken(ifd.ast.cond_expr);

        // Detect `X.METHOD_OR_NULL()` with a payload binding `|...|`.
        // When the condition is a nullable-returning method (e.g. getLastOrNull,
        // popOrNull), non-null means the container is non-empty.
        // Covers `if (result.getLastOrNull()) |prev| { ... result.items[result.items.len-1] }`.
        if (ifd.payload_token != null) {
            var ct2 = cf;
            while (ct2 + 4 <= cl) : (ct2 += 1) {
                if (ttags[ct2] != .identifier) continue;
                if (ttags[ct2 + 1] != .period) continue;
                if (ttags[ct2 + 2] != .identifier) continue;
                if (!std.mem.endsWith(u8, tree.tokenSlice(ct2 + 2), "OrNull")) continue;
                if (ttags[ct2 + 3] != .l_paren) continue;
                if (ttags[ct2 + 4] != .r_paren) continue;
                try out.append(gpa, .{
                    .names = .{ tree.tokenSlice(ct2), "", "" },
                    .n = 1,
                    .pair = false,
                    .first = tree.firstToken(ifd.ast.then_expr),
                    .last = tree.lastToken(ifd.ast.then_expr),
                    .guard = ct2,
                });
                break;
            }
        }

        // Emit one GuardedRange per condition pattern found (not one aggregate).
        // Dotted patterns set pair=true so isInGuardedRange requires BOTH names.
        var ct = cf;
        while (ct <= cl) : (ct += 1) {
            if (ttags[ct] != .identifier) continue;
            // Dotted: OUTER . INNER cmp VALUE
            if (ct + 4 <= cl and
                ttags[ct + 1] == .period and
                ttags[ct + 2] == .identifier and
                ttags[ct + 4] == .number_literal)
            {
                const cmp = ttags[ct + 3];
                const val = tree.tokenSlice(ct + 4);
                const outer = tree.tokenSlice(ct);
                const inner = tree.tokenSlice(ct + 2);
                if (isPositiveGuardTriple(ttags, tree, ct, ct + 3, ct + 4) and
                    isJunctAtom(ttags, cf, cl + 1, ct, .keyword_or))
                {
                    try out.append(gpa, .{
                        .names = .{ outer, inner, "" },
                        .n = 2,
                        .pair = true,
                        .first = tree.firstToken(ifd.ast.then_expr),
                        .last = tree.lastToken(ifd.ast.then_expr),
                        .guard = ct,
                    });
                } else if (cmp == .equal_equal and std.mem.eql(u8, val, "0") and
                    isJunctAtom(ttags, cf, cl + 1, ct, .keyword_and))
                {
                    if (ifd.ast.else_expr.unwrap()) |else_node| {
                        try out.append(gpa, .{
                            .names = .{ outer, inner, "" },
                            .n = 2,
                            .pair = true,
                            .first = tree.firstToken(else_node),
                            .last = tree.lastToken(else_node),
                            .guard = ct,
                        });
                    }
                }
                ct += 4;
                continue;
            }
            // Simple: IDENT cmp VALUE
            if (ct + 2 <= cl and ttags[ct + 2] == .number_literal) {
                const cmp = ttags[ct + 1];
                const val = tree.tokenSlice(ct + 2);
                const ident = tree.tokenSlice(ct);
                if (isPositiveGuardTriple(ttags, tree, ct, ct + 1, ct + 2) and
                    isJunctAtom(ttags, cf, cl + 1, ct, .keyword_or))
                {
                    try out.append(gpa, .{
                        .names = .{ ident, "", "" },
                        .n = 1,
                        .pair = false,
                        .first = tree.firstToken(ifd.ast.then_expr),
                        .last = tree.lastToken(ifd.ast.then_expr),
                        .guard = ct,
                    });
                } else if (cmp == .equal_equal and std.mem.eql(u8, val, "0") and
                    isJunctAtom(ttags, cf, cl + 1, ct, .keyword_and))
                {
                    if (ifd.ast.else_expr.unwrap()) |else_node| {
                        try out.append(gpa, .{
                            .names = .{ ident, "", "" },
                            .n = 1,
                            .pair = false,
                            .first = tree.firstToken(else_node),
                            .last = tree.lastToken(else_node),
                            .guard = ct,
                        });
                    }
                }
                ct += 2;
                continue;
            }
            // IDENT >= IDENT + N (N ≥ 1): since the RHS IDENT is unsigned (≥ 0),
            // this implies IDENT ≥ N ≥ 1 — record then_expr as a guarded range.
            if (ct + 4 <= cl and
                ttags[ct + 1] == .angle_bracket_right_equal and
                ttags[ct + 2] == .identifier and
                ttags[ct + 3] == .plus and
                ttags[ct + 4] == .number_literal)
            {
                const n_val = std.fmt.parseUnsigned(u64, tree.tokenSlice(ct + 4), 0) catch 0;
                if (n_val >= 1 and isJunctAtom(ttags, cf, cl + 1, ct, .keyword_or)) {
                    try out.append(gpa, .{
                        .names = .{ tree.tokenSlice(ct), "", "" },
                        .n = 1,
                        .pair = false,
                        .first = tree.firstToken(ifd.ast.then_expr),
                        .last = tree.lastToken(ifd.ast.then_expr),
                        .guard = ct,
                    });
                }
                ct += 4;
                continue;
            }
        }

        // ── Inverted early-exit: `if (IDENT < IDENT + N) exit; rest_guarded` ──
        // When the condition is `IDENT < OTHER + N` (N ≥ 1), the then_expr
        // returns, and there is no else branch, execution
        // past the if guarantees IDENT ≥ OTHER + N ≥ N ≥ 1.
        // Record the rest of the guard's enclosing statement block for IDENT.
        //
        // Covers patterns like:
        //   `if (end < start + 2) return null;` → end ≥ 2 after
        if (ifd.ast.else_expr == .none) {
            const then_first_tag = ttags[tree.firstToken(ifd.ast.then_expr)];
            if (then_first_tag == .keyword_return) range: {
                const block_end = guardBlockEnd(tree, tree.nodeMainToken(node)) orelse break :range;
                var ct2 = cf;
                while (ct2 + 4 <= cl) : (ct2 += 1) {
                    if (ttags[ct2] != .identifier) continue;
                    if (ttags[ct2 + 1] != .angle_bracket_left) continue;
                    if (ttags[ct2 + 2] != .identifier) continue;
                    if (ttags[ct2 + 3] != .plus) continue;
                    if (ttags[ct2 + 4] != .number_literal) continue;
                    const n_val = std.fmt.parseUnsigned(u64, tree.tokenSlice(ct2 + 4), 0) catch 0;
                    if (n_val < 1) continue;
                    const after_if = tree.lastToken(node) + 1;
                    if (after_if <= block_end) {
                        try out.append(gpa, .{
                            .names = .{ tree.tokenSlice(ct2), "", "" },
                            .n = 1,
                            .pair = false,
                            .first = after_if,
                            .last = block_end,
                            .guard = ct2,
                        });
                    }
                    ct2 += 4;
                }
            }
        }
    }

    // ── Cross-pass 1: for-input slice-to-len-minus-one ────────────────────
    // For any for-loop input of the form `IDENT [ expr .. IDENT . len - 1 ]`,
    // `IDENT.len ≥ 1` is required for the slice bound to be valid.
    // Record the entire function body as guarded for (IDENT, len).
    // Covers `for (entries[0..entries.len - 1], ...) |...|` → entries.len ≥ 1.
    {
        var ni2: u32 = 1;
        while (ni2 < tree.nodes.len) : (ni2 += 1) {
            const ntag2 = ntags[ni2];
            if (ntag2 != .for_simple and ntag2 != .@"for") continue;
            const node2: Ast.Node.Index = @enumFromInt(ni2);
            const nf2 = tree.firstToken(node2);
            const nl2 = tree.lastToken(node2);
            if (nf2 < body_first or nl2 > body_last) continue;
            const fd2 = tree.fullFor(node2) orelse continue;
            for (fd2.ast.inputs) |inp2| {
                // Input must start with an identifier (the array being sliced).
                const inp_first = tree.firstToken(inp2);
                const inp_last = tree.lastToken(inp2);
                if (ttags[inp_first] != .identifier) continue;
                const arr = tree.tokenSlice(inp_first);
                // Scan for `.. arr . len - 1` inside the input's token range.
                var st2 = inp_first + 1;
                while (st2 + 5 <= inp_last) : (st2 += 1) {
                    if (ttags[st2] != .ellipsis2) continue;
                    if (ttags[st2 + 1] != .identifier) continue;
                    if (!std.mem.eql(u8, tree.tokenSlice(st2 + 1), arr)) continue;
                    if (ttags[st2 + 2] != .period) continue;
                    if (ttags[st2 + 3] != .identifier or
                        !std.mem.eql(u8, tree.tokenSlice(st2 + 3), "len")) continue;
                    if (ttags[st2 + 4] != .minus) continue;
                    if (st2 + 5 > inp_last or
                        ttags[st2 + 5] != .number_literal or
                        !std.mem.eql(u8, tree.tokenSlice(st2 + 5), "1")) continue;
                    // Found `.. arr.len - 1` → arr.len ≥ 1 throughout the body.
                    try out.append(gpa, .{
                        .names = .{ arr, "len", "" },
                        .n = 2,
                        .pair = true,
                        .first = body_first,
                        .last = body_last,
                        .guard = inp_first,
                    });
                    break;
                }
            }
        }
    }

    // ── Cross-pass 2: function-wide dotted assert scan ─────────────────────
    // Scan the ENTIRE function body for `assert ( OUTER . INNER (> | !=) 0 )`
    // (dotted form only — bare identifiers are too generic).
    // Records the body from the assert on as guarded; handles asserts far from the
    // subscript in large functions, acting as function-entry preconditions.
    {
        var st3 = body_first;
        while (st3 + 7 <= body_last) : (st3 += 1) {
            if (ttags[st3] != .identifier) continue;
            if (!std.mem.eql(u8, tree.tokenSlice(st3), "assert")) continue;
            if (ttags[st3 + 1] != .l_paren) continue;
            if (!isTrustedAssert(ttags, tree, st3)) continue;
            // Dotted: assert ( OUTER . INNER cmp 0 ) — the whole condition.
            if (ttags[st3 + 2] == .identifier and
                ttags[st3 + 3] == .period and
                ttags[st3 + 4] == .identifier and
                ttags[st3 + 6] == .number_literal and
                std.mem.eql(u8, tree.tokenSlice(st3 + 6), "0") and
                ttags[st3 + 7] == .r_paren)
            {
                const cmp3 = ttags[st3 + 5];
                if (cmp3 == .angle_bracket_right or cmp3 == .bang_equal) {
                    const outer3 = tree.tokenSlice(st3 + 2);
                    const inner3 = tree.tokenSlice(st3 + 4);
                    try out.append(gpa, .{
                        .names = .{ outer3, inner3, "" },
                        .n = 2,
                        .pair = true,
                        // From the assert on: an assert after the subscript
                        // does not cover it (#47).  The path is reached
                        // through `OUTER`, so any call, loop, block end or
                        // write to it may change it: stop there.
                        .first = st3,
                        .last = dottedAssertReach(tree, st3 + 8, body_last, outer3, inner3),
                        .guard = st3,
                    });
                }
            }
        }
    }

    // ── Cross-pass 3: callee postcondition — non-empty slice field ─────────────
    // For each `const LOCAL = CALLEE(...)` in the function body where CALLEE is
    // in the file-level callee_nonempty map (inferred from `assert(X.F.len >= 1)`
    // patterns in other functions), record the body from that point on as guarded
    // for (LOCAL, FIELD) pair.
    // Covers `const headers_a = message_body_as_view_headers(...)` where
    // verify_message() has `assert(headers.slice.len >= 1)`.
    {
        var ci = body_first;
        while (ci + 4 <= body_last) : (ci += 1) {
            if (ttags[ci] != .keyword_const) continue;
            if (ttags[ci + 1] != .identifier) continue;
            if (ttags[ci + 2] != .equal) continue;
            if (ttags[ci + 3] != .identifier) continue;
            if (ttags[ci + 4] != .l_paren) continue;
            const local_name = tree.tokenSlice(ci + 1);
            const callee_name = tree.tokenSlice(ci + 3);
            if (ctx.callee_nonempty.get(callee_name)) |field_name| {
                try out.append(gpa, .{
                    .names = .{ local_name, field_name, "" },
                    .n = 2,
                    .pair = true,
                    .first = ci,
                    .last = body_last,
                    .guard = ci,
                });
            }
        }
    }

    // ── Cross-pass 4: alloc-with-size-plus-N ─────────────────────────────────
    // `const LOCAL = try (anything).alloc(TYPE, EXPR + N)` where N ≥ 1 guarantees
    // LOCAL.len = EXPR + N ≥ 1 (since EXPR is usize ≥ 0 and +N ≥ 1).
    // Covers `const argv = try gpa.alloc([]const u8, cli.len + 1)` → argv.len ≥ 1.
    {
        var ci = body_first;
        while (ci + 4 <= body_last) : (ci += 1) {
            if (ttags[ci] != .keyword_const) continue;
            if (ttags[ci + 1] != .identifier) continue;
            if (ttags[ci + 2] != .equal) continue;
            if (ttags[ci + 3] != .keyword_try) continue;
            const local_name = tree.tokenSlice(ci + 1);
            // Find `alloc (` within the next 60 tokens.
            var alloc_paren: u32 = 0;
            {
                var j = ci + 4;
                const j_end = @min(ci + 60, body_last);
                while (j + 1 <= j_end) : (j += 1) {
                    if (ttags[j] == .identifier and
                        std.mem.eql(u8, tree.tokenSlice(j), "alloc") and
                        ttags[j + 1] == .l_paren)
                    {
                        alloc_paren = j + 1;
                        break;
                    }
                }
            }
            if (alloc_paren == 0) continue;
            // Track depth to find the last argument of alloc(...).
            var depth: u32 = 1;
            var last_arg_start: u32 = alloc_paren + 1;
            var close_paren: u32 = 0;
            {
                var k = alloc_paren + 1;
                while (k <= body_last) : (k += 1) {
                    switch (ttags[k]) {
                        .l_paren => depth += 1,
                        .r_paren => {
                            depth -= 1;
                            if (depth == 0) { close_paren = k; break; }
                        },
                        .comma => if (depth == 1) { last_arg_start = k + 1; },
                        else => {},
                    }
                }
            }
            if (close_paren == 0) continue;
            // Scan last argument [last_arg_start, close_paren) for `+ N` where N ≥ 1.
            var found = false;
            {
                var m = last_arg_start;
                while (m + 1 < close_paren) : (m += 1) {
                    if (ttags[m] != .plus) continue;
                    if (ttags[m + 1] != .number_literal) continue;
                    const n_val = std.fmt.parseUnsigned(u64, tree.tokenSlice(m + 1), 0) catch continue;
                    if (n_val >= 1) { found = true; break; }
                }
            }
            if (!found) continue;
            try out.append(gpa, .{
                .names = .{ local_name, "", "" },
                .n = 1,
                .pair = false,
                .first = ci,
                .last = body_last,
                .guard = ci,
            });
        }
    }

    // ── Monotone-positive field guards ────────────────────────────────────────
    // Fields detected as monotone-increasing-from-positive (struct default ≥ 1,
    // only @max assignments) are always ≥ 1 at any call site.
    // Emit a body-wide guarded range for each such field name so that subscripts
    // like `arr[obj.FIELD - 1]` where FIELD is in the set are suppressed.
    {
        var it = ctx.monotone_pos.keyIterator();
        while (it.next()) |key_ptr| {
            try out.append(gpa, .{
                .names = .{ key_ptr.*, "", "" },
                .n = 1,
                .pair = false,
                .first = body_first,
                .last = body_last,
                .guard = unwritable,
            });
        }
    }

    return out;
}

/// Last token a function-wide dotted assert on `outer.inner` still covers:
/// up to the first call, loop, block end, assignment to or address-of `outer`.
fn dottedAssertReach(tree: *const Ast, from: Ast.TokenIndex, body_last: Ast.TokenIndex, outer: []const u8, inner: []const u8) Ast.TokenIndex {
    const tags = tree.tokens.items(.tag);
    var j = from;
    while (j < body_last) : (j += 1) {
        switch (tags[j]) {
            .keyword_while, .keyword_for, .r_brace => return j,
            .l_paren => if (j > 0 and value_range.callInTokens(tree, j - 1, j + 1)) return j,
            .identifier => {
                const id = tree.tokenSlice(j);
                if (std.mem.eql(u8, id, outer) and value_range.addressTakenAt(tags, from, j)) return j;
                if ((std.mem.eql(u8, id, outer) or std.mem.eql(u8, id, inner)) and isAssignTok(tags[j + 1])) return j;
            },
            else => {},
        }
    }
    return body_last;
}

/// True when `node` is an array-init literal whose element list (between
/// `{` and `}`) contains only positive integer literals (no zero, no
/// variable references).  Handles all `array_init*` node variants.
fn isAllPositiveLiterals(
    tree: *const Ast,
    ttags: []const std.zig.Token.Tag,
    node: Ast.Node.Index,
) bool {
    const ntag = tree.nodeTag(node);
    switch (ntag) {
        .array_init,
        .array_init_comma,
        .array_init_one,
        .array_init_one_comma,
        .array_init_dot,
        .array_init_dot_comma,
        .array_init_dot_two,
        .array_init_dot_two_comma,
        => {},
        else => return false,
    }
    // Find the opening `{` in the node's token range.
    const first = tree.firstToken(node);
    const last = tree.lastToken(node);
    var brace: ?Ast.TokenIndex = null;
    var t = first;
    while (t <= last) : (t += 1) {
        if (ttags[t] == .l_brace) { brace = t; break; }
    }
    const open = brace orelse return false;
    // Scan element tokens between `{` and `}`.
    var has_elem = false;
    t = open + 1;
    while (t < last) : (t += 1) {
        switch (ttags[t]) {
            .number_literal => {
                const val = std.fmt.parseUnsigned(u64, tree.tokenSlice(t), 0) catch return false;
                if (val == 0) return false;
                has_elem = true;
            },
            .comma, .r_brace => {},
            else => return false, // identifier, operator, etc. → not a pure literal
        }
    }
    return has_elem;
}

/// True when the subscript `[` at `t` is inside a guarded if-body AND
/// the guard names match check_names according to the range's matching mode:
///   pair=false: any name in names[0..n] matches any name in check_names (OR)
///   pair=true:  ALL names in names[0..n] must appear in check_names (AND)
///               Used for dotted guards like `a.len > 0` to avoid suppressing
///               `b[b.len-1]` when only "len" coincidentally matches.
fn isInGuardedRange(
    ranges: []const GuardedRange,
    t: Ast.TokenIndex,
    check_names: []const []const u8,
    since: Ast.TokenIndex,
) bool {
    for (ranges) |r| {
        if (t < r.first or t > r.last or r.guard <= since) continue;
        if (r.pair) {
            // AND semantics: every name in the guard must appear in check_names.
            var all_found = true;
            for (r.names[0..r.n]) |gn| {
                var found = false;
                for (check_names) |cn| {
                    if (std.mem.eql(u8, cn, gn)) { found = true; break; }
                }
                if (!found) { all_found = false; break; }
            }
            if (all_found) return true;
        } else {
            // OR semantics: any matching name is enough.
            for (check_names) |cn| {
                for (r.names[0..r.n]) |gn| {
                    if (std.mem.eql(u8, cn, gn)) return true;
                }
            }
        }
    }
    return false;
}

/// Returns true when `assert(...)` within 30 tokens before `[` contains
/// `GUARD_IDENT (> | !=) 0` anywhere inside the call — including compound
/// conditions like `assert(a > 0 and b.len > 0)` and OR-short-circuit forms
/// like `assert(x == 0 or arr[x - 1] < limit)`.
///
/// Scans up to 24 tokens inside the `assert(` for any simple or dotted
/// zero-guard pattern, stopping at the first `r_paren` at depth 0.
fn hasAssertGuard(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    body_first: Ast.TokenIndex,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
    since: Ast.TokenIndex,
) bool {
    if (t < 6) return false;
    const window: u32 = 50;
    const start: Ast.TokenIndex = @max(if (t >= window) t - window else 0, since);
    var k: Ast.TokenIndex = t;
    while (k > start) {
        k -= 1;
        if (tags[k] != .identifier) continue;
        if (!std.mem.eql(u8, tree.tokenSlice(k), "assert")) continue;
        if (k + 1 >= t or tags[k + 1] != .l_paren) continue;
        if (!isTrustedAssert(tags, tree, k)) continue;
        if (!assertDominates(tags, tree, body_first, k, t, guard_names)) continue;
        if (guardAddressTakenBefore(tags, tree, body_first, k, guard_names)) continue;
        const close = matchingParen(tags, k + 1) orelse continue;

        // Scan inside assert( ... ) for any IDENT (> | !=) 0 pattern.
        // Stop at the first unbalanced `)` or after 26 tokens.
        // IMPORTANT: check the dotted pattern FIRST and advance past it so the
        // inner identifier (e.g. "len" in `a.len > 0`) is not then matched as a
        // standalone simple-ident guard on a subsequent iteration.
        var depth: u32 = 1;
        var ct = k + 2;
        while (ct < t and ct < k + 26) : (ct += 1) {
            if (tags[ct] == .l_paren) { depth += 1; continue; }
            if (tags[ct] == .r_paren) {
                if (depth == 0) break;
                depth -= 1;
                if (depth == 0) break;
                continue;
            }
            if (tags[ct] != .identifier) continue;

            // Dotted: OUTER . INNER (> | !=) 0
            // Require BOTH outer AND inner to appear in guard_names.  Skip past
            // the whole 5-token pattern regardless of match to prevent the
            // inner identifier from being matched as a simple guard later.
            if (ct + 4 < t and
                tags[ct + 1] == .period and
                tags[ct + 2] == .identifier and
                isNonzeroCmpLiteral(tags, tree, ct + 3, ct + 4) and
                isJunctAtom(tags, k + 2, close, ct, .keyword_or))
            {
                const outer_id = tree.tokenSlice(ct);
                const inner_id = tree.tokenSlice(ct + 2);
                var has_outer = false;
                var has_inner = false;
                for (guard_names) |gn| {
                    if (std.mem.eql(u8, outer_id, gn)) has_outer = true;
                    if (std.mem.eql(u8, inner_id, gn)) has_inner = true;
                }
                if (has_outer and has_inner) return true;
                ct += 4; // skip `.INNER cmp 0`; loop adds 1 more
                continue;
            }

            // Simple: IDENT (> 0 | != 0 | >= N≥1)
            if (ct + 2 < t and isNonzeroCmpLiteral(tags, tree, ct + 1, ct + 2) and
                isJunctAtom(tags, k + 2, close, ct, .keyword_or))
            {
                const guard_id = tree.tokenSlice(ct);
                for (guard_names) |gn| {
                    if (std.mem.eql(u8, guard_id, gn)) return true;
                }
            }

            // OR-short-circuit: `IDENT == 0 keyword_or` — the RHS of the `or`
            // is only evaluated when IDENT != 0, so subscripts in the RHS are safe.
            // Covers `assert(offset == 0 or arr[offset - 1] < key)`.
            if (ct + 3 < t and
                tags[ct + 1] == .equal_equal and
                tags[ct + 2] == .number_literal and
                std.mem.eql(u8, tree.tokenSlice(ct + 2), "0") and
                tags[ct + 3] == .keyword_or and
                isJunctAtom(tags, k + 2, close, ct, .keyword_and))
            {
                const guard_id = tree.tokenSlice(ct);
                for (guard_names) |gn| {
                    if (std.mem.eql(u8, guard_id, gn)) return true;
                }
            }
        }
    }
    return false;
}

/// `cmp lit` is one of `> 0`, `!= 0`, `>= N` (N ≥ 1): the left operand is ≥ 1.
fn isNonzeroCmpLiteral(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    cmp_tok: Ast.TokenIndex,
    lit_tok: Ast.TokenIndex,
) bool {
    if (tags[lit_tok] != .number_literal) return false;
    const val = tree.tokenSlice(lit_tok);
    return switch (tags[cmp_tok]) {
        .angle_bracket_right, .bang_equal => std.mem.eql(u8, val, "0"),
        .angle_bracket_right_equal => isPositiveLiteral(val),
        else => false,
    };
}

/// Token-level dominance check for the `assert` call whose name token is
/// `k`, guarding the subscript at `t`.  The assert only bounds the index
/// when, on every path to `t`, it has run and the guarded value has not
/// changed since:
///   - a use inside the assert's own parentheses is always covered;
///   - the assert is a statement of its own (preceded by `;`, `{` or `}`),
///     not the body of an unbraced `if`/`else`/switch prong;
///   - its block is still open at `t` (no `}` closes it first — that would
///     put `t` in a sibling branch or after the block);
///   - no guard name is reassigned between the assert and `t` (`+=` is
///     monotone and allowed); when a loop lies between them, the reassignment
///     scan covers the rest of the assert's block (the back-edge).
fn assertDominates(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    body_first: Ast.TokenIndex,
    k: Ast.TokenIndex,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
) bool {
    // Matching `)` of `assert(`.
    var close: Ast.TokenIndex = k + 2;
    var depth: u32 = 1;
    const n: Ast.TokenIndex = @intCast(tags.len);
    while (close < n) : (close += 1) {
        if (tags[close] == .l_paren) depth += 1 else if (tags[close] == .r_paren) {
            depth -= 1;
            if (depth == 0) break;
        }
    }
    if (close >= n) return false;
    if (t < close) return true;

    // Statement start: skip a `std . debug .` qualifier.
    var head = k;
    while (head >= 2 and tags[head - 1] == .period and tags[head - 2] == .identifier) head -= 2;
    if (head == 0) return false;
    switch (tags[head - 1]) {
        .semicolon, .l_brace, .r_brace => {},
        else => return false,
    }

    // Block still open at `t`; note loops on the way.
    var bdepth: i32 = 0;
    var has_loop = false;
    var j = close + 1;
    while (j < t) : (j += 1) {
        switch (tags[j]) {
            .l_brace => bdepth += 1,
            .r_brace => {
                bdepth -= 1;
                if (bdepth < 0) return false;
            },
            .keyword_while, .keyword_for => has_loop = true,
            else => {},
        }
    }

    // Reassignment scan: up to `t`, or to the end of the assert's block when
    // a loop may carry a later write back around to `t`.
    var end = t;
    if (has_loop) {
        var d: i32 = 0;
        end = close + 1;
        while (end < n) : (end += 1) {
            if (tags[end] == .l_brace) d += 1 else if (tags[end] == .r_brace) {
                d -= 1;
                if (d < 0) break;
            }
        }
    }
    j = close + 1;
    while (j + 1 < end) : (j += 1) {
        if (tags[j] != .identifier) continue;
        const op = tags[j + 1];
        if (op == .plus_equal or !isAssignTok(op)) {
            // `&name` (also `&(name)`) may let a callee write it.
            if (!value_range.addressTakenAt(tags, 0, j)) continue;
        }
        const id = tree.tokenSlice(j);
        for (guard_names) |gn| {
            if (std.mem.eql(u8, id, gn)) return false;
        }
    }
    // A non-local root (a global, or a field path such as `self.n` reached
    // through a pointer) can be written by any call before the use.
    const dotted = guard_names.len > 1;
    if (dotted or !value_range.nameIsFnLocal(tree, body_first, t, guard_names[0])) {
        if (value_range.callInTokens(tree, close + 1, end)) return false;
    }
    return true;
}

/// Is a guard name address-taken (`&name`) between the start of the enclosing
/// function and the assert at `k`?  A pointer taken earlier (`const p = &n;`)
/// can write the value after the assert (`p.* = 0`).
fn guardAddressTakenBefore(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    body_first: Ast.TokenIndex,
    k: Ast.TokenIndex,
    guard_names: []const []const u8,
) bool {
    // Scan the whole body up to the assert: a nested `struct { fn g() }` in
    // between must not hide an earlier `&n`.
    var j = k;
    while (j > body_first) {
        j -= 1;
        if (tags[j] != .identifier or !value_range.addressTakenAt(tags, body_first, j)) continue;
        const id = tree.tokenSlice(j);
        for (guard_names) |gn| {
            if (std.mem.eql(u8, id, gn)) return true;
        }
    }
    return false;
}

/// Is the `assert` name token at `k` a trusted `std.debug.assert`?  A bare
/// `assert` must be bound to it file-wide (a local `fn assert` or soft-assert
/// alias need not panic); `debug.assert` needs `debug` bound to `std.debug`;
/// `std.debug.assert` and `@import("std").debug.assert` are trusted as is.
fn isTrustedAssert(tags: []const std.zig.Token.Tag, tree: *const Ast, k: Ast.TokenIndex) bool {
    if (k < 2 or tags[k - 1] != .period) return value_range.fileBindsDebugAssert(tree);
    if (tags[k - 2] != .identifier or !std.mem.eql(u8, tree.tokenSlice(k - 2), "debug")) return false;
    if (k >= 3 and tags[k - 3] == .period) {
        if (k >= 4 and tags[k - 4] == .identifier and std.mem.eql(u8, tree.tokenSlice(k - 4), "std"))
            return !(k >= 5 and tags[k - 5] == .period);
        if (k >= 7 and tags[k - 4] == .r_paren and tags[k - 5] == .string_literal and
            std.mem.eql(u8, tree.tokenSlice(k - 5), "\"std\"") and tags[k - 6] == .l_paren and
            tags[k - 7] == .builtin and std.mem.eql(u8, tree.tokenSlice(k - 7), "@import")) return true;
        return false;
    }
    return value_range.fileBindsStdDebug(tree);
}

/// Matching `)` for the `(` at `open`.
fn matchingParen(tags: []const std.zig.Token.Tag, open: Ast.TokenIndex) ?Ast.TokenIndex {
    var depth: u32 = 0;
    var j = open;
    while (j < tags.len) : (j += 1) {
        if (tags[j] == .l_paren) depth += 1 else if (tags[j] == .r_paren) {
            depth -= 1;
            if (depth == 0) return j;
        }
    }
    return null;
}

/// Does the comparison atom at `pos` in the condition `[lo, hi)` decide the
/// condition the plain way?  With `bad = .keyword_or`: the condition is true
/// only if the atom is (it is a conjunct — no enclosing `or`).  With
/// `bad = .keyword_and`: the condition is false only if the atom is (a
/// disjunct).  Either way the atom must not sit under a `!` or inside a call's
/// argument list or a subscript.
fn isJunctAtom(
    tags: []const std.zig.Token.Tag,
    lo: Ast.TokenIndex,
    hi: Ast.TokenIndex,
    pos: Ast.TokenIndex,
    bad: std.zig.Token.Tag,
) bool {
    var stack: [32]Ast.TokenIndex = undefined;
    var sp: usize = 0;
    var j = lo;
    while (j < pos) : (j += 1) {
        switch (tags[j]) {
            .l_paren, .l_bracket, .l_brace => {
                if (sp == stack.len) return false;
                stack[sp] = j;
                sp += 1;
            },
            .r_paren, .r_bracket, .r_brace => {
                if (sp == 0) return false;
                sp -= 1;
            },
            else => {},
        }
    }
    const encl = stack[0..sp];
    for (encl) |op| {
        if (tags[op] != .l_paren) return false;
        if (op > lo and tags[op - 1] != .l_paren and tags[op - 1] != .keyword_and and
            tags[op - 1] != .keyword_or) return false;
    }
    if (pos > lo and tags[pos - 1] == .bang) return false;
    // A `bad` junctor whose innermost open group encloses `pos` (or the
    // condition root) means the atom does not decide the condition.
    var sp2: usize = 0;
    var stack2: [32]Ast.TokenIndex = undefined;
    j = lo;
    while (j < hi) : (j += 1) {
        switch (tags[j]) {
            .l_paren, .l_bracket, .l_brace => {
                if (sp2 == stack2.len) return false;
                stack2[sp2] = j;
                sp2 += 1;
            },
            .r_paren, .r_bracket, .r_brace => {
                if (sp2 == 0) break;
                sp2 -= 1;
            },
            else => if (tags[j] == bad) {
                if (sp2 == 0) return false;
                const g = stack2[sp2 - 1];
                for (encl) |op| if (op == g) return false;
            },
        }
    }
    return true;
}

fn isAssignTok(tag: std.zig.Token.Tag) bool {
    return switch (tag) {
        .equal,
        .plus_equal,
        .minus_equal,
        .asterisk_equal,
        .slash_equal,
        .percent_equal,
        .plus_percent_equal,
        .minus_percent_equal,
        .asterisk_percent_equal,
        .plus_pipe_equal,
        .minus_pipe_equal,
        .asterisk_pipe_equal,
        .angle_bracket_angle_bracket_left_equal,
        .angle_bracket_angle_bracket_left_pipe_equal,
        .angle_bracket_angle_bracket_right_equal,
        .ampersand_equal,
        .pipe_equal,
        .caret_equal,
        => true,
        else => false,
    };
}

/// Returns true when an early-return guard `if (GUARD == 0) return …`
/// precedes the subscript at `t` within 45 tokens.
///
/// The guard ensures execution only reaches `[` when GUARD != 0.
/// Semicolons between the return statement and `[` are allowed.
///
/// Matched patterns:
///   Simple: `if ( GUARD_IDENT == 0 ) keyword_return`  (return within 3 tok of `)`)
///   Dotted: `if ( OUTER . INNER == 0 ) keyword_return`
fn hasEarlyReturnGuard(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    cache: *file_cache_mod.FileCache,
    body_first: Ast.TokenIndex,
    body_last: Ast.TokenIndex,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
    since: Ast.TokenIndex,
) bool {
    const k = earlyReturnGuardAt(tags, tree, t, guard_names) orelse return false;
    if (k <= since) return false;
    // The subscript inside the exit arm itself (`if (n != 0 or n == 0) return buf[n - 1];`)
    // runs where the guard holds, not after it.
    if (guardExitArm(tags, k, t).last >= t) return false;
    // A write to the index between the guard and the use (`n = 0;`) undoes it.
    if (writtenBetween(tags, tree, cache, k, guardExitArm(tags, k, t).last + 1, t, guard_names)) return false;
    // A non-local root (a global, a field path, or an address-taken local)
    // can be written by a call between the guard's exit and the use.  A call
    // inside the exit itself (`if (gn == 0) return foo();`) does not count.
    const dotted = guard_names.len > 1;
    if (dotted or !value_range.nameIsFnLocal(tree, body_first, body_last, guard_names[0])) {
        // Skip only the exit arm: the rest of the condition and an `else`
        // arm run where the guard holds.
        const arm = guardExitArm(tags, k, t);
        if (value_range.callInTokens(tree, k, arm.first)) return false;
        const from = arm.last + 1;
        if (from < t and value_range.callInTokens(tree, from, value_range.reachEnd(tree, from, t))) return false;
    }
    return true;
}

/// True when an assignment in [from, t) replaces any prefix of the guarded path
/// and has run by the time `t` does.  `guard` is the check the path follows.
fn writtenBetween(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    cache: *file_cache_mod.FileCache,
    guard: Ast.TokenIndex,
    from: Ast.TokenIndex,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
) bool {
    var i = from;
    while (i + 1 < t) : (i += 1) {
        if (i > 0 and tags[i - 1] == .period) continue;
        var part = i;
        for (guard_names) |name| {
            if (part + 1 >= t or tags[part] != .identifier or
                !std.mem.eql(u8, tree.tokenSlice(part), name)) break;
            // `self.* = …` replaces every field.
            if (isAssignTok(tags[part + 1]) or
                (tags[part + 1] == .period_asterisk and isAssignTok(tags[part + 2])))
            {
                if (value_range.writeStillDeferred(cache, tree, guard, i, t)) break;
                return true;
            }
            if (tags[part + 1] != .period) break;
            part += 2;
        }
    }
    return false;
}

/// Token range of the exit arm of the `if` at `k`: the then-arm after the
/// condition's closing `)`, either a braced block or a statement up to its
/// `;`.  Bounded by `t`.
fn guardExitArm(tags: []const std.zig.Token.Tag, k: Ast.TokenIndex, t: Ast.TokenIndex) struct { first: Ast.TokenIndex, last: Ast.TokenIndex } {
    // Matching `)` of `if (`.
    var depth: u32 = 0;
    var i = k + 1;
    while (i < t) : (i += 1) {
        switch (tags[i]) {
            .l_paren => depth += 1,
            .r_paren => {
                depth -= 1;
                if (depth == 0) break;
            },
            else => {},
        }
    }
    const first = i + 1;
    if (first >= t) return .{ .first = t, .last = t };
    depth = 0;
    i = first;
    while (i < t) : (i += 1) {
        switch (tags[i]) {
            .l_paren, .l_bracket, .l_brace => depth += 1,
            .r_paren, .r_bracket => depth -|= 1,
            .r_brace => {
                depth -|= 1;
                if (depth == 0 and tags[first] == .l_brace) return .{ .first = first, .last = i };
            },
            .semicolon => if (depth == 0) return .{ .first = first, .last = i },
            // `if (gn == 0) return 0 else bump();`: the else arm is not exit.
            .keyword_else => if (depth == 0) return .{ .first = first, .last = i - 1 },
            else => {},
        }
    }
    return .{ .first = first, .last = t };
}

/// Token index of the `if` of an early-exit zero guard on `guard_names`
/// before `t`, or null.
fn earlyReturnGuardAt(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
) ?Ast.TokenIndex {
    if (t < 8) return null;
    const window: u32 = 45;
    const start: Ast.TokenIndex = if (t >= window) t - window else 0;
    var k: Ast.TokenIndex = t;
    while (k > start) {
        k -= 1;
        if (tags[k] != .keyword_if) continue;

        // Simple: `if ( GUARD_IDENT == 0 ) keyword_return`
        //   condition closes at k+5; return must appear within 3 tokens of it.
        if (k + 6 < t and
            tags[k + 1] == .l_paren and
            tags[k + 2] == .identifier and
            tags[k + 3] == .equal_equal and
            tags[k + 4] == .number_literal and
            std.mem.eql(u8, tree.tokenSlice(k + 4), "0") and
            tags[k + 5] == .r_paren)
        {
            if (hasExitWithin(tags, tree, k, k + 6, t)) {
                const guard_id = tree.tokenSlice(k + 2);
                for (guard_names) |gn| {
                    if (std.mem.eql(u8, guard_id, gn)) return k;
                }
            }
        }

        // Dotted: `if ( OUTER . INNER == 0 ) keyword_return`
        //   condition closes at k+7; return within 3 tokens.
        if (k + 8 < t and
            tags[k + 1] == .l_paren and
            tags[k + 2] == .identifier and
            tags[k + 3] == .period and
            tags[k + 4] == .identifier and
            tags[k + 5] == .equal_equal and
            tags[k + 6] == .number_literal and
            std.mem.eql(u8, tree.tokenSlice(k + 6), "0") and
            tags[k + 7] == .r_paren)
        {
            if (hasExitWithin(tags, tree, k, k + 8, t)) {
                const outer_id = tree.tokenSlice(k + 2);
                const inner_id = tree.tokenSlice(k + 4);
                var has_outer = false;
                var has_inner = false;
                for (guard_names) |gn| {
                    if (std.mem.eql(u8, outer_id, gn)) has_outer = true;
                    if (std.mem.eql(u8, inner_id, gn)) has_inner = true;
                }
                if (has_outer and has_inner) return k;
            }
        }

        // Compound `<=` early-exit: `if (GUARD <= ... or ...) return/break/continue`.
        // For unsigned GUARD, `GUARD <= anything` is satisfied when GUARD == 0
        // (0 ≤ any unsigned value).  After the early-exit, GUARD ≥ 1 is guaranteed.
        // Scan forward from the opening `(` to find the matching `)`, then check
        // for a return/break/continue within 3 tokens.
        if (k + 3 < t and
            tags[k + 1] == .l_paren and
            tags[k + 2] == .identifier and
            tags[k + 3] == .angle_bracket_left_equal)
        {
            const guard_id = tree.tokenSlice(k + 2);
            var matched = false;
            for (guard_names) |gn| {
                if (std.mem.eql(u8, guard_id, gn)) { matched = true; break; }
            }
            if (matched) {
                // Walk forward to find the closing `)`.
                var depth: u32 = 1;
                var j: Ast.TokenIndex = k + 2;
                while (j < t and j < k + 60) : (j += 1) {
                    if (tags[j] == .l_paren) depth += 1 else if (tags[j] == .r_paren) {
                        depth -= 1;
                        if (depth == 0) break;
                    }
                }
                if (depth == 0 and hasExitWithin(tags, tree, k, j + 1, t)) return k;
            }
        }

        // Cross-variable `<` early-exit: `if (GUARD < OTHER + N) return/break/continue`
        // where N >= 1.  After the early-exit, GUARD >= OTHER + N >= N >= 1.
        // Pattern: `if ( GUARD_ID < OTHER_ID + N_LIT ) exit`
        if (k + 8 < t and
            tags[k + 1] == .l_paren and
            tags[k + 2] == .identifier and
            tags[k + 3] == .angle_bracket_left and
            tags[k + 4] == .identifier and
            tags[k + 5] == .plus and
            tags[k + 6] == .number_literal and
            tags[k + 7] == .r_paren)
        {
            const n_val = std.fmt.parseUnsigned(u64, tree.tokenSlice(k + 6), 10) catch 0;
            if (n_val >= 1) {
                const guard_id = tree.tokenSlice(k + 2);
                var matched = false;
                for (guard_names) |gn| {
                    if (std.mem.eql(u8, guard_id, gn)) { matched = true; break; }
                }
                if (matched and hasExitWithin(tags, tree, k, k + 8, t)) return k;
            }
        }

        // OR-branch early-exit: `if (A or GUARD == 0) return/break/continue`
        //   Dotted: `if (... or OUTER . INNER == 0) exit`
        //   Simple: `if (... or GUARD == 0) exit`
        // After the early-exit any path that reaches [t] has GUARD != 0.
        // Walk the condition of the if and look for `keyword_or GUARD == 0`
        // followed by `)` and then an exit.
        if (k + 2 < t and tags[k + 1] == .l_paren) {
            // Walk forward to find closing `)` at depth 0.
            // Start at k+2 (first token inside the paren) with depth=1.
            var depth2: u32 = 1;
            var j2: Ast.TokenIndex = k + 2;
            while (j2 < t and j2 < k + 80) : (j2 += 1) {
                if (tags[j2] == .l_paren) depth2 += 1 else if (tags[j2] == .r_paren) {
                    depth2 -= 1;
                    if (depth2 == 0) break;
                }
            }
            if (depth2 == 0 and hasExitWithin(tags, tree, k, j2 + 1, t)) {
                // Scan condition interior for `keyword_or GUARD == 0` patterns.
                var ci = k + 2;
                while (ci + 3 < j2) : (ci += 1) {
                    if (tags[ci] != .keyword_or) continue;
                    // Dotted: or OUTER . INNER == 0 ) — ci+6 must be j2
                    if (ci + 6 == j2 and
                        tags[ci + 1] == .identifier and
                        tags[ci + 2] == .period and
                        tags[ci + 3] == .identifier and
                        tags[ci + 4] == .equal_equal and
                        tags[ci + 5] == .number_literal and
                        std.mem.eql(u8, tree.tokenSlice(ci + 5), "0"))
                    {
                        const outer_id = tree.tokenSlice(ci + 1);
                        const inner_id = tree.tokenSlice(ci + 3);
                        var has_outer = false;
                        var has_inner = false;
                        for (guard_names) |gn| {
                            if (std.mem.eql(u8, outer_id, gn)) has_outer = true;
                            if (std.mem.eql(u8, inner_id, gn)) has_inner = true;
                        }
                        if (has_outer and has_inner) return k;
                    }
                    // Simple: or GUARD == 0 ) — ci+4 must be j2
                    if (ci + 4 == j2 and
                        tags[ci + 1] == .identifier and
                        tags[ci + 2] == .equal_equal and
                        tags[ci + 3] == .number_literal and
                        std.mem.eql(u8, tree.tokenSlice(ci + 3), "0"))
                    {
                        const guard_id = tree.tokenSlice(ci + 1);
                        for (guard_names) |gn| {
                            if (std.mem.eql(u8, guard_id, gn)) return k;
                        }
                    }
                }
            }
        }
    }
    return null;
}

/// True when `OUTER . INNER - 1` appears within 80 tokens before the `[` at
/// position `t` in a NON-subscript context (i.e. the `OUTER` token is NOT
/// immediately preceded by `[`).
///
/// Rationale: if a programmer writes `x = arr.field - 1` (arithmetic), they are
/// implicitly asserting `arr.field > 0` — otherwise the subtraction underflows.
/// A subsequent subscript `buf[arr.field - 1]` carries the same assumption, so
/// it is redundant to flag it separately.
///
/// Only applied to Form B (dotted OUTER.INNER) to avoid overly-broad suppression;
/// requires BOTH outer and inner names to match check_names (pair semantics).
fn hasPriorArithmeticGuard(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
    since: Ast.TokenIndex,
) bool {
    if (t < 5) return false;
    const window: u32 = 80;
    const start: Ast.TokenIndex = @max(if (t >= window) t - window else 0, since);
    var k: Ast.TokenIndex = t;
    while (k > start) {
        k -= 1;
        if (tags[k] != .identifier) continue;
        if (k + 4 >= t) continue; // too close to the current subscript
        if (tags[k + 1] != .period) continue;
        if (tags[k + 2] != .identifier) continue;
        if (tags[k + 3] != .minus) continue;
        if (tags[k + 4] != .number_literal) continue;
        if (!std.mem.eql(u8, tree.tokenSlice(k + 4), "1")) continue;
        // Skip if this is itself a subscript expression (preceded by `[`).
        if (k > 0 and tags[k - 1] == .l_bracket) continue;
        // Require both names to match (pair semantics prevents false suppression).
        const outer = tree.tokenSlice(k);
        const inner = tree.tokenSlice(k + 2);
        var has_outer = false;
        var has_inner = false;
        for (guard_names) |gn| {
            if (std.mem.eql(u8, outer, gn)) has_outer = true;
            if (std.mem.eql(u8, inner, gn)) has_inner = true;
        }
        if (has_outer and has_inner) return true;
    }
    return false;
}

/// Is the then-arm an exit that prevents execution from reaching the use?
fn hasExitWithin(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    guard: Ast.TokenIndex,
    from: Ast.TokenIndex,
    use: Ast.TokenIndex,
) bool {
    // The exit must start the then-arm (`) return` or `) { return`).
    var exit = from;
    if (exit < use and tags[exit] == .l_brace) exit += 1;
    if (exit >= use) return false;
    switch (tags[exit]) {
        .keyword_return, .keyword_continue, .keyword_break => {},
        else => return false,
    }
    const block_end = guardBlockEnd(tree, guard) orelse return false;
    if (use > block_end) return false;
    return switch (tags[exit]) {
        .keyword_return => true,
        .keyword_continue, .keyword_break => exitTargetContainsUse(tree, exit, use),
        else => unreachable,
    };
}

/// Only a direct statement of a block is necessarily evaluated before later
/// statements in that block. This excludes unbraced conditional arms.
fn guardBlockEnd(tree: *const Ast, guard: Ast.TokenIndex) ?Ast.TokenIndex {
    for (1..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @enumFromInt(index);
        var buffer: [2]Ast.Node.Index = undefined;
        const stmts = tree.blockStatements(&buffer, node) orelse continue;
        if (tree.nodeMainToken(node) >= guard or tree.lastToken(node) < guard) continue;
        for (stmts) |stmt| {
            if (tree.nodeMainToken(stmt) == guard) return tree.lastToken(node);
        }
    }
    return null;
}

fn exitTargetContainsUse(tree: *const Ast, exit: Ast.TokenIndex, use: Ast.TokenIndex) bool {
    const tags = tree.tokens.items(.tag);
    const label = if (tags[exit + 1] == .colon) tree.tokenSlice(exit + 2) else null;
    var target_start: Ast.TokenIndex = 0;
    var target_end: Ast.TokenIndex = 0;

    for (1..tree.nodes.len) |index| {
        const node: Ast.Node.Index = @enumFromInt(index);
        const Target = struct { body: Ast.Node.Index, label: ?Ast.TokenIndex };
        const target: Target = switch (tree.nodeTag(node)) {
            .while_simple, .while_cont, .@"while" => blk: {
                const full = tree.fullWhile(node).?;
                break :blk .{ .body = full.ast.then_expr, .label = full.label_token };
            },
            .for_simple, .@"for" => blk: {
                const full = tree.fullFor(node).?;
                break :blk .{ .body = full.ast.then_expr, .label = full.label_token };
            },
            .block, .block_semicolon, .block_two, .block_two_semicolon => blk: {
                if (label == null or tags[exit] != .keyword_break) continue;
                const first = tree.firstToken(node);
                if (first == tree.nodeMainToken(node)) continue;
                break :blk .{ .body = node, .label = first };
            },
            else => continue,
        };
        if (label) |name| {
            const label_token = target.label orelse continue;
            if (!std.mem.eql(u8, tree.tokenSlice(label_token), name)) continue;
        }
        const first = tree.firstToken(target.body);
        if (first > exit or first < target_start) continue;
        const last = tree.lastToken(target.body);
        if (last < exit) continue;
        target_start = first;
        target_end = last;
    }
    return use <= target_end;
}

/// True when `IDENT += 1` appears within 35 tokens before `t`.  After
/// `x += 1`, x ≥ 1, so `arr[x - 1]` is in bounds.
fn hasIncrementGuard(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
    since: Ast.TokenIndex,
) bool {
    if (t < 3) return false;
    const window: u32 = 35;
    const start: Ast.TokenIndex = @max(if (t >= window) t - window else 0, since);
    var k: Ast.TokenIndex = t;
    while (k > start) {
        k -= 1;
        if (tags[k] != .identifier) continue;
        if (k + 2 >= t) continue;
        if (tags[k + 1] != .plus_equal) continue;
        if (tags[k + 2] != .number_literal or !std.mem.eql(u8, tree.tokenSlice(k + 2), "1")) continue;
        const id = tree.tokenSlice(k);
        for (guard_names) |gn| {
            if (std.mem.eql(u8, id, gn)) return true;
        }
    }
    return false;
}

/// True when `IDENT ... = 1` (initialized to 1) appears within 50 tokens
/// before `t`.  Looks forward up to 5 tokens from the identifier for `= 1`,
/// skipping an optional `: Type` annotation.  `var x: T = 1` means x starts
/// at 1, making `arr[x - 1]` safe on its first use.
fn hasInitToOneGuard(
    tags: []const std.zig.Token.Tag,
    tree: *const Ast,
    body_first: Ast.TokenIndex,
    t: Ast.TokenIndex,
    guard_names: []const []const u8,
    since: Ast.TokenIndex,
) bool {
    if (t < 5) return false;
    const window: u32 = 50;
    // Function-local declarations only: a file-scope `var g = 1;` can be
    // reset by any other function.
    const start: Ast.TokenIndex = @max(@max(if (t >= window) t - window else 0, body_first), since);
    var k: Ast.TokenIndex = t;
    while (k > start) {
        k -= 1;
        if (tags[k] != .identifier) continue;
        const id = tree.tokenSlice(k);
        var matched = false;
        for (guard_names) |gn| {
            if (std.mem.eql(u8, id, gn)) { matched = true; break; }
        }
        if (!matched) continue;
        // Only match LOCAL variable declarations (preceded by `const` or `var`).
        // Struct field defaults (`field: type = 1,`) and function parameters
        // must not trigger this guard — the default does not prove the value is
        // always 1 at runtime (it can be changed after construction).
        if (k == 0 or (tags[k - 1] != .keyword_const and tags[k - 1] != .keyword_var)) continue;
        // Scan forward up to 5 tokens for `equal number_literal("1")`.
        var j = k + 1;
        while (j < t and j <= k + 5) : (j += 1) {
            if (tags[j] == .equal) {
                if (j + 1 < t and
                    tags[j + 1] == .number_literal and
                    std.mem.eql(u8, tree.tokenSlice(j + 1), "1"))
                    return true;
                break;
            }
        }
    }
    return false;
}

fn report(
    gpa: std.mem.Allocator,
    problems: *std.ArrayListUnmanaged(Problem),
    tree: *const Ast,
    lb_tok: Ast.TokenIndex,
    idx_name: []const u8,
) !void {
    const msg = try std.fmt.allocPrint(
        gpa,
        "`[{s} - 1]` — if `{s}` is `usize` (or any unsigned type) and equals `0`, the subtraction wraps to `maxInt(usize)`, producing an OOB panic (Debug/Safe) or silent arbitrary-memory read (ReleaseFast); add a `{s} > 0` (or `{s} != 0`) guard before this expression",
        .{ idx_name, idx_name, idx_name, idx_name },
    );
    errdefer gpa.free(msg);
    try problems.append(gpa, .{
        .rule_id = R,
        .severity = .@"error",
        .start = Pos.fromTokenStart(tree, lb_tok),
        .end = Pos.fromTokenEnd(tree, lb_tok + 4),
        .message = msg,
    });
}

fn reportC(
    gpa: std.mem.Allocator,
    problems: *std.ArrayListUnmanaged(Problem),
    tree: *const Ast,
    lb_tok: Ast.TokenIndex,
    recv: []const u8,
    field: []const u8,
) !void {
    const msg = try std.fmt.allocPrint(
        gpa,
        "`[{s}.{s}.len - 1]` — if `{s}.{s}.len` is `0`, the subtraction wraps to `maxInt(usize)`, producing an OOB panic (Debug/Safe) or silent arbitrary-memory read (ReleaseFast); add a `{s}.{s}.len > 0` guard before this expression",
        .{ recv, field, recv, field, recv, field },
    );
    errdefer gpa.free(msg);
    try problems.append(gpa, .{
        .rule_id = R,
        .severity = .@"error",
        .start = Pos.fromTokenStart(tree, lb_tok),
        .end = Pos.fromTokenEnd(tree, lb_tok + 8),
        .message = msg,
    });
}

// ── Tests ──────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: basic fires" {
    try testing.expectFires(check, R,
        \\fn prev(items: []const u8, idx: usize) u8 {
        \\    return items[idx - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: field minus one fires" {
    try testing.expectFires(check, R,
        \\const Self = struct { current: usize, items: []const u8 };
        \\fn prev(self: Self) u8 {
        \\    return self.items[self.current - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: idx - 2 does not fire" {
    try testing.expectNoFire(check,
        \\fn f(items: []const u8, idx: usize) u8 {
        \\    return items[idx - 2];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: idx + 1 does not fire" {
    try testing.expectNoFire(check,
        \\fn f(items: []const u8, idx: usize) u8 {
        \\    return items[idx + 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: plain index does not fire" {
    try testing.expectNoFire(check,
        \\fn f(items: []const u8, idx: usize) u8 {
        \\    return items[idx];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: recv.field.len - 1 fires (Form C)" {
    try testing.expectFires(check, R,
        \\const Self = struct { args: []const u8 };
        \\fn deinit(self: *Self) void {
        \\    _ = self.args[self.args.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: recv.field.len - 2 does not fire" {
    try testing.expectNoFire(check,
        \\const Self = struct { args: []const u8 };
        \\fn f(self: *Self) void {
        \\    _ = self.args[self.args.len - 2];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form A suppressed by and-guard" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, x: usize) u8 {
        \\    return if (x > 0 and buf[x - 1] == 0) 1 else 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form A suppressed by != 0 and-guard" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, x: usize) u8 {
        \\    return if (x != 0 and buf[x - 1] == 0) 1 else 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form A fires when guard uses different ident" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, x: usize, y: usize) u8 {
        \\    return if (y > 0 and buf[x - 1] == 0) 1 else 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form B suppressed by and-guard on outer ident" {
    try testing.expectNoFire(check,
        \\fn f(items: []const u8, s: anytype) bool {
        \\    return s.len > 0 and items[s.len - 1] == 0;
        \\}
        \\
    );
}

// ── If-body guard tests ────────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: Form A suppressed by if-body guard (simple)" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, x: usize) void {
        \\    if (x > 0) assert(buf[x - 1] == 0);
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form A suppressed by if-body guard (!= 0)" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, x: usize) void {
        \\    if (x != 0) doSomething(buf[x - 1]);
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form A fires when guard uses different ident (if-body)" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, x: usize, y: usize) void {
        \\    if (y > 0) _ = buf[x - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form A fires when if guard is followed by semicolon" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, x: usize) void {
        \\    if (x > 0) doSomething();
        \\    _ = buf[x - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form A suppressed inside multi-statement block" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, x: usize) void {
        \\    if (x > 0) {
        \\        doSomething();
        \\        _ = buf[x - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form B suppressed by if-body guard (dotted)" {
    try testing.expectNoFire(check,
        \\fn f(arr: []const u8, s: anytype) void {
        \\    if (s.len > 0) assert(arr[s.len - 1] == 0);
        \\}
        \\
    );
}

// ── Assert guard tests ─────────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: Form A suppressed by assert guard (simple)" {
    try testing.expectNoFire(check,
        \\const assert = std.debug.assert;
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    assert(n > 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form B suppressed by assert guard (dotted)" {
    try testing.expectNoFire(check,
        \\const assert = @import("std").debug.assert;
        \\fn f(buf: []const u8, s: anytype) u8 {
        \\    assert(s.len > 0);
        \\    return buf[s.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert guard with != 0 suppresses" {
    try testing.expectNoFire(check,
        \\const assert = std.debug.assert;
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    assert(n != 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert guard on different ident still fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, m: usize) u8 {
        \\    assert(m > 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

// ── Early-return guard tests ───────────────────────────────────────────────

test "index-minus-one-without-zero-guard: Form A suppressed by early-return guard" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) !u8 {
        \\    if (n == 0) return error.Empty;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: Form B suppressed by early-return guard (dotted)" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, s: anytype) !u8 {
        \\    if (s.len == 0) return error.Empty;
        \\    return buf[s.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: early-return guard on different ident still fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, m: usize) !u8 {
        \\    if (m == 0) return error.Empty;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

// ── Comptime context tests ─────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: comptime assert suppressed" {
    try testing.expectNoFire(check,
        \\fn f(comptime fmt: []const u8) void {
        \\    comptime assert(fmt[fmt.len - 1] == '\n');
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: runtime access still fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    return buf[n - 1];
        \\}
        \\
    );
}
// ── Else-body guard tests ──────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: else-body guarded by == 0 condition" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    return if (n == 0) 0 else buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: else-block guarded by == 0 condition" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, idx: usize) u8 {
        \\    if (idx == 0) {
        \\        return 0;
        \\    } else {
        \\        return buf[idx - 1];
        \\    }
        \\}
        \\
    );
}

// ── Compound assert guard tests ────────────────────────────────────────────

test "index-minus-one-without-zero-guard: compound assert (and) suppresses" {
    try testing.expectNoFire(check,
        \\const assert = @import("std").debug.assert;
        \\fn f(a: []const u8, b: []const u8) u8 {
        \\    assert(a.len > 0 and b.len > 0);
        \\    return b[b.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: OR-short-circuit assert suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) bool {
        \\    assert(n == 0 or buf[n - 1] == 0);
        \\    return true;
        \\}
        \\
    );
}

// ── Continue / break guard tests ───────────────────────────────────────────

test "index-minus-one-without-zero-guard: continue guard suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8) void {
        \\    for (0..buf.len) |i| {
        \\        if (i == 0) continue;
        \\        _ = buf[i - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: break guard suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, i: usize, c: bool) void {
        \\    while (c) {
        \\        if (i == 0) break;
        \\        _ = buf[i - 1];
        \\        break;
        \\    }
        \\}
        \\
    );
}

// ── Zero-access guard tests ────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: prior [0] access suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8) u8 {
        \\    _ = buf[0];
        \\    return buf[buf.len - 1];
        \\}
        \\
    );
}

// ── Increment guard tests ──────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: += 1 before subscript suppresses" {
    try testing.expectNoFire(check,
        \\fn f(arr: []u8, count: *usize) u8 {
        \\    count.* += 1;
        \\    return arr[count.* - 1];
        \\}
        \\
    );
}

// ── Init-to-one guard tests ────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: var x = 1 suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8) void {
        \\    var count: usize = 1;
        \\    _ = buf[count - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: loop var starting at 1 suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8) void {
        \\    var i: usize = 1;
        \\    while (i < buf.len) : (i += 1) {
        \\        _ = buf[i - 1];
        \\    }
        \\}
        \\
    );
}

// ── Constants guard tests ──────────────────────────────────────────────────

test "index-minus-one-without-zero-guard: constants.X - 1 does not fire" {
    try testing.expectNoFire(check,
        \\fn f(levels: anytype) void {
        \\    _ = levels[constants.max_level - 1];
        \\}
        \\
    );
}

// ── For-range (1..N) and literal-array guard tests ────────────────────────

test "index-minus-one-without-zero-guard: for (1..N) capture suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8) void {
        \\    for (1..buf.len) |i| {
        \\        _ = buf[i - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: for (2..N) capture suppresses" {
    try testing.expectNoFire(check,
        \\fn f(arr: []const u8) void {
        \\    for (2..arr.len) |i| {
        \\        _ = arr[i - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: for (0..N) capture still fires" {
    try testing.expectFires(check, R,
        \\fn f(arr: []const u8) void {
        \\    for (0..arr.len) |i| {
        \\        _ = arr[i - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: inline for over all-positive literals suppresses" {
    try testing.expectNoFire(check,
        \\fn f(blocks: []u8) void {
        \\    inline for ([_]usize{ 7, 6, 5, 4, 3, 2, 1 }) |i| {
        \\        blocks[i] = blocks[i - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: for over array containing 0 still fires" {
    try testing.expectFires(check, R,
        \\fn f(blocks: []u8) void {
        \\    for ([_]usize{ 3, 2, 1, 0 }) |i| {
        \\        blocks[i] = blocks[i - 1];
        \\    }
        \\}
        \\
    );
}

// ── Cross-pass 1: slice-to-len-minus-one guard tests ──────────────────────

test "index-minus-one-without-zero-guard: for input entries[0..entries.len-1] suppresses" {
    try testing.expectNoFire(check,
        \\fn f(entries: []const u8) void {
        \\    for (entries[0 .. entries.len - 1], entries[1..]) |a, b| {
        \\        _ = a;
        \\        _ = b;
        \\    }
        \\    _ = entries[entries.len - 1];
        \\}
        \\
    );
}

// ── Cross-pass 2: function-wide dotted assert tests ────────────────────────

test "index-minus-one-without-zero-guard: assert(x.len > 0) anywhere in body suppresses" {
    try testing.expectNoFire(check,
        \\const assert = @import("std").debug.assert;
        \\fn f(buf: []const u8) u8 {
        \\    assert(buf.len > 0);
        \\    const n = buf.len;
        \\    const x = n * 2;
        \\    _ = x;
        \\    return buf[buf.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert on different ident does not suppress" {
    try testing.expectFires(check, R,
        \\fn f(a: []const u8, b: []const u8) u8 {
        \\    assert(a.len > 0);
        \\    return b[b.len - 1];
        \\}
        \\
    );
}

// ── Cross-pass 3: callee postcondition tests ───────────────────────────────

test "index-minus-one-without-zero-guard: callee postcondition assert(X.F.len>=1) suppresses" {
    try testing.expectNoFire(check,
        \\fn getSlice(msg: []const u8) Wrapper {
        \\    return .{ .slice = msg };
        \\}
        \\fn verify(msg: []const u8) void {
        \\    const h = getSlice(msg);
        \\    assert(h.slice.len >= 1);
        \\}
        \\fn use(msg: []const u8) u8 {
        \\    const h = getSlice(msg);
        \\    return h.slice[h.slice.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: callee postcondition does not suppress different local" {
    try testing.expectFires(check, R,
        \\fn getSlice(msg: []const u8) Wrapper {
        \\    return .{ .slice = msg };
        \\}
        \\fn verify(msg: []const u8) void {
        \\    const h = getSlice(msg);
        \\    assert(h.slice.len >= 1);
        \\}
        \\fn use(msg: []const u8, other: []const u8) u8 {
        \\    _ = getSlice(msg);
        \\    return other[other.len - 1];
        \\}
        \\
    );
}

// ── Optional payload (getLastOrNull) guard tests ───────────────────────────

test "index-minus-one-without-zero-guard: getLastOrNull payload suppresses" {
    try testing.expectNoFire(check,
        \\fn f(result: anytype) void {
        \\    if (result.getLastOrNull()) |_| {
        \\        _ = result.items[result.items.len - 1];
        \\    }
        \\}
        \\
    );
}

// ── Prior arithmetic guard tests ───────────────────────────────────────────

test "index-minus-one-without-zero-guard: prior non-subscript OUTER.INNER-1 suppresses" {
    try testing.expectNoFire(check,
        \\fn f(s: anytype, arr: []u8) void {
        \\    arr[0] = @intCast(s.len - 1); // arithmetic: implicitly assumes s.len > 0
        \\    _ = arr[s.len - 1];            // subscript: same assumption, suppressed
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: prior arithmetic on different pair still fires" {
    try testing.expectFires(check, R,
        \\fn f(a: anytype, b: anytype, arr: []u8) void {
        \\    arr[0] = @intCast(a.len - 1); // guard on a.len, not b.len
        \\    _ = arr[b.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: getLastOrNull different base still fires" {
    try testing.expectFires(check, R,
        \\fn f(a: anytype, b: []const u8) void {
        \\    if (a.getLastOrNull()) |_| {
        \\        _ = b[b.len - 1];
        \\    }
        \\}
        \\
    );
}

// ── Cross-pass 4: alloc-plus-N tests ──────────────────────────────────────

test "index-minus-one-without-zero-guard: alloc with +1 size suppresses" {
    try testing.expectNoFire(check,
        \\fn f(gpa: anytype, src: []const u8) void {
        \\    const buf = try gpa.alloc(u8, src.len + 1);
        \\    _ = buf[buf.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: alloc with +0 size still fires" {
    try testing.expectFires(check, R,
        \\fn f(gpa: anytype, src: []const u8) void {
        \\    const buf = try gpa.alloc(u8, src.len + 0);
        \\    _ = buf[buf.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: alloc different local still fires" {
    try testing.expectFires(check, R,
        \\fn f(gpa: anytype, src: []const u8, other: []const u8) void {
        \\    _ = try gpa.alloc(u8, src.len + 1);
        \\    _ = other[other.len - 1];
        \\}
        \\
    );
}

// ── Cross-variable >= N+M guard tests (#7) ────────────────────────────────

test "index-minus-one-without-zero-guard: x >= y+2 and-guard suppresses" {
    // span_end >= span_start + 2 guarantees span_end >= 2 > 0.
    try testing.expectNoFire(check,
        \\fn f(src: []const u8, span_end: usize, span_start: usize) bool {
        \\    if (span_end >= span_start + 2 and src[span_end - 1] == '{') return true;
        \\    return false;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: x >= y+1 and-guard suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, end: usize, start: usize) u8 {
        \\    return if (end >= start + 1 and buf[end - 1] == 0) 1 else 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: x >= y+2 in if-body suppresses" {
    try testing.expectNoFire(check,
        \\fn f(src: []const u8, end: usize, start: usize) u8 {
        \\    if (end >= start + 2) return src[end - 1];
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: x >= y+0 does not suppress" {
    // N == 0 does not imply x >= 1.
    try testing.expectFires(check, R,
        \\fn f(src: []const u8, end: usize, start: usize) u8 {
        \\    return if (end >= start + 0 and src[end - 1] == 0) 1 else 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: different ident >= y+2 still fires" {
    try testing.expectFires(check, R,
        \\fn f(src: []const u8, end: usize, start: usize, other: usize) u8 {
        \\    return if (other >= start + 2 and src[end - 1] == 0) 1 else 0;
        \\}
        \\
    );
}

// ── Cross-variable early-exit guard tests (#7b) ───────────────────────────

test "index-minus-one-without-zero-guard: if (x < y+N) return suppresses" {
    // After `if (end < start + 2) return null`, end >= start+2 >= 2 > 0.
    try testing.expectNoFire(check,
        \\fn f(tags: []const u8, end: usize, start: usize) ?u8 {
        \\    if (end < start + 2) return null;
        \\    return tags[end - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (x < y+1) return suppresses" {
    try testing.expectNoFire(check,
        \\fn f(tags: []const u8, rparen: usize, t: usize) ?u8 {
        \\    if (rparen < t + 1) return null;
        \\    return tags[rparen - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (x < y+0) return does not suppress" {
    // N == 0 does not guarantee x >= 1.
    try testing.expectFires(check, R,
        \\fn f(tags: []const u8, end: usize, start: usize) ?u8 {
        \\    if (end < start + 0) return null;
        \\    return tags[end - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: different ident in if-x-lt-y+N still fires" {
    // `other < start + 2` guards `other`, not `end`.
    try testing.expectFires(check, R,
        \\fn f(tags: []const u8, end: usize, start: usize, other: usize) ?u8 {
        \\    if (other < start + 2) return null;
        \\    return tags[end - 1];
        \\}
        \\
    );
}

// ── Compound or early-return guard tests (#8) ─────────────────────────────

test "index-minus-one-without-zero-guard: if (e <= s or ...) return suppresses" {
    // e <= s catches e == 0 (usize), so after the return e >= 1.
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, e: usize, s: usize, len: usize) !u8 {
        \\    if (e <= s or e > len) return error.OutOfRange;
        \\    return buf[e - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (e <= s) return suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, e: usize, s: usize) !u8 {
        \\    if (e <= s) return error.Empty;
        \\    return buf[e - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: compound or-return on different ident still fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, e: usize, s: usize, other: usize) !u8 {
        \\    if (other <= s or other > buf.len) return error.OutOfRange;
        \\    return buf[e - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (A or p.tok_i == 0) return suppresses dotted" {
    // `p.tok_i == 0` is the RHS of OR early-return; after return tok_i != 0.
    try testing.expectNoFire(check,
        \\fn emitJsxGap(p: *Parser, last_child_was_text: bool, starts: []u32, lens: []u16) !void {
        \\    if (last_child_was_text or p.tok_i == 0) return;
        \\    const prev_end = starts[p.tok_i - 1] + lens[p.tok_i - 1];
        \\    _ = prev_end;
        \\}
        \\const Parser = struct { tok_i: usize };
        \\
    );
}

test "index-minus-one-without-zero-guard: if (A or x == 0) return suppresses simple" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, flag: bool, x: usize) !u8 {
        \\    if (flag or x == 0) return error.Empty;
        \\    return buf[x - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (A or other == 0) return still fires for different ident" {
    // `other == 0` guards `other`, not `x`.
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, flag: bool, x: usize, other: usize) !u8 {
        \\    if (flag or other == 0) return error.Empty;
        \\    return buf[x - 1];
        \\}
        \\
    );
}

// ── Derived-variable guard tests (#9) — value-range DiffAlias + lit>=2 ───────
// These exercise the full chain: `const n = end - 0 (or .len)` +
// `if (n < 2) return` → n >= 2 in fall-through → end >= 2 >= 1 → no fire.
// The real-world case `range.end - range.start` (identifier subtrahend) only
// fires in production where ZLS can confirm `range.start` is unsigned.

test "index-minus-one-without-zero-guard: diff-alias n=end-0 + if (n<2) return suppresses" {
    try testing.expectNoFire(check,
        \\fn f(end: usize, buf: []const u8) u8 {
        \\    const n = end - 0;
        \\    if (n < 2) return 0;
        \\    return buf[end - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: diff-alias n=end-other.len + if (n<2) return suppresses" {
    try testing.expectNoFire(check,
        \\fn f(end: usize, other: []const u8, buf: []const u8) u8 {
        \\    const n = end - other.len;
        \\    if (n < 2) return 0;
        \\    return buf[end - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (n < 2) return without diff-alias fires" {
    // Guard on unrelated `n` does not suppress `end - 1`.
    try testing.expectFires(check, R,
        \\fn f(end: usize, n: usize, buf: []const u8) u8 {
        \\    if (n < 2) return 0;
        \\    return buf[end - 1];
        \\}
        \\
    );
}

// ── Or-guard (same-expression short-circuit) tests ────────────────────────

test "index-minus-one-without-zero-guard: same-expression i==0 or-guard suppresses" {
    try testing.expectNoFire(check,
        \\fn f(src: []const u8, i: usize) bool {
        \\    if (i == 0 or src[i - 1] == '\n') return true;
        \\    return false;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: or-guard with != still fires (wrong sense)" {
    try testing.expectFires(check, R,
        \\fn f(src: []const u8, i: usize) bool {
        \\    if (i != 0 or src[i - 1] == '\n') return true;
        \\    return false;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: or-guard on different ident still fires" {
    try testing.expectFires(check, R,
        \\fn f(src: []const u8, i: usize, j: usize) bool {
        \\    if (j == 0 or src[i - 1] == '\n') return true;
        \\    return false;
        \\}
        \\
    );
}

// ── Monotone-positive field tests ──────────────────────────────────────────

test "index-minus-one-without-zero-guard: monotone @max field suppresses" {
    try testing.expectNoFire(check,
        \\const S = struct {
        \\    limit: usize = 1,
        \\};
        \\fn upgrade(s: *S) void {
        \\    s.limit = @max(s.limit, 2);
        \\}
        \\fn use(arr: []const u8, s: S) u8 {
        \\    return arr[s.limit - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: non-monotone field still fires" {
    try testing.expectFires(check, R,
        \\const S = struct {
        \\    limit: usize = 1,
        \\};
        \\fn downgrade(s: *S) void {
        \\    s.limit = 0; // non-@max assignment disqualifies
        \\}
        \\fn use(arr: []const u8, s: S) u8 {
        \\    return arr[s.limit - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: >= 1 and-guard suppresses" {
    try testing.expectNoFire(check,
        \\fn f(s: []const u8, pad: u8) bool {
        \\    return s.len >= 1 and s[s.len - 1] == pad;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: > 1 and-guard suppresses" {
    try testing.expectNoFire(check,
        \\fn f(s: []const u8) u8 {
        \\    if (s.len > 1 and s[s.len - 1] == 0) return 1;
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: len < 2 or-guard suppresses" {
    try testing.expectNoFire(check,
        \\fn f(raw: []const u8) bool {
        \\    if (raw.len < 2 or raw[raw.len - 1] != 'n') return false;
        \\    return true;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: >= 0 and-guard does not suppress" {
    try testing.expectFires(check, R,
        \\fn f(n: usize, buf: []u8) u8 {
        \\    return if (n >= 0 and buf[n - 1] == 0) 1 else 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: while > 0 body suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []i32, n: usize) void {
        \\    var i = n;
        \\    while (i > 0) : (i -= 1) {
        \\        _ = buf[i - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: while items.len > 0 body suppresses" {
    try testing.expectNoFire(check,
        \\fn f(stack: *std.ArrayList(u32)) u32 {
        \\    while (stack.items.len > 0) {
        \\        return stack.items[stack.items.len - 1];
        \\    }
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: while cond without zero-guard still fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []u8, n: usize) u8 {
        \\    // while condition doesn't constrain n > 0
        \\    var done = false;
        \\    while (!done) { done = true; }
        \\    return buf[n - 1];
        \\}
        \\
    );
}

// ── Dominating assert / early-exit guards (#47) ─────────

test "index-minus-one-without-zero-guard: std.debug.assert(x >= 2) then x -= 1 suppresses" {
    try testing.expectNoFire(check,
        \\fn f(stack: []i64, sp_in: usize) void {
        \\    var sp = sp_in;
        \\    std.debug.assert(sp >= 2);
        \\    sp -= 1;
        \\    stack[sp - 1] += stack[sp];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: std.debug.assert(x >= 1) suppresses" {
    try testing.expectNoFire(check,
        \\fn f(stack: []const i64, sp: usize) i64 {
        \\    std.debug.assert(sp >= 1);
        \\    return stack[sp - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: aliased assert(x >= 3) suppresses" {
    try testing.expectNoFire(check,
        \\const assert = std.debug.assert;
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    assert(n >= 3);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert inside labeled switch prong suppresses" {
    try testing.expectNoFire(check,
        \\fn run(code: []const u8, stack: []i64) i64 {
        \\    var sp: usize = 0;
        \\    var pc: usize = 0;
        \\    loop: switch (code[pc]) {
        \\        0 => {
        \\            stack[sp] = 1;
        \\            sp += 1;
        \\            pc += 1;
        \\            continue :loop code[pc];
        \\        },
        \\        1 => {
        \\            std.debug.assert(sp >= 2);
        \\            sp -= 1;
        \\            stack[sp - 1] += stack[sp];
        \\            pc += 1;
        \\            continue :loop code[pc];
        \\        },
        \\        else => {
        \\            std.debug.assert(sp >= 1);
        \\            return stack[sp - 1];
        \\        },
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (x == 0) unreachable suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (n == 0) unreachable;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: if (x == 0) break suppresses" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, idxs: []const usize) u8 {
        \\    var last: u8 = 0;
        \\    for (idxs) |i| {
        \\        if (i == 0) break;
        \\        last = buf[i - 1];
        \\    }
        \\    return last;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert(x >= 1) on a different variable fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, m: usize) u8 {
        \\    std.debug.assert(m >= 1);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert after the index fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    const v = buf[n - 1];
        \\    assert(n > 0);
        \\    return v;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert in the other branch fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, c: bool) u8 {
        \\    if (c) {
        \\        assert(n > 0);
        \\        return 0;
        \\    } else {
        \\        return buf[n - 1];
        \\    }
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: assert as an unbraced if body fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, c: bool) u8 {
        \\    if (c) assert(n > 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: reassignment between assert and index fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n_in: usize, k: usize) u8 {
        \\    var n = n_in;
        \\    assert(n > 0);
        \\    n = k;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: decrement to possibly zero after assert fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    assert(n > 0);
        \\    n -= 1;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: decrement later in a loop body fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    var acc: u8 = 0;
        \\    assert(n > 0);
        \\    while (acc < 10) {
        \\        acc +%= buf[n - 1];
        \\        n -= 1;
        \\    }
        \\    return acc;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: address taken after assert fires" {
    try testing.expectFires(check, R,
        \\const assert = std.debug.assert;
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    assert(n >= 1);
        \\    zero(&n);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: write through a pointer after assert fires" {
    try testing.expectFires(check, R,
        \\const assert = std.debug.assert;
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    const p = &n;
        \\    assert(n >= 1);
        \\    p.* = 0;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: defer assigning the local after assert fires" {
    try testing.expectFires(check, R,
        \\const assert = std.debug.assert;
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    assert(n >= 1);
        \\    {
        \\        defer n = 0;
        \\    }
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: local fn assert is not a guard" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    assert(n != 0);
        \\    return buf[n - 1];
        \\}
        \\fn assert(ok: bool) void {
        \\    _ = ok;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: non-std soft assert alias is not a guard" {
    try testing.expectFires(check, R,
        \\const assert = @import("mylog.zig").softAssert;
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    assert(n != 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

// ── #57 / #61 probes ──

test "index-minus-one-without-zero-guard: #57 assert with or-disjunct fires" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n: usize, q: bool) u8 {
        \\    std.debug.assert(q or n > 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #57 if with or-disjunct fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, q: bool) u8 {
        \\    if (q or n > 0) {
        \\        return buf[n - 1];
        \\    }
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #57 or where every disjunct bounds n is silent" {
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (n > 3 or n > 0) {
        \\        return buf[n - 1];
        \\    }
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #57 pointer taken after assert then written fires" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    std.debug.assert(n > 0);
        \\    const p = &n;
        \\    p.* = 0;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #57 self method call after assert on self field fires" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\const S = struct {
        \\    buf: []const u8,
        \\    n: usize,
        \\    fn reset(self: *S) void { self.n = 0; }
        \\    fn f(self: *S) u8 {
        \\        std.debug.assert(self.n > 0);
        \\        self.reset();
        \\        return self.buf[self.n - 1];
        \\    }
        \\};
        \\
    );
}

test "index-minus-one-without-zero-guard: #57 assert(!(n == 0)) is a guard" {
    try testing.expectNoFire(check,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    std.debug.assert(!(n == 0));
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 zero(&(n)) after assert fires" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    std.debug.assert(n > 0);
        \\    zero(&(n));
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 global assert fact dropped by a call" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn resetG() void { gn = 0; }
        \\fn f(buf: []const u8) u8 {
        \\    std.debug.assert(gn > 0);
        \\    resetG();
        \\    return buf[gn - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 global assert fact without a call is silent" {
    try testing.expectNoFire(check,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn f(buf: []const u8) u8 {
        \\    std.debug.assert(gn > 0);
        \\    return buf[gn - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 inner struct fn does not hide earlier &n" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n_in: usize) u8 {
        \\    var n = n_in;
        \\    const p = &n;
        \\    const T = struct {
        \\        fn g() void {}
        \\    };
        \\    _ = T;
        \\    std.debug.assert(n > 0);
        \\    p.* = 0;
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 local debug struct is not std.debug" {
    try testing.expectFires(check, R,
        \\const debug = struct {
        \\    fn assert(ok: bool) void {
        \\        _ = ok;
        \\    }
        \\};
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    debug.assert(n > 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 debug bound to std.debug is trusted" {
    try testing.expectNoFire(check,
        \\const std = @import("std");
        \\const debug = std.debug;
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    debug.assert(n > 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 assert bound via @import(\"std\").debug.assert" {
    try testing.expectNoFire(check,
        \\const assert = @import("std").debug.assert;
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    assert(n > 0);
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 assert(!(n > 0)) fires" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    std.debug.assert(!(n > 0));
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #61 if (!(n > 0)) fires" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (!(n > 0)) {
        \\        return buf[n - 1];
        \\    }
        \\    return 0;
        \\}
        \\
    );
}


test "index-minus-one-without-zero-guard: #63 global assert fact dropped by an indirect call" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn f(buf: []const u8, fp: *const fn () void) u8 {
        \\    std.debug.assert(gn > 0);
        \\    fp.*();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn f(buf: []const u8, fns: []const *const fn () void) u8 {
        \\    std.debug.assert(gn > 0);
        \\    fns[0]();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn f(buf: []const u8, g: *const fn () void) u8 {
        \\    std.debug.assert(gn > 0);
        \\    (g)();
        \\    return buf[gn - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #63 local assert fact survives an indirect call" {
    try testing.expectNoFire(check,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n: usize, fp: *const fn () void) u8 {
        \\    std.debug.assert(n > 0);
        \\    fp.*();
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #63 global assert fact dropped by an optional fn pointer call" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn f(buf: []const u8, fp: ?*const fn () void) u8 {
        \\    std.debug.assert(gn > 0);
        \\    fp.?();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn f(buf: []const u8, fns: []const ?*const fn () void) u8 {
        \\    std.debug.assert(gn > 0);
        \\    fns[0].?();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\var gn: usize = 1;
        \\fn f(buf: []const u8, x: *const ?*const fn () void) u8 {
        \\    std.debug.assert(gn > 0);
        \\    x.*.?();
        \\    return buf[gn - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #63 parameter before a fn-type parameter is local" {
    try testing.expectNoFire(check,
        \\const assert = @import("std").debug.assert;
        \\fn f(n: usize, cb: *const fn () void, buf: []const u8) u8 {
        \\    assert(n > 0);
        \\    cb();
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(n: usize, cb: *const fn () void, buf: []const u8) u8 {
        \\    cb();
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #70 escaped local guard dropped by a call" {
    try testing.expectFires(check, R,
        \\var g_ptr: *usize = undefined;
        \\fn reset() void {
        \\    g_ptr.* = 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    var n: usize = buf.len;
        \\    g_ptr = &n;
        \\    if (n == 0) return 0;
        \\    reset();
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn reset() void {}
        \\fn f(buf: []const u8) u8 {
        \\    var n: usize = buf.len;
        \\    n += 0;
        \\    if (n == 0) return 0;
        \\    reset();
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #70 call inside the guard's own exit keeps the guard" {
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn bump() u8 {
        \\    gn = 0;
        \\    return 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) return 0 else _ = bump();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn bump() u8 {
        \\    gn = 0;
        \\    return 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) return 0 else {
        \\        _ = bump();
        \\    }
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn bump() void {
        \\    gn = 0;
        \\}
        \\fn bumpb() bool {
        \\    gn = 0;
        \\    return false;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) {
        \\        return 0;
        \\    } else bump();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn bump() void {
        \\    gn = 0;
        \\}
        \\fn bumpb() bool {
        \\    gn = 0;
        \\    return false;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) {
        \\        return 0;
        \\    } else {
        \\        bump();
        \\    }
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn bump() void {
        \\    gn = 0;
        \\}
        \\fn bumpb() bool {
        \\    gn = 0;
        \\    return false;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0 or bumpb()) return 0;
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\var gn: usize = 1;
        \\fn foo() u8 {
        \\    return 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (0 == gn) return foo();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\var gn: usize = 1;
        \\fn foo() u8 {
        \\    return 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) return foo();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn foo() u8 {
        \\    return 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) return foo();
        \\    _ = foo();
        \\    return buf[gn - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #70 address taken later in a loop drops the guard" {
    try testing.expectFires(check, R,
        \\var g_ptr: *usize = undefined;
        \\fn reset() void {
        \\    g_ptr.* = 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    var n: usize = buf.len;
        \\    var s: u8 = 0;
        \\    while (s < 3) {
        \\        if (n == 0) return 0;
        \\        reset();
        \\        s +%= buf[n - 1];
        \\        g_ptr = &n;
        \\    }
        \\    return s;
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn reset() void {}
        \\fn f(buf: []const u8) u8 {
        \\    var n: usize = buf.len;
        \\    var s: u8 = 0;
        \\    while (s < 3) {
        \\        if (n == 0) return 0;
        \\        reset();
        \\        s +%= buf[n - 1];
        \\        n += 0;
        \\    }
        \\    return s;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #70 call earlier in the use's statement drops a global fact" {
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn bump() u8 {
        \\    gn = 0;
        \\    return 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (0 == gn) return 0;
        \\    return bump() +% buf[gn - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\var gn: usize = 1;
        \\fn bump() u8 {
        \\    return 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (0 == gn) return 0;
        \\    return buf[gn - 1] +% bump();
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #70 call after the use in a loop drops a global fact" {
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn reset() void {
        \\    gn = 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (0 == gn) return 0;
        \\    var s: u8 = 0;
        \\    var i: usize = 0;
        \\    while (i < 3) : (i += 1) {
        \\        s +%= buf[gn - 1];
        \\        reset();
        \\    }
        \\    return s;
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\var gn: usize = 1;
        \\fn f(buf: []const u8) u8 {
        \\    if (0 == gn) return 0;
        \\    var s: u8 = 0;
        \\    var i: usize = 0;
        \\    while (i < 3) : (i += 1) {
        \\        s +%= buf[gn - 1];
        \\    }
        \\    return s;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #70 fn-type parameter name does not shadow a global" {
    try testing.expectFires(check, R,
        \\const assert = @import("std").debug.assert;
        \\var gn: usize = 1;
        \\fn f(cb: *const fn (gn: usize) void, buf: []const u8) u8 {
        \\    assert(gn > 0);
        \\    cb(0);
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\const assert = @import("std").debug.assert;
        \\fn f(cb: *const fn (x: usize) void, gn: usize, buf: []const u8) u8 {
        \\    assert(gn > 0);
        \\    cb(0);
        \\    return buf[gn - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #70 global if-guard fact dropped by a call" {
    try testing.expectFires(check, R,
        \\var gn: usize = 1;
        \\fn reset() void {
        \\    gn = 0;
        \\}
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) return 0;
        \\    reset();
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\var gn: usize = 1;
        \\fn f(buf: []const u8) u8 {
        \\    if (gn == 0) return 0;
        \\    return buf[gn - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn reset() void {}
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (n == 0) return 0;
        \\    reset();
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #63 empty-body zero guard is not an exit" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (n == 0) {}
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (n == 0) { return 0; }
        \\    return buf[n - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #63 tautology or-guard does not guard" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (n != 0 or n == 0) return buf[n - 1];
        \\    return 0;
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    if (n != 0) return buf[n - 1];
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #63 guard under a nested or does not guard" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\fn f(buf: []const u8, n: usize, q: bool) u8 {
        \\    std.debug.assert((n != 0 and q) or q);
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, q: bool) u8 {
        \\    if (q or (n > 0 and q)) return buf[n - 1];
        \\    return 0;
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn foo(a: bool, b: u8) u8 {
        \\    _ = a;
        \\    return b;
        \\}
        \\fn f(buf: []const u8, n: usize, q: bool) u8 {
        \\    return foo(n > 0 and q, buf[n - 1]);
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize, q: bool) u8 {
        \\    if (q and (n > 0 and q)) return buf[n - 1];
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #63 labelled break is not a function exit" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    const x = blk: {
        \\        if (n == 0) break :blk 0;
        \\        break :blk 1;
        \\    };
        \\    return buf[n - 1] + x;
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    const x = blk: {
        \\        if (n == 0) break :blk 0;
        \\        break :blk buf[n - 1];
        \\    };
        \\    return x;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #78 loop exit does not guard a use after the loop" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    while (true) {
        \\        if (n == 0) break;
        \\        break;
        \\    }
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    for (buf) |_| {
        \\        if (n == 0) continue;
        \\    }
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, c: bool) u8 {
        \\    while (c) if (n == 0) break;
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    for (buf) |_| if (n == 0) continue;
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, start: usize, c: bool) u8 {
        \\    while (c) if (n < start + 1) break;
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    var s: u8 = 0;
        \\    for (buf) |_| {
        \\        if (n == 0) continue;
        \\        s +%= buf[n - 1];
        \\    }
        \\    return s;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #78 labelled loop exit guards only inside that loop" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    outer: while (true) {
        \\        while (true) {
        \\            if (n == 0) break :outer;
        \\            break :outer;
        \\        }
        \\    }
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, inner: []const u8, n: usize) u8 {
        \\    var s: u8 = 0;
        \\    outer: for (buf) |_| {
        \\        for (inner) |_| {
        \\            if (n == 0) continue :outer;
        \\        }
        \\        s +%= buf[n - 1];
        \\    }
        \\    return s;
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, inner: []const u8, n: usize) u8 {
        \\    var s: u8 = 0;
        \\    outer: for (buf) |_| {
        \\        for (inner) |_| {
        \\            if (n == 0) continue :outer;
        \\            s +%= buf[n - 1];
        \\        }
        \\    }
        \\    return s;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #81 void break guards only inside its labelled block" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    blk: {
        \\        if (n == 0) break :blk;
        \\    }
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize) u8 {
        \\    blk: {
        \\        if (n == 0) break :blk;
        \\        return buf[n - 1];
        \\    }
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #81 return guard must dominate the subscript" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, c: bool) u8 {
        \\    if (c) {
        \\        if (n == 0) return 0;
        \\    }
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, c: bool) u8 {
        \\    if (c) if (n == 0) return 0;
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n: usize, start: usize, c: bool) u8 {
        \\    if (c) {
        \\        if (n < start + 1) return 0;
        \\    }
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n: usize, c: bool) u8 {
        \\    if (c) {
        \\        if (n == 0) return 0;
        \\        return buf[n - 1];
        \\    }
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: #78 write between guard and use" {
    try testing.expectFires(check, R,
        \\fn f(buf: []const u8, n0: usize) u8 {
        \\    var n = n0;
        \\    if (n == 0) return 0;
        \\    n = 0;
        \\    return buf[n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\const State = struct { n: usize };
        \\fn f(buf: []const u8, initial: State, t: State) u8 {
        \\    var s = initial;
        \\    if (s.n == 0) return 0;
        \\    s = t;
        \\    return buf[s.n - 1];
        \\}
        \\
    );
    try testing.expectFires(check, R,
        \\const State = struct { n: usize };
        \\fn f(buf: []const u8, initial: State) u8 {
        \\    var s = initial;
        \\    if (s.n == 0) return 0;
        \\    s.n = 0;
        \\    return buf[s.n - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\const State = struct { n: usize, other: usize };
        \\fn f(buf: []const u8, initial: State) u8 {
        \\    var s = initial;
        \\    if (s.n == 0) return 0;
        \\    s.other = 0;
        \\    return buf[s.n - 1];
        \\}
        \\
    );
    try testing.expectNoFire(check,
        \\fn f(buf: []const u8, n0: usize) u8 {
        \\    var n = n0;
        \\    if (n == 0) return 0;
        \\    const m: u8 = @truncate(n);
        \\    return buf[n - 1] +% m;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: adjacent slice length increment" {
    try testing.expectNoFire(check,
        \\const Buffer = struct { bytes: []u8 };
        \\fn appendSlot(b: *Buffer) *u8 {
        \\    b.bytes.len += 1;
        \\    return &b.bytes[b.bytes.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer) *u8 {
        \\    return &b.bytes[b.bytes.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer, grow: bool) *u8 {
        \\    if (grow) b.bytes.len += 1;
        \\    return &b.bytes[b.bytes.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer) *u8 {
        \\    b.bytes.len +%= 1;
        \\    return &b.bytes[b.bytes.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer, other: *Buffer) *u8 {
        \\    other.bytes.len += 1;
        \\    return &b.bytes[b.bytes.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer, replacement: []u8) *u8 {
        \\    b.bytes.len += 1;
        \\    b.bytes = replacement;
        \\    return &b.bytes[b.bytes.len - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: adjacent increment must prove the indexed length" {
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer) u8 {
        \\    b.bytes.len += 0;
        \\    return b.bytes[b.bytes.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer) u8 {
        \\    b.bytes.ptr += 1;
        \\    return b.bytes[b.bytes.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer, other: *Buffer) u8 {
        \\    b.bytes.len += 1;
        \\    return b.bytes[other.bytes.len - 1];
        \\}
    );
    try testing.expectNoFire(check,
        \\const Buffer = struct { bytes: []u8 };
        \\fn last(b: *Buffer) u8 {
        \\    b.bytes.len += 1;
        \\    return b.bytes[b.bytes.len - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: adjacent element access proves nonempty" {
    // Swap-remove through a `Self` field whose slice type is an alias.
    try testing.expectNoFire(check,
        \\fn List(comptime T: type, comptime wide: bool) type {
        \\    return struct {
        \\        const Self = @This();
        \\        items: Slice = &.{},
        \\        pub const Slice = if (wide) ([]align(8) T) else []T;
        \\        fn swapRemove(self: *Self, i: usize) T {
        \\            const val = self.items[i];
        \\            self.items[i] = self.items[self.items.len - 1];
        \\            self.items[self.items.len - 1] = undefined;
        \\            self.items.len -= 1;
        \\            return val;
        \\        }
        \\    };
        \\}
    );
    try testing.expectNoFire(check,
        \\fn ends(s: []const u8) u16 {
        \\    const head = s[0];
        \\    return head + @as(u16, s[s.len - 1]);
        \\}
    );
    try testing.expectNoFire(check,
        \\fn mirror(s: []u8, i: usize) void {
        \\    const slot = &s[i];
        \\    slot.* = s[s.len - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: element access that does not prove nonempty" {
    // `s[i]` can be the sentinel when a sentinel slice is empty.
    try testing.expectFires(check, R,
        \\fn last(s: [:0]const u8, i: usize) u8 {
        \\    const head = s[i];
        \\    return head + s[s.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Name = [:0]const u8;
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    name: Name,
        \\    fn last(self: Self, i: usize) u8 {
        \\        const head = self.name[i];
        \\        return head + self.name[self.name.len - 1];
        \\    }
        \\};
    );
    // The slice type is not visible.
    try testing.expectFires(check, R,
        \\fn last(s: anytype, i: usize) u8 {
        \\    const head = s[i];
        \\    return head + s[s.len - 1];
        \\}
    );
    // The receiver is not the struct that declares the plain field.
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    bytes: []u8,
        \\    fn last(other: *Other, i: usize) u8 {
        \\        const head = other.bytes[i];
        \\        return head + other.bytes[other.bytes.len - 1];
        \\    }
        \\};
    );
    // Another slice, a slicing expression, a conditional access.
    try testing.expectFires(check, R,
        \\fn last(a: []u8, b: []u8, i: usize) u8 {
        \\    const head = a[i];
        \\    return head + b[b.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\fn last(s: []u8, i: usize) u8 {
        \\    const head = s[0..i];
        \\    return head.len + s[s.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\fn last(s: []u8, c: bool, i: usize) u8 {
        \\    const head = if (c) s[i] else 0;
        \\    return head + s[s.len - 1];
        \\}
    );
    // Something between the access and the use.
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    bytes: []u8,
        \\    fn last(self: *Self, i: usize) u8 {
        \\        const head = self.bytes[i];
        \\        self.bytes.len = 0;
        \\        return head + self.bytes[self.bytes.len - 1];
        \\    }
        \\};
    );
    // Calls and blocks on either side can shrink the slice.
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    bytes: []u8,
        \\    fn last(self: *Self, i: usize) u8 {
        \\        self.bytes[i] = self.drain();
        \\        return self.bytes[self.bytes.len - 1];
        \\    }
        \\};
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    bytes: []u8,
        \\    fn last(self: *Self, i: usize) u8 {
        \\        const head = self.bytes[i];
        \\        return head + self.drain() + self.bytes[self.bytes.len - 1];
        \\    }
        \\};
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    bytes: []u8,
        \\    fn last(self: *Self, i: usize) u8 {
        \\        const head = self.bytes[i];
        \\        return head + blk: {
        \\            self.bytes.len = 0;
        \\            break :blk self.bytes[self.bytes.len - 1];
        \\        };
        \\    }
        \\};
    );
    // A loop or a `defer` reads the slice after it may have shrunk.
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    bytes: []u8,
        \\    fn drain(self: *Self, i: usize, out: *u8) void {
        \\        const head = self.bytes[i];
        \\        while (head != 0) : (self.bytes.len -= 1) out.* = self.bytes[self.bytes.len - 1];
        \\    }
        \\};
    );
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    bytes: []u8,
        \\    fn drain(self: *Self, i: usize, out: *u8) void {
        \\        const head = self.bytes[i];
        \\        defer out.* = self.bytes[self.bytes.len - 1];
        \\        self.bytes.len = head;
        \\    }
        \\};
    );
    // A builtin can write the length.
    try testing.expectFires(check, R,
        \\const Buffer = struct {
        \\    const Self = @This();
        \\    bytes: []u8,
        \\    fn last(self: *Self, i: usize) usize {
        \\        const head = self.bytes[i];
        \\        return head + @atomicRmw(usize, &self.bytes.len, .Xchg, 0, .seq_cst) + self.bytes[self.bytes.len - 1];
        \\    }
        \\};
    );
}

test "index-minus-one-without-zero-guard: positive container const is nonzero" {
    try testing.expectNoFire(check,
        \\const page_len: usize = 64;
        \\fn last(buf: []u8) u8 {
        \\    return buf[page_len - 1];
        \\}
    );
    try testing.expectNoFire(check,
        \\const Pool = struct {
        \\    const len = 0x10;
        \\    fn last(buf: []u8) u8 {
        \\        return buf[len - 1];
        \\    }
        \\};
    );
    // Zero, `var`, and a const of a container that does not enclose the use.
    try testing.expectFires(check, R,
        \\var page_len: usize = 64;
        \\fn last(buf: []u8) u8 {
        \\    return buf[page_len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const page_len: usize = 0;
        \\fn last(buf: []u8) u8 {
        \\    return buf[page_len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const Other = struct { const n = 4; };
        \\fn last(buf: []u8, n: usize) u8 {
        \\    return buf[n - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: length growth proves the next statement" {
    try testing.expectNoFire(check,
        \\fn push(q: *Queue, elem: u8) void {
        \\    q.items.len += 1;
        \\    q.items[q.items.len - 1] = elem;
        \\}
    );
    // Also when the two statements sit in a nested block.
    try testing.expectNoFire(check,
        \\fn push(q: *Queue) u8 {
        \\    q.reserve() catch {
        \\        q.items.len += 1;
        \\        return q.items[q.items.len - 1];
        \\    };
        \\    switch (q.mode) {
        \\        .a => {
        \\            q.items.len += 1;
        \\            return q.items[q.items.len - 1];
        \\        },
        \\        else => return 0,
        \\    }
        \\}
    );
    // A call may shrink the slice, before the statement or inside it.
    try testing.expectFires(check, R,
        \\fn push(q: *Queue, elem: u8) void {
        \\    q.items.len += 1;
        \\    q.clear();
        \\    q.items[q.items.len - 1] = elem;
        \\}
    );
    try testing.expectFires(check, R,
        \\fn push(q: *Queue) void {
        \\    q.items.len += 1;
        \\    q.items[q.items.len - 1] = q.takeAll();
        \\}
    );
}

test "index-minus-one-without-zero-guard: length growth does not reach into a later-running or shrinking statement" {
    try testing.expectFires(check, R,
        \\fn push(q: *Queue) !void {
        \\    q.items.len += 1;
        \\    errdefer q.items[q.items.len - 1] = 0;
        \\    q.items.len -= 1;
        \\    return error.Full;
        \\}
    );
    try testing.expectFires(check, R,
        \\fn push(q: *Queue) void {
        \\    q.items.len += 1;
        \\    defer q.items[q.items.len - 1] = 0;
        \\    q.items.len -= 1;
        \\}
    );
    try testing.expectFires(check, R,
        \\fn push(q: *Queue, o: ?u8) void {
        \\    q.items.len += 1;
        \\    const v = o orelse {
        \\        q.items.len = 0;
        \\        q.items[q.items.len - 1] = 0;
        \\        return;
        \\    };
        \\    q.items[0] = v;
        \\}
    );
    try testing.expectFires(check, R,
        \\fn push(self: *List, reset: bool) u8 {
        \\    self.items.len += 1;
        \\    if (reset) {
        \\        self.* = .{};
        \\        return self.items[self.items.len - 1];
        \\    }
        \\    return 0;
        \\}
    );
}

test "index-minus-one-without-zero-guard: replacing the parent drops a length guard" {
    try testing.expectFires(check, R,
        \\fn last(self: *List) u8 {
        \\    if (self.items.len == 0) return 0;
        \\    self.* = .{};
        \\    return self.items[self.items.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\fn last(a: *List, b: *List) u8 {
        \\    var self = a;
        \\    if (self.items.len == 0) return 0;
        \\    self = b;
        \\    return self.items[self.items.len - 1];
        \\}
    );
    try testing.expectNoFire(check,
        \\fn last(self: *List, other: *Owner) u8 {
        \\    if (self.items.len == 0) return 0;
        \\    other.self = null;
        \\    return self.items[self.items.len - 1];
        \\}
    );
}

fn expectLast(comptime fires: bool, comptime body: []const u8) !void {
    const src = "fn f(s: *List, k: u8) !u8 {\n" ++ body ++ "\n    return 0;\n}\n";
    if (fires) try testing.expectFires(check, R, src) else try testing.expectNoFire(check, src);
}

test "index-minus-one-without-zero-guard: a shrink after the length guard fires" {
    const last = "return s.items[s.items.len - 1];";
    const guard = "if (s.items.len == 0) return 0;\n";
    // Methods on the list that holds `items`.
    try expectLast(true, guard ++ "_ = s.pop();\n" ++ last);
    try expectLast(true, guard ++ "const v = s.pop();\n_ = v;\n" ++ last);
    try expectLast(true, guard ++ "const v = s.pop() orelse return 0;\n_ = v;\n" ++ last);
    try expectLast(true, guard ++ "_ = s.swapRemove(0);\n" ++ last);
    try expectLast(true, guard ++ "_ = s.orderedRemove(0);\n" ++ last);
    try expectLast(true, guard ++ "s.clearRetainingCapacity();\n" ++ last);
    try expectLast(true, guard ++ "s.clearAndFree(gpa);\n" ++ last);
    try expectLast(true, guard ++ "s.shrinkRetainingCapacity(k);\n" ++ last);
    try expectLast(true, guard ++ "try s.resize(gpa, k);\n" ++ last);
    try expectLast(true, guard ++ "s.replaceRangeAssumeCapacity(0, 1, &.{});\n" ++ last);
    try expectLast(true, guard ++ "_ = try s.toOwnedSlice(gpa);\n" ++ last);
    try expectLast(true, guard ++ "_ = s.items.pop();\n" ++ last);
    // Writes to the length, and a pointer handed to a call.
    try expectLast(true, guard ++ "s.items.len -= 1;\n" ++ last);
    try expectLast(true, guard ++ "s.items = s.items[1..];\n" ++ last);
    try expectLast(true, guard ++ "drain(&s);\n" ++ last);
    try expectLast(true, guard ++ "drain(k, &s.items);\n" ++ last);
    // Shrinks inside other constructs.
    try expectLast(true, guard ++ "if (k == 0) _ = s.pop();\n" ++ last);
    try expectLast(true, guard ++ "switch (k) {\n0 => _ = s.pop(),\nelse => {},\n}\n" ++ last);
    try expectLast(true, guard ++ "{\ndefer _ = s.pop();\n}\n" ++ last);
    try expectLast(true, guard ++ "return s.pop().? + s.items[s.items.len - 1];");
    try expectLast(true, guard ++ "for (0..k) |_| {\n_ = s.items[s.items.len - 1];\n_ = s.pop();\n}");
}

test "index-minus-one-without-zero-guard: every guard form sees the shrink" {
    const last = "return s.items[s.items.len - 1];";
    try expectLast(true, "if (s.items.len > 0) {\n_ = s.pop();\n" ++ last ++ "\n}");
    try expectLast(true, "while (s.items.len > 0) {\n_ = s.pop();\n_ = s.items[s.items.len - 1];\n}");
    try expectLast(true, "std.debug.assert(s.items.len > 0);\n_ = s.pop();\n" ++ last);
    try expectLast(true, "_ = s.items[0];\n_ = s.pop();\n" ++ last);
    try expectLast(true, "return s.items.len > 0 and s.pop() != 0 and s.items[s.items.len - 1] == 1;");
    try expectLast(true, "return s.items.len == 0 or s.pop() == null or s.items[s.items.len - 1] == 1;");
    try expectLast(true, "if (s.items.len > 0 and s.pop() != null) {\n" ++ last ++ "\n}");
}

test "index-minus-one-without-zero-guard: guards that survive a shrink stay silent" {
    const last = "return s.items[s.items.len - 1];";
    const guard = "if (s.items.len == 0) return 0;\n";
    // Guarded again after the shrink.
    try expectLast(false, guard ++ "_ = s.pop();\n" ++ guard ++ last);
    try expectLast(false, "_ = s.pop();\nif (s.items.len > 0) {\n" ++ last ++ "\n}");
    // Enough elements for one removal.
    try expectLast(false, "if (s.items.len < 2) return 0;\n_ = s.pop();\n" ++ last);
    try expectLast(false, "if (s.items.len > 1) {\n_ = s.pop();\n" ++ last ++ "\n}");
    try expectLast(false, "while (s.items.len > 1) {\n_ = s.pop();\n_ = s.items[s.items.len - 1];\n}");
    // The shrink comes after the use, or is deferred.
    try expectLast(false, "while (s.items.len > 0) {\n_ = s.items[s.items.len - 1];\n_ = s.pop();\n}");
    try expectLast(false, guard ++ "defer _ = s.pop();\n" ++ last);
    // The shrinking path leaves the function.
    try expectLast(false, guard ++ "if (k == 0) {\n_ = s.pop();\nreturn 0;\n}\n" ++ last);
    // Another container, growth, and reads.
    try expectLast(false, guard ++ "_ = other.pop();\n_ = s.other.pop();\n" ++ last);
    try expectLast(false, guard ++ "try s.append(gpa, k);\n" ++ last);
    try expectLast(false, guard ++ "s.sort();\nlog(s.items.len, &k);\n" ++ last);
    // `s` is a pointer: whoever is handed it can shrink the list.
    try expectLast(true, guard ++ "log(s, &k);\n" ++ last);
}

test "index-minus-one-without-zero-guard: a bare slice that is re-sliced or shortened fires" {
    try testing.expectFires(check, R,
        \\fn last(list: []u8) u8 {
        \\    var x = list;
        \\    if (x.len == 0) return 0;
        \\    x = x[1..];
        \\    return x[x.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\fn last(list: []u8) u8 {
        \\    var x = list;
        \\    if (x.len == 0) return 0;
        \\    x.len -= 1;
        \\    return x[x.len - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: evidence after the last shrink still counts" {
    try expectLast(false, "_ = s.pop();\nreturn @intFromBool(s.items[0] == 1 and s.items[s.items.len - 1] == 2);");
    try expectLast(false, "_ = s.pop();\nwhile (s.items.len > k and s.items[s.items.len - 1] == 0) {\n_ = s.pop();\n}");
    try expectLast(true, "while (k > 0) {\n_ = s.items[s.items.len - 1];\n_ = s.pop();\n}");
    try expectLast(true, "const a = s.items.len > k and s.pop() != null;\n_ = a;\nreturn s.items[s.items.len - 1];");
}

test "index-minus-one-without-zero-guard: only a whole literal subtrahend keeps a guard" {
    const guard = "if (s.items.len < 2) return 0;\n";
    const last = "return s.items[s.items.len - 1];";
    try expectLast(false, guard ++ "s.items.len -= 1;\n" ++ last);
    try expectLast(true, guard ++ "s.items.len -= 1 + k;\n" ++ last);
    try expectLast(true, guard ++ "s.items.len -= 1 * 8;\n" ++ last);
    try expectLast(true, guard ++ "s.items.len -= 1 << 3;\n" ++ last);
}

test "index-minus-one-without-zero-guard: a removal in a nested loop is unbounded" {
    const guard = "if (s.items.len < 2) return 0;\n";
    const last = "return s.items[s.items.len - 1];";
    const drain = "for (0..k) |_| {\n_ = s.pop();\n}";
    try expectLast(true, guard ++ "f() catch {\n" ++ drain ++ "\n};\n" ++ last);
    try expectLast(true, guard ++ "nosuspend {\n" ++ drain ++ "\n}\n" ++ last);
    try expectLast(true, guard ++ "run({\n" ++ drain ++ "\n});\n" ++ last);
    try expectLast(true, guard ++ "f() catch {\nwhile (k > 0) _ = s.pop();\n};\n" ++ last);
    try expectLast(true, guard ++ "{\ndefer for (0..k) |_| {\n_ = s.pop();\n};\n}\n" ++ last);
}

test "index-minus-one-without-zero-guard: a shrink on a leaving path does not reach the use" {
    const guard = "if (s.items.len == 0) return 0;\n";
    const last = "return s.items[s.items.len - 1];";
    const leave = "{\n_ = s.pop();\nreturn 0;\n}";
    const bodies = .{
        "f() catch |e| {\n_ = s.pop();\nreturn e;\n};\n",
        "_ = f() orelse " ++ leave ++ ";\n",
        "switch (k) {\n0 => " ++ leave ++ ",\nelse => {},\n}\n",
        "switch (k) {\n0 => return s.pop().?,\nelse => {},\n}\n",
        "for (0..k) |_| {\nif (k == 1) " ++ leave ++ "\n}\n",
        "while (next()) {\nif (k == 1) return s.pop().?;\n}\n",
        "errdefer _ = s.pop();\n",
    };
    inline for (bodies) |body| try expectLast(false, guard ++ body ++ last);
    // A guard only the token checks follow.
    try expectLast(false, "const n = s.items.len;\nif (n == 0 or s.items.len == 0) return 0;\nf() catch " ++ leave ++ ";\n" ++ last);
    // The use is on the leaving path, or the path can be left by `break`.
    try expectLast(true, guard ++ "if (k == 0) {\n_ = s.pop();\nreturn s.items[s.items.len - 1];\n}");
    try expectLast(true, guard ++ "while (next()) {\n_ = s.pop();\nif (k == 1) break;\nreturn 0;\n}\n" ++ last);
}

test "index-minus-one-without-zero-guard: a fixed array cannot shrink" {
    try testing.expectNoFire(check,
        \\fn f() u8 {
        \\    var buf: [4]u8 = undefined;
        \\    buf[0] = 0;
        \\    fill(&buf);
        \\    return buf[buf.len - 1];
        \\}
    );
    try testing.expectNoFire(check,
        \\fn f() u8 {
        \\    var buf = [_]u8{0} ** 4;
        \\    buf[0] = 1;
        \\    fill(.{ .out = &buf });
        \\    return buf[buf.len - 1];
        \\}
    );
    try testing.expectNoFire(check,
        \\const S = struct {
        \\    buf: [4]u8,
        \\    const Self = @This();
        \\    fn last(self: *Self) u8 {
        \\        self.buf[0] = 0;
        \\        fill(&self.buf);
        \\        return self.buf[self.buf.len - 1];
        \\    }
        \\};
        \\fn f(s: *S) u8 {
        \\    s.buf[0] = 0;
        \\    fill(&s.buf);
        \\    return s.buf[s.buf.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\fn f(list: []u8) u8 {
        \\    var buf = list;
        \\    buf[0] = 0;
        \\    fill(&buf);
        \\    return buf[buf.len - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: what only looks like a fixed array" {
    // A sentinel-terminated slice.
    try testing.expectFires(check, R,
        \\fn f(list: [:0]u8) u8 {
        \\    var x: [:0]u8 = list;
        \\    if (x.len == 0) return 0;
        \\    trim(&x);
        \\    return x[x.len - 1];
        \\}
    );
    // Another type's field of the same name is an array.
    try testing.expectFires(check, R,
        \\const Other = struct { buf: [4]u8 };
        \\fn f(s: *Imported) u8 {
        \\    if (s.buf.len == 0) return 0;
        \\    drain(&s.buf);
        \\    return s.buf[s.buf.len - 1];
        \\}
    );
    // Another function's local of the same name is an array.
    try testing.expectFires(check, R,
        \\fn g() void {
        \\    var buf: [4]u8 = undefined;
        \\    use(&buf);
        \\}
        \\fn f() u8 {
        \\    if (buf.len == 0) return 0;
        \\    drain(&buf);
        \\    return buf[buf.len - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: a `return` that may jump instead" {
    const guard = "if (s.items.len == 0) return 0;\n";
    const last = "return s.items[s.items.len - 1];";
    try expectLast(true, guard ++ "while (next()) {\nreturn f() catch {\n_ = s.pop();\ncontinue;\n};\n}\n" ++ last);
}

test "index-minus-one-without-zero-guard: an array built in a labelled block" {
    try testing.expectNoFire(check,
        \\fn f() u8 {
        \\    var sorted = blk: {
        \\        var fields: [4]u8 = undefined;
        \\        fill(&fields);
        \\        break :blk fields;
        \\    };
        \\    sort(&sorted);
        \\    _ = sorted[0];
        \\    return sorted[sorted.len - 1];
        \\}
    );
}

test "index-minus-one-without-zero-guard: a pointer inside a literal argument" {
    const guard = "if (s.items.len == 0) return 0;\n";
    const last = "return s.items[s.items.len - 1];";
    try expectLast(true, guard ++ "drain(.{&s});\n" ++ last);
    try expectLast(true, guard ++ "drain(k, .{ k, &s });\n" ++ last);
    try expectLast(true, guard ++ "drain(.{ .list = &s });\n" ++ last);
    try expectLast(true, guard ++ "drain(.{ .a = .{ .list = &s } });\n" ++ last);
    // Kept somewhere it can be written through later.
    try expectLast(true, guard ++ "const all = [_]*List{&s};\n_ = all;\n" ++ last);
}

test "index-minus-one-without-zero-guard: many shrinks and defers" {
    const gpa = std.testing.allocator;
    var src: std.ArrayListUnmanaged(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "fn f(s: *List) u8 {\n");
    for (0..200) |_| try src.appendSlice(gpa, "defer _ = s.pop();\n_ = s.pop();\n_ = s.items[s.items.len - 1];\n");
    try src.appendSlice(gpa, "return 0;\n}\n");
    var problems = try testing.runRule(gpa, check, src.items);
    defer testing.freeProblems(gpa, &problems);
    try std.testing.expectEqual(200, problems.items.len);
}

test "index-minus-one-without-zero-guard: an earlier sibling's array does not hide a slice field" {
    const types = "const A = struct { buf: [4]u8 };\nconst B = struct { buf: []u8 };\n";
    const sibling = "{\nconst s: *A = a;\n_ = s;\n}\n";
    const tail = "if (s.buf.len == 0) return 0;\ndrain(&s.buf);\nreturn s.buf[s.buf.len - 1];\n}";
    try testing.expectFires(check, R, types ++ "fn f(a: *A, b: *B) u8 {\n" ++ sibling ++
        "const s: *B = b;\n" ++ tail);
    // The visible `s` has no written type, so nothing says it is an array.
    try testing.expectFires(check, R, types ++ "fn f(a: *A, b: *B) u8 {\n" ++ sibling ++
        "const s = b;\n" ++ tail);
    // The other way round: the visible `s` holds an array.
    try testing.expectNoFire(check, types ++ "fn f(a: *A, b: *B) u8 {\n" ++
        "{\nconst s: *B = b;\n_ = s;\n}\n" ++ "const s: *A = a;\n" ++ tail);
    // A shrink of a sibling's array is not one, whichever `s` is read.
    try testing.expectNoFire(check, types ++ "fn f(a: *A, b: *B) u8 {\n" ++
        "if (b.n == 0) return 0;\n{\nconst s: *A = a;\ndrain(&s.buf);\n}\n" ++
        "const s: *B = b;\n_ = s.buf[0];\nreturn s.buf[s.buf.len - 1];\n}");
}

test "index-minus-one-without-zero-guard: a `continue` path reaches only the next pass" {
    const top = "if (s.items.len == 0) break;\n";
    const use = "_ = s.items[s.items.len - 1];\n";
    const pop = "{\n_ = s.pop();\ncontinue;\n}";
    const leaves = [_][]const u8{
        "const v = next() orelse " ++ pop ++ ";\n_ = v;\n",
        "check() catch " ++ pop ++ ";\n",
        "nosuspend check() catch " ++ pop ++ ";\n",
        "_ = next() orelse\n" ++ pop ++ ";\n",
        "if (k == 0) " ++ pop ++ "\n",
        "switch (k) {\n0 => " ++ pop ++ ",\nelse => {},\n}\n",
    };
    inline for (leaves) |path| {
        // Guarded again on the next pass.
        try expectLast(false, "while (next()) {\n" ++ top ++ path ++ use ++ "}");
        // Guarded only before the loop.
        try expectLast(true, "if (s.items.len == 0) return 0;\nwhile (next()) {\n" ++ path ++ use ++ "}");
        // After the loop.
        try expectLast(true, "while (next()) {\n" ++ top ++ path ++ "}\nreturn s.items[s.items.len - 1];");
    }
    // The next pass of an outer loop.
    const outer = "check() catch {\n_ = s.pop();\ncontinue :outer;\n};\n";
    try expectLast(false, "outer: while (next()) {\n" ++ top ++ "while (next()) {\n" ++ outer ++ use ++ "}\n}");
    try expectLast(true, "outer: while (next()) {\n" ++ top ++ "while (next()) {\n" ++ use ++ outer ++ "}\n" ++
        "}\nreturn s.items[s.items.len - 1];");
    try expectLast(true, "if (s.items.len == 0) return 0;\nouter: while (next()) {\n" ++
        "while (next()) {\n" ++ outer ++ use ++ "}\n}");
    // A `defer` runs on the `continue`, before any guard does.
    try expectLast(true, "outer: while (next()) {\n" ++ top ++ "while (next()) {\ndefer " ++ use ++ outer ++
        "}\n}");
    // The `else` follows the last pass without the body's guard.
    try expectLast(true, "while (next()) {\n" ++ top ++ "check() catch " ++ pop ++ ";\n} else {\n" ++ use ++ "}");
    // Past an inner loop's `continue`, still in the outer body.
    try expectLast(true, "while (next()) {\n" ++ top ++ "while (next()) {\ncheck() catch " ++ pop ++ ";\n}\n" ++
        use ++ "}");
    // A `break` before the `continue` goes on to what follows the loop.
    try expectLast(true, "while (next()) {\n" ++ top ++
        "check() catch {\n_ = s.pop();\nif (k == 0) break;\ncontinue;\n};\n}\nreturn s.items[s.items.len - 1];");
    // Nor when the operand may continue the loop itself.
    try expectLast(true, "while (next()) {\n" ++ top ++
        "sw: switch (k) {\n1 => {\n_ = s.pop();\ncontinue :sw next() orelse continue;\n},\n" ++
        "else => {},\n}\n" ++ use ++ "}");
    // A `continue` of a switch is not one of the loop around it.
    try expectLast(true, "while (next()) {\n" ++ top ++
        "sw: switch (k) {\n1 => {\n_ = s.pop();\ncontinue :sw 0;\n},\nelse => {},\n}\n" ++ use ++ "}");
}

test "index-minus-one-without-zero-guard: what precedes a removal on a `continue` path does not cover it" {
    const use = "_ = s.items[s.items.len - 1];\n}";
    // The next pass need not run the arm.
    const arms = [_][]const u8{
        "next() orelse {\nlog(s.items[0]);\n_ = s.pop();\ncontinue;\n};\n",
        "if (k()) {\nlog(s.items[0]);\n_ = s.pop();\ncontinue;\n}\n",
        "if (k()) {\nif (s.items.len > 0 and s.items[0] == 1) log(1);\n_ = s.pop();\ncontinue;\n}\n",
    };
    inline for (arms) |arm| try expectLast(true, "while (next()) {\n" ++ arm ++ use);
    try expectLast(true, "if (s.items.len == 0) return 0;\nwhile (next()) {\nif (j()) log(s.items[0]);\n" ++
        "if (k()) {\n_ = s.pop();\ncontinue;\n}\n" ++ use);
}

test "index-minus-one-without-zero-guard: a labelled switch may remove any number" {
    const guard = "if (s.items.len < 2) return 0;\n";
    const last = "return s.items[s.items.len - 1];";
    const arms = "sw: switch (k) {\n0 => {},\nelse => {\n_ = s.pop();\n";
    const again = arms ++ "continue :sw 0;\n},\n}";
    const nested = arms ++ "check() catch continue :sw 0;\n},\n}";
    inline for (.{ again, nested }) |sw| {
        try expectLast(true, guard ++ "check() catch " ++ sw ++ ";\n" ++ last);
        try expectLast(true, guard ++ "nosuspend " ++ sw ++ ";\n" ++ last);
        try expectLast(true, guard ++ "const v = " ++ sw ++ ";\n_ = v;\n" ++ last);
    }
    // Without a `continue` the arm runs once.
    try expectLast(false, guard ++ "check() catch " ++ arms ++ "break :sw;\n},\n};\n" ++ last);
    // A `continue` of a loop around the statement is not the switch's.
    try expectLast(false, "while (next()) {\n" ++ guard ++
        "const v = sw: switch (k) {\n0 => 0,\nelse => s.pop().?,\n};\n" ++
        "if (v == 0) continue;\n_ = s.items[s.items.len - 1];\n}");
}

test "index-minus-one-without-zero-guard: a later `continue` removal does not move the position back" {
    const top = "if (s.items.len == 0) break;\n";
    const use = "_ = s.items[s.items.len - 1];\n";
    const maybe = "if (j()) log(s.items[0]);\n";
    const both = "if (s.items.len > 0 and s.items[0] == 1) log(1);\n";
    const leave = "{\n_ = s.pop();\ncontinue :outer;\n}";
    const arm = "check() catch " ++ leave ++ ";\n";
    const removals = [_][]const u8{
        arm,
        "switch (k) {\n0 => " ++ leave ++ ",\nelse => {},\n}\n",
        "if (k == 0) {\ndefer _ = s.pop();\ncontinue :outer;\n}\n",
    };
    // What precedes the inner loop need not have run, or may be stale.
    inline for (.{ maybe, both }) |before| {
        inline for (removals) |removal| {
            try expectLast(true, "outer: while (next()) {\n" ++ before ++ "while (next()) {\n" ++ use ++ removal ++
                "}\n}");
        }
        try expectLast(true, "outer: for (xs) |_| {\n" ++ before ++ "for (ys) |_| {\n" ++ use ++ arm ++ "}\n}");
        try expectLast(true, "outer: while (next()) {\n" ++ before ++ "while (s.items[s.items.len - 1] != 0) {\n" ++
            arm ++ "}\n}");
        // Three loops deep.
        try expectLast(true, "mid: while (next()) {\nouter: while (next()) {\n" ++ before ++ "while (next()) {\n" ++
            use ++ arm ++ "}\n}\n}");
        try expectLast(true, "while (next()) {\nouter: while (next()) {\n" ++ before ++ "while (next()) {\n" ++
            use ++ arm ++ "}\n}\n}");
    }
    // A guard at the top of the outer loop covers the next pass.
    try expectLast(false, "outer: while (next()) {\n" ++ top ++ "while (next()) {\n" ++ use ++ arm ++ "}\n}");
}

fn expectDeferred(comptime fires: bool, comptime body: []const u8) !void {
    const src = "fn f(s: *List, k: u8) !u8 {\n" ++ body ++ "\n    return 0;\n}\n";
    if (fires) try testing.expectFires(check, R, src) else try testing.expectNoFire(check, src);
}

test "index-minus-one-without-zero-guard: a deferred overwrite has not run at the access" {
    // A field index behind an early return, and a slice length.
    const forms = [_][2][]const u8{
        .{ "if (s.n == 0) return 0;\n", "return s.buf[s.n - 1];" },
        .{ "if (s.items.len == 0) return 0;\n", "return s.items[s.items.len - 1];" },
    };
    inline for (forms) |form| {
        inline for (.{ "defer", "errdefer" }) |keyword| {
            try expectDeferred(false, form[0] ++ keyword ++ " s.* = undefined;\n" ++ form[1]);
            try expectDeferred(false, form[0] ++ keyword ++ " {\ns.* = .{};\n}\n" ++ form[1]);
            try expectDeferred(false, form[0] ++ "{\n" ++ keyword ++ " s.* = .{};\n" ++ form[1] ++ "\n}");
        }
        // An `errdefer` never runs on the way to a later statement.
        try expectDeferred(false, form[0] ++ "{\nerrdefer s.* = .{};\n}\n" ++ form[1]);
    }
    try expectDeferred(false, "if (s.n == 0) return 0;\ndefer s.n = 0;\nreturn s.buf[s.n - 1];");
    // The guard is checked again on every pass.
    try expectDeferred(false, "while (k > 0) {\nif (s.n == 0) return 0;\ndefer s.* = .{};\n" ++
        "_ = s.buf[s.n - 1];\n}");
    try expectDeferred(false, "if (s.n == 0) return 0;\ndefer s.* = .{};\n" ++
        "for (0..k) |_| _ = s.buf[s.n - 1];");
}

test "index-minus-one-without-zero-guard: a deferred overwrite that runs before the access fires" {
    const forms = [_][2][]const u8{
        .{ "if (s.n == 0) return 0;\n", "return s.buf[s.n - 1];" },
        .{ "if (s.items.len == 0) return 0;\n", "return s.items[s.items.len - 1];" },
    };
    inline for (forms) |form| {
        // The inner block ends before the access.
        try expectDeferred(true, form[0] ++ "{\ndefer s.* = .{};\n}\n" ++ form[1]);
        try expectDeferred(true, form[0] ++ "if (k == 0) {\ndefer s.* = .{};\n}\n" ++ form[1]);
        // The access is in the deferred code, after the overwrite.
        inline for (.{ "defer", "errdefer" }) |keyword| {
            try expectDeferred(true, form[0] ++ keyword ++ " {\ns.* = .{};\n_ = " ++
                form[1]["return ".len..] ++ "\n}");
        }
    }
    // The next pass of a loop follows the deferred overwrite.
    try expectDeferred(true, "if (s.n == 0) return 0;\nwhile (k > 0) {\ndefer s.* = .{};\n" ++
        "_ = s.buf[s.n - 1];\n}");
}

test "index-minus-one-without-zero-guard: a deferred overwrite in a continued labeled switch" {
    const guard = "if (s.n == 0) return 0;\n";
    const prong = "defer s.n = 0;\n_ = s.buf[s.n - 1];\n";
    const sw = "sw: switch (k) {\n0 => {\n";
    const end = "},\nelse => {},\n}";
    // The next pass of the switch follows the deferred overwrite.
    try expectDeferred(true, guard ++ sw ++ prong ++ "continue :sw 0;\n" ++ end);
    try expectDeferred(true, guard ++ "sw: switch (f(.{k})) {\n0 => {\n" ++ prong ++
        "if (k > 1) continue :sw 0;\n" ++ end);
    try expectDeferred(true, "while (k > 0) {\n" ++ guard ++ sw ++ prong ++ "continue :sw 0;\n" ++
        end ++ "\n}");
    // The guard is checked again on every pass.
    try expectDeferred(false, sw ++ guard ++ prong ++ "continue :sw 0;\n" ++ end);
    // The switch does not continue itself.
    try expectDeferred(false, guard ++ sw ++ prong ++ end);
    try expectDeferred(false, guard ++ "out: while (k > 0) {\n}\n" ++ sw ++ prong ++ "break :sw;\n" ++ end);
}

test "index-minus-one-without-zero-guard: a `[0]` that need not run is no proof" {
    const last = "return s.items[s.items.len - 1];";
    const bodies = [_][]const u8{
        "if (k == 0) log(s.items[0]);\n",
        "if (k == 0) {\nlog(s.items[0]);\n}\n",
        "if (k == 0) {} else log(s.items[0]);\n",
        "switch (k) {\n0 => log(s.items[0]),\nelse => {},\n}\n",
        "while (next()) log(s.items[0]);\n",
        "for (0..k) |_| {\nlog(s.items[0]);\n}\n",
        "defer log(s.items[0]);\n",
        "_ = k == 0 and s.items[0] == 1;\n",
        "_ = k == 0 or s.items[0] == 1;\n",
        "_ = next() orelse s.items[0];\n",
        "_ = f() catch s.items[0];\n",
        "const v = if (k == 0) s.items[0] else 0;\n_ = v;\n",
        "const v = blk: {\nif (k == 0) break :blk 0;\nbreak :blk s.items[0];\n};\n_ = v;\n",
        // Another container, or one that only ends in the same name.
        "log(other.items[0]);\n",
        "log(items[0]);\n",
    };
    for (bodies) |body| {
        inline for (.{ "", "if (s.items.len == 0) return 0;\n_ = s.pop();\n" }) |removal| {
            const source = try std.mem.concatWithSentinel(std.testing.allocator, u8, &.{
                "fn f(s: *List, k: u8) !u8 {\n", removal, body, last, "\n}\n",
            }, 0);
            defer std.testing.allocator.free(source);
            var problems = try testing.runRule(std.testing.allocator, check, source);
            defer testing.freeProblems(std.testing.allocator, &problems);
            std.testing.expectEqual(1, problems.items.len) catch |e| {
                std.debug.print("{s}\n", .{source});
                return e;
            };
        }
    }
    // A removal written later in the loop.
    try expectLast(true, "while (next()) {\nif (k == 0) log(s.items[0]);\n_ = s.items[s.items.len - 1];\n_ = s.pop();\n}");
}

test "index-minus-one-without-zero-guard: a `[0]` that has run stays proof" {
    const last = "return s.items[s.items.len - 1];";
    const bodies = .{
        "log(s.items[0]);\n",
        "const v = s.items[0];\n_ = v;\n",
        "s.items[0] = 1;\n",
        "if (s.items[0] == 1) log(1);\n",
        "if (s.items[0] == 1 and k == 0) log(1);\n",
        "switch (s.items[0]) {\nelse => {},\n}\n",
        "for (s.items[0..k]) |_| {}\nlog(s.items[0]);\n",
        "while (s.items[0] == k) break;\n",
        "{\nlog(s.items[0]);\n}\n",
        "if (k == 0) log(s.items[0]) else log(s.items[0]);\n",
        "assert(s.items[0] == 1);\n",
        "_ = s.pop();\nlog(s.items[0]);\n",
        "_ = s.pop().? + s.items[0];\n",
    };
    inline for (bodies) |body| try expectLast(false, "const assert = std.debug.assert;\n" ++ body ++ last);
    // In the same expression.
    try expectLast(false, "return s.items[0] + s.items[s.items.len - 1];");
    try expectLast(false, "return f(s.items[0], s.items[s.items.len - 1]);");
    try expectLast(false, "s.items[0] = s.items[s.items.len - 1];");
    try expectLast(false, "return @intFromBool(s.items[0] == 1 and s.items[s.items.len - 1] == 2);");
    try expectLast(false, "if (k == 0) return s.items[0] + s.items[s.items.len - 1];");
    try expectLast(false, "return f() orelse s.items[0] + s.items[s.items.len - 1];");
    // Removed again before the use.
    try expectLast(true, "_ = s.items[0] + s.pop().?;\n" ++ last);
    try expectLast(true, "s.items[0] = s.pop().?;\n" ++ last);
    try expectLast(true, "return s.items[0] + s.pop().? + s.items[s.items.len - 1];");
}

test "index-minus-one-without-zero-guard: an `and`/`or` guard must be on every path" {
    const use = "s.items[s.items.len - 1] == 1";
    try expectLast(true, "return (k == 0 and s.items.len > 0) or " ++ use ++ ";");
    try expectLast(true, "return (k == 0 and s.items.len == 0) or " ++ use ++ ";");
    try expectLast(true, "return if (k == 0) s.items.len > 0 and k == 1 else " ++ use ++ ";");
    try expectLast(true, "return other.items.len > 0 and " ++ use ++ ";");
    try expectLast(true, "return other.items.len == 0 or " ++ use ++ ";");
    try expectLast(true, "return s.items.len >= other.items.len and " ++ use ++ ";");
    inline for (.{ "s.items.len > 0 and " ++ use, "s.items.len == 0 or " ++ use }) |guarded| {
        try expectLast(false, "return " ++ guarded ++ ";");
        try expectLast(false, "return f(k, " ++ guarded ++ ");");
        try expectLast(false, "const v = f(" ++ guarded ++ ");\n_ = v;");
        try expectLast(false, "return (" ++ guarded ++ ");");
        try expectLast(false, "return .{ .found = " ++ guarded ++ " };");
        try expectLast(false, "return blk: {\nbreak :blk " ++ guarded ++ ";\n};");
        try expectLast(false, "return f() orelse (" ++ guarded ++ ");");
        try expectLast(false, "switch (f(" ++ guarded ++ ")) {\nelse => {},\n}");
    }
    try expectLast(false, "return s.items.len >= other.items.len + 1 and " ++ use ++ ";");
    try expectLast(false, "return f(if (s.items.len > 0) " ++ use ++ " else false);");
    // A capture is a local, whatever is called around the subscript.
    try testing.expectNoFire(check,
        \\fn f(src: []const u8) void {
        \\    while (next(src)) |found| {
        \\        if (found > 0 and isWord(src[found - 1])) continue;
        \\    }
        \\}
    );
}

test "index-minus-one-without-zero-guard: an `and`/`or` guard on a field" {
    const use = "buf[s.n - 1] == 1";
    try expectLast(false, "return s.n > 0 and " ++ use ++ ";");
    try expectLast(false, "return s.n == 0 or " ++ use ++ ";");
    try expectLast(false, "return f(s.n != 0 and " ++ use ++ ");");
    try expectLast(false, "while (s.n > 0 and " ++ use ++ ") s.n -= 1;");
    try expectLast(true, "return other.n > 0 and " ++ use ++ ";");
    try expectLast(true, "return (k == 0 and s.n > 0) or " ++ use ++ ";");
    try expectLast(true, "return s.n > 0 and f() and " ++ use ++ ";");
    try expectLast(true, "return s.n > 0 and s.take() and " ++ use ++ ";");
    try expectLast(false, "return s.n > 0 and check(buf[s.n - 1]);");
}

test "index-minus-one-without-zero-guard: an element's address does not undo an assert" {
    try testing.expectNoFire(check,
        \\const std = @import("std");
        \\const assert = std.debug.assert;
        \\fn peek(slice: []u8, first: bool) *u8 {
        \\    assert(slice.len > 0);
        \\    return if (first) &slice[0] else &slice[slice.len - 1];
        \\}
    );
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\const assert = std.debug.assert;
        \\fn peek(list: []u8) u8 {
        \\    var s = list;
        \\    assert(s.len > 0);
        \\    drain(&s);
        \\    return s[s.len - 1];
        \\}
    );
}

/// The function names in `src` that the rule reports in, in order.
fn expectReportsIn(want: []const []const u8, src: [:0]const u8) !void {
    const gpa = std.testing.allocator;
    var problems = try testing.runRule(gpa, check, src);
    defer testing.freeProblems(gpa, &problems);
    var got: std.ArrayListUnmanaged([]const u8) = .empty;
    defer got.deinit(gpa);
    for (problems.items) |problem| {
        var lines = std.mem.splitScalar(u8, src, '\n');
        var name: []const u8 = "";
        var line: u32 = 1;
        while (lines.next()) |text| : (line += 1) {
            if (std.mem.startsWith(u8, text, "fn ")) name = text[3..std.mem.indexOfScalar(u8, text, '(').?];
            if (line == problem.start.line) break;
        }
        try got.append(gpa, name);
    }
    std.mem.sort([]const u8, got.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    const sorted = try gpa.dupe([]const u8, want);
    defer gpa.free(sorted);
    std.mem.sort([]const u8, sorted, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    try std.testing.expectEqualDeep(sorted, @as([]const []const u8, got.items));
}

test "index-minus-one-without-zero-guard: a field written through another route" {
    try expectReportsIn(&.{ "alias_ptr", "copy_ptr", "destructure", "at_field", "if_alias", "and_alias", "if_body" },
        \\fn guard_only(c: *C, b: []const u8) u8 {
        \\    if (c.n < 1) return 0;
        \\    return b[c.n - 1];
        \\}
        \\fn alias_ptr(c: *C, b: []const u8) u8 {
        \\    if (c.n < 1) return 0;
        \\    const p = &c.n;
        \\    p.* = 0;
        \\    return b[c.n - 1];
        \\}
        \\fn copy_ptr(c: *C, b: []const u8) u8 {
        \\    if (c.n == 0) return 0;
        \\    const q = c;
        \\    q.n = 0;
        \\    return b[c.n - 1];
        \\}
        \\fn destructure(c: *C, b: []const u8) u8 {
        \\    var x: u8 = 0;
        \\    std.debug.assert(c.n > 0);
        \\    c.n, x = .{ 0, 1 };
        \\    return b[c.n - 1] + x;
        \\}
        \\fn at_field(c: *C, b: []const u8) u8 {
        \\    if (c.n == 0) return 0;
        \\    @field(c, "n") = 0;
        \\    return b[c.n - 1];
        \\}
        \\fn if_alias(c: *C, b: []const u8) u8 {
        \\    if (c.n > 0) {
        \\        const p = &c.n;
        \\        p.* = 0;
        \\        return b[c.n - 1];
        \\    }
        \\    return 0;
        \\}
        \\fn and_alias(c: *C, b: []const u8) bool {
        \\    return c.n > 0 and blk: {
        \\        const p = &c.n;
        \\        p.* = 0;
        \\        break :blk b[c.n - 1] == 0;
        \\    };
        \\}
        \\fn if_body(c: *C, b: []const u8) u8 {
        \\    if (c.n != 0) {
        \\        c.n = 0;
        \\        return b[c.n - 1];
        \\    }
        \\    return 0;
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: a container written through another route" {
    try expectReportsIn(&.{ "alias_ptr", "copy", "destructure", "at_field", "handed_on", "other_method", "zero_alias" },
        \\fn guard_only(c: *List) u8 {
        \\    if (c.items.len < 1) return 0;
        \\    return c.items[c.items.len - 1];
        \\}
        \\fn alias_ptr(c: *List) u8 {
        \\    if (c.items.len == 0) return 0;
        \\    const p = &c.items;
        \\    p.len = 0;
        \\    return c.items[c.items.len - 1];
        \\}
        \\fn copy(c: *List) u8 {
        \\    if (c.items.len == 0) return 0;
        \\    const q = c;
        \\    _ = q.pop();
        \\    return c.items[c.items.len - 1];
        \\}
        \\fn destructure(c: *List) u8 {
        \\    var x: u8 = 0;
        \\    if (c.items.len == 0) return 0;
        \\    c.items, x = .{ &.{}, 1 };
        \\    return c.items[c.items.len - 1] + x;
        \\}
        \\fn at_field(c: *List) u8 {
        \\    if (c.items.len == 0) return 0;
        \\    @field(c, "items") = &.{};
        \\    return c.items[c.items.len - 1];
        \\}
        \\fn handed_on(c: *List) u8 {
        \\    if (c.items.len == 0) return 0;
        \\    drain(c);
        \\    return c.items[c.items.len - 1];
        \\}
        \\fn other_method(c: *List) u8 {
        \\    if (c.items.len == 0) return 0;
        \\    c.drainAll();
        \\    return c.items[c.items.len - 1];
        \\}
        \\fn zero_alias(c: *List) u8 {
        \\    _ = c.items[0];
        \\    const q = c;
        \\    _ = q.pop();
        \\    return c.items[c.items.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: a slice passed on keeps its length" {
    try expectReportsIn(&.{ "by_address", "pointer_to_slice", "unknown_var" },
        \\fn parameter(s: []const u8) u8 {
        \\    if (s.len == 0) return 0;
        \\    use(s);
        \\    const t = s;
        \\    _ = t;
        \\    return s[s.len - 1];
        \\}
        \\fn constant(in: []const u8) u8 {
        \\    const s = in[1..];
        \\    _ = s[0];
        \\    use(s);
        \\    return s[s.len - 1];
        \\}
        \\fn destructured(in: []const u8) u8 {
        \\    const s, const t = .{ in, 1 };
        \\    if (s.len == 0) return t;
        \\    use(s);
        \\    return s[s.len - 1];
        \\}
        \\fn typed_var(in: []const u8) u8 {
        \\    var s: []const u8 = in;
        \\    if (s.len == 0) return 0;
        \\    use(s);
        \\    return s[s.len - 1];
        \\}
        \\fn by_address(in: []const u8) u8 {
        \\    var s: []const u8 = in;
        \\    if (s.len == 0) return 0;
        \\    cut(&s);
        \\    return s[s.len - 1];
        \\}
        \\fn pointer_to_slice(self: *S) u8 {
        \\    const s = &self.list;
        \\    if (s.len == 0) return 0;
        \\    cut(s);
        \\    return s[s.len - 1];
        \\}
        \\fn unknown_var(in: *List) u8 {
        \\    var s = in;
        \\    if (s.len == 0) return 0;
        \\    cut(s);
        \\    return s[s.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: what only looks like an access or a proof" {
    try expectReportsIn(&.{ "typeof_access", "self_shrink", "capture_if", "capture_while", "field_write" },
        \\fn typeof_access(s: []const u8) u8 {
        \\    const T = @TypeOf(s[0]);
        \\    const r: T = s[s.len - 1];
        \\    return r;
        \\}
        \\fn self_shrink(in: []const u8) u8 {
        \\    var buf = in;
        \\    buf = buf[1 + buf[0] ..];
        \\    return buf[buf.len - 1];
        \\}
        \\fn capture_if(a: ?[]const u8, b: ?[]const u8) u8 {
        \\    var r: u8 = 0;
        \\    if (a) |s| {
        \\        r += s[0];
        \\    } else return 0;
        \\    if (b) |s| r += s[s.len - 1];
        \\    return r;
        \\}
        \\fn capture_while(it: *It) u8 {
        \\    var r: u8 = 0;
        \\    if (it.next()) |s| r += s[0] else return 0;
        \\    while (it.next()) |s| r += s[s.len - 1];
        \\    return r;
        \\}
        \\fn field_write(c: *C) u8 {
        \\    _ = c.items[0];
        \\    c.items = c.items[c.items[0]..];
        \\    return c.items[c.items.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: guards reach loop parts and labeled blocks" {
    try expectReportsIn(&.{ "cont_after_pop", "cont_after_continue", "break_past_access", "break_unguarded", "break_call" },
        \\fn for_input(s: []const u8, n: usize) void {
        \\    if (n == 0) return;
        \\    for (s[0..n], s[n - 1 ..]) |a, _| use(a);
        \\}
        \\fn for_input_and(s: []const u8) void {
        \\    for ([_]bool{s.len > 0 and s[s.len - 1] == 0}) |a| use(a);
        \\}
        \\fn while_cont(s: []const u8) void {
        \\    var i: usize = 0;
        \\    if (s.len == 0) return;
        \\    while (i < 3) : (i += s[s.len - 1]) use(0);
        \\}
        \\fn while_cont_and(s: []const u8) void {
        \\    var i: usize = 0;
        \\    while (i < 3) : (i += @intFromBool(s.len > 0 and s[s.len - 1] == 0)) use(0);
        \\}
        \\fn cont_after_pop(s: *List) void {
        \\    var i: usize = 0;
        \\    while (s.items.len > 0) : (i += s.items[s.items.len - 1]) _ = s.pop();
        \\}
        \\fn cont_after_continue(s: *List, k: bool) void {
        \\    var i: usize = 0;
        \\    while (s.items.len > 0) : (i += s.items[s.items.len - 1]) {
        \\        if (k) {
        \\            _ = s.pop();
        \\            continue;
        \\        }
        \\    }
        \\}
        \\fn for_else(s: []const u8, q: []const u8) u8 {
        \\    for (q) |c| use(c) else if (s.len > 0 and s[s.len - 1] == 0) return 1;
        \\    return 0;
        \\}
        \\fn while_else(s: []const u8, n: usize) u8 {
        \\    var i: usize = 0;
        \\    if (s.len == 0) return 0;
        \\    while (i < n) : (i += 1) {} else return s[s.len - 1];
        \\    return 0;
        \\}
        \\fn labeled_block(s: []const u8) u8 {
        \\    const x = blk: {
        \\        break :blk s[0];
        \\    };
        \\    return x + s[s.len - 1];
        \\}
        \\fn both_breaks(s: []const u8, k: bool) u8 {
        \\    const x = blk: {
        \\        if (k) break :blk s[0];
        \\        break :blk s[0] + 1;
        \\    };
        \\    return x + s[s.len - 1];
        \\}
        \\fn break_call(b: []const u8) u8 {
        \\    if (global_n == 0) return 0;
        \\    const x = blk: {
        \\        break :blk reset();
        \\    };
        \\    return x + b[global_n - 1];
        \\}
        \\fn break_past_access(s: []const u8, k: bool) u8 {
        \\    const x = blk: {
        \\        if (k) break :blk 1;
        \\        break :blk s[0];
        \\    };
        \\    return x + s[s.len - 1];
        \\}
        \\fn break_unguarded(s: []const u8, q: []const u8) u8 {
        \\    const x = blk: {
        \\        for (q) |c| if (c == 0) break :blk c;
        \\        break :blk s[0];
        \\    };
        \\    return x + s[s.len - 1];
        \\}
        \\
    );
}

test "index-minus-one-without-zero-guard: += keeps and gives a nonzero field" {
    try expectReportsIn(&.{"lowered"},
        \\fn grown(g: *G) u8 {
        \\    g.p += 1;
        \\    return g.v[g.p - 1];
        \\}
        \\fn kept(g: *G) u8 {
        \\    if (g.p == 0) return 0;
        \\    g.p += 2;
        \\    return g.v[g.p - 1];
        \\}
        \\fn lowered(g: *G) u8 {
        \\    if (g.p == 0) return 0;
        \\    g.p -= 1;
        \\    return g.v[g.p - 1];
        \\}
        \\
    );
}
