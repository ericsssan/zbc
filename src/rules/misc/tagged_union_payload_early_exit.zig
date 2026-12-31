//! Tagged-union payload early-exit detector.  An assignment
//!   `<path> = .{ .<Tag> = <expr> };`
//! where `<expr>` contains a `try` (or `catch ... { return; }` shape
//! captured by keyword_try) causes the union tag to be written to the
//! result location BEFORE the payload expression is evaluated.  If the
//! payload expression exits early via `try`, the LHS is left with the
//! new tag but the payload bytes from the PREVIOUS variant — garbage
//! state that later code (including errdefer cleanups) may misinterpret.
//!
//! Real-world: oven-sh/bun#29422.
//!
//! Fix: hoist the fallible expression into a `const` before the literal:
//!   const val = try computeErr();
//!   resolve.value = .{ .err = val };

const std = @import("std");
const Ast = std.zig.Ast;

const problem_mod = @import("../../problem.zig");
const config_mod = @import("../../config.zig");
const file_cache_mod = @import("../../cache/file_cache.zig");

const tokens = @import("../../ast/tokens.zig");
const testing = @import("../../testing.zig");
const matchBrace = tokens.matchBrace;
const skipNestedFn = tokens.skipNestedFn;
const returnsType = tokens.returnsType;
const bodyOf = tokens.bodyOf;

const Problem = problem_mod.Problem;
const Pos = problem_mod.Pos;

const R = "tagged-union-payload-early-exit";

pub fn check(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    cache: *file_cache_mod.FileCache,
    config: *const config_mod.Config,
    problems: *std.ArrayListUnmanaged(Problem),
) !void {
    _ = config;

    var node_idx: u32 = 1;
    while (node_idx < tree.nodes.len) : (node_idx += 1) {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(node_idx));
        if (tree.nodeTag(node) != .fn_decl) continue;
        if (returnsType(tree, node)) continue;
        const body = bodyOf(tree, node) orelse continue;
        try checkBody(gpa, tree, cache, body, problems);
    }
}

fn checkBody(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    cache: *file_cache_mod.FileCache,
    body: Ast.Node.Index,
    problems: *std.ArrayListUnmanaged(Problem),
) !void {
    const tags = tree.tokens.items(.tag);
    const first = tree.firstToken(body);
    const last = tree.lastToken(body);

    var t: Ast.TokenIndex = first;
    while (t + 4 <= last) : (t += 1) {
        if (tags[t] == .keyword_fn) {
            t = skipNestedFn(tags, t, last);
            continue;
        }

        // RHS must start with `= .{ .<Tag> =`
        if (tags[t] != .equal) continue;
        if (t + 4 > last) continue;
        if (tags[t + 1] != .period) continue;
        if (tags[t + 2] != .l_brace) continue;
        if (tags[t + 3] != .period) continue;
        if (tags[t + 4] != .identifier) continue;

        // Must be a SINGLE-field literal (tagged union variant, not a plain struct).
        if (literalHasTopLevelComma(tags, t + 1, last)) continue;

        // Verify the `=` is an assignment to an existing location, not a
        // `const`/`var` declaration.  Walk back from t-1 across the LHS path.
        if (t == 0) continue;
        var lhs_end: Ast.TokenIndex = t;
        lhs_end -= 1;
        if (tags[lhs_end] != .identifier) continue;
        var lhs_start: Ast.TokenIndex = lhs_end;
        while (lhs_start >= 2 and tags[lhs_start - 1] == .period and tags[lhs_start - 2] == .identifier) {
            lhs_start -= 2;
        }
        // The token before the LHS path must be a statement boundary.
        if (lhs_start > first) {
            const prev = tags[lhs_start - 1];
            const ok = prev == .semicolon or prev == .l_brace or
                prev == .r_brace or prev == .keyword_return or
                prev == .equal_angle_bracket_right or prev == .pipe;
            if (!ok) continue;
        }

        // Find the matching `}` of the outer literal.
        const rbrace = matchBrace(tags, t + 2, last) orelse continue;

        // A bare local `var` dies with the frame when the `try`
        // propagates, so nobody can read the half-written union —
        // unless a `defer`/`errdefer` reads it on the way out, or its
        // address escapes (`&x`).  Skip the frame-local case only.
        if (lhs_start == lhs_end and
            frameLocalUnobservedOnExit(tree, cache, body, lhs_end))
        {
            t = rbrace;
            continue;
        }

        // Scan inside `.{ ... }` for `keyword_try`; fire at the first one.
        var u: Ast.TokenIndex = t + 3;
        while (u < rbrace) : (u += 1) {
            if (tags[u] == .keyword_try) {
                try report(gpa, problems, tree, u);
                break;
            }
        }
        t = rbrace;
    }
}

/// A frame-local dies on exit unless its address can escape or a
/// defer can observe it. Only inspect uses in the declaration's scope.
fn frameLocalUnobservedOnExit(
    tree: *const Ast,
    cache: *file_cache_mod.FileCache,
    body: Ast.Node.Index,
    lhs: Ast.TokenIndex,
) bool {
    const tags = tree.tokens.items(.tag);
    const first = tree.firstToken(body);
    const last = tree.lastToken(body);
    const name = tree.tokenSlice(lhs);
    var decl = lhs;
    var depth: u32 = 0;
    // Walk outward from the assignment, skipping blocks that have ended.
    while (decl > first) {
        decl -= 1;
        switch (tags[decl]) {
            .r_brace => depth += 1,
            .l_brace => if (depth > 0) {
                depth -= 1;
            },
            .keyword_var => if (depth == 0 and tags[decl + 1] == .identifier and
                std.mem.eql(u8, tree.tokenSlice(decl + 1), name)) break,
            else => {},
        }
    }
    if (decl == first) return false;
    const init_end = tokens.findStmtSemicolon(tags, decl, lhs) orelse return false;

    var t = init_end + 1;
    while (t <= last) : (t += 1) {
        switch (tags[t]) {
            .l_brace => depth += 1,
            .r_brace => {
                if (depth == 0) break;
                depth -= 1;
            },
            .ampersand => {
                // Grouping does not change which local owns the borrowed storage.
                var root = t + 1;
                while (root < last and tags[root] == .l_paren) : (root += 1) {}
                if (tags[root] != .identifier or !std.mem.eql(u8, tree.tokenSlice(root), name)) continue;

                if (addressMayEscape(tree, cache, t)) return false;
            },
            .identifier => {
                // A period before the name makes it a field in another chain (#83).
                if (t > 0 and tags[t - 1] == .period) continue;
                if (!std.mem.eql(u8, tree.tokenSlice(t), name)) continue;
                const receiver = groupedIdentifierSpan(tree, t, last);
                const borrowed = directOptionalPayloadBorrow(tree, cache, t, decl + 1, last) orelse chain: {
                    const call = chainReceiverCall(tree, cache, receiver.first, receiver.last + 1, last) orelse continue;
                    if (!call.borrows) continue;
                    break :chain call.first;
                };
                if (tags[borrowed] == .builtin and !namesBinding(tree, cache, t, decl + 1)) continue;
                if (!methodCallFollowsAssignment(tree, body, lhs, borrowed)) return false;
            },
            .keyword_switch => {
                if (switchCaptureMayEscape(tree, cache, t, decl + 1)) return false;
            },
            .keyword_defer, .keyword_errdefer => {
                // Body: `{ ... }` block (after an optional `|err|`)
                // or a single statement up to `;`.
                var b = t + 1;
                if (b <= last and tags[b] == .pipe) {
                    b += 1;
                    while (b <= last and tags[b] != .pipe) : (b += 1) {}
                    b += 1;
                }
                if (b > last) return false;
                const end = if (tags[b] == .l_brace)
                    (matchBrace(tags, b, last) orelse return false)
                else
                    (tokens.findStmtSemicolon(tags, b, last) orelse return false);
                var k = b;
                while (k <= end) : (k += 1) {
                    if (tags[k] == .identifier and std.mem.eql(u8, tree.tokenSlice(k), name))
                        return false;
                }
            },
            else => {},
        }
    }
    return true;
}

/// Only use source order for a direct assignment and a later standalone
/// call in the function body. Calls or assignments inside loops, defers,
/// labelled blocks, or other nested expressions keep the old behavior.
fn methodCallFollowsAssignment(
    tree: *const Ast,
    body: Ast.Node.Index,
    lhs: Ast.TokenIndex,
    receiver: Ast.TokenIndex,
) bool {
    if (receiver <= lhs) return false;
    var block_buf: [2]Ast.Node.Index = undefined;
    const stmts = tree.blockStatements(&block_buf, body) orelse return false;
    var seen_assignment = false;
    for (stmts) |stmt| {
        const start = tree.firstToken(stmt);
        if (start == lhs) {
            seen_assignment = tree.nodeTag(stmt) == .assign and tree.nodeMainToken(stmt) == lhs + 1;
        }
        if (start < receiver) continue;
        if (start != receiver or !seen_assignment) return false;
        var call_buf: [1]Ast.Node.Index = undefined;
        const call = tree.fullCall(&call_buf, stmt) orelse return false;
        return tree.nodeTag(call.ast.fn_expr) == .field_access;
    }
    return false;
}

/// `&` on storage inside the local exposes it. A binary mask can have the same
/// tokens on its right-hand side.
fn addressMayEscape(tree: *const Ast, cache: *const file_cache_mod.FileCache, token: Ast.TokenIndex) bool {
    for (tree.nodes.items(.tag), tree.nodes.items(.main_token), 0..) |tag, main, i| {
        if (tag != .address_of or main != token) continue;
        const operand = ungrouped(tree, tree.nodeData(@fromBackingInt(@intCast(i))).node);
        // `&x.ptr` is the address of the pointer field itself, which is inside.
        const base = placeBase(tree, operand) orelse return true;
        return !leadsOutsideLocal(tree, cache, base);
    }
    return false;
}

/// Match `local.payload.?.method()` on a resolved local value, where the
/// payload can also be written `@field(local, "payload")`. Only the
/// pointer-receiver call on its inline optional payload can borrow the local.
/// Returns the first token of the receiver chain.
fn directOptionalPayloadBorrow(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    root: Ast.TokenIndex,
    decl: Ast.TokenIndex,
    last: Ast.TokenIndex,
) ?Ast.TokenIndex {
    const tags = tree.tokens.items(.tag);
    const payload: TokenSpan = fieldBuiltinSpan(tree, .{ .first = root, .last = root }) orelse dotted: {
        if (last - root < 2 or tags[root + 1] != .period or tags[root + 2] != .identifier) return null;
        break :dotted .{ .first = root, .last = root + 2 };
    };
    const suffix = [_]std.zig.Token.Tag{ .period, .question_mark, .period, .identifier, .l_paren };
    if (last - payload.last < suffix.len or !std.mem.eql(std.zig.Token.Tag, tags[payload.last + 1 ..][0..suffix.len], &suffix))
        return null;

    const resolver = cache.zls orelse return null;
    const binding = (resolver.analyser.lookupSymbolGlobal(resolver.handle, tree.tokenSlice(root), tree.tokenStart(root)) catch return null) orelse
        return null;
    if (binding.nameToken() != decl) return null;

    const method = fieldAccessNode(tree, payload.first, payload.last + 3) orelse return null;
    const unwrap = tree.nodeData(method).node_and_token[0];
    if (tree.nodeTag(unwrap) != .unwrap_optional) return null;
    const field = tree.nodeData(unwrap).node_and_token[0];
    const local = fieldOperand(tree, field) orelse return null;
    if (tree.nodeTag(local) != .identifier) return null;
    const local_type = (resolver.analyser.resolveTypeOfNode(.of(local, resolver.handle)) catch return null) orelse return null;
    if (local_type.is_type_val or local_type.data != .container) return null;
    const field_type = (resolver.analyser.resolveTypeOfNode(.of(field, resolver.handle)) catch return null) orelse return null;
    if (field_type.data != .optional or field_type.data.optional.data != .container) return null;
    const callee = (resolver.analyser.resolveTypeOfNode(.of(method, resolver.handle)) catch return null) orelse return null;
    if (callee.data != .function or callee.data.function.parameters.len == 0 or
        callee.data.function.parameters[0].type.data != .pointer) return null;
    return payload.first;
}

const ReceiverCall = struct {
    /// First token of the receiver chain.
    first: Ast.TokenIndex,
    /// The call may keep a pointer into the local.
    borrows: bool,
};

/// Follow a receiver chain from its root to a method call.
/// `@field(base, "name")` is the same step as `base.name`, but it encloses its
/// base, so the chain then starts at the builtin.
fn chainReceiverCall(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    root: Ast.TokenIndex,
    start: Ast.TokenIndex,
    last: Ast.TokenIndex,
) ?ReceiverCall {
    const tags = tree.tokens.items(.tag);
    var first = root;
    var t = start;
    while (t + 2 <= last) {
        switch (tags[t]) {
            .period => {
                if (tags[t + 1] != .identifier) break;
                if (tags[t + 2] == .l_paren) return .{
                    .first = first,
                    .borrows = !callDoesNotBorrowReceiver(tree, cache, first, t) and
                        !receiverOutsideLocal(tree, cache, first, t),
                };
                t += 2;
            },
            .l_bracket => {
                const end = indexedArrayReceiverEnd(tree, cache, first, t) orelse break;
                t = end + 1;
            },
            .comma => {
                const field = fieldBuiltinSpan(tree, .{ .first = first, .last = t - 1 }) orelse break;
                first = field.first;
                t = field.last + 1;
            },
            else => break,
        }
    }
    return null;
}

const TokenSpan = struct { first: Ast.TokenIndex, last: Ast.TokenIndex };

/// The span of `@field(base, "name")`, given the span of `base`. A name with
/// an escape sequence is not matched, because the resolver does not decode it.
fn fieldBuiltinSpan(tree: *const Ast, base: TokenSpan) ?TokenSpan {
    const tags = tree.tokens.items(.tag);
    if (base.first < 2 or tags[base.first - 1] != .l_paren or tags[base.first - 2] != .builtin) return null;
    if (!std.mem.eql(u8, tree.tokenSlice(base.first - 2), "@field")) return null;
    if (tags[base.last + 1] != .comma or tags[base.last + 2] != .string_literal) return null;
    if (std.mem.findScalar(u8, tree.tokenSlice(base.last + 2), '\\') != null) return null;
    var end = base.last + 3;
    if (tags[end] == .comma) end += 1;
    return if (tags[end] == .r_paren) .{ .first = base.first - 2, .last = end } else null;
}

/// The base of `base.name` or `@field(base, "name")`.
fn fieldOperand(tree: *const Ast, node: Ast.Node.Index) ?Ast.Node.Index {
    if (tree.nodeTag(node) == .field_access) return tree.nodeData(node).node_and_token[0];
    var buf: [2]Ast.Node.Index = undefined;
    const params = tree.builtinCallParams(&buf, node) orelse return null;
    if (params.len != 2 or tree.nodeTag(params[1]) != .string_literal) return null;
    return if (std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@field")) params[0] else null;
}

fn fieldAccessNode(tree: *const Ast, first: Ast.TokenIndex, dot: Ast.TokenIndex) ?Ast.Node.Index {
    for (tree.nodes.items(.tag), tree.nodes.items(.main_token), 0..) |tag, main, i| {
        if (tag != .field_access or main != dot) continue;
        const node: Ast.Node.Index = @fromBackingInt(@intCast(i));
        if (tree.firstToken(node) == first) return node;
    }
    return null;
}

fn receiverOutsideLocal(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    first: Ast.TokenIndex,
    dot: Ast.TokenIndex,
) bool {
    const method = fieldAccessNode(tree, first, dot) orelse return false;
    return leadsOutsideLocal(tree, cache, tree.nodeData(method).node_and_token[0]);
}

/// Whether a field or method of `node` lies outside the local that `node`
/// starts from: `node`, or a step on the way to it, holds a pointer. This is
/// the only place that decides it, for every spelling of the chain. A type that
/// does not resolve is not known to be a pointer, so it stays inside.
fn leadsOutsideLocal(tree: *const Ast, cache: *const file_cache_mod.FileCache, node: Ast.Node.Index) bool {
    const resolver = cache.zls orelse return false;
    var place = ungrouped(tree, node);
    // The root has no base. A capture is itself a pointer, but to the local's
    // own storage, so the type of the root is not checked.
    while (placeBase(tree, place)) |base| : (place = base) {
        const ty = (resolver.analyser.resolveTypeOfNode(.of(place, resolver.handle)) catch null) orelse continue;
        switch (ty.data) {
            .pointer => return true,
            // A type chosen at comptime resolves to all of its branches. With an
            // inline branch, the storage may still be in the local.
            .either => |branches| for (branches) |branch| {
                if (branch.type_data != .pointer) break;
            } else return true,
            else => {},
        }
    }
    return false;
}

/// The place that a field, element, dereference or optional payload is part of.
fn placeBase(tree: *const Ast, node: Ast.Node.Index) ?Ast.Node.Index {
    const base = switch (tree.nodeTag(node)) {
        .array_access => tree.nodeData(node).node_and_node[0],
        .deref => tree.nodeData(node).node,
        .unwrap_optional => tree.nodeData(node).node_and_token[0],
        else => fieldOperand(tree, node) orelse return null,
    };
    return ungrouped(tree, base);
}

fn ungrouped(tree: *const Ast, node: Ast.Node.Index) Ast.Node.Index {
    var inner = node;
    while (tree.nodeTag(inner) == .grouped_expression) inner = tree.nodeData(inner).node_and_token[0];
    return inner;
}

fn indexedArrayReceiverEnd(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    root: Ast.TokenIndex,
    bracket: Ast.TokenIndex,
) ?Ast.TokenIndex {
    const resolver = cache.zls orelse return null;
    for (tree.nodes.items(.tag), tree.nodes.items(.main_token), 0..) |tag, main, i| {
        if (tag != .array_access or main != bracket) continue;
        const node: Ast.Node.Index = @fromBackingInt(@intCast(i));
        if (tree.firstToken(node) != root) continue;

        // A slice or pointer borrows from its backing storage when indexed.
        // Follow the chain only when the indexed value stores its elements inline.
        const operand = tree.nodeData(node).node_and_node[0];
        const resolved = (resolver.analyser.resolveTypeOfNode(.of(operand, resolver.handle)) catch return null) orelse
            return null;
        const is_inline = switch (resolved.data) {
            .array => true,
            // Indexing a capture reaches the array in the local's own storage.
            .pointer => |ptr| tree.nodeTag(ungrouped(tree, operand)) == .identifier and ptr.elem_ty.data == .array,
            else => false,
        };
        return if (is_inline) tree.lastToken(node) else null;
    }
    return null;
}

fn switchCaptureMayEscape(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    switch_token: Ast.TokenIndex,
    decl: Ast.TokenIndex,
) bool {
    const tags = tree.tokens.items(.tag);
    if (tags[switch_token + 1] != .l_paren or
        !namesBinding(tree, cache, switch_token + 2, decl)) return false;

    for (tree.nodes.items(.main_token), 0..) |main, i| {
        if (main != switch_token) continue;
        const sw = tree.fullSwitch(@fromBackingInt(@intCast(i))) orelse continue;
        if (tree.nodeTag(sw.ast.condition) != .identifier) return false;

        for (sw.ast.cases) |case_node| {
            const arm = tree.fullSwitchCase(case_node) orelse continue;
            const capture = arm.payload_token orelse continue;
            if (tags[capture] != .asterisk) continue;
            if (captureMayEscape(tree, cache, capture + 1, arm.ast.target_expr)) return true;
        }
        return false;
    }
    return false;
}

fn captureMayEscape(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    capture: Ast.TokenIndex,
    arm: Ast.Node.Index,
) bool {
    const tags = tree.tokens.items(.tag);
    const last = tree.lastToken(arm);
    var t = tree.firstToken(arm);
    while (t <= last) : (t += 1) {
        if (tags[t] == .ampersand) {
            var root = t + 1;
            while (root < last and tags[root] == .l_paren) : (root += 1) {}
            if (root <= last and namesBinding(tree, cache, root, capture) and addressMayEscape(tree, cache, t))
                return true;
        }
        if (t > 0 and tags[t - 1] == .period) continue;
        if (!namesBinding(tree, cache, t, capture)) continue;

        const receiver = groupedIdentifierSpan(tree, t, last);

        // Using the pointer itself can expose the union storage. A field or
        // dereference reads through it unless a subsequent call borrows it.
        const next = tags[receiver.last + 1];
        const start = receiver.last + 1 + @as(Ast.TokenIndex, @intFromBool(next == .period_asterisk));
        if (chainReceiverCall(tree, cache, receiver.first, start, last)) |call| {
            if (call.borrows) return true;
        } else if (next != .period and next != .period_asterisk) return true;
    }
    return false;
}

fn groupedIdentifierSpan(tree: *const Ast, identifier: Ast.TokenIndex, last: Ast.TokenIndex) TokenSpan {
    const tags = tree.tokens.items(.tag);
    var first = identifier;
    var end = identifier;
    // Only grouping parentheses belong to the base. In f((p)).field,
    // the outer parentheses pass p to f.
    grouping: while (first > 0 and end < last and tags[first - 1] == .l_paren and tags[end + 1] == .r_paren) {
        for (tree.nodes.items(.tag), tree.nodes.items(.main_token), 0..) |tag, main, i| {
            if (tag != .grouped_expression or main != first - 1) continue;
            const group: Ast.Node.Index = @fromBackingInt(@intCast(i));
            if (tree.nodeData(group).node_and_token[1] != end + 1) continue;
            first -= 1;
            end += 1;
            continue :grouping;
        }
        break;
    }
    return .{ .first = first, .last = end };
}

fn namesBinding(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    use: Ast.TokenIndex,
    decl: Ast.TokenIndex,
) bool {
    if (tree.tokenTag(use) != .identifier) return false;
    const name = tree.tokenSlice(use);
    if (!std.mem.eql(u8, name, tree.tokenSlice(decl))) return false;
    const resolver = cache.zls orelse return true;
    const resolved = (resolver.analyser.lookupSymbolGlobal(resolver.handle, name, tree.tokenStart(use)) catch return true) orelse
        return true;
    return resolved.nameToken() == decl;
}

/// A function-pointer field is loaded and called without an implicit
/// receiver. A method with a value receiver only reads the receiver.
/// Keep treating unresolved calls and pointer receivers as possible escapes.
fn callDoesNotBorrowReceiver(
    tree: *const Ast,
    cache: *const file_cache_mod.FileCache,
    root: Ast.TokenIndex,
    dot: Ast.TokenIndex,
) bool {
    const resolver = cache.zls orelse return false;
    const node = fieldAccessNode(tree, root, dot) orelse return false;
    const resolved = (resolver.analyser.resolveTypeOfNode(.of(node, resolver.handle)) catch return false) orelse
        return false;
    return switch (resolved.data) {
        .pointer => |ptr| ptr.elem_ty.isFunc(),
        .function => |function| function.parameters.len > 0 and function.parameters[0].type.data == .container,
        else => false,
    };
}

/// True iff the anonymous literal at `period_tok` (`.` followed by `{`)
/// has MORE THAN ONE top-level field — `.{ .a = …, .b = … }`.
fn literalHasTopLevelComma(
    tags: []const std.zig.Token.Tag,
    period_tok: Ast.TokenIndex,
    last: Ast.TokenIndex,
) bool {
    if (period_tok + 1 > last) return false;
    if (tags[period_tok + 1] != .l_brace) return false;
    const rbrace = matchBrace(tags, period_tok + 1, last) orelse return false;
    var paren: u32 = 0;
    var brace: u32 = 0;
    var bracket: u32 = 0;
    var fields: u32 = 0;
    var t: Ast.TokenIndex = period_tok + 2;
    while (t + 2 < rbrace) : (t += 1) {
        switch (tags[t]) {
            .l_paren => paren += 1,
            .r_paren => if (paren > 0) {
                paren -= 1;
            },
            .l_brace => brace += 1,
            .r_brace => if (brace > 0) {
                brace -= 1;
            },
            .l_bracket => bracket += 1,
            .r_bracket => if (bracket > 0) {
                bracket -= 1;
            },
            .period => if (paren == 0 and brace == 0 and bracket == 0) {
                if (tags[t + 1] == .identifier and tags[t + 2] == .equal) {
                    fields += 1;
                    if (fields > 1) return true;
                }
            },
            else => {},
        }
    }
    return false;
}

fn report(
    gpa: std.mem.Allocator,
    problems: *std.ArrayListUnmanaged(Problem),
    tree: *const Ast,
    try_tok: Ast.TokenIndex,
) !void {
    const msg = try gpa.dupe(u8, "`try` inside single-field union literal assignment — if the error propagates, the tag is written but the payload is left from the previous variant; hoist the `try` before the literal");
    errdefer gpa.free(msg);

    try problems.append(gpa, .{
        .rule_id = R,
        .severity = .@"error",
        .start = Pos.fromTokenStart(tree, try_tok),
        .end = Pos.fromTokenEnd(tree, try_tok),
        .message = msg,
    });
}

// ── Tests ──────────────────────────────────────────────────

test "tagged-union-payload-early-exit: try in single-field literal fires" {
    try testing.expectFires(check, R,
        \\const std = @import("std");
        \\const Self = struct {
        \\    state: union(enum) { ok: u32, err: u32 },
        \\    pub fn run(self: *Self) !void {
        \\        self.state = .{ .err = try computeErr() };
        \\    }
        \\};
        \\fn computeErr() !u32 { return 0; }
        \\
    );
}

test "tagged-union-payload-early-exit: no try does not fire" {
    try testing.expectNoFire(check,
        \\const Self = struct {
        \\    state: union(enum) { ok: u32, err: u32 },
        \\    pub fn run(self: *Self) void {
        \\        self.state = .{ .err = computeErr() };
        \\    }
        \\};
        \\fn computeErr() u32 { return 0; }
        \\
    );
}

test "tagged-union-payload-early-exit: const declaration with try does not fire" {
    try testing.expectNoFire(check,
        \\const std = @import("std");
        \\pub fn run() !void {
        \\    const x = .{ .err = try f() };
        \\    _ = x;
        \\}
        \\fn f() !u32 { return 0; }
        \\
    );
}

test "tagged-union-payload-early-exit: multi-field literal with try does not fire" {
    try testing.expectNoFire(check,
        \\const std = @import("std");
        \\const Self = struct {
        \\    state: struct { a: u32, b: u32 },
        \\    pub fn run(self: *Self) !void {
        \\        self.state = .{ .a = 1, .b = try f() };
        \\    }
        \\};
        \\fn f() !u32 { return 0; }
        \\
    );
}

test "tagged-union-payload-early-exit: frame-local var does not fire (issue #41)" {
    // `x` dies with the frame when the `try` propagates; nothing can
    // read the half-written union.
    try testing.expectNoFire(check,
        \\const U = union(enum) { none, zlib: *u32 };
        \\fn localVar() !void {
        \\    var x: U = .none;
        \\    x = .{ .zlib = try init() };
        \\    _ = x;
        \\}
        \\fn init() !*u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: local var read by errdefer fires (issue #41)" {
    try testing.expectFires(check, R,
        \\const U = union(enum) { none, zlib: *u32 };
        \\fn localVar() !void {
        \\    var x: U = .none;
        \\    errdefer deinit(x);
        \\    x = .{ .zlib = try init() };
        \\}
        \\fn deinit(_: U) void {}
        \\fn init() !*u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: local var whose address escapes fires (issue #41)" {
    try testing.expectFires(check, R,
        \\const U = union(enum) { none, zlib: *u32 };
        \\fn localVar(out: **U) !void {
        \\    var x: U = .none;
        \\    out.* = &x;
        \\    x = .{ .zlib = try init() };
        \\}
        \\fn init() !*u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: container-level var still fires (issue #41)" {
    try testing.expectFires(check, R,
        \\const U = union(enum) { none, zlib: *u32 };
        \\var global: U = .none;
        \\fn setGlobal() !void {
        \\    global = .{ .zlib = try init() };
        \\}
        \\fn init() !*u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: local var whose address escapes via a *Self method fires" {
    // `x.self_()` takes `&x` implicitly; `reg.p` keeps it and the
    // errdefer reads it on the error path.
    try testing.expectFires(check, R,
        \\const U = union(enum) {
        \\    none,
        \\    zlib: *u32,
        \\    fn self_(u: *U) *U { return u; }
        \\};
        \\const Reg = struct {
        \\    p: *U = undefined,
        \\    fn deinit(r: *Reg) void { _ = r.p.*; }
        \\};
        \\fn f(reg: *Reg) !void {
        \\    var x: U = .none;
        \\    reg.p = x.self_();
        \\    errdefer reg.deinit();
        \\    x = .{ .zlib = try init() };
        \\}
        \\fn init() !*u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: local var whose address escapes via a payload-field method fires (#60)" {
    // `x.a.reg(reg)` takes `&x.a`, a pointer into `x`; `reg` keeps it
    // and the errdefer reads it on the error path.
    try testing.expectFires(check, R,
        \\const A = struct {
        \\    fn reg(a: *A, r: *Reg) void { r.p = a; }
        \\};
        \\const W = union(enum) { a: A, b: *u32 };
        \\const Reg = struct {
        \\    p: *A = undefined,
        \\    fn deinit(r: *Reg) void { _ = r.p.*; }
        \\};
        \\fn f(reg: *Reg) !void {
        \\    var x: W = .{ .a = .{} };
        \\    x.a.reg(reg);
        \\    errdefer reg.deinit();
        \\    x = .{ .b = try init() };
        \\}
        \\fn init() !*u32 { return error.Failed; }
        \\
    );
}

const escapeOrderFixture =
    \\const Payload = struct {
    \\    value: u32,
    \\    fn remember(self: *Payload, slot: *?*Payload) void { slot.* = self; }
    \\};
    \\const State = union(enum) { empty, active: Payload, ready: Payload };
    \\fn load(ok: bool) !Payload {
    \\    if (!ok) return error.Unavailable;
    \\    return .{ .value = 1 };
    \\}
    \\
;

test "tagged-union-payload-early-exit: standalone method after the fallible assignment is quiet (#65)" {
    try testing.expectNoFire(check, escapeOrderFixture ++
        \\fn f(ok: bool) !void {
        \\    var state: State = .empty;
        \\    var remembered: ?*Payload = null;
        \\    state = .{ .ready = try load(ok) };
        \\    state.ready.remember(&remembered);
        \\    if (remembered) |payload| _ = payload.value;
        \\}
    );
}

test "tagged-union-payload-early-exit: method before the fallible assignment fires (#65)" {
    try testing.expectFires(check, R, escapeOrderFixture ++
        \\fn f(ok: bool) !void {
        \\    var state: State = .{ .active = .{ .value = 0 } };
        \\    var remembered: ?*Payload = null;
        \\    state.active.remember(&remembered);
        \\    errdefer if (remembered) |payload| { _ = payload.value; };
        \\    state = .{ .ready = try load(ok) };
        \\}
    );
}

test "tagged-union-payload-early-exit: method after the assignment in a loop can run on a prior iteration (#65)" {
    try testing.expectFires(check, R, escapeOrderFixture ++
        \\fn f(inputs: []const bool) !void {
        \\    var state: State = .empty;
        \\    var remembered: ?*Payload = null;
        \\    errdefer if (remembered) |payload| { _ = payload.value; };
        \\    for (inputs) |ok| {
        \\        state = .{ .ready = try load(ok) };
        \\        state.ready.remember(&remembered);
        \\    }
        \\}
    );
}

test "tagged-union-payload-early-exit: field read without a call on a frame-local does not fire (#60)" {
    try testing.expectNoFire(check,
        \\const A = struct { n: u32 = 0 };
        \\const W = union(enum) { a: A, b: *u32 };
        \\fn f() !void {
        \\    var x: W = .{ .a = .{} };
        \\    _ = x.a.n;
        \\    x = .{ .b = try init() };
        \\}
        \\fn init() !*u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: qualified receiver with the same name as the local does not fire (#65)" {
    try testing.expectNoFire(check,
        \\const Payload = struct {
        \\    value: u32 = 0,
        \\    fn borrow(p: *Payload) *u32 { return &p.value; }
        \\};
        \\const Buffer = union(enum) { ready: Payload, result: u32 };
        \\const Owner = struct {
        \\    buf: Buffer,
        \\    fn update(self: *Owner, out: **u32) !void {
        \\        var buf: Buffer = .{ .ready = .{} };
        \\        out.* = self.buf.ready.borrow();
        \\        buf = .{ .result = try compute() };
        \\        out.*.* = buf.result;
        \\    }
        \\};
        \\fn compute() !u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: bare local receiver with the same name as a field fires (#65)" {
    try testing.expectFires(check, R,
        \\const Payload = struct {
        \\    value: u32 = 0,
        \\    fn borrow(p: *Payload) *u32 { return &p.value; }
        \\};
        \\const Buffer = union(enum) { ready: Payload, result: u32 };
        \\const Owner = struct {
        \\    buf: Buffer,
        \\    fn update(self: *Owner, out: **u32) !void {
        \\        var buf: Buffer = .{ .ready = .{} };
        \\        out.* = buf.ready.borrow();
        \\        buf = .{ .result = try compute() };
        \\        self.buf = buf;
        \\    }
        \\};
        \\fn compute() !u32 { return error.Failed; }
        \\
    );
}

test "tagged-union-payload-early-exit: optional unwrap preserves inline receiver storage (#65)" {
    const resolver_mod = @import("../../type_resolver.zig");
    const gpa = std.testing.allocator;
    var ctx: resolver_mod.TypeContext = undefined;
    try ctx.init(gpa, std.testing.io);
    defer ctx.deinit();

    const prelude =
        \\const Cell = struct {
        \\    value: u32 = 1,
        \\    fn readPtr(self: *const Cell) u32 { return self.value; }
        \\    fn readValue(self: Cell) u32 { return self.value; }
        \\};
        \\const OptionalCell = struct { inner: ?Cell = Cell{} };
        \\const CellPointer = struct { inner: *const Cell };
        \\const InlineCell = struct { inner: Cell = .{} };
        \\const CellPointers = struct { items: [1]*const Cell };
        \\const ExternalCell = @import("optional-test-dependency.zig").Cell;
        \\fn next() error{Unused}!u32 { return 2; }
        \\
    ;

    // All methods return a scalar, and next always succeeds. The rule models
    // pointer receivers as potential borrows regardless of the method body.
    const cases = [_]struct {
        name: []const u8,
        payload: []const u8,
        init: []const u8,
        receiver_call: []const u8,
        capture: bool = false,
        extra_param: []const u8 = "",
        count: usize,
    }{
        .{ .name = "inline-value", .payload = "?Cell", .init = "Cell{}", .receiver_call = ".?.readValue()", .count = 0 },
        .{ .name = "caller-pointer", .payload = "?*const Cell", .init = "cell", .receiver_call = ".?.readPtr()", .count = 0 },
        .{ .name = "inline-pointer", .payload = "?Cell", .init = "Cell{}", .receiver_call = ".?.readPtr()", .count = 1 },
        .{ .name = "field-before", .payload = "*const OptionalCell", .init = "outside", .receiver_call = ".inner.?.readPtr()", .count = 0 },
        .{ .name = "field-after", .payload = "?CellPointer", .init = "CellPointer{ .inner = cell }", .receiver_call = ".?.inner.readPtr()", .count = 0 },
        .{ .name = "capture-before", .payload = "struct { ptr: *const OptionalCell }", .init = ".{ .ptr = outside }", .receiver_call = ".ptr.inner.?.readPtr()", .capture = true, .count = 0 },
        .{ .name = "capture-after", .payload = "?CellPointer", .init = "CellPointer{ .inner = cell }", .receiver_call = ".*.?.inner.readPtr()", .capture = true, .count = 0 },
        .{ .name = "inline-field-after", .payload = "?InlineCell", .init = "InlineCell{}", .receiver_call = ".?.inner.readPtr()", .count = 0 },
        .{ .name = "indexed-before", .payload = "[1]?Cell", .init = ".{Cell{}}", .receiver_call = "[0].?.readPtr()", .count = 0 },
        .{ .name = "indexed-after", .payload = "?CellPointers", .init = "CellPointers{ .items = .{cell} }", .receiver_call = ".?.items[0].readPtr()", .count = 0 },
        .{ .name = "capture-inline", .payload = "OptionalCell", .init = ".{}", .receiver_call = ".inner.?.readPtr()", .capture = true, .count = 0 },
        .{ .name = "capture-deref-inline", .payload = "?Cell", .init = "Cell{}", .receiver_call = ".*.?.readPtr()", .capture = true, .count = 0 },
        .{ .name = "capture-pointer-payload", .payload = "*const OptionalCell", .init = "outside", .receiver_call = ".*.inner.?.readPtr()", .capture = true, .count = 0 },
        .{ .name = "unresolved-payload", .payload = "?ExternalCell", .init = "external", .receiver_call = ".?.readPtr()", .extra_param = ", external: ExternalCell", .count = 0 },
    };
    inline for (cases) |case| {
        const src: [:0]const u8 = prelude ++
            "const State = union(enum) { active: " ++ case.payload ++ ", done: u32 };\n" ++
            "fn update(cell: *const Cell, outside: *const OptionalCell" ++ case.extra_param ++ ") !State {\n" ++
            "    _ = &cell; _ = &outside;\n" ++
            "    var state: State = .{ .active = " ++ case.init ++ " };\n" ++
            (if (case.capture)
                "    switch (state) { .active => |*captured| { _ = captured" ++ case.receiver_call ++ "; }, else => {} }\n"
            else
                "    _ = state.active" ++ case.receiver_call ++ ";\n") ++
            "    state = .{ .done = try next() };\n" ++
            "    return state;\n" ++
            "}\n";
        var resolver: resolver_mod.TypeResolver = undefined;
        try resolver.init(&ctx, gpa, "/" ++ case.name ++ ".zig", src);
        defer resolver.deinit();
        const tree = &resolver.handle.tree;
        try std.testing.expectEqual(0, tree.errors.len);
        var cache = file_cache_mod.FileCache.init(gpa, tree);
        defer cache.deinit();
        cache.setZls(&resolver);
        var problems: std.ArrayListUnmanaged(Problem) = .empty;
        defer testing.freeProblems(gpa, &problems);
        try check(gpa, tree, &cache, &config_mod.Default, &problems);
        try std.testing.expectEqual(case.count, problems.items.len);
    }
}

test "tagged-union-payload-early-exit: receivers inside and outside the local, in each spelling (#65)" {
    const resolver_mod = @import("../../type_resolver.zig");
    const gpa = std.testing.allocator;
    var ctx: resolver_mod.TypeContext = undefined;
    try ctx.init(gpa, std.testing.io);
    defer ctx.deinit();

    const prelude =
        \\const Cell = struct {
        \\    value: u32 = 1,
        \\    fn register(self: *Cell, slot: *Slot) void { slot.cell = self; }
        \\    fn read(self: Cell) u32 { return self.value; }
        \\};
        \\const Slot = struct { cell: ?*Cell = null, pointer: ?**Cell = null };
        \\const Payload = struct {
        \\    cell: Cell = .{},
        \\    cells: [2]struct { cell: Cell },
        \\    shared: *Cell,
        \\    fn register(self: *Payload, slot: *Slot) void { slot.cell = &self.cell; }
        \\};
        \\const State = union(enum) { active: Payload, cells: [2]Cell, maybe: ?Cell, shared: *Cell, slice: []Cell, done: u32,
        \\    pointers: [2]*Cell, holders: [2]*Payload, grid: [2][2]*Cell, box: Box(*Cell), picked: [2]Pick(true), picked_pointer: [2]PickPointer(true), holder: *Payload,
        \\    array_pointer: *[2]Payload, slices: [2][]Payload, maybe_pointer: ?*Cell, maybe_pointers: [2]?*Cell,
        \\    values: [2]Payload, value_grid: [2][2]Cell, value_box: Box(Cell),
        \\    linked: struct { ptrs: [2]*Cell, cells: [2]Cell }, call: struct { run: *const fn (*Slot) void }, unknown: External,
        \\};
        \\fn Box(comptime T: type) type { return struct { items: [2]T }; }
        \\fn Pick(comptime pointer: bool) type { return if (pointer) *Cell else Cell; }
        \\fn PickPointer(comptime cell: bool) type { return if (cell) *Cell else *Payload; }
        \\const External = @import("receiver-test-dependency.zig").External;
        \\const Owner = struct { state: State };
        \\fn next() !u32 { return error.Failed; }
        \\
    ;
    const cases = [_]struct { body: []const u8, dotted: ?[]const u8 = null, after: bool = false, count: usize }{
        .{ .body = "@field(state, \"active\").register(slot);", .dotted = "state.active.register(slot);", .count = 1 },
        .{ .body = "@field(state, \"active\",).register(slot);", .dotted = "state.active.register(slot);", .count = 1 },
        .{ .body = "@field(state, \"active\").cell.register(slot);", .dotted = "state.active.cell.register(slot);", .count = 1 },
        .{ .body = "@field(state.active, \"cell\").register(slot);", .dotted = "state.active.cell.register(slot);", .count = 1 },
        .{ .body = "@field(@field(state, \"active\"), \"cell\").register(slot);", .dotted = "state.active.cell.register(slot);", .count = 1 },
        .{ .body = "@field((state), \"active\").register(slot);", .dotted = "(state).active.register(slot);", .count = 1 },
        .{ .body = "@field(state, \"cells\")[i].register(slot);", .dotted = "state.cells[i].register(slot);", .count = 1 },
        .{ .body = "@field(state, \"maybe\").?.register(slot);", .dotted = "state.maybe.?.register(slot);", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| @field(p.*, \"cell\").register(slot), else => {} }", .dotted = "switch (state) { .active => |*p| p.*.cell.register(slot), else => {} }", .count = 1 },
        .{ .body = "@field(state, \"values\")[i].cell.register(slot);", .dotted = "state.values[i].cell.register(slot);", .count = 1 },
        .{ .body = "@field(state.values[i], \"cell\").register(slot);", .dotted = "state.values[i].cell.register(slot);", .count = 1 },
        .{ .body = "@field(state, \"value_grid\")[i][i].register(slot);", .dotted = "state.value_grid[i][i].register(slot);", .count = 1 },
        .{ .body = "@field(state.value_box, \"items\")[i].register(slot);", .dotted = "state.value_box.items[i].register(slot);", .count = 1 },
        .{ .body = "switch (state) { .values => |*p| @field(p.*[i], \"cell\").register(slot), else => {} }", .dotted = "switch (state) { .values => |*p| p.*[i].cell.register(slot), else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| @field((p).cells[i], \"cell\").register(slot), else => {} }", .dotted = "switch (state) { .active => |*p| (p).cells[i].cell.register(slot), else => {} }", .count = 1 },
        // The early exit happens before these calls.
        .{ .body = "@field(state, \"active\").register(slot);", .dotted = "state.active.register(slot);", .after = true, .count = 0 },
        .{ .body = "@field(state.active, \"cell\").register(slot);", .dotted = "state.active.cell.register(slot);", .after = true, .count = 0 },
        .{ .body = "@field(state, \"maybe\").?.register(slot);", .dotted = "state.maybe.?.register(slot);", .after = true, .count = 0 },
        // By-value receivers.
        .{ .body = "_ = @field(state.active, \"cell\").read();", .dotted = "_ = state.active.cell.read();", .count = 0 },
        .{ .body = "_ = @field(state, \"cells\")[i].read();", .dotted = "_ = state.cells[i].read();", .count = 0 },
        .{ .body = "_ = @field(state, \"maybe\").?.read();", .dotted = "_ = state.maybe.?.read();", .count = 0 },
        // Storage outside the local.
        .{ .body = "@field(state, \"shared\").register(slot);", .dotted = "state.shared.register(slot);", .count = 0 },
        .{ .body = "@field(state, \"active\").shared.register(slot);", .dotted = "state.active.shared.register(slot);", .count = 0 },
        .{ .body = "@field(state.active, \"shared\").register(slot);", .dotted = "state.active.shared.register(slot);", .count = 0 },
        .{ .body = "@field(state, \"slice\")[i].register(slot);", .dotted = "state.slice[i].register(slot);", .count = 0 },
        .{ .body = "@field(state, \"pointers\")[i].register(slot);", .dotted = "state.pointers[i].register(slot);", .count = 0 },
        .{ .body = "@field(state, \"holders\")[i].cell.register(slot);", .dotted = "state.holders[i].cell.register(slot);", .count = 0 },
        .{ .body = "@field(state.holders[i], \"cell\").register(slot);", .dotted = "state.holders[i].cell.register(slot);", .count = 0 },
        .{ .body = "@field(state, \"grid\")[i][i].register(slot);", .dotted = "state.grid[i][i].register(slot);", .count = 0 },
        .{ .body = "@field(state, \"box\").items[i].register(slot);", .dotted = "state.box.items[i].register(slot);", .count = 0 },
        .{ .body = "@field(state.box, \"items\")[i].register(slot);", .dotted = "state.box.items[i].register(slot);", .count = 0 },
        .{ .body = "@field(state, \"picked_pointer\")[i].register(slot);", .dotted = "state.picked_pointer[i].register(slot);", .count = 0 },
        .{ .body = "@field(state, \"array_pointer\")[i].cell.register(slot);", .dotted = "state.array_pointer[i].cell.register(slot);", .count = 0 },
        .{ .body = "@field(state.slices[i][i], \"cell\").register(slot);", .dotted = "state.slices[i][i].cell.register(slot);", .count = 0 },
        .{ .body = "@field(state, \"maybe_pointer\").?.register(slot);", .dotted = "state.maybe_pointer.?.register(slot);", .count = 0 },
        .{ .body = "@field(state, \"maybe_pointers\")[i].?.register(slot);", .dotted = "state.maybe_pointers[i].?.register(slot);", .count = 0 },
        .{ .body = "switch (state) { .holder => |*p| @field(p.*, \"cell\").register(slot), else => {} }", .dotted = "switch (state) { .holder => |*p| p.*.cell.register(slot), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .holders => |*p| @field(p.*[i], \"cell\").register(slot), else => {} }", .dotted = "switch (state) { .holders => |*p| p.*[i].cell.register(slot), else => {} }", .count = 0 },
        // Captured payloads, addresses and grouping.
        .{ .body = "switch (state) { .active => |*p| @field(p, \"cell\").register(slot), else => {} }", .dotted = "switch (state) { .active => |*p| p.cell.register(slot), else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| p.register(slot), else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| p.*.register(slot), else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| @field(p, \"shared\").register(slot), else => {} }", .dotted = "switch (state) { .active => |*p| p.shared.register(slot), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .linked => |*p| @field(p, \"cells\")[i].register(slot), else => {} }", .dotted = "switch (state) { .linked => |*p| p.cells[i].register(slot), else => {} }", .count = 1 },
        .{ .body = "switch (state) { .linked => |*p| @field(p, \"ptrs\")[i].register(slot), else => {} }", .dotted = "switch (state) { .linked => |*p| p.ptrs[i].register(slot), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .linked => |*p| @field((p).*, \"ptrs\")[i].register(slot), else => {} }", .dotted = "switch (state) { .linked => |*p| (p).*.ptrs[i].register(slot), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .shared => |*p| p.*.register(slot), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .pointers => |*p| p.*[i].register(slot), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .pointers => |*p| p[i].register(slot), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .cells => |*p| p[i].register(slot), else => {} }", .count = 1 },
        .{ .body = "switch (state) { .cells => |*p| p.*[i].register(slot), else => {} }", .count = 1 },
        .{ .body = "switch (state) { .linked => |*p| _ = p.ptrs[i].read(), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .shared => |*p| slot.pointer = p, else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| _ = @field(p, \"cell\").read(), else => {} }", .dotted = "switch (state) { .active => |*p| _ = p.cell.read(), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .cells => |*p| _ = p[i].read(), else => {} }", .count = 0 },
        .{ .body = "switch (state) { .cells => |*p| slot.cell = &p[i], else => {} }", .count = 1 },
        .{ .body = "switch (state) { .cells => |*p| slot.cell = &p[0..1][0], else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| slot.cell = &@field(p, \"cell\"), else => {} }", .count = 1 },
        // An address of storage inside the local, then outside it.
        .{ .body = "slot.cell = &state.active.cell;", .count = 1 },
        .{ .body = "slot.cell = &state.cells[i];", .count = 1 },
        .{ .body = "slot.cell = &(state.active.cell);", .count = 1 },
        .{ .body = "slot.pointer = &state.shared;", .count = 1 },
        .{ .body = "slot.pointer = &state.pointers[i];", .count = 1 },
        .{ .body = "slot.cell = &state.maybe.?;", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| slot.cell = &p.cell, else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| slot.cell = &p.*.cell, else => {} }", .count = 1 },
        .{ .body = "switch (state) { .active => |*p| slot.pointer = &p.shared, else => {} }", .count = 1 },
        .{ .body = "slot.cell = &state.holder.cell;", .count = 0 },
        .{ .body = "slot.cell = &(state.holder.cell);", .count = 0 },
        .{ .body = "slot.cell = &state.shared.*;", .count = 0 },
        .{ .body = "slot.cell = &state.slice[i];", .count = 0 },
        .{ .body = "slot.cell = &state.holders[i].cell;", .count = 0 },
        .{ .body = "slot.cell = &state.maybe_pointer.?.*;", .count = 0 },
        .{ .body = "switch (state) { .holder => |*p| slot.cell = &p.*.cell, else => {} }", .count = 0 },
        .{ .body = "switch (state) { .linked => |*p| slot.cell = &p.ptrs[i].*, else => {} }", .count = 0 },
        // Function-pointer fields and a call after the assignment.
        .{ .body = "@field(state, \"call\").run(slot);", .dotted = "state.call.run(slot);", .count = 0 },
        .{ .body = "@field(state, \"shared\").register(slot);", .dotted = "state.shared.register(slot);", .after = true, .count = 0 },
        .{ .body = "@field(state, \"linked\").ptrs[i].register(slot);", .dotted = "state.linked.ptrs[i].register(slot);", .count = 0 },
        // A type chosen at comptime that can be inline.
        .{ .body = "@field(state, \"picked\")[i].register(slot);", .dotted = "state.picked[i].register(slot);", .count = 1 },
        .{ .body = "slot.cell = &state.picked[i].*;", .count = 1 },
        // Types that do not resolve.
        .{ .body = "@field(state, \"unknown\").register(slot);", .dotted = "state.unknown.register(slot);", .count = 1 },
        .{ .body = "@field(state, \"unknown\").part.register(slot);", .dotted = "state.unknown.part.register(slot);", .count = 1 },
        .{ .body = "switch (state) { .unknown => |*p| p.part.register(slot), else => {} }", .count = 1 },
        .{ .body = "slot.cell = &state.unknown.part;", .count = 1 },
        // A name with an escape sequence.
        .{ .body = "_ = @field(state.active, \"c\\x65ll\").read();", .count = 0 },
        // Names that are not string literals, and other roots.
        .{ .body = "const name = \"active\"; @field(state, name).register(slot);", .count = 0 },
        .{ .body = "@field(state, \"act\" ++ \"ive\").register(slot);", .count = 0 },
        .{ .body = "@field(owner.state, \"active\").register(slot);", .count = 0 },
        .{ .body = "@field(@field(owner, \"state\"), \"active\").register(slot);", .count = 0 },
        .{ .body = "@field(other, \"active\").register(slot);", .count = 0 },
        .{ .body = "{ var state: State = owner.state; @field(state, \"active\").register(slot); }", .count = 0 },
    };
    var failed = false;
    for (cases, 0..) |case, n| {
        for ([_]?[]const u8{ case.body, case.dotted }, 0..) |spelling, twin| {
            const body = spelling orelse continue;
            const assignment = "    state = .{ .done = try next() };\n";
            const src = try std.mem.concatWithSentinel(gpa, u8, &.{
                prelude,
                "fn update(slot: *Slot, owner: *Owner, other: *State, i: usize) !void {\n",
                "    var state: State = owner.state;\n",
                if (case.after) assignment else "",
                "    ",
                body,
                "\n",
                if (case.after) "" else assignment,
                "}\n",
            }, 0);
            defer gpa.free(src);
            const path = try std.fmt.allocPrint(gpa, "/field-{d}-{d}.zig", .{ n, twin });
            defer gpa.free(path);
            var resolver: resolver_mod.TypeResolver = undefined;
            try resolver.init(&ctx, gpa, path, src);
            defer resolver.deinit();
            const tree = &resolver.handle.tree;
            try std.testing.expectEqual(0, tree.errors.len);
            var cache = file_cache_mod.FileCache.init(gpa, tree);
            defer cache.deinit();
            cache.setZls(&resolver);
            var problems: std.ArrayListUnmanaged(Problem) = .empty;
            defer testing.freeProblems(gpa, &problems);
            try check(gpa, tree, &cache, &config_mod.Default, &problems);
            if (case.count != problems.items.len) {
                std.debug.print("expected {d}, found {d}: {s}\n", .{ case.count, problems.items.len, body });
                failed = true;
            }
        }
    }
    try std.testing.expect(!failed);
}
