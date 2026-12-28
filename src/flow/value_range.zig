//! Standalone intra-procedural value-range oracle (Track B).
//!
//! Answers two sound questions for a single function body, on every path that
//! reaches a given use token:
//!   - `provesNonzero(local)`   — is unsigned scalar `local` provably != 0?
//!   - `provesNonempty(path)`   — is container `path` provably non-empty
//!                                 (i.e. `path.len >= 1`)?
//!
//! Both are the facts `index-minus-one-without-zero-guard` needs: for an
//! unsigned `i`, `i != 0` ⟺ `i - 1` cannot underflow; for a container `c`,
//! `c.len != 0` ⟺ `c.len - 1` cannot underflow.
//!
//! Design — a structured forward abstract interpretation over the AST.  ONE
//! control-flow walk threads a `State` carrying two independent fact sets
//! (nonzero scalars, non-empty containers), so if/else merge, divergence, and
//! loop handling are written once.  It is deliberately NOT built on
//! `src/flow/`'s CFG: that CFG discards branch truthiness (cfg_builder: "We
//! don't model the condition's truthiness") — exactly the information
//! value-range needs — and its state/worklist are hardwired to the lifetime
//! lattice.  Standalone keeps the working escape/UAF/double-free analysis
//! untouched; promotable into a shared CFG domain later.
//!
//! Soundness: each set UNDER-approximates "definitely true".  Every transfer
//! preserves a fact only when provably valid, else drops it; any uncertainty
//! (unrecognized assignment, container mutation, loop body, unmodeled
//! construct) → fact absent → query returns false → the rule fires.  Oracle
//! false-negatives only cost suppression recall, never a missed bug.
//!
//! Scalar facts:    added by `x = <positive int literal>`; refined inside arms
//!                  by `x > 0` / `x != 0` / `x >= 1` / `0 < x` (+ `== 0` else
//!                  duals); dropped on any other assignment to x.
//! Container facts: refined inside arms by `c.len > 0` / `!= 0` / `>= 1` /
//!                  `0 < c.len` (+ `== 0` else duals).  Dropped by any use of
//!                  `c`, or of what holds it, that may change its length or let
//!                  something else do so: `useEffect` lists the uses that
//!                  cannot, and everything else counts.  Removing one element
//!                  (`pop`, `swapRemove`, `c.len -= 1`, …) lowers the proven
//!                  minimum length, so `c.len >= 2` survives it as non-empty.
//!                  A `defer` takes effect when its block ends.
//!                  A shrink on a path that leaves the function does not
//!                  reach the code outside it.  A fixed array cannot shrink
//!                  through a pointer.
//!                  Never added by straight-line code (growth is not tracked
//!                  here) — only guards establish non-emptiness.
//! Element access:  `provesNonemptyCountingAccess` also takes `c[0]` as proof
//!                  that `c` is non-empty on the paths that evaluate it: not
//!                  one in an `if` arm, a `switch` prong, a loop body, a
//!                  `defer` or the right side of `and`/`or`/`orelse`/`catch`.
//!                  It does not look at the type, so a sentinel-terminated
//!                  `c` counts although `c[0]` is valid there when empty.
//! Field scalars:   a field path (`s.n`) asked about by name is refined by the
//!                  same conditions and dropped by the same uses (passing it
//!                  on by value only copies it), or by a call.  `+=` keeps it.
//! Container const: `const N = <positive int literal>;` declared in a container
//!                  around the use makes `N` nonzero.  Zig forbids shadowing,
//!                  so the bare name `N` there can only mean that declaration.

const std = @import("std");
const Ast = std.zig.Ast;
const file_cache_mod = @import("../cache/file_cache.zig");
const fn_summary = @import("../model/fn_summary.zig");

/// A set of string keys (source slices, stable for the tree's lifetime).
const KeySet = struct {
    keys: std.ArrayListUnmanaged([]const u8) = .empty,

    fn deinit(self: *KeySet, gpa: std.mem.Allocator) void {
        self.keys.deinit(gpa);
    }
    fn contains(self: *const KeySet, k: []const u8) bool {
        for (self.keys.items) |e| if (std.mem.eql(u8, e, k)) return true;
        return false;
    }
    fn add(self: *KeySet, gpa: std.mem.Allocator, k: []const u8) !void {
        if (self.contains(k)) return;
        try self.keys.append(gpa, k);
    }
    fn remove(self: *KeySet, k: []const u8) void {
        var i: usize = 0;
        while (i < self.keys.items.len) {
            if (std.mem.eql(u8, self.keys.items[i], k)) {
                _ = self.keys.swapRemove(i);
            } else i += 1;
        }
    }
    fn intersectWith(self: *KeySet, other: *const KeySet) void {
        var i: usize = 0;
        while (i < self.keys.items.len) {
            if (other.contains(self.keys.items[i])) i += 1 else _ = self.keys.swapRemove(i);
        }
    }
};

/// A `const n = c.len` binding: scalar `n` snapshots container `c`'s length.
/// Lets a guard on either side establish the other's fact (nonzero(n) ⟺
/// nonempty(c)).  Dropped when `n` is rebound or `c` is mutated.
const Alias = struct { scalar: []const u8, container: []const u8 };

/// A `const DIFF = MINUEND - SUBTRAHEND` binding.
/// Propagation: DIFF nonzero AND SUBTRAHEND provably >= 0 → MINUEND nonzero.
/// Sound because MINUEND - SUBTRAHEND > 0 and SUBTRAHEND >= 0 implies MINUEND >= 1.
/// Dropped when DIFF or MINUEND is rebound.
const DiffAlias = struct {
    diff: []const u8,
    minuend: []const u8,
    sub_node: Ast.Node.Index, // AST node of the subtrahend (for provablyNonneg check)
};

/// A `const LOCAL = <field-path>` binding (e.g. `const bit_length = self.bit_length`):
/// LOCAL and the path hold the same value.  Lets a guard on the simple local
/// (`if (bit_length == 0) return;`) establish that a later use of the path
/// (`numMasks(self.bit_length)`) sees a non-zero argument.  Dropped when LOCAL is
/// rebound or anything touches the path's root.
const ValueAlias = struct {
    local: []const u8,
    path: []const u8,
};

/// `scalar` is known to equal the comptime constant `val` on this path (e.g.
/// inside `switch (scalar) { K => … }` arm K, or after `const scalar = K`).
const ScalarVal = struct {
    name: []const u8,
    val: u64,
};

/// Container `path` is known to have length >= `n` on this path, established
/// by a guard `if (path.len >= n) { … }` / `if (path.len < n) return;` etc.
/// (`containers` tracks the special case n == 1; this carries n >= 2 too).
const MinLen = struct {
    path: []const u8,
    n: u64,
};

/// Abstract state: two fact sets + len-alias bindings + diff-alias bindings.
const State = struct {
    scalars: KeySet = .{}, // locals known != 0
    containers: KeySet = .{}, // container paths known non-empty
    aliases: std.ArrayListUnmanaged(Alias) = .empty, // n == c.len
    diff_aliases: std.ArrayListUnmanaged(DiffAlias) = .empty, // n = A - B
    value_aliases: std.ArrayListUnmanaged(ValueAlias) = .empty, // local == path
    scalar_vals: std.ArrayListUnmanaged(ScalarVal) = .empty, // scalar == const K
    min_lens: std.ArrayListUnmanaged(MinLen) = .empty, // path.len >= n
    // Scalar lower bounds >= 2 (`scalars` carries the >= 1 case).  Reuses
    // MinLen with `path` = the local's name.  Lets `assert(sp >= 2); sp -= 1;`
    // still prove `sp != 0` at a following `stack[sp - 1]`.
    scalar_mins: std.ArrayListUnmanaged(MinLen) = .empty, // name >= n

    fn deinit(self: *State, gpa: std.mem.Allocator) void {
        self.scalars.deinit(gpa);
        self.containers.deinit(gpa);
        self.aliases.deinit(gpa);
        self.diff_aliases.deinit(gpa);
        self.value_aliases.deinit(gpa);
        self.scalar_vals.deinit(gpa);
        self.min_lens.deinit(gpa);
        self.scalar_mins.deinit(gpa);
    }
    fn clone(self: *const State, gpa: std.mem.Allocator) !State {
        var out: State = .{};
        errdefer out.deinit(gpa);
        try out.scalars.keys.appendSlice(gpa, self.scalars.keys.items);
        try out.containers.keys.appendSlice(gpa, self.containers.keys.items);
        try out.aliases.appendSlice(gpa, self.aliases.items);
        try out.diff_aliases.appendSlice(gpa, self.diff_aliases.items);
        try out.value_aliases.appendSlice(gpa, self.value_aliases.items);
        try out.scalar_vals.appendSlice(gpa, self.scalar_vals.items);
        try out.min_lens.appendSlice(gpa, self.min_lens.items);
        try out.scalar_mins.appendSlice(gpa, self.scalar_mins.items);
        return out;
    }
    fn intersectWith(self: *State, other: *const State) void {
        self.scalars.intersectWith(&other.scalars);
        self.containers.intersectWith(&other.containers);
        var i: usize = 0;
        while (i < self.aliases.items.len) {
            if (other.hasAlias(self.aliases.items[i])) i += 1 else _ = self.aliases.swapRemove(i);
        }
        // Conservatively keep diff_aliases present in both states.
        var j: usize = 0;
        while (j < self.diff_aliases.items.len) {
            if (other.hasDiffAlias(self.diff_aliases.items[j])) j += 1 else _ = self.diff_aliases.swapRemove(j);
        }
        var k: usize = 0;
        while (k < self.value_aliases.items.len) {
            if (other.hasValueAlias(self.value_aliases.items[k])) k += 1 else _ = self.value_aliases.swapRemove(k);
        }
        var m: usize = 0;
        while (m < self.scalar_vals.items.len) {
            if (other.hasScalarVal(self.scalar_vals.items[m])) m += 1 else _ = self.scalar_vals.swapRemove(m);
        }
        // min_lens: keep paths present in BOTH branches; the proven minimum
        // after a join is the WEAKER (smaller) of the two branch bounds.
        var p: usize = 0;
        while (p < self.min_lens.items.len) {
            const e = self.min_lens.items[p];
            if (other.minLenOf(e.path)) |ov| {
                if (ov < e.n) self.min_lens.items[p].n = ov;
                p += 1;
            } else _ = self.min_lens.swapRemove(p);
        }
        // scalar_mins: same join rule as min_lens.
        var q: usize = 0;
        while (q < self.scalar_mins.items.len) {
            const e = self.scalar_mins.items[q];
            if (other.scalarMinOf(e.path)) |ov| {
                if (ov < e.n) self.scalar_mins.items[q].n = ov;
                q += 1;
            } else _ = self.scalar_mins.swapRemove(q);
        }
    }
    fn replaceWith(self: *State, gpa: std.mem.Allocator, src: *const State) !void {
        self.scalars.keys.clearRetainingCapacity();
        self.containers.keys.clearRetainingCapacity();
        self.aliases.clearRetainingCapacity();
        self.diff_aliases.clearRetainingCapacity();
        self.value_aliases.clearRetainingCapacity();
        self.scalar_vals.clearRetainingCapacity();
        self.min_lens.clearRetainingCapacity();
        self.scalar_mins.clearRetainingCapacity();
        try self.scalars.keys.appendSlice(gpa, src.scalars.keys.items);
        try self.containers.keys.appendSlice(gpa, src.containers.keys.items);
        try self.aliases.appendSlice(gpa, src.aliases.items);
        try self.diff_aliases.appendSlice(gpa, src.diff_aliases.items);
        try self.value_aliases.appendSlice(gpa, src.value_aliases.items);
        try self.scalar_vals.appendSlice(gpa, src.scalar_vals.items);
        try self.min_lens.appendSlice(gpa, src.min_lens.items);
        try self.scalar_mins.appendSlice(gpa, src.scalar_mins.items);
    }
    fn hasAlias(self: *const State, a: Alias) bool {
        for (self.aliases.items) |e|
            if (std.mem.eql(u8, e.scalar, a.scalar) and std.mem.eql(u8, e.container, a.container)) return true;
        return false;
    }
    fn addAlias(self: *State, gpa: std.mem.Allocator, a: Alias) !void {
        if (self.hasAlias(a)) return;
        try self.aliases.append(gpa, a);
    }
    fn dropAliasesByScalar(self: *State, scalar: []const u8) void {
        var i: usize = 0;
        while (i < self.aliases.items.len) {
            if (std.mem.eql(u8, self.aliases.items[i].scalar, scalar)) _ = self.aliases.swapRemove(i) else i += 1;
        }
    }
    fn dropAliasesByContainer(self: *State, container: []const u8) void {
        var i: usize = 0;
        while (i < self.aliases.items.len) {
            if (std.mem.eql(u8, self.aliases.items[i].container, container)) _ = self.aliases.swapRemove(i) else i += 1;
        }
    }
    fn hasDiffAlias(self: *const State, da: DiffAlias) bool {
        for (self.diff_aliases.items) |e|
            if (std.mem.eql(u8, e.diff, da.diff) and std.mem.eql(u8, e.minuend, da.minuend)) return true;
        return false;
    }
    fn addDiffAlias(self: *State, gpa: std.mem.Allocator, da: DiffAlias) !void {
        if (self.hasDiffAlias(da)) return;
        try self.diff_aliases.append(gpa, da);
    }
    /// Drop diff_aliases where the diff variable or minuend equals `name`
    /// (called when `name` is rebound — both bindings become stale).
    fn dropDiffAliasesByName(self: *State, name: []const u8) void {
        var i: usize = 0;
        while (i < self.diff_aliases.items.len) {
            const da = self.diff_aliases.items[i];
            if (std.mem.eql(u8, da.diff, name) or std.mem.eql(u8, da.minuend, name)) {
                _ = self.diff_aliases.swapRemove(i);
            } else i += 1;
        }
    }
    fn hasValueAlias(self: *const State, va: ValueAlias) bool {
        for (self.value_aliases.items) |e|
            if (std.mem.eql(u8, e.local, va.local) and std.mem.eql(u8, e.path, va.path)) return true;
        return false;
    }
    fn addValueAlias(self: *State, gpa: std.mem.Allocator, va: ValueAlias) !void {
        if (self.hasValueAlias(va)) return;
        try self.value_aliases.append(gpa, va);
    }
    /// Drop value_aliases whose local or whose path *starts with* `root` (so a
    /// rebind of the local, or a mutation of the path's root identifier,
    /// invalidates the equality).
    fn dropValueAliasesByRoot(self: *State, root: []const u8) void {
        var i: usize = 0;
        while (i < self.value_aliases.items.len) {
            const va = self.value_aliases.items[i];
            const path_root_match = std.mem.startsWith(u8, va.path, root) and
                (va.path.len == root.len or va.path[root.len] == '.' or va.path[root.len] == '[');
            if (std.mem.eql(u8, va.local, root) or path_root_match) {
                _ = self.value_aliases.swapRemove(i);
            } else i += 1;
        }
    }
    fn hasScalarVal(self: *const State, sv: ScalarVal) bool {
        for (self.scalar_vals.items) |e|
            if (std.mem.eql(u8, e.name, sv.name) and e.val == sv.val) return true;
        return false;
    }
    fn setScalarVal(self: *State, gpa: std.mem.Allocator, name: []const u8, val: u64) !void {
        self.dropScalarValsByName(name);
        try self.scalar_vals.append(gpa, .{ .name = name, .val = val });
    }
    fn scalarVal(self: *const State, name: []const u8) ?u64 {
        for (self.scalar_vals.items) |e|
            if (std.mem.eql(u8, e.name, name)) return e.val;
        return null;
    }
    fn dropScalarValsByName(self: *State, name: []const u8) void {
        var i: usize = 0;
        while (i < self.scalar_vals.items.len) {
            if (std.mem.eql(u8, self.scalar_vals.items[i].name, name)) {
                _ = self.scalar_vals.swapRemove(i);
            } else i += 1;
        }
    }
    fn scalarMinOf(self: *const State, name: []const u8) ?u64 {
        for (self.scalar_mins.items) |e|
            if (std.mem.eql(u8, e.path, name)) return e.n;
        return null;
    }
    /// Best proven lower bound of scalar `name` (0 when nothing is known).
    fn scalarLowerBound(self: *const State, name: []const u8) u64 {
        var lb: u64 = 0;
        if (self.scalars.contains(name)) lb = 1;
        if (self.scalarVal(name)) |v| lb = @max(lb, v);
        if (self.scalarMinOf(name)) |v| lb = @max(lb, v);
        return lb;
    }
    /// Record `name >= n` (n >= 1), raising any existing bound.
    fn raiseScalarMin(self: *State, gpa: std.mem.Allocator, name: []const u8, n: u64) !void {
        if (n == 0) return;
        try self.scalars.add(gpa, name);
        if (n < 2) return;
        for (self.scalar_mins.items) |*e| {
            if (std.mem.eql(u8, e.path, name)) {
                if (n > e.n) e.n = n;
                return;
            }
        }
        try self.scalar_mins.append(gpa, .{ .path = name, .n = n });
    }
    /// Forget every value fact about scalar `name` (it was reassigned).
    fn forgetScalar(self: *State, name: []const u8) void {
        self.scalars.remove(name);
        self.dropScalarValsByName(name);
        var i: usize = 0;
        while (i < self.scalar_mins.items.len) {
            if (std.mem.eql(u8, self.scalar_mins.items[i].path, name)) {
                _ = self.scalar_mins.swapRemove(i);
            } else i += 1;
        }
    }
    fn minLenOf(self: *const State, path: []const u8) ?u64 {
        var best: ?u64 = null;
        for (self.min_lens.items) |e| {
            if (!std.mem.eql(u8, e.path, path)) continue;
            if (best == null or e.n > best.?) best = e.n;
        }
        return best;
    }
    /// Record `path.len >= n`, raising any existing bound (knowledge only
    /// strengthens within a path).
    fn setMinLen(self: *State, gpa: std.mem.Allocator, path: []const u8, n: u64) !void {
        for (self.min_lens.items) |*e| {
            if (std.mem.eql(u8, e.path, path)) {
                if (n > e.n) e.n = n;
                return;
            }
        }
        try self.min_lens.append(gpa, .{ .path = path, .n = n });
    }
    /// Forget the min-length bound of exactly `path`.
    fn dropMinLen(self: *State, path: []const u8) void {
        var i: usize = 0;
        while (i < self.min_lens.items.len) {
            if (std.mem.eql(u8, self.min_lens.items[i].path, path)) {
                _ = self.min_lens.swapRemove(i);
            } else i += 1;
        }
    }
    /// Drop min-length facts whose path is rooted at `root` (mutation of the
    /// container may shrink it — conservative, mirrors container kills).
    fn dropMinLensByRoot(self: *State, root: []const u8) void {
        var i: usize = 0;
        while (i < self.min_lens.items.len) {
            const path = self.min_lens.items[i].path;
            const rooted = std.mem.startsWith(u8, path, root) and
                (path.len == root.len or path[root.len] == '.' or path[root.len] == '[');
            if (rooted) _ = self.min_lens.swapRemove(i) else i += 1;
        }
    }
};

const Flow = struct {
    answer: ?bool = null,
    diverged: bool = false,
};

const Query = enum { nonzero_scalar, nonempty_container, min_len_container };

/// What holds at each `break :label` of one labeled block.
const BlockExits = struct {
    label: []const u8,
    state: ?State = null,
    seen: u32 = 0,
    parent: ?*BlockExits,
};

const Oracle = struct {
    gpa: std.mem.Allocator,
    tree: *const Ast,
    query: Query,
    target: []const u8,
    use_token: Ast.TokenIndex,
    /// The analyzed function body (used to scan for address-taken / deferred
    /// writes of a local before trusting an `assert` fact about it).
    body_node: ?Ast.Node.Index = null,
    /// For `min_len_container`: the threshold N — is `target.len >= N`?
    min_n: u64 = 0,
    /// Does `target[0]` prove `target` non-empty?
    element_access: bool = false,
    /// Optional type engine, used only to confirm a comparison operand is an
    /// UNSIGNED integer (so `key > operand` soundly implies `key >= 1`).  Null
    /// in unit tests → the type-gated `>` generalization simply doesn't apply.
    cache: ?*file_cache_mod.FileCache = null,
    budget: u32 = 50_000,
    /// Built on the first mutation check, unless `cache` already holds one.
    own_index: ?FlowIndex = null,
    /// The labeled blocks whose `break`s are being collected, innermost first.
    exits: ?*BlockExits = null,

    fn flowIndex(self: *Oracle) error{OutOfMemory}!*const FlowIndex {
        if (self.cache) |c| return flowIndexOf(c, self.tree);
        if (self.own_index == null) self.own_index = try FlowIndex.build(self.gpa, self.tree);
        return &self.own_index.?;
    }

    fn scan(self: *Oracle) error{OutOfMemory}!Scan {
        return .{
            .tree = self.tree,
            .index = try self.flowIndex(),
            .body = self.body_node.?,
            .use = self.use_token,
        };
    }

    fn tokenInNode(self: *Oracle, node: Ast.Node.Index) bool {
        return self.use_token >= self.tree.firstToken(node) and
            self.use_token <= self.tree.lastToken(node);
    }
    fn spend(self: *Oracle) bool {
        if (self.budget == 0) return false;
        self.budget -= 1;
        return true;
    }
    fn answerAt(self: *Oracle, st: *const State) bool {
        return switch (self.query) {
            .nonzero_scalar => st.scalars.contains(self.target),
            .nonempty_container => st.containers.contains(self.target),
            // `target.len >= min_n`: proven via a slice-length alias
            // (`target.len == scalar`) whose scalar has a known value >= min_n
            // (e.g. from a `switch (scalar)` arm).
            .min_len_container => {
                // (a) a `target.len >= N` guard refinement (N >= min_n).
                if (st.minLenOf(self.target)) |v| if (v >= self.min_n) return true;
                // min_n <= 1 is just "non-empty" — honor a plain nonempty fact.
                if (self.min_n <= 1 and st.containers.contains(self.target)) return true;
                // (b) a slice-length alias (`target.len == scalar`) whose
                // scalar has a known constant value >= min_n (switch arm).
                for (st.aliases.items) |a| {
                    if (!std.mem.eql(u8, a.container, self.target)) continue;
                    if (st.scalarVal(a.scalar)) |v| if (v >= self.min_n) return true;
                }
                return false;
            },
        };
    }
};

/// Is unsigned scalar `target` provably != 0 at `use_token`?  `cache` (optional)
/// supplies the type engine for the unsigned-operand `>` generalization.
pub fn provesNonzero(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    body_node: Ast.Node.Index,
    target: []const u8,
    use_token: Ast.TokenIndex,
    cache: ?*file_cache_mod.FileCache,
) bool {
    if (enclosingConstIsPositive(gpa, tree, target, use_token, cache)) return true;
    return run(gpa, tree, body_node, .nonzero_scalar, target, use_token, 0, cache);
}

/// The token spans of the containers that bind each name to a positive integer
/// literal with `const`.  Built once per file.
pub const PositiveConsts = struct {
    const Span = struct { first: Ast.TokenIndex, last: Ast.TokenIndex };

    spans: std.StringHashMapUnmanaged(std.ArrayListUnmanaged(Span)) = .empty,

    pub fn deinit(self: *PositiveConsts, gpa: std.mem.Allocator) void {
        var it = self.spans.valueIterator();
        while (it.next()) |list| list.deinit(gpa);
        self.spans.deinit(gpa);
    }

    fn build(gpa: std.mem.Allocator, tree: *const Ast) !PositiveConsts {
        var out: PositiveConsts = .{};
        errdefer out.deinit(gpa);
        const whole: Span = .{ .first = 0, .last = @intCast(tree.tokens.len - 1) };
        try out.addMembers(gpa, tree, tree.rootDecls(), whole);
        var i: u32 = 1;
        while (i < tree.nodes.len) : (i += 1) {
            const node: Ast.Node.Index = @enumFromInt(i);
            var buf: [2]Ast.Node.Index = undefined;
            const container = tree.fullContainerDecl(&buf, node) orelse continue;
            const span: Span = .{ .first = tree.firstToken(node), .last = tree.lastToken(node) };
            try out.addMembers(gpa, tree, container.ast.members, span);
        }
        return out;
    }

    fn addMembers(self: *PositiveConsts, gpa: std.mem.Allocator, tree: *const Ast, members: []const Ast.Node.Index, span: Span) !void {
        for (members) |member| {
            const decl = tree.fullVarDecl(member) orelse continue;
            if (tree.tokenTag(decl.ast.mut_token) != .keyword_const) continue;
            const init_node = decl.ast.init_node.unwrap() orelse continue;
            if (!isPositiveIntLiteral(tree, init_node)) continue;
            const entry = try self.spans.getOrPutValue(gpa, tree.tokenSlice(decl.ast.mut_token + 1), .empty);
            try entry.value_ptr.append(gpa, span);
        }
    }

    fn encloses(self: *const PositiveConsts, name: []const u8, use_token: Ast.TokenIndex) bool {
        const list = self.spans.get(name) orelse return false;
        for (list.items) |span| {
            if (use_token >= span.first and use_token <= span.last) return true;
        }
        return false;
    }
};

/// Is `name` a `const` bound to a positive integer literal by a container that
/// encloses `use_token`?  Without a `cache`, the file is indexed for this query.
fn enclosingConstIsPositive(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    name: []const u8,
    use_token: Ast.TokenIndex,
    cache: ?*file_cache_mod.FileCache,
) bool {
    if (cache) |c| {
        if (c.positive_consts == null) c.positive_consts = PositiveConsts.build(c.gpa, tree) catch return false;
        return c.positive_consts.?.encloses(name, use_token);
    }
    var consts = PositiveConsts.build(gpa, tree) catch return false;
    defer consts.deinit(gpa);
    return consts.encloses(name, use_token);
}

/// Is container `target` (a source-spelling like "arr" or "self.items")
/// provably non-empty (len >= 1) at `use_token`?
pub fn provesNonempty(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    body_node: Ast.Node.Index,
    target: []const u8,
    use_token: Ast.TokenIndex,
    cache: ?*file_cache_mod.FileCache,
) bool {
    return run(gpa, tree, body_node, .nonempty_container, target, use_token, 0, cache);
}

/// `provesNonempty`, also taking an evaluated `target[0]` as proof.
pub fn provesNonemptyCountingAccess(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    body_node: Ast.Node.Index,
    target: []const u8,
    use_token: Ast.TokenIndex,
    cache: ?*file_cache_mod.FileCache,
) bool {
    return runOracle(.{
        .gpa = gpa,
        .tree = tree,
        .query = .nonempty_container,
        .target = target,
        .use_token = use_token,
        .body_node = body_node,
        .element_access = true,
        .cache = cache,
    });
}

/// Is container `target` provably of length >= `n` at `use_token`?  Proven via a
/// slice-length alias (`target = base[0..S]` ⟹ `target.len == S`) whose scalar
/// `S` has a known constant value >= n (e.g. from an enclosing `switch (S)` arm).
/// Covers the wyhash-style `switch (rem_len) { K => rem_key[N..] }` family.
pub fn provesMinLen(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    body_node: Ast.Node.Index,
    target: []const u8,
    n: u64,
    use_token: Ast.TokenIndex,
    cache: ?*file_cache_mod.FileCache,
) bool {
    return run(gpa, tree, body_node, .min_len_container, target, use_token, n, cache);
}

fn run(
    gpa: std.mem.Allocator,
    tree: *const Ast,
    body_node: Ast.Node.Index,
    query: Query,
    target: []const u8,
    use_token: Ast.TokenIndex,
    min_n: u64,
    cache: ?*file_cache_mod.FileCache,
) bool {
    return runOracle(.{
        .gpa = gpa,
        .tree = tree,
        .query = query,
        .target = target,
        .use_token = use_token,
        .body_node = body_node,
        .min_n = min_n,
        .cache = cache,
    });
}

fn runOracle(initial: Oracle) bool {
    var oracle = initial;
    const gpa = oracle.gpa;
    var st: State = .{};
    defer st.deinit(gpa);
    defer if (oracle.own_index) |*index| index.deinit(gpa);
    const flow = analyzeNode(&oracle, oracle.body_node.?, &st) catch return false;
    return flow.answer orelse false;
}

fn analyzeNode(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const flow = try analyzeNodeKind(o, node, st);
    // A statement or expression that does not hold the use may shrink or
    // overwrite a container.  Control flow applies this arm by arm.
    if (flow.answer == null and !o.tokenInNode(node) and !isControlFlow(o.tree.nodeTag(node))) {
        try applyMutations(o, o.tree.firstToken(node), o.tree.lastToken(node), st);
        try addElementAccess(o, node, o.tree.lastToken(node), st);
    }
    if (flow.answer == null and o.tree.nodeTag(node) == .@"break") try recordExit(o, node, st);
    return flow;
}

fn recordExit(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!void {
    const label = o.tree.nodeData(node).opt_token_and_opt_node[0].unwrap() orelse return;
    // `break :blk f();` calls before it leaves.
    dropNonLocalScalarAtCall(o, node, st);
    var frame = o.exits;
    while (frame) |f| : (frame = f.parent) {
        if (!std.mem.eql(u8, o.tree.tokenSlice(label), f.label)) continue;
        f.seen += 1;
        if (f.state) |*joined| joined.intersectWith(st) else f.state = try st.clone(o.gpa);
        return;
    }
}

fn isControlFlow(tag: Ast.Node.Tag) bool {
    return switch (tag) {
        .block, .block_semicolon, .block_two, .block_two_semicolon,
        .@"if", .if_simple, .@"switch", .switch_comma,
        .@"while", .while_simple, .while_cont, .@"for", .for_simple,
        // Runs at the end of its block, not here.
        .@"defer", .@"errdefer",
        => true,
        else => false,
    };
}

fn analyzeNodeKind(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    if (!o.spend()) return .{};
    const tree = o.tree;
    switch (tree.nodeTag(node)) {
        .block, .block_semicolon, .block_two, .block_two_semicolon => {
            if (!o.tokenInNode(node) and localBreaks(tree, node) != 0) return analyzeExits(o, node, st);
            var buf: [2]Ast.Node.Index = undefined;
            const stmts = blockStmts(tree, node, &buf);
            const flow = try analyzeSeq(o, stmts, st);
            if (!o.tokenInNode(node)) for (stmts) |stmt| {
                if (tree.nodeTag(stmt) != .@"defer") continue;
                try applyMutations(o, tree.firstToken(stmt) + 1, tree.lastToken(stmt), st);
            };
            return flow;
        },
        .@"if", .if_simple => return analyzeIf(o, node, st),
        .@"switch", .switch_comma => return analyzeSwitch(o, node, st),
        .@"while", .while_simple, .while_cont => return analyzeLoop(o, node, st, .while_),
        .@"for", .for_simple => return analyzeLoop(o, node, st, .for_),
        .simple_var_decl, .local_var_decl, .aligned_var_decl => return analyzeVarDecl(o, node, st),
        .assign => return analyzeAssign(o, node, st),
        .assign_add => return analyzeCompoundAdd(o, node, st),
        .assign_sub,
        .assign_sub_wrap,
        .assign_sub_sat,
        .assign_mul,
        .assign_mul_wrap,
        .assign_mul_sat,
        .assign_div,
        .assign_mod,
        .assign_shl,
        .assign_shl_sat,
        .assign_shr,
        .assign_bit_and,
        .assign_bit_or,
        .assign_bit_xor,
        .assign_add_wrap,
        .assign_add_sat,
        => return analyzeCompoundOther(o, node, st),
        // Short-circuit operators refine their RHS: in `A and B`, A is true while
        // B evaluates; in `A or B`, A is false while B evaluates.  Covers the
        // canonical guarded last-element idioms `c.len > 0 and c[c.len-1]` and
        // `c.len == 0 or c[c.len-1]` (endsWith/startsWith), where the bounds
        // proof lives in the same expression rather than an enclosing `if`.
        .bool_and => return analyzeShortCircuit(o, node, st, true),
        .bool_or => return analyzeShortCircuit(o, node, st, false),
        .@"return", .@"break", .@"continue", .unreachable_literal => {
            var flow: Flow = .{ .diverged = true };
            if (o.tokenInNode(node)) {
                // Descend into the operand so short-circuit refinement
                // (bool_and/bool_or) applies before answering.
                const operand: ?Ast.Node.Index = switch (tree.nodeTag(node)) {
                    .@"return" => tree.nodeData(node).opt_node.unwrap(),
                    .@"break", .@"continue" => tree.nodeData(node).opt_token_and_opt_node[1].unwrap(),
                    else => null,
                };
                if (operand) |e| {
                    const sub = try analyzeNode(o, e, st);
                    flow.answer = sub.answer orelse o.answerAt(st);
                } else flow.answer = o.answerAt(st);
            }
            return flow;
        },
        else => {
            if (assertCondition(tree, node)) |cond| {
                if (!o.tokenInNode(node) or o.tokenInNode(cond)) return analyzeAssert(o, cond, st);
            }
            if (o.tokenInNode(node)) {
                // An `and`, `if`, block, … inside this expression that holds
                // the use decides what is known there.
                const inner = try enclosingWithin(o, node);
                const end = if (inner) |n| tree.firstToken(n) else o.use_token;
                // A call that has returned earlier in the same statement
                // (`bump() + buf[gn - 1]`, not `f(buf[gn - 1])`).
                if (returnedCallIn(tree, tree.firstToken(node), end) and targetCallWritable(o))
                    st.forgetScalar(o.target);
                if (end > tree.firstToken(node)) {
                    try applyMutations(o, tree.firstToken(node), end - 1, st);
                    try addElementAccess(o, node, end - 1, st);
                }
                if (inner) |n| {
                    const flow = try analyzeNode(o, n, st);
                    return .{ .answer = flow.answer orelse o.answerAt(st) };
                }
                return .{ .answer = o.answerAt(st) };
            }
            return .{};
        },
    }
}

/// The outermost node strictly inside `node`, holding the use, that changes
/// what is known there.
fn enclosingWithin(o: *Oracle, node: Ast.Node.Index) error{OutOfMemory}!?Ast.Node.Index {
    const index = try o.flowIndex();
    const first = o.tree.firstToken(node);
    const last = o.tree.lastToken(node);
    var out: ?Ast.Node.Index = null;
    var span = index.branching.at(o.use_token);
    while (span) |s| : (span = if (s.parent == FlowIndex.none) null else index.branching.spans.items[s.parent]) {
        if (s.first < first or s.last > last or s.node == node) break;
        out = s.node;
    }
    return out;
}

/// Record that the target is non-empty when `node` has evaluated `target[0]`
/// by token `end`, on every path through `node`, and has not shrunk it since.
fn addElementAccess(o: *Oracle, node: Ast.Node.Index, end: Ast.TokenIndex, st: *State) error{OutOfMemory}!void {
    if (!o.element_access) return;
    const tree = o.tree;
    const first = tree.firstToken(node);
    const last = tree.lastToken(node);
    // An assignment stores after it has read its right side.
    var stored_after: ?Ast.TokenIndex = null;
    if (isAssignNode(tree.nodeTag(node))) {
        const op = tree.nodeMainToken(node);
        if ((try mutationIn(try o.scan(), first, op, o.target, .container)).mayShrink()) stored_after = op;
    }
    var t = first;
    while (t + 3 <= end) : (t += 1) {
        // `@TypeOf` does not evaluate its operand.
        if (tree.tokenTag(t) == .builtin and std.mem.eql(u8, tree.tokenSlice(t), "@TypeOf")) {
            t = matchingParenToken(tree, t + 1) orelse return;
            continue;
        }
        if (stored_after) |op| if (t > op) return;
        if (t > 0 and tree.tokenTag(t - 1) == .period) continue;
        const after = matchPathTokens(tree, t, end, o.target) orelse continue;
        if (after + 2 > end or tree.tokenTag(after) != .l_bracket or tree.tokenTag(after + 2) != .r_bracket or
            !std.mem.eql(u8, tree.tokenSlice(after + 1), "0")) continue;
        const scan = try o.scan();
        // A part of `node` that need not run (`node` itself has run).
        if (scan.index.conditional.at(t)) |c| {
            if (c.first >= first and c.last <= last and (c.first != first or c.last != last)) continue;
        }
        if (after + 3 <= end and try mutationIn(scan, after + 3, end, o.target, .container) != .none) continue;
        try applyRefine(o, st, null, 1, o.target, 1);
    }
}

/// How many `break :label` leave the labeled block `node` for the statement
/// after it.
fn localBreaks(tree: *const Ast, node: Ast.Node.Index) u32 {
    const label = tree.firstToken(node);
    const brace = tree.nodeMainToken(node);
    if (label == brace) return 0;
    const name = tree.tokenSlice(label);
    const last = tree.lastToken(node);
    var out: u32 = 0;
    var tok = brace + 1;
    while (tok + 2 < last) : (tok += 1) {
        if (tree.tokenTag(tok) == .keyword_break and tree.tokenTag(tok + 1) == .colon and
            std.mem.eql(u8, tree.tokenSlice(tok + 2), name)) out += 1;
    }
    return out;
}

/// A labeled block is left by each `break :label` and by falling off its end:
/// what holds after it holds on all of them.
fn analyzeExits(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const tree = o.tree;
    var buf: [2]Ast.Node.Index = undefined;
    const stmts = blockStmts(tree, node, &buf);
    // Every exit passes the statements before the first that can break.
    var first_break: usize = 0;
    const label = tree.tokenSlice(tree.firstToken(node));
    while (first_break < stmts.len and !mentionsLabel(tree, stmts[first_break], label)) first_break += 1;
    const prefix = try analyzeSeq(o, stmts[0..first_break], st);
    if (prefix.answer != null or prefix.diverged) return prefix;

    var rest = try st.clone(o.gpa);
    defer rest.deinit(o.gpa);
    var exits: BlockExits = .{ .label = label, .parent = o.exits };
    defer if (exits.state) |*joined| joined.deinit(o.gpa);
    o.exits = &exits;
    const flow = try analyzeSeq(o, stmts[first_break..], &rest);
    o.exits = exits.parent;
    if (flow.answer != null) return flow;

    if (exits.seen == localBreaks(tree, node)) {
        var joined = &(exits.state orelse return .{ .diverged = flow.diverged });
        if (!flow.diverged) joined.intersectWith(&rest);
        try st.replaceWith(o.gpa, joined);
    } else if (first_break < stmts.len) {
        // A `break` somewhere the walk does not go: only what the block
        // cannot undo is left.
        const from = tree.firstToken(stmts[first_break]);
        try dropMutatedInRange(o, from, tree.lastToken(node), st);
        dropTargetAtCall(o, from, tree.lastToken(node) + 1, st);
    }
    for (stmts) |stmt| {
        if (tree.nodeTag(stmt) != .@"defer") continue;
        try applyMutations(o, tree.firstToken(stmt) + 1, tree.lastToken(stmt), st);
    }
    return .{};
}

fn mentionsLabel(tree: *const Ast, node: Ast.Node.Index, label: []const u8) bool {
    var t = tree.firstToken(node);
    const last = tree.lastToken(node);
    while (t + 2 <= last) : (t += 1) {
        if (tree.tokenTag(t) == .keyword_break and tree.tokenTag(t + 1) == .colon and
            std.mem.eql(u8, tree.tokenSlice(t + 2), label)) return true;
    }
    return false;
}

fn isAssignNode(tag: Ast.Node.Tag) bool {
    return switch (tag) {
        .assign, .assign_destructure, .assign_add, .assign_sub, .assign_sub_wrap, .assign_sub_sat,
        .assign_mul, .assign_mul_wrap, .assign_mul_sat, .assign_div, .assign_mod, .assign_shl,
        .assign_shl_sat, .assign_shr, .assign_bit_and, .assign_bit_or, .assign_bit_xor,
        .assign_add_wrap, .assign_add_sat,
        => true,
        else => false,
    };
}

fn matchingParenToken(tree: *const Ast, open: Ast.TokenIndex) ?Ast.TokenIndex {
    var depth: u32 = 0;
    var t = open;
    while (t < tree.tokens.len) : (t += 1) switch (tree.tokenTag(t)) {
        .l_paren => depth += 1,
        .r_paren => {
            depth -|= 1;
            if (depth == 0) return t;
        },
        else => {},
    };
    return null;
}

fn analyzeSeq(o: *Oracle, stmts: []const Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    for (stmts) |s| {
        const flow = try analyzeNode(o, s, st);
        if (flow.answer != null) return flow;
        if (flow.diverged) return flow;
        dropNonLocalScalarAtCall(o, s, st);
    }
    return .{};
}

/// Is the scalar target non-local — a global, a field path (`self.n`), or an
/// address-taken local — so that any call may write it?
fn targetCallWritable(o: *Oracle) bool {
    if (o.query != .nonzero_scalar) return false;
    if (std.mem.indexOfScalar(u8, o.target, '.') != null) return true;
    const body = o.body_node orelse return true;
    const tree = o.tree;
    return !nameIsFnLocal(tree, tree.firstToken(body), tree.lastToken(body), o.target);
}

/// Forget the call-writable target when a call lies in [from, to).
fn dropTargetAtCall(o: *Oracle, from: Ast.TokenIndex, to: Ast.TokenIndex, st: *State) void {
    if (from >= to or !callInTokens(o.tree, from, to)) return;
    if (targetCallWritable(o)) st.forgetScalar(o.target);
}

/// A call in statement `s` may write a non-local scalar target: forget any
/// fact about it, whether it came from an `if` guard or an assert.  For an
/// `if`, only its condition and non-block arms that do not exit count: a
/// block arm drops in its own sequence, and an exiting arm
/// (`if (gn == 0) return foo();`) never reaches the code after it.
fn dropNonLocalScalarAtCall(o: *Oracle, s: Ast.Node.Index, st: *State) void {
    if (o.query != .nonzero_scalar) return;
    const tree = o.tree;
    if (tree.fullIf(s)) |ifd| {
        const c = ifd.ast.cond_expr;
        dropTargetAtCall(o, tree.firstToken(c), tree.lastToken(c) + 1, st);
        const arms = [_]?Ast.Node.Index{ ifd.ast.then_expr, ifd.ast.else_expr.unwrap() };
        for (arms) |arm_opt| {
            const arm = arm_opt orelse continue;
            switch (tree.nodeTag(arm)) {
                .block, .block_semicolon, .block_two, .block_two_semicolon,
                .@"return", .@"break", .@"continue", .unreachable_literal,
                => continue,
                else => dropTargetAtCall(o, tree.firstToken(arm), tree.lastToken(arm) + 1, st),
            }
        }
        return;
    }
    dropTargetAtCall(o, tree.firstToken(s), tree.lastToken(s) + 1, st);
}

fn analyzeVarDecl(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const tree = o.tree;
    const decl = tree.fullVarDecl(node) orelse return .{};
    const name = tree.tokenSlice(decl.ast.mut_token + 1);
    const init_node = decl.ast.init_node.unwrap() orelse {
        st.forgetScalar(name);
        return .{};
    };
    if (o.tokenInNode(init_node) or isLabeledBlock(tree, init_node)) {
        const flow = try analyzeNode(o, init_node, st);
        if (flow.answer != null) return flow;
    }
    st.forgetScalar(name);
    if (intLiteralVal(tree, init_node)) |v| try st.raiseScalarMin(o.gpa, name, v);
    // Re-binding `name` invalidates prior facts/aliases keyed on it.
    dropContainersRootedAt(st, name);
    st.dropAliasesByScalar(name);
    st.dropDiffAliasesByName(name);
    st.dropValueAliasesByRoot(name);
    st.dropScalarValsByName(name);
    // Record a `const name = <field-path>` value alias (e.g.
    // `const bit_length = self.bit_length`): name and the path are equal, so a
    // guard on `name` later proves the path non-zero (see argProvablyNonzero).
    if (fieldPathSrc(o, init_node)) |psrc| {
        try st.addValueAlias(o.gpa, .{ .local = name, .path = psrc });
    }
    // Cross-fn: `const name = callee(arg)` where `callee` provably returns a
    // non-zero value given a non-zero argument (e.g. ceil-division `numMasks`),
    // and `arg` is proven non-zero here.  Then `name` is non-zero.
    if (callResultNonzero(o, init_node, st)) try st.scalars.add(o.gpa, name);
    // Record a `const/var name = <c>.len` length-snapshot alias.
    if (lenContainerPath(o, init_node)) |cpath| {
        try st.addAlias(o.gpa, .{ .scalar = name, .container = cpath });
    }
    // Record a `const/var name = base[0..N]` slice alias: name.len == N (same
    // semantics as a `.len` snapshot, scalar=N container=name).  So a nonzero N
    // ⟹ name non-empty, making `name[name.len - 1]` safe.  Restricted to a `0`
    // start so the length is exactly the single scalar N.
    if (sliceLenScalarName(o, init_node)) |nname| {
        try st.addAlias(o.gpa, .{ .scalar = nname, .container = name });
        // Immediate propagation: if N is already proven nonzero (e.g. a prior
        // `if (N == 0) return` guard), `name` is non-empty right now.
        if (st.scalars.contains(nname)) try st.containers.add(o.gpa, name);
    }
    // Record a `const/var name = MINUEND - SUBTRAHEND` diff alias.
    // Used to propagate: when `name` is proven nonzero AND the subtrahend
    // is provably >= 0 (non-negative literal, .len, or unsigned by type engine),
    // then MINUEND is also nonzero (MINUEND > SUBTRAHEND >= 0 → MINUEND >= 1).
    if (tree.nodeTag(init_node) == .sub) {
        const sub_data = tree.nodeData(init_node).node_and_node;
        if (identName(tree, sub_data[0])) |lhs_name| {
            try st.addDiffAlias(o.gpa, .{
                .diff = name,
                .minuend = lhs_name,
                .sub_node = sub_data[1],
            });
        }
    }
    return .{};
}

fn analyzeAssign(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const tree = o.tree;
    const data = tree.nodeData(node).node_and_node;
    const lhs = data[0];
    const rhs = data[1];
    // The use may be in the LHS index expression of a subscript write
    // (`buf[idx - 1] = …`).  The index is READ before the store, so answer the
    // query against the current state — otherwise a provably-nonzero index on
    // the write side is never resolved and the rule false-positives.
    if (o.tokenInNode(lhs)) {
        const flow = try analyzeNode(o, lhs, st);
        if (flow.answer != null) return flow;
    }
    if (o.tokenInNode(rhs) or isLabeledBlock(tree, rhs)) {
        try evaluateFirst(o, lhs, st);
        const flow = try analyzeNode(o, rhs, st);
        if (flow.answer != null) return flow;
    }
    if (identName(tree, lhs)) |name| {
        st.forgetScalar(name);
        if (intLiteralVal(tree, rhs)) |v| try st.raiseScalarMin(o.gpa, name, v);
        dropContainersRootedAt(st, name);
        st.dropMinLensByRoot(name);
        st.dropAliasesByScalar(name);
        st.dropDiffAliasesByName(name);
        st.dropValueAliasesByRoot(name);
    st.dropScalarValsByName(name);
        // A re-bind to `c.len` re-establishes the alias.
        if (lenContainerPath(o, rhs)) |cpath| try st.addAlias(o.gpa, .{ .scalar = name, .container = cpath });
    } else {
        // A field write (`self.bit_length = …`) invalidates value-aliases whose
        // path is rooted at the written path's head identifier.
        if (lhsRootIdent(o, lhs)) |root| st.dropValueAliasesByRoot(root);
    }
    return .{};
}

fn isLabeledBlock(tree: *const Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .block, .block_semicolon, .block_two, .block_two_semicolon => tree.firstToken(node) != tree.nodeMainToken(node),
        else => false,
    };
}

/// `part` (an assignment target, a `switch` operand) runs before what follows it.
fn evaluateFirst(o: *Oracle, part: Ast.Node.Index, st: *State) error{OutOfMemory}!void {
    try applyMutations(o, o.tree.firstToken(part), o.tree.lastToken(part), st);
    try addElementAccess(o, part, o.tree.lastToken(part), st);
}

/// Root identifier of an assignment LHS path (`self` from `self.bit_length`,
/// `arr` from `arr[i].x`), or null.
fn lhsRootIdent(o: *Oracle, lhs: Ast.Node.Index) ?[]const u8 {
    const tree = o.tree;
    var n = lhs;
    while (true) switch (tree.nodeTag(n)) {
        .identifier => return tree.tokenSlice(tree.nodeMainToken(n)),
        .field_access => n = tree.nodeData(n).node_and_token[0],
        .array_access => n = tree.nodeData(n).node_and_node[0],
        .deref => n = tree.nodeData(n).node,
        else => return null,
    };
}

/// `x += <expr>` (non-wrapping).  For an unsigned `x`, addition never
/// decreases the value, so:
///   - `x += <positive literal>` establishes `x >= 1` (x_old >= 0 + >=1).
///     This matches safe-build semantics — `+=` panics on overflow rather than
///     wrapping; a ReleaseFast wrap would need `x == maxInt`, unreachable for a
///     loop index.  Covers `ev_i += 1; … arr[ev_i - 1]`.
///   - any other addend leaves an existing nonzero fact intact (unsigned add
///     can only grow `x`), so the fact is preserved rather than dropped.
fn analyzeCompoundAdd(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const tree = o.tree;
    const data = tree.nodeData(node).node_and_node;
    const lhs = data[0];
    const rhs = data[1];
    // Use may be in the LHS subscript (`buf[idx - 1] += …`) — answer first.
    if (o.tokenInNode(lhs)) {
        const flow = try analyzeNode(o, lhs, st);
        if (flow.answer != null) return flow;
    }
    if (o.tokenInNode(rhs)) {
        try evaluateFirst(o, lhs, st);
        const flow = try analyzeNode(o, rhs, st);
        if (flow.answer != null) return flow;
    }
    if (identName(tree, lhs)) |name| {
        // Unsigned `+=` never lowers the value: the old lower bound plus a
        // literal addend is the new lower bound.  Any exact value is stale.
        const old_lb = st.scalarLowerBound(name);
        const addend: u64 = intLiteralVal(tree, rhs) orelse 0;
        st.forgetScalar(name);
        try st.raiseScalarMin(o.gpa, name, old_lb +| addend);
        // The value changed: a `n = c.len` snapshot no longer holds, and any
        // container path rooted at `name` is stale.
        dropContainersRootedAt(st, name);
        st.dropMinLensByRoot(name);
        st.dropAliasesByScalar(name);
        st.dropDiffAliasesByName(name);
        st.dropValueAliasesByRoot(name);
    st.dropScalarValsByName(name);
    } else if (isFieldScalarQuery(o) and std.mem.eql(u8, nodeSrc(tree, lhs), o.target)) {
        if (intLiteralVal(tree, rhs)) |v| if (v > 0) try st.scalars.add(o.gpa, o.target);
    }
    return .{};
}

/// Any compound assignment other than `+=`.  `x -= K` (K a literal) lowers
/// the proven lower bound by K and keeps what remains; every other operator
/// (or a non-literal subtrahend) can reach 0, so all facts about `x` go.
fn analyzeCompoundOther(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const tree = o.tree;
    const data = tree.nodeData(node).node_and_node;
    const lhs = data[0];
    const rhs = data[1];
    if (o.tokenInNode(lhs)) {
        const flow = try analyzeNode(o, lhs, st);
        if (flow.answer != null) return flow;
    }
    if (o.tokenInNode(rhs)) {
        try evaluateFirst(o, lhs, st);
        const flow = try analyzeNode(o, rhs, st);
        if (flow.answer != null) return flow;
    }
    if (identName(tree, lhs)) |name| {
        const tag = tree.nodeTag(node);
        const is_sub = tag == .assign_sub or tag == .assign_sub_wrap or tag == .assign_sub_sat;
        var new_lb: u64 = 0;
        if (is_sub) {
            if (intLiteralVal(tree, rhs)) |k| {
                const old_lb = st.scalarLowerBound(name);
                if (old_lb > k) new_lb = old_lb - k;
            }
        }
        st.forgetScalar(name);
        try st.raiseScalarMin(o.gpa, name, new_lb);
        dropContainersRootedAt(st, name);
        st.dropMinLensByRoot(name);
        st.dropAliasesByScalar(name);
        st.dropDiffAliasesByName(name);
        st.dropValueAliasesByRoot(name);
    } else {
        if (lhsRootIdent(o, lhs)) |root| st.dropValueAliasesByRoot(root);
    }
    return .{};
}

/// `assert(cond)` / `std.debug.assert(cond)` (also reached through a
/// `const assert = std.debug.assert` alias, which is spelled `assert`).
/// Returns the condition node, or null for any other call.
/// A bare `assert` counts only when the file binds it to `std.debug.assert` /
/// `debug.assert` and declares no local `fn assert` (which might not panic).
fn assertCondition(tree: *const Ast, node: Ast.Node.Index) ?Ast.Node.Index {
    var buf: [1]Ast.Node.Index = undefined;
    const call = tree.fullCall(&buf, node) orelse return null;
    if (call.ast.params.len != 1) return null;
    const callee = call.ast.fn_expr;
    switch (tree.nodeTag(callee)) {
        .identifier => {
            if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(callee)), "assert")) return null;
            if (!fileBindsDebugAssert(tree)) return null;
        },
        .field_access => {
            // `std.debug.assert` or `debug.assert`.
            const fa = tree.nodeData(callee).node_and_token;
            if (!std.mem.eql(u8, tree.tokenSlice(fa[1]), "assert")) return null;
            const src = nodeSrc(tree, fa[0]);
            if (std.mem.eql(u8, src, "debug")) {
                // A bare `debug` must be bound to `std.debug`; a local
                // `const debug = struct { fn assert... }` need not panic.
                if (!fileBindsStdDebug(tree)) return null;
            } else if (!std.mem.eql(u8, src, "std.debug") and !std.mem.eql(u8, src, "@import(\"std\").debug")) return null;
        },
        else => return null,
    }
    return call.ast.params[0];
}

/// An `assert(cond)` statement.  Past it, `cond` holds on every path (a false
/// assert panics in safe builds and is unreachable in ReleaseFast), so apply
/// the condition's THEN-refinement — exactly as for the body of `if (cond)`.
/// A use inside the condition is analyzed under the facts before the call,
/// descending so short-circuit refinement applies
/// (`assert(n == 0 or buf[n - 1] < k)`).
fn analyzeAssert(o: *Oracle, cond: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    if (o.tokenInNode(cond)) return try analyzeNode(o, cond, st);
    var refine: Refinement = .{};
    collectRefinement(o, cond, &refine);
    // An assert fact about a local is only trusted while nothing can write the
    // local behind the oracle's back: drop it when the name is address-taken
    // (`&n`, a later `p.* = 0` / `zero(&n)`) or mentioned inside a `defer`.
    if (refine.then_scalar) |n| if (nameEscapesInBody(o, n)) {
        refine.then_scalar = null;
    };
    if (refine.then_container) |n| if (nameEscapesInBody(o, n)) {
        refine.then_container = null;
    };
    // A fact about a non-local root (a global, or a field path such as
    // `self.n` reached through a pointer) can be changed by any call between
    // the assert and the use: trust it only when no call intervenes.
    if (refine.then_scalar) |n| if (!assertFactStable(o, cond, n)) {
        refine.then_scalar = null;
    };
    if (refine.then_container) |n| if (!assertFactStable(o, cond, n)) {
        refine.then_container = null;
    };
    // The condition may itself shrink a container after testing it.
    try applyMutations(o, o.tree.firstToken(cond), o.tree.lastToken(cond), st);
    try addElementAccess(o, cond, o.tree.lastToken(cond), st);
    try applyRefine(o, st, refine.then_scalar, refine.then_scalar_min, refine.then_container, refine.then_container_min);
    return .{};
}

/// Does the file bind `assert` to `std.debug.assert` / `debug.assert`
/// (`const assert = std.debug.assert;`, also spelled
/// `@import("std").debug.assert`) with no local `fn assert`?  A bare
/// `debug.assert` counts only when `debug` is itself bound to `std.debug`.
pub fn fileBindsDebugAssert(tree: *const Ast) bool {
    const n: u32 = @intCast(tree.tokens.len);
    var bound = false;
    var i: u32 = 0;
    while (i + 2 < n) : (i += 1) {
        const tag = tree.tokenTag(i);
        if (tag == .keyword_fn and tree.tokenTag(i + 1) == .identifier and
            std.mem.eql(u8, tree.tokenSlice(i + 1), "assert")) return false;
        if (tag != .identifier or !std.mem.eql(u8, tree.tokenSlice(i), "assert")) continue;
        if (tree.tokenTag(i + 1) != .equal) continue;
        const after_std = skipStdPrefix(tree, i + 2);
        const j = after_std orelse i + 2;
        if (j + 3 < n and tree.tokenTag(j) == .identifier and std.mem.eql(u8, tree.tokenSlice(j), "debug") and
            tree.tokenTag(j + 1) == .period and tree.tokenTag(j + 2) == .identifier and
            std.mem.eql(u8, tree.tokenSlice(j + 2), "assert") and tree.tokenTag(j + 3) == .semicolon)
        {
            if (after_std != null or fileBindsStdDebug(tree)) bound = true;
        }
    }
    return bound;
}

/// Does the file bind `const debug = std.debug;` (or `@import("std").debug`)?
pub fn fileBindsStdDebug(tree: *const Ast) bool {
    const n: u32 = @intCast(tree.tokens.len);
    var i: u32 = 0;
    while (i + 2 < n) : (i += 1) {
        if (tree.tokenTag(i) != .keyword_const or tree.tokenTag(i + 1) != .identifier or
            !std.mem.eql(u8, tree.tokenSlice(i + 1), "debug") or tree.tokenTag(i + 2) != .equal) continue;
        const j = skipStdPrefix(tree, i + 3) orelse continue;
        if (j + 1 < n and tree.tokenTag(j) == .identifier and std.mem.eql(u8, tree.tokenSlice(j), "debug") and
            tree.tokenTag(j + 1) == .semicolon) return true;
    }
    return false;
}

/// `std .` or `@import ( "std" ) .` starting at `j`: returns the token after
/// the trailing `.`, else null.
fn skipStdPrefix(tree: *const Ast, j: u32) ?u32 {
    const n: u32 = @intCast(tree.tokens.len);
    if (j + 1 < n and tree.tokenTag(j) == .identifier and std.mem.eql(u8, tree.tokenSlice(j), "std") and
        tree.tokenTag(j + 1) == .period) return j + 2;
    if (j + 4 < n and tree.tokenTag(j) == .builtin and std.mem.eql(u8, tree.tokenSlice(j), "@import") and
        tree.tokenTag(j + 1) == .l_paren and tree.tokenTag(j + 2) == .string_literal and
        std.mem.eql(u8, tree.tokenSlice(j + 2), "\"std\"") and tree.tokenTag(j + 3) == .r_paren and
        tree.tokenTag(j + 4) == .period) return j + 5;
    return null;
}

/// Is the `&` address-of operator applied to the name at `i`, possibly through
/// parentheses (`&n`, `&(n)`, `&((n))`)?
pub fn addressTakenAt(tags: []const std.zig.Token.Tag, first: Ast.TokenIndex, i: Ast.TokenIndex) bool {
    var j = i;
    while (j > first and tags[j - 1] == .l_paren) j -= 1;
    return j > first and tags[j - 1] == .ampersand;
}

/// Is there a call (`name(`, `@call(`, or an indirect `x.*(`, `x.?(`, `a[i](`, `(f)(`)
/// in the token range [from, to)?
/// A nested `fn name(` declaration is not a call; `assert(` cannot write.
pub fn callInTokens(tree: *const Ast, from: Ast.TokenIndex, to: Ast.TokenIndex) bool {
    const tags = tree.tokens.items(.tag);
    var j = from;
    while (j + 1 < to) : (j += 1) {
        if (tags[j + 1] != .l_paren) continue;
        switch (tags[j]) {
            .identifier => {
                if (j > 0 and tags[j - 1] == .keyword_fn) continue;
                if (std.mem.eql(u8, tree.tokenSlice(j), "assert")) continue;
                return true;
            },
            .builtin => if (std.mem.eql(u8, tree.tokenSlice(j), "@call")) return true,
            // Indirect calls: `fp.*()`, `fp.?()`, `fns[i]()`, `(f)()`, `g()()`.
            .period_asterisk, .question_mark, .r_bracket, .r_paren => return true,
            else => {},
        }
    }
    return false;
}

/// `callInTokens`, counting only calls whose arguments also close before `to`.
fn returnedCallIn(tree: *const Ast, from: Ast.TokenIndex, to: Ast.TokenIndex) bool {
    var j = from;
    while (j + 1 < to) : (j += 1) {
        if (tree.tokenTag(j + 1) != .l_paren or !callInTokens(tree, j, j + 2)) continue;
        var depth: u32 = 0;
        var k = j + 1;
        while (k < to) : (k += 1) switch (tree.tokenTag(k)) {
            .l_paren => depth += 1,
            .r_paren => {
                depth -= 1;
                if (depth == 0) return true;
            },
            else => {},
        };
    }
    return false;
}

/// Is `name` a capture (`|name|`, `|x, name|`) written at `t`?
fn isCaptureAt(tree: *const Ast, t: Ast.TokenIndex, name: []const u8) bool {
    if (t < 1 or tree.tokenTag(t) != .pipe) return false;
    switch (tree.tokenTag(t - 1)) {
        .r_paren, .equal_angle_bracket_right, .keyword_catch, .keyword_else => {},
        else => return false,
    }
    var j = t + 1;
    while (j + 1 < tree.tokens.len and tree.tokenTag(j) == .identifier) : (j += 2) {
        if (std.mem.eql(u8, tree.tokenSlice(j), name)) return true;
        if (tree.tokenTag(j + 1) != .comma) break;
    }
    return false;
}

/// Is `name` a parameter of the function whose body starts at `body_first`
/// (`name :` at the top level of the prototype's parameter list), or declared
/// with `var`/`const` or a capture in the body — and is its address never taken (`&name`)
/// in the body?  An escaped local can be written by any later call.
pub fn nameIsFnLocal(tree: *const Ast, body_first: Ast.TokenIndex, body_last: Ast.TokenIndex, name: []const u8) bool {
    const tags = tree.tokens.items(.tag);
    var found = false;
    var j = body_first;
    while (j > 0) {
        j -= 1;
        // Stop at `fn name`, not at a `fn (...)` type inside a parameter.
        if (tags[j] == .keyword_fn and tags[j + 1] == .identifier) break;
    }
    if (tags[j] == .keyword_fn and j + 2 < body_first and tags[j + 2] == .l_paren) {
        // Only names at paren depth 1: `gn` in `cb: *const fn (gn: usize) void`
        // names a fn-type parameter, not one of ours.
        var depth: u32 = 0;
        var k = j + 2;
        while (k + 1 < body_first) : (k += 1) {
            switch (tags[k]) {
                .l_paren => depth += 1,
                .r_paren => {
                    depth -= 1;
                    if (depth == 0) break;
                },
                .identifier => if (depth == 1 and tags[k + 1] == .colon and
                    std.mem.eql(u8, tree.tokenSlice(k), name)) {
                    found = true;
                },
                else => {},
            }
        }
    }
    j = body_first;
    while (!found and j < body_last) : (j += 1) {
        if ((tags[j] == .keyword_var or tags[j] == .keyword_const) and tags[j + 1] == .identifier and
            std.mem.eql(u8, tree.tokenSlice(j + 1), name)) found = true;
        if (isCaptureAt(tree, j, name)) found = true;
    }
    if (!found) return false;
    j = body_first;
    while (j <= body_last) : (j += 1) {
        if (tags[j] == .identifier and std.mem.eql(u8, tree.tokenSlice(j), name) and
            addressTakenAt(tags, body_first, j)) return false;
    }
    return true;
}

/// End of the token range a call can reach the use from: the use itself, or —
/// when a loop lies between `from` and the use — the end of the enclosing
/// block (a later call comes back around on the next iteration).
pub fn reachEnd(tree: *const Ast, from: Ast.TokenIndex, use: Ast.TokenIndex) Ast.TokenIndex {
    const tags = tree.tokens.items(.tag);
    const n: Ast.TokenIndex = @intCast(tags.len);
    var has_loop = false;
    var j = from;
    while (j < use) : (j += 1) {
        if (tags[j] == .keyword_while or tags[j] == .keyword_for) has_loop = true;
    }
    if (!has_loop) return use;
    var d: i32 = 0;
    j = from;
    while (j < n) : (j += 1) {
        if (tags[j] == .l_brace) d += 1 else if (tags[j] == .r_brace) {
            d -= 1;
            if (d < 0) break;
        }
    }
    return j;
}

/// An assert fact about `key` holds at the use when its root is a plain
/// function-local value, or when no call lies between the assert and the use.
fn assertFactStable(o: *Oracle, cond: Ast.Node.Index, key: []const u8) bool {
    const tree = o.tree;
    const body = o.body_node orelse return false;
    const dotted = std.mem.indexOfScalar(u8, key, '.') != null;
    if (!dotted and nameIsFnLocal(tree, tree.firstToken(body), tree.lastToken(body), key)) return true;
    const from = tree.lastToken(cond) + 1;
    if (o.use_token < from) return true;
    return !callInTokens(tree, from, reachEnd(tree, from, o.use_token));
}

/// Is the root of `name` (`n` for `n`, `self` for `self.items`) address-taken
/// (`&root`) or mentioned inside a `defer`/`errdefer` anywhere in the body?
/// Conservative: no body known → treat as escaping.
fn nameEscapesInBody(o: *Oracle, name: []const u8) bool {
    const tree = o.tree;
    const body = o.body_node orelse return true;
    const root = if (std.mem.indexOfScalar(u8, name, '.')) |d| name[0..d] else name;
    const first = tree.firstToken(body);
    const last = tree.lastToken(body);
    var i = first;
    var defer_depth_end: ?Ast.TokenIndex = null;
    while (i <= last) : (i += 1) {
        const tag = tree.tokenTag(i);
        if (defer_depth_end) |e| if (i > e) {
            defer_depth_end = null;
        };
        if (tag == .keyword_defer or tag == .keyword_errdefer) {
            defer_depth_end = deferEnd(tree, i, last);
            continue;
        }
        if (tag != .identifier or !std.mem.eql(u8, tree.tokenSlice(i), root)) continue;
        if (defer_depth_end != null) return true;
        if (addressTakenAt(tree.tokens.items(.tag), first, i) and !isElementAddress(tree, i, last)) return true;
    }
    return false;
}

/// Is the `&` before the name at `t` applied to an element (`&s[0]`,
/// `&self.items[i]`)?  Writing through it leaves lengths and fields as they are.
fn isElementAddress(tree: *const Ast, t: Ast.TokenIndex, last: Ast.TokenIndex) bool {
    var i = t + 1;
    while (i + 2 <= last and tree.tokenTag(i) == .period and tree.tokenTag(i + 1) == .identifier) i += 2;
    return i <= last and tree.tokenTag(i) == .l_bracket;
}

/// Last token of the statement introduced by the `defer` keyword at `kw`:
/// a braced block's matching `}`, or the first top-level `;`.
fn deferEnd(tree: *const Ast, kw: Ast.TokenIndex, last: Ast.TokenIndex) Ast.TokenIndex {
    var depth: u32 = 0;
    var i = kw + 1;
    while (i <= last) : (i += 1) {
        switch (tree.tokenTag(i)) {
            .l_brace, .l_paren, .l_bracket => depth += 1,
            .r_brace, .r_paren, .r_bracket => {
                if (depth == 0) return i;
                depth -= 1;
                if (depth == 0 and tree.tokenTag(i) == .r_brace and tree.tokenTag(kw + 1) == .l_brace) return i;
            },
            .semicolon => if (depth == 0) return i,
            else => {},
        }
    }
    return last;
}

fn analyzeIf(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const tree = o.tree;
    const if_data = tree.fullIf(node) orelse return .{};
    const cond = if_data.ast.cond_expr;
    if (o.tokenInNode(cond)) {
        const flow = try analyzeNode(o, cond, st);
        return .{ .answer = flow.answer orelse o.answerAt(st) };
    }

    const then_node = if_data.ast.then_expr;
    const else_opt = if_data.ast.else_expr.unwrap();

    var then_st = try st.clone(o.gpa);
    defer then_st.deinit(o.gpa);
    try refineThrough(o, cond, true, &then_st);
    if (if_data.payload_token) |p| forgetCaptures(tree, p, &then_st);
    if (o.tokenInNode(then_node)) return try analyzeNode(o, then_node, &then_st);
    const then_flow = try analyzeNode(o, then_node, &then_st);

    var else_st = try st.clone(o.gpa);
    defer else_st.deinit(o.gpa);
    try refineThrough(o, cond, false, &else_st);
    if (if_data.error_token) |p| forgetCaptures(tree, p, &else_st);
    var else_flow: Flow = .{};
    if (else_opt) |else_node| {
        if (o.tokenInNode(else_node)) return try analyzeNode(o, else_node, &else_st);
        else_flow = try analyzeNode(o, else_node, &else_st);
    }

    if (then_flow.diverged and else_flow.diverged) {
        return .{ .diverged = true };
    } else if (then_flow.diverged) {
        try st.replaceWith(o.gpa, &else_st);
    } else if (else_flow.diverged) {
        try st.replaceWith(o.gpa, &then_st);
    } else {
        then_st.intersectWith(&else_st);
        try st.replaceWith(o.gpa, &then_st);
    }
    return .{};
}

/// `A and B` / `A or B` as a (sub)expression.  When the use token is inside the
/// RHS, evaluate it under the short-circuit refinement of the LHS: for `and`,
/// the LHS's THEN-facts hold (A is true); for `or`, the LHS's ELSE-facts hold
/// (A is false).  Sound because Zig `and`/`or` only evaluate B when A is
/// true/false respectively.
fn analyzeShortCircuit(o: *Oracle, node: Ast.Node.Index, st: *State, is_and: bool) error{OutOfMemory}!Flow {
    const tree = o.tree;
    const d = tree.nodeData(node).node_and_node;
    const lhs = d[0];
    const rhs = d[1];
    if (o.tokenInNode(rhs)) {
        var rhs_st = try st.clone(o.gpa);
        defer rhs_st.deinit(o.gpa);
        try refineThrough(o, lhs, is_and, &rhs_st);
        return try analyzeNode(o, rhs, &rhs_st);
    }
    if (o.tokenInNode(lhs)) return try analyzeNode(o, lhs, st);
    if (o.tokenInNode(node)) return .{ .answer = o.answerAt(st) };
    return .{};
}

/// Apply what holds once `cond` has evaluated to `truth`, in evaluation
/// order: a later operand that shrinks a container undoes an earlier length
/// test (`c.len > 0 and c.pop() != 0`), not the other way round.
fn refineThrough(o: *Oracle, cond: Ast.Node.Index, truth: bool, st: *State) error{OutOfMemory}!void {
    if (!o.spend()) return;
    const tree = o.tree;
    const tag = tree.nodeTag(cond);
    if (tag == .grouped_expression) return refineThrough(o, tree.nodeData(cond).node_and_token[0], truth, st);
    if (tag == .bool_not) return refineThrough(o, tree.nodeData(cond).node, !truth, st);
    if ((tag == .bool_and and truth) or (tag == .bool_or and !truth)) {
        const d = tree.nodeData(cond).node_and_node;
        try refineThrough(o, d[0], truth, st);
        return refineThrough(o, d[1], truth, st);
    }
    try applyMutations(o, tree.firstToken(cond), tree.lastToken(cond), st);
    try addElementAccess(o, cond, tree.lastToken(cond), st);
    var r: Refinement = .{};
    collectRefinement(o, cond, &r);
    if (truth) {
        try applyRefine(o, st, r.then_scalar, r.then_scalar_min, r.then_container, r.then_container_min);
    } else {
        try applyRefine(o, st, r.else_scalar, r.else_scalar_min, r.else_container, r.else_container_min);
    }
}

/// `switch (scrutinee) { K => arm, … }`.  When the use is in an arm whose single
/// label is an integer literal `K` and the scrutinee is a simple scalar, record
/// `scrutinee == K` (and nonzero if K != 0) for that arm — so a slice whose
/// length aliases the scrutinee is known to have length K inside the arm.
fn analyzeSwitch(o: *Oracle, node: Ast.Node.Index, st: *State) error{OutOfMemory}!Flow {
    const tree = o.tree;
    const sw = tree.fullSwitch(node) orelse return .{};
    if (o.tokenInNode(sw.ast.condition)) {
        const flow = try analyzeNode(o, sw.ast.condition, st);
        return .{ .answer = flow.answer orelse o.answerAt(st) };
    }
    const scrut = identName(tree, sw.ast.condition);
    // A labeled switch (`sw: switch (x) { … continue :sw y; }`) is a loop: an
    // arm is also entered from any other arm with its mutations applied, and
    // with a dispatch value that need not equal the scrutinee variable.
    const labeled = sw.label_token != null;
    for (sw.ast.cases) |case_node| {
        const sc = tree.fullSwitchCase(case_node) orelse continue;
        const body = sc.ast.target_expr;
        if (!o.tokenInNode(body)) continue;
        var arm_st = try st.clone(o.gpa);
        defer arm_st.deinit(o.gpa);
        if (labeled) try dropLoopMutated(o, node, &arm_st);
        try evaluateFirst(o, sw.ast.condition, &arm_st);
        if (sc.payload_token) |p| forgetCaptures(tree, p, &arm_st);
        if (scrut) |sn| {
            if (!labeled and sc.ast.values.len == 1) {
                if (intLiteralVal(tree, sc.ast.values[0])) |k| {
                    try arm_st.setScalarVal(o.gpa, sn, k);
                    if (k != 0) try arm_st.scalars.add(o.gpa, sn);
                }
            }
        }
        return try analyzeNode(o, body, &arm_st);
    }
    // Use not in this switch: facts about anything an arm reassigns are
    // stale after it (same monotone `+=` exemption as for loops).
    try addElementAccess(o, sw.ast.condition, tree.lastToken(sw.ast.condition), st);
    try dropLoopMutated(o, node, st);
    return .{};
}

const LoopKind = enum { while_, for_ };

fn analyzeLoop(o: *Oracle, node: Ast.Node.Index, st: *State, kind: LoopKind) error{OutOfMemory}!Flow {
    const tree = o.tree;
    // The inputs run once, before the loop.
    if (kind == .for_) if (tree.fullFor(node)) |f| for (f.ast.inputs) |input| {
        if (o.tokenInNode(input)) return try analyzeNode(o, input, st);
        try evaluateFirst(o, input, st);
    };
    // Conservative: drop facts for anything mutated in the loop body (a use's
    // value could come from any iteration).  No fixpoint in v1.
    // The condition runs before the loop is left or entered.
    if (tree.fullWhile(node)) |w| {
        try addElementAccess(o, w.ast.cond_expr, tree.lastToken(w.ast.cond_expr), st);
    }
    try dropMutatedInRange(o, tree.firstToken(node), tree.lastToken(node), st);
    // A call anywhere in the loop (even after the use) runs before the next
    // pass: a call-writable target loses its fact on the back edge.
    if (o.tokenInNode(node)) dropTargetAtCall(o, tree.firstToken(node), tree.lastToken(node) + 1, st);

    switch (kind) {
        .while_ => {
            const w = tree.fullWhile(node) orelse return .{};
            const cond = w.ast.cond_expr;
            // Use inside the loop condition itself: descend so short-circuit
            // refinement applies (`while (tmp > beg and self.text[tmp-1] == …)`
            // — the `and`'s LHS guards its RHS).  analyzeNode handles
            // bool_and/bool_or; a plain comparison falls through to answerAt.
            if (o.tokenInNode(cond)) return try analyzeNode(o, cond, st);
            var body_st = try st.clone(o.gpa);
            defer body_st.deinit(o.gpa);
            try refineThrough(o, cond, true, &body_st);
            if (w.payload_token) |p| forgetCaptures(tree, p, &body_st);
            if (o.tokenInNode(w.ast.then_expr)) return try analyzeNode(o, w.ast.then_expr, &body_st);
            // The body runs between the condition and these.
            if (w.ast.cont_expr.unwrap()) |e| if (o.tokenInNode(e)) {
                try dropMutatedInRange(o, tree.firstToken(w.ast.then_expr), tree.lastToken(w.ast.then_expr), &body_st);
                return try analyzeNode(o, e, &body_st);
            };
            if (w.ast.else_expr.unwrap()) |e| if (o.tokenInNode(e)) {
                var else_st = try st.clone(o.gpa);
                defer else_st.deinit(o.gpa);
                try refineThrough(o, cond, false, &else_st);
                if (w.error_token) |p| forgetCaptures(tree, p, &else_st);
                return try analyzeNode(o, e, &else_st);
            };
        },
        .for_ => {
            const f = tree.fullFor(node) orelse return .{};
            var body_st = try st.clone(o.gpa);
            defer body_st.deinit(o.gpa);
            forgetCaptures(tree, f.payload_token, &body_st);
            if (o.tokenInNode(f.ast.then_expr)) return try analyzeNode(o, f.ast.then_expr, &body_st);
            if (f.ast.else_expr.unwrap()) |e| if (o.tokenInNode(e)) return try analyzeNode(o, e, st);
        },
    }
    return .{};
}

/// The names captured from `payload` (`|a|`, `|*a, i|`) are new bindings:
/// nothing learned about an earlier one of the same name holds for them.
fn forgetCaptures(tree: *const Ast, payload: Ast.TokenIndex, st: *State) void {
    var t = payload;
    while (t < tree.tokens.len) : (t += 1) switch (tree.tokenTag(t)) {
        .asterisk, .comma => {},
        .identifier => {
            const name = tree.tokenSlice(t);
            st.forgetScalar(name);
            dropContainersRootedAt(st, name);
            st.dropMinLensByRoot(name);
            st.dropAliasesByScalar(name);
            st.dropAliasesByContainer(name);
            st.dropDiffAliasesByName(name);
            st.dropValueAliasesByRoot(name);
        },
        else => return,
    };
}

fn applyRefine(o: *Oracle, st: *State, scalar: ?[]const u8, scalar_min: u64, container: ?[]const u8, container_min: u64) error{OutOfMemory}!void {
    if (scalar) |s| {
        try st.raiseScalarMin(o.gpa, s, @max(scalar_min, 1));
        // Propagate via `const s = c.len`: s != 0 ⟹ c non-empty.
        for (st.aliases.items) |a| {
            if (std.mem.eql(u8, a.scalar, s)) try st.containers.add(o.gpa, a.container);
        }
        // Propagate via `const s = MINUEND - SUBTRAHEND`: s != 0 and
        // SUBTRAHEND >= 0 (provably) ⟹ MINUEND > SUBTRAHEND >= 0 ⟹ MINUEND >= 1.
        // Sound when operandProvablyNonneg(sub_node): literal, .len field, or
        // ZLS-confirmed unsigned type.  Identifier subtrahends (e.g. `range.start`)
        // require ZLS; without it, the propagation is silently skipped.
        for (st.diff_aliases.items) |da| {
            if (!std.mem.eql(u8, da.diff, s)) continue;
            if (operandProvablyNonneg(o, da.sub_node)) {
                try st.scalars.add(o.gpa, da.minuend);
            }
        }
    }
    if (container) |c| {
        try st.containers.add(o.gpa, c);
        // c non-empty ⟹ any snapshot `s = c.len` is != 0.
        for (st.aliases.items) |a| {
            if (std.mem.eql(u8, a.container, c)) try st.scalars.add(o.gpa, a.scalar);
        }
        // Carry the `c.len >= N` lower bound (N >= 2) as a min-length fact.
        if (container_min >= 2) try st.setMinLen(o.gpa, c, container_min);
    }
}

const Refinement = struct {
    then_scalar: ?[]const u8 = null,
    else_scalar: ?[]const u8 = null,
    then_container: ?[]const u8 = null,
    else_container: ?[]const u8 = null,
    // Proven minimum length of the container in each arm (>= 1 means
    // non-empty; > 1 carries the `c.len >= N` bound).
    then_container_min: u64 = 1,
    else_container_min: u64 = 1,
    // Proven lower bound of the scalar in each arm (>= 1 means nonzero).
    then_scalar_min: u64 = 1,
    else_scalar_min: u64 = 1,
};

/// Parse a condition for nonzero-scalar / non-empty-container refinements.
fn collectRefinement(o: *Oracle, cond: Ast.Node.Index, out: *Refinement) void {
    if (!o.spend()) return;
    const tree = o.tree;
    const tag = tree.nodeTag(cond);
    if (tag == .grouped_expression) {
        collectRefinement(o, tree.nodeData(cond).node_and_token[0], out);
        return;
    }
    if (tag == .bool_not) {
        // `!A` true ⟺ A false: swap the arms of A's refinement.
        var a: Refinement = .{};
        collectRefinement(o, tree.nodeData(cond).node, &a);
        mergeArm(&out.then_scalar, &out.then_scalar_min, a.else_scalar, a.else_scalar_min);
        mergeArm(&out.else_scalar, &out.else_scalar_min, a.then_scalar, a.then_scalar_min);
        mergeArm(&out.then_container, &out.then_container_min, a.else_container, a.else_container_min);
        mergeArm(&out.else_container, &out.else_container_min, a.then_container, a.then_container_min);
        return;
    }
    if (tag == .bool_and) {
        // `(A) and (B)` false ⟹ !A or !B: a bound only when both ELSE arms
        // bound the same key (take the weaker).
        {
            const d = tree.nodeData(cond).node_and_node;
            var a: Refinement = .{};
            var b: Refinement = .{};
            collectRefinement(o, d[0], &a);
            collectRefinement(o, d[1], &b);
            joinArm(&out.else_scalar, &out.else_scalar_min, a.else_scalar, a.else_scalar_min, b.else_scalar, b.else_scalar_min);
            joinArm(&out.else_container, &out.else_container_min, a.else_container, a.else_container_min, b.else_container, b.else_container_min);
        }
        // `(A) and (B)` true ⟹ both A and B ⟹ union of their THEN-refinements.
        const d = tree.nodeData(cond).node_and_node;
        var a: Refinement = .{};
        var b: Refinement = .{};
        collectRefinement(o, d[0], &a);
        collectRefinement(o, d[1], &b);
        if (out.then_scalar == null) {
            if (a.then_scalar) |x| {
                out.then_scalar = x;
                out.then_scalar_min = a.then_scalar_min;
            } else if (b.then_scalar) |x| {
                out.then_scalar = x;
                out.then_scalar_min = b.then_scalar_min;
            }
        }
        if (out.then_container == null) {
            if (a.then_container) |x| {
                out.then_container = x;
                out.then_container_min = a.then_container_min;
            } else if (b.then_container) |x| {
                out.then_container = x;
                out.then_container_min = b.then_container_min;
            }
        }
        return;
    }
    if (tag == .bool_or) {
        // `(A) or (B)` false ⟹ !A and !B ⟹ union of their ELSE-refinements.
        // This is the canonical early-return-on-empty guard:
        //   if (c.len == 0 or c.empty()) return;   // fall-through ⟹ c non-empty
        const d = tree.nodeData(cond).node_and_node;
        var a: Refinement = .{};
        var b: Refinement = .{};
        collectRefinement(o, d[0], &a);
        collectRefinement(o, d[1], &b);
        // `(A) or (B)` true: a bound only when every disjunct bounds the same
        // key (take the weaker).  `q or n > 0` bounds nothing.
        joinArm(&out.then_scalar, &out.then_scalar_min, a.then_scalar, a.then_scalar_min, b.then_scalar, b.then_scalar_min);
        joinArm(&out.then_container, &out.then_container_min, a.then_container, a.then_container_min, b.then_container, b.then_container_min);
        if (out.else_scalar == null) {
            if (a.else_scalar) |x| {
                out.else_scalar = x;
                out.else_scalar_min = a.else_scalar_min;
            } else if (b.else_scalar) |x| {
                out.else_scalar = x;
                out.else_scalar_min = b.else_scalar_min;
            }
        }
        if (out.else_container == null) {
            if (a.else_container) |x| {
                out.else_container = x;
                out.else_container_min = a.else_container_min;
            } else if (b.else_container) |x| {
                out.else_container = x;
                out.else_container_min = b.else_container_min;
            }
        }
        return;
    }
    const cmp: Cmp = switch (tag) {
        .greater_than => .gt,
        .less_than => .lt,
        .greater_or_equal => .ge,
        .less_or_equal => .le,
        .bang_equal => .ne,
        .equal_equal => .eq,
        else => return,
    };
    const d = tree.nodeData(cond).node_and_node;
    // Determine (operand, literal) orientation.
    const lhs_key = operandKey(o, d[0]);
    const rhs_key = operandKey(o, d[1]);
    if (lhs_key) |lk| {
        if (isIntLiteralValue(tree, d[1], 0)) applyCmp(out, lk, cmp, 0, false);
        if (isIntLiteralValue(tree, d[1], 1)) applyCmp(out, lk, cmp, 1, false);
        if (intLiteralVal(tree, d[1])) |v| if (v >= 2) applyCmp(out, lk, cmp, v, false);
        // GENERALIZED strict lower bound: `key > X` where X is provably >= 0
        // (non-negative literal, a `.len`, or an UNSIGNED-typed operand per the
        // type engine).  Then `key > X >= 0` implies `key >= 1` in the THEN arm.
        // Zig permits mixed-sign comparison, so a possibly-negative X would make
        // this unsound — hence the non-negativity check.  Covers the shift-loop
        // idiom `while (j > i + 1) : (j -= 1) arr[j] = arr[j-1]` (i unsigned).
        if (cmp == .gt and operandProvablyNonneg(o, d[1])) setThenNonzero(out, lk);
        // `key > X + N` / `key >= X + N` with X provably >= 0: key >= N+1 / N.
        if (nonnegPlusLiteral(o, d[1])) |n| {
            const lb: u64 = if (cmp == .gt) n +| 1 else if (cmp == .ge) n else 0;
            if (!lk.is_container) {
                setThenScalarMin(out, lk.key, lb);
            } else if (lb > 0 and out.then_container == null) {
                out.then_container = lk.key;
                out.then_container_min = lb;
            }
        }
    } else if (rhs_key) |rk| {
        // literal on the left → flip orientation
        if (isIntLiteralValue(tree, d[0], 0)) applyCmp(out, rk, cmp, 0, true);
        if (isIntLiteralValue(tree, d[0], 1)) applyCmp(out, rk, cmp, 1, true);
        if (intLiteralVal(tree, d[0])) |v| if (v >= 2) applyCmp(out, rk, cmp, v, true);
        // `X < key`  ⟺  `key > X`  → key >= 1 in the THEN arm (X provably >= 0).
        if (cmp == .lt and operandProvablyNonneg(o, d[0])) setThenNonzero(out, rk);
        // `X + N < key` / `X + N <= key`: key >= N+1 / N.
        if (!rk.is_container) {
            if (nonnegPlusLiteral(o, d[0])) |n| {
                const lb: u64 = if (cmp == .lt) n +| 1 else if (cmp == .le) n else 0;
                setThenScalarMin(out, rk.key, lb);
            }
        }
    }
}

/// Set an arm to `key >= min` unless it already holds a fact.
fn mergeArm(dst: *?[]const u8, dst_min: *u64, key: ?[]const u8, min: u64) void {
    if (dst.* != null) return;
    const k = key orelse return;
    dst.* = k;
    dst_min.* = min;
}

/// Set an arm from a disjunction: both sides must bound the same key; the
/// weaker bound holds.
fn joinArm(dst: *?[]const u8, dst_min: *u64, a: ?[]const u8, a_min: u64, b: ?[]const u8, b_min: u64) void {
    const ka = a orelse return;
    const kb = b orelse return;
    if (!std.mem.eql(u8, ka, kb)) return;
    mergeArm(dst, dst_min, ka, @min(a_min, b_min));
}

/// `X + N` (either order) where N is an integer literal and X is provably
/// >= 0: returns N, the expression's lower bound.  Null otherwise.
fn nonnegPlusLiteral(o: *Oracle, node: Ast.Node.Index) ?u64 {
    const tree = o.tree;
    const n = unwrapGrouped(tree, node);
    if (tree.nodeTag(n) != .add) return null;
    const d = tree.nodeData(n).node_and_node;
    if (intLiteralVal(tree, d[1])) |v| {
        if (operandProvablyNonneg(o, d[0])) return v;
    }
    if (intLiteralVal(tree, d[0])) |v| {
        if (operandProvablyNonneg(o, d[1])) return v;
    }
    return null;
}

/// Record THEN-arm `name >= lb` for a scalar, unless a stronger or different
/// scalar refinement is already recorded.
fn setThenScalarMin(out: *Refinement, name: []const u8, lb: u64) void {
    if (lb == 0) return;
    if (out.then_scalar) |cur| {
        if (!std.mem.eql(u8, cur, name)) return;
        if (lb > out.then_scalar_min) out.then_scalar_min = lb;
        return;
    }
    out.then_scalar = name;
    out.then_scalar_min = lb;
}

const Cmp = enum { gt, lt, ge, le, ne, eq };

const OperandKey = struct { key: []const u8, is_container: bool };

/// True iff `node` (a comparison operand) is provably >= 0, so that
/// `key > node` soundly implies `key >= 1`:
///   - a bare number literal (the AST represents `-5` as a negation node, so a
///     `.number_literal` is always non-negative);
///   - a `.len` field access (slice/array length is always >= 0);
///   - a local or parameter written with an unsigned type (`n: usize`);
///   - an integer expression the type engine resolves to an UNSIGNED type.
fn operandProvablyNonneg(o: *Oracle, node: Ast.Node.Index) bool {
    const tree = o.tree;
    if (tree.nodeTag(node) == .number_literal) return true;
    if (lenContainerPath(o, node) != null) return true;
    if (identName(tree, node)) |name| if (declaredUnsigned(o, name)) return true;
    if (o.cache) |c| {
        if (c.intInfoOf(node)) |info| return !info.signed;
    }
    return false;
}

/// Is every `name: T` of the analyzed function, parameters included, an
/// unsigned integer type (and is there one)?
fn declaredUnsigned(o: *const Oracle, name: []const u8) bool {
    const tree = o.tree;
    const body = o.body_node orelse return false;
    var t = tree.firstToken(body);
    while (t > 0 and !(tree.tokenTag(t) == .keyword_fn and tree.tokenTag(t + 1) == .identifier)) t -= 1;
    const last = tree.lastToken(body);
    var found = false;
    while (t + 2 <= last) : (t += 1) {
        if (tree.tokenTag(t) != .identifier or tree.tokenTag(t + 1) != .colon or
            !std.mem.eql(u8, tree.tokenSlice(t), name)) continue;
        if (!isUnsignedTypeName(tree.tokenSlice(t + 2))) return false;
        found = true;
    }
    return found;
}

fn isUnsignedTypeName(text: []const u8) bool {
    if (std.mem.eql(u8, text, "usize")) return true;
    if (text.len < 2 or text[0] != 'u') return false;
    for (text[1..]) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// Record that `ok` is nonzero / non-empty in the THEN arm.
fn setThenNonzero(out: *Refinement, ok: OperandKey) void {
    if (ok.is_container) {
        if (out.then_container == null) out.then_container = ok.key;
    } else if (out.then_scalar == null) out.then_scalar = ok.key;
}

/// Classify a comparison operand as either a scalar local `x` or a container
/// length `c.len` (→ container key = source spelling of `c`).
fn operandKey(o: *Oracle, node: Ast.Node.Index) ?OperandKey {
    const tree = o.tree;
    if (identName(tree, node)) |name| return .{ .key = name, .is_container = false };
    if (isFieldScalarQuery(o) and tree.nodeTag(node) == .field_access and
        std.mem.eql(u8, nodeSrc(tree, node), o.target)) return .{ .key = o.target, .is_container = false };
    if (lenContainerPath(o, node)) |c| return .{ .key = c, .is_container = true };
    return null;
}

/// If `node` is `<c>.len`, return the source spelling of `<c>`; else null.
fn lenContainerPath(o: *Oracle, node: Ast.Node.Index) ?[]const u8 {
    const tree = o.tree;
    if (tree.nodeTag(node) != .field_access) return null;
    const data = tree.nodeData(node).node_and_token;
    if (!std.mem.eql(u8, tree.tokenSlice(data[1]), "len")) return null;
    return nodeSrc(tree, data[0]);
}

/// Apply a comparison `key <cmp> lit` (or flipped) to a refinement.  Encodes
/// the nonzero/non-empty truth of each arm.  `flipped` means literal was on
/// the left (`lit <cmp> key`).
fn applyCmp(out: *Refinement, ok: OperandKey, cmp: Cmp, lit: u64, flipped: bool) void {
    // Normalize to `key OP lit`.
    const op: Cmp = if (!flipped) cmp else switch (cmp) {
        .gt => .lt,
        .lt => .gt,
        .ge => .le,
        .le => .ge,
        .ne => .ne,
        .eq => .eq,
    };
    // Determine which arm proves "key is nonzero / nonempty", and (for
    // containers) the proven minimum length in that arm.
    var then_true = false; // key>0 holds in THEN
    var else_true = false; // key>0 holds in ELSE
    var then_min: u64 = 1; // proven min length in THEN
    var else_min: u64 = 1; // proven min length in ELSE
    if (lit == 0) {
        switch (op) {
            .gt, .ne => then_true = true, // key > 0 / key != 0
            .eq, .le => else_true = true, // key == 0 / key <= 0  ⟹ else: key > 0
            else => {},
        }
    } else if (lit == 1) {
        switch (op) {
            .ge => then_true = true, // key >= 1
            .lt => else_true = true, // key < 1 ⟹ key == 0 ⟹ else: key > 0
            .gt => { then_true = true; then_min = 2; }, // key > 1 ⟹ >= 2
            .le => { else_true = true; else_min = 2; }, // else of key<=1 ⟹ >= 2
            else => {},
        }
    } else { // lit >= 2
        switch (op) {
            .ge, .eq => { then_true = true; then_min = lit; }, // key >= lit / == lit
            .gt => { then_true = true; then_min = lit + 1; }, // key > lit ⟹ >= lit+1
            .lt => { else_true = true; else_min = lit; }, // else of key<lit ⟹ key >= lit
            .le => { else_true = true; else_min = lit + 1; }, // else of key<=lit ⟹ >= lit+1
            else => {},
        }
    }
    if (then_true) {
        if (ok.is_container) {
            if (out.then_container == null) {
                out.then_container = ok.key;
                out.then_container_min = then_min;
            }
        } else if (out.then_scalar == null) {
            out.then_scalar = ok.key;
            out.then_scalar_min = then_min;
        }
    }
    if (else_true) {
        if (ok.is_container) {
            if (out.else_container == null) {
                out.else_container = ok.key;
                out.else_container_min = else_min;
            }
        } else if (out.else_scalar == null) {
            out.else_scalar = ok.key;
            out.else_scalar_min = else_min;
        }
    }
}

fn dropLoopMutated(o: *Oracle, loop_node: Ast.Node.Index, st: *State) error{OutOfMemory}!void {
    return dropMutatedInRange(o, o.tree.firstToken(loop_node), o.tree.lastToken(loop_node), st);
}

/// Drop what [first,last] may change, when it may run any number of times.
fn dropMutatedInRange(o: *Oracle, first: Ast.TokenIndex, last: Ast.TokenIndex, st: *State) error{OutOfMemory}!void {
    const tree = o.tree;
    const tags = tree.tokens.items(.tag);
    // Scalars: drop a nonzero fact only when the loop mutates the name
    // NON-monotonically.  `NAME += …` on an unsigned can only grow the value
    // (the safe/panic-on-overflow build never wraps to 0), so a scalar that is
    // nonzero before the loop and *only* `+=`-mutated stays nonzero on every
    // iteration — keep it.  Any other assign op (`=`, `-=`, `*=`, …) can reach
    // 0, so drop.  Covers `var p: usize = 1; while (…) { …a[p-1]…; p += 1; }`.
    var t = first;
    while (t < last) : (t += 1) {
        if (tags[t] != .identifier) continue;
        if (!isAssignOp(tags[t + 1])) continue;
        if (tags[t + 1] != .plus_equal) st.forgetScalar(tree.tokenSlice(t));
    }
    try dropContainersMutatedInTokens(try o.scan(), first, last, st);
    try dropFieldScalar(o, first, last, st);
}

fn isFieldScalarQuery(o: *const Oracle) bool {
    return o.query == .nonzero_scalar and std.mem.indexOfScalar(u8, o.target, '.') != null;
}

/// Forget the scalar target when [first,last] may write it some other way
/// than by assigning its name, which the statement walk follows itself.
fn dropFieldScalar(o: *Oracle, first: Ast.TokenIndex, last: Ast.TokenIndex, st: *State) error{OutOfMemory}!void {
    if (o.query != .nonzero_scalar or !st.scalars.contains(o.target)) return;
    const dropped = if (isFieldScalarQuery(o))
        returnedCallIn(o.tree, first, last + 1) or
            (try mutationIn(try o.scan(), first, last, o.target, .scalar)).mayShrink()
    else
        aliasedOrDestructured(o.tree, first, last, o.target);
    if (dropped) st.forgetScalar(o.target);
}

/// Is local `name` address-taken or a destructure target in [first,last]?
fn aliasedOrDestructured(tree: *const Ast, first: Ast.TokenIndex, last: Ast.TokenIndex, name: []const u8) bool {
    const tags = tree.tokens.items(.tag);
    var t = first;
    while (t <= last) : (t += 1) {
        if (tags[t] != .identifier or tags[t - 1] == .period or !std.mem.eql(u8, tree.tokenSlice(t), name)) continue;
        if (addressTakenAt(tags, first, t) and !isElementAddress(tree, t, last)) return true;
        if (tags[t + 1] == .comma and isDestructureTarget(tags, t + 1)) return true;
    }
    return false;
}

/// Is the `,` at `comma` between two targets of `a, b = …`?
fn isDestructureTarget(tags: []const std.zig.Token.Tag, comma: Ast.TokenIndex) bool {
    var depth: u32 = 0;
    var t = comma;
    while (t < tags.len) : (t += 1) switch (tags[t]) {
        .l_paren, .l_bracket, .l_brace => depth += 1,
        .r_paren, .r_bracket, .r_brace => {
            if (depth == 0) return false;
            depth -= 1;
        },
        .equal => if (depth == 0) return true,
        .semicolon, .equal_angle_bracket_right => if (depth == 0) return false,
        else => {},
    };
    return false;
}

/// What a token range can do to the length of a container.
pub const Mutation = union(enum) {
    none,
    /// Removes at most this many elements.
    removes: u64,
    /// Adds elements: the length does not go down.
    grows,
    /// Anything else: the new length is unknown.
    unknown,

    /// May the length be lower afterwards?
    pub fn mayShrink(self: Mutation) bool {
        return self == .removes or self == .unknown;
    }
    fn then(a: Mutation, b: Mutation) Mutation {
        if (a == .none) return b;
        if (b == .none) return a;
        if (a == .unknown or b == .unknown) return .unknown;
        if (a == .removes and b == .removes) return .{ .removes = a.removes +| b.removes };
        if (a == .grows and b == .grows) return .grows;
        return .unknown;
    }
};

const Method = enum { removes_one, shrinks, grows };

const methods: std.StaticStringMap(Method) = .initComptime(.{
    .{ "pop", .removes_one },                   .{ "popOrNull", .removes_one },
    .{ "popFirst", .removes_one },              .{ "popLast", .removes_one },
    .{ "popMin", .removes_one },                .{ "popMax", .removes_one },
    .{ "orderedRemove", .removes_one },         .{ "swapRemove", .removes_one },
    .{ "remove", .removes_one },                .{ "removeOrNull", .removes_one },
    .{ "removeIndex", .removes_one },           .{ "removeMin", .removes_one },
    .{ "removeMax", .removes_one },
    .{ "popIndex", .removes_one },
    .{ "shrinkAndFreePrecise", .shrinks },      .{ "shrinkToLen", .shrinks },
    .{ "shrinkToLenSentinel", .shrinks },       .{ "replaceRangeBounded", .shrinks },
    .{ "toOwnedSliceAssert", .shrinks },        .{ "toOwnedSliceSentinelAssert", .shrinks },
    .{ "orderedRemoveMany", .shrinks },         .{ "resize", .shrinks },
    .{ "shrinkAndFree", .shrinks },             .{ "shrinkRetainingCapacity", .shrinks },
    .{ "clear", .shrinks },                     .{ "clearRetainingCapacity", .shrinks },
    .{ "clearAndFree", .shrinks },              .{ "replaceRange", .shrinks },
    .{ "replaceRangeAssumeCapacity", .shrinks }, .{ "toOwnedSlice", .shrinks },
    .{ "toOwnedSliceSentinel", .shrinks },      .{ "moveToUnmanaged", .shrinks },
    .{ "deinit", .shrinks },
    .{ "append", .grows },                      .{ "appendSlice", .grows },
    .{ "appendAssumeCapacity", .grows },        .{ "appendNTimes", .grows },
    .{ "insert", .grows },                      .{ "insertSlice", .grows },
    .{ "addOne", .grows },                      .{ "addOneAssumeCapacity", .grows },
    .{ "addManyAsArray", .grows },              .{ "addManyAsSlice", .grows },
    .{ "ensureTotalCapacity", .grows },         .{ "ensureUnusedCapacity", .grows },
    .{ "writer", .grows },
});

/// Token spans that decide which later code a shrink can reach: paths that
/// leave the function or `continue` a loop, `defer`s and loops.  Built once per file.
pub const FlowIndex = struct {
    const none = std.math.maxInt(u32);
    const Span = struct {
        first: Ast.TokenIndex,
        last: Ast.TokenIndex,
        /// First token the span applies to: past the last `break` or
        /// `continue` of a block that ends by leaving the function.
        from: Ast.TokenIndex,
        /// For a `defer`, the last token of the block that holds it.
        block_end: Ast.TokenIndex = 0,
        /// For a loop, the loop around it.
        parent: u32 = none,
        /// For a loop, the first token of its body and the last before its `else`.
        body_first: Ast.TokenIndex = 0,
        body_end: Ast.TokenIndex = 0,
        /// For a block that ends in `continue`, the loop it continues.
        loop: u32 = none,
        /// The node, for a `conditional` or `branching` span.
        node: Ast.Node.Index = .root,

        fn contains(self: Span, t: Ast.TokenIndex) bool {
            return t >= self.first and t <= self.last;
        }
    };
    /// Spans, and for each token the innermost one that applies to it.
    const Layer = struct {
        spans: std.ArrayListUnmanaged(Span) = .empty,
        of: []u32 = &.{},

        fn deinit(self: *Layer, gpa: std.mem.Allocator) void {
            self.spans.deinit(gpa);
            gpa.free(self.of);
        }

        fn at(self: *const Layer, t: Ast.TokenIndex) ?Span {
            return if (self.of[t] == none) null else self.spans.items[self.of[t]];
        }

        /// Outer spans are painted first, so inner ones overwrite them.
        fn paint(self: *Layer, gpa: std.mem.Allocator, tokens: usize) !void {
            std.mem.sort(Span, self.spans.items, {}, struct {
                fn longer(_: void, a: Span, b: Span) bool {
                    return a.last - a.first > b.last - b.first;
                }
            }.longer);
            self.of = try gpa.alloc(u32, tokens);
            @memset(self.of, none);
            for (self.spans.items, 0..) |*span, i| {
                span.parent = self.of[span.first];
                @memset(self.of[span.from .. span.last + 1], @intCast(i));
            }
        }
    };

    /// `return`, `errdefer`, and blocks that end by leaving the function.
    leaving: Layer = .{},
    defers: Layer = .{},
    loops: Layer = .{},
    /// Blocks that end in a `continue` of a loop.
    continuing: Layer = .{},
    /// Parts of a statement that need not run when it does.
    conditional: Layer = .{},
    /// Nodes that change what is known inside an expression.
    branching: Layer = .{},
    /// Filled on demand by `isFixedArray`.
    arrays: *ArrayCache,

    pub fn deinit(self: *FlowIndex, gpa: std.mem.Allocator) void {
        self.leaving.deinit(gpa);
        self.defers.deinit(gpa);
        self.loops.deinit(gpa);
        self.continuing.deinit(gpa);
        self.conditional.deinit(gpa);
        self.branching.deinit(gpa);
        self.arrays.arena.deinit();
        gpa.destroy(self.arrays);
    }

    pub fn build(gpa: std.mem.Allocator, tree: *const Ast) error{OutOfMemory}!FlowIndex {
        const arrays = try gpa.create(ArrayCache);
        arrays.* = .{ .arena = .init(gpa) };
        var out: FlowIndex = .{ .arrays = arrays };
        errdefer out.deinit(gpa);
        var i: u32 = 1;
        while (i < tree.nodes.len) : (i += 1) {
            const node: Ast.Node.Index = @enumFromInt(i);
            switch (tree.nodeTag(node)) {
                .@"return", .@"errdefer" => try out.addLeaving(gpa, tree, spanOf(tree, node)),
                .@"while", .while_simple, .while_cont, .@"for", .for_simple => {
                    var loop = spanOf(tree, node);
                    const body = if (tree.fullWhile(node)) |w| w.ast.then_expr else tree.fullFor(node).?.ast.then_expr;
                    loop.body_first = tree.firstToken(body);
                    loop.body_end = tree.lastToken(body);
                    try out.loops.spans.append(gpa, loop);
                },
                .block, .block_semicolon, .block_two, .block_two_semicolon => try out.addBlock(gpa, tree, node),
                else => {},
            }
            try out.addBranches(gpa, tree, node);
        }
        try out.conditional.paint(gpa, tree.tokens.len);
        try out.branching.paint(gpa, tree.tokens.len);
        try out.leaving.paint(gpa, tree.tokens.len);
        try out.defers.paint(gpa, tree.tokens.len);
        try out.loops.paint(gpa, tree.tokens.len);
        out.resolveContinues(tree);
        try out.continuing.paint(gpa, tree.tokens.len);
        return out;
    }

    fn spanOf(tree: *const Ast, node: Ast.Node.Index) Span {
        const first = tree.firstToken(node);
        return .{ .first = first, .last = tree.lastToken(node), .from = first };
    }

    fn addBranches(self: *FlowIndex, gpa: std.mem.Allocator, tree: *const Ast, node: Ast.Node.Index) !void {
        switch (tree.nodeTag(node)) {
            .bool_and, .bool_or => {
                try addSpan(&self.conditional, gpa, tree, tree.nodeData(node).node_and_node[1]);
                try addSpan(&self.branching, gpa, tree, node);
            },
            .@"orelse", .@"catch" => {
                const rhs = tree.nodeData(node).node_and_node[1];
                try addSpan(&self.conditional, gpa, tree, rhs);
                try addSpan(&self.branching, gpa, tree, rhs);
            },
            .@"if", .if_simple => {
                const full = tree.fullIf(node).?;
                try addSpan(&self.conditional, gpa, tree, full.ast.then_expr);
                if (full.ast.else_expr.unwrap()) |e| try addSpan(&self.conditional, gpa, tree, e);
                try addSpan(&self.branching, gpa, tree, node);
            },
            .@"switch", .switch_comma => {
                for (tree.fullSwitch(node).?.ast.cases) |case| try addSpan(&self.conditional, gpa, tree, case);
                try addSpan(&self.branching, gpa, tree, node);
            },
            .@"while", .while_simple, .while_cont => {
                const full = tree.fullWhile(node).?;
                try addSpan(&self.conditional, gpa, tree, full.ast.then_expr);
                if (full.ast.cont_expr.unwrap()) |e| try addSpan(&self.conditional, gpa, tree, e);
                if (full.ast.else_expr.unwrap()) |e| try addSpan(&self.conditional, gpa, tree, e);
                try addSpan(&self.branching, gpa, tree, node);
            },
            .@"for", .for_simple => {
                const full = tree.fullFor(node).?;
                try addSpan(&self.conditional, gpa, tree, full.ast.then_expr);
                if (full.ast.else_expr.unwrap()) |e| try addSpan(&self.conditional, gpa, tree, e);
                try addSpan(&self.branching, gpa, tree, node);
            },
            .block, .block_semicolon, .block_two, .block_two_semicolon => {
                try addSpan(&self.conditional, gpa, tree, node);
                try addSpan(&self.branching, gpa, tree, node);
            },
            .@"defer", .@"errdefer", .fn_decl => try addSpan(&self.conditional, gpa, tree, node),
            else => {},
        }
    }

    fn addSpan(layer: *Layer, gpa: std.mem.Allocator, tree: *const Ast, node: Ast.Node.Index) !void {
        var span = spanOf(tree, node);
        span.node = node;
        try layer.spans.append(gpa, span);
    }

    fn addBlock(self: *FlowIndex, gpa: std.mem.Allocator, tree: *const Ast, node: Ast.Node.Index) !void {
        var buf: [2]Ast.Node.Index = undefined;
        const stmts = blockStmts(tree, node, &buf);
        if (stmts.len == 0) return;
        const span = spanOf(tree, node);
        for (stmts) |stmt| {
            if (tree.nodeTag(stmt) != .@"defer") continue;
            var deferred = spanOf(tree, stmt);
            deferred.block_end = span.last;
            try self.defers.spans.append(gpa, deferred);
        }
        const end = stmts[stmts.len - 1];
        switch (tree.nodeTag(end)) {
            .@"continue" => {
                // Only a `continue` of a switch takes an operand.  One inside
                // the operand may continue a loop, so it names no block here.
                if (tree.nodeData(end).opt_token_and_opt_node[1] != .none) return;
                const out = pastLastJump(tree, span, tree.firstToken(end));
                return self.continuing.spans.append(gpa, out);
            },
            .@"return", .unreachable_literal => {},
            .builtin_call_two, .builtin_call_two_comma => {
                if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(end)), "@panic")) return;
            },
            else => return,
        }
        try self.addLeaving(gpa, tree, span);
    }

    fn addLeaving(self: *FlowIndex, gpa: std.mem.Allocator, tree: *const Ast, span: Span) !void {
        try self.leaving.spans.append(gpa, pastLastJump(tree, span, span.last));
    }

    /// A `break` or `continue` before `end` may take what was written before
    /// it somewhere else in the function.
    fn pastLastJump(tree: *const Ast, span: Span, end: Ast.TokenIndex) Span {
        var out = span;
        var t = span.first;
        while (t < end) : (t += 1) switch (tree.tokenTag(t)) {
            .keyword_break, .keyword_continue => out.from = t + 1,
            else => {},
        };
        return out;
    }

    /// Give each `continuing` block the loop its last `continue` names, and
    /// drop those that continue a `switch`.
    fn resolveContinues(self: *FlowIndex, tree: *const Ast) void {
        var i: usize = 0;
        while (i < self.continuing.spans.items.len) {
            const span = &self.continuing.spans.items[i];
            var t = span.last;
            while (tree.tokenTag(t) != .keyword_continue) t -= 1;
            const labeled = tree.tokenTag(t + 1) == .colon;
            var loop = self.loops.of[span.first];
            while (labeled and loop != none) : (loop = self.loops.spans.items[loop].parent) {
                const first = self.loops.spans.items[loop].first;
                if (tree.tokenTag(first) == .identifier and
                    std.mem.eql(u8, tree.tokenSlice(first), tree.tokenSlice(t + 2))) break;
            }
            if (loop == none) {
                _ = self.continuing.spans.swapRemove(i);
                continue;
            }
            span.loop = loop;
            i += 1;
        }
    }

    /// Is `path`, as written at `at`, declared as an array `[N]T`, or a
    /// pointer to one?  Its length cannot change.  A name is looked up in the
    /// function around `body`, then among the container declarations.  A field
    /// (`s.buf`) is looked up in the struct that the declared type of `s`
    /// names, in this file, taking the declarations of `s` in scope at `at`.
    fn isFixedArray(
        self: *const FlowIndex,
        tree: *const Ast,
        body: Ast.Node.Index,
        path: []const u8,
        at: Ast.TokenIndex,
    ) error{OutOfMemory}!bool {
        const arena = self.arrays.arena.allocator();
        const function = try self.arrays.functions.getOrPut(arena, body);
        if (!function.found_existing) function.value_ptr.* = .empty;
        const entry = function.value_ptr.get(path) orelse new: {
            const made = try arrayEntry(arena, tree, body, path);
            try function.value_ptr.put(arena, try arena.dupe(u8, path), made);
            break :new made;
        };
        switch (entry) {
            .name => |array| return array,
            .field => |decls| {
                var out = false;
                for (decls) |decl| {
                    if (decl.at >= at) break;
                    if (at > decl.end) continue;
                    if (!decl.array) return false;
                    out = true;
                }
                return out;
            },
        }
    }

    /// Is `t` on a path that leaves the function without reaching `use`?
    fn leavesBefore(self: *const FlowIndex, t: Ast.TokenIndex, use: Ast.TokenIndex) bool {
        const span = self.leaving.at(t) orelse return false;
        return !span.contains(use);
    }

    /// When `t` is on a path that continues a loop holding `use` outside that
    /// path: the loop.  What is written at `t` gets to `use` only through the
    /// loop's next pass.  A `defer` runs on the `continue` itself, the condition
    /// and continue expression run right after it and the loop's `else` may
    /// follow it, so a `use` inside any of them does not count.
    fn continuesPast(self: *const FlowIndex, t: Ast.TokenIndex, use: Ast.TokenIndex) ?Span {
        const span = self.continuing.at(t) orelse return null;
        const loop = self.loops.spans.items[span.loop];
        if (span.contains(use) or !loop.contains(use) or use < loop.body_first or use > loop.body_end) return null;
        if (self.defers.at(use) != null) return null;
        return loop;
    }

    /// Has what is written at `t` run by the time `use`, further on, runs?
    fn reaches(self: *const FlowIndex, t: Ast.TokenIndex, use: Ast.TokenIndex) bool {
        if (self.leavesBefore(t, use)) return false;
        var deferred = self.defers.at(t);
        while (deferred) |d| : (deferred = self.defers.at(d.block_end)) {
            if (use <= d.last) return true;
            // Still pending: its block has not ended.
            if (use <= d.block_end) return false;
        }
        return true;
    }
};

fn flowIndexOf(cache: *file_cache_mod.FileCache, tree: *const Ast) error{OutOfMemory}!*const FlowIndex {
    if (cache.flow_index == null) cache.flow_index = try FlowIndex.build(cache.gpa, tree);
    return &cache.flow_index.?;
}

/// Is the write at `t` inside a `defer` or `errdefer` that has not run by the
/// time `use`, further on, runs after the check at `from`?  An `errdefer`
/// runs only on the way out of the function.  A `defer` in a loop, or in a
/// labeled `switch` that continues itself, has run by the next pass if that
/// starts after `from`.
pub fn writeStillDeferred(
    cache: *file_cache_mod.FileCache,
    tree: *const Ast,
    from: Ast.TokenIndex,
    t: Ast.TokenIndex,
    use: Ast.TokenIndex,
) bool {
    // Without the index, take the write to have run.
    const index = flowIndexOf(cache, tree) catch return false;
    if (index.leaving.at(t)) |span| {
        if (tree.tokenTag(span.first) == .keyword_errdefer and !span.contains(use)) return true;
    }
    var deferred = index.defers.at(t);
    while (deferred) |d| : (deferred = index.defers.at(d.block_end)) {
        // The use is in the deferred code, after the write.
        if (use <= d.last) return false;
        if (use > d.block_end) continue;
        if (inContinuedSwitch(tree, from, d.first)) return false;
        var loop = index.loops.at(d.first);
        while (loop) |span| {
            if (span.contains(use)) return span.first < from;
            loop = if (span.parent == FlowIndex.none) null else index.loops.spans.items[span.parent];
        }
        return true;
    }
    return false;
}

/// What a mutation check needs to know about where it is asked from.
const Scan = struct {
    tree: *const Ast,
    index: *const FlowIndex,
    body: Ast.Node.Index,
    use: Ast.TokenIndex,
};

/// What a path is asked about: the length of a container, or the value of an
/// integer.  An integer passed on by value is only a copy.
pub const Kind = enum { container, scalar };

/// What [first,last] does to `path` ("arr", "self.items").  Every use of it or
/// of a parent of it counts unless it is understood to leave it alone (see
/// `useEffect`).  Paths that leave before the use do not count, nor does a
/// `continue` path when the range is inside the loop it continues.
fn mutationIn(
    scan: Scan,
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
    path: []const u8,
    kind: Kind,
) error{OutOfMemory}!Mutation {
    const tree = scan.tree;
    const tags = tree.tokens.items(.tag);
    var out: Mutation = .none;
    var loops = false;
    var t = first;
    while (t <= last) : (t += 1) {
        if (tags[t] == .keyword_for or tags[t] == .keyword_while) loops = true;
        if (tags[t] == .keyword_continue and continuesSwitch(tree, first, t)) loops = true;
        // `other.self = …` does not write `self`.
        if (t > 0 and tags[t - 1] == .period) continue;
        if (scan.index.leavesBefore(t, scan.use)) continue;
        if (scan.index.continuesPast(t, scan.use)) |loop| if (first > loop.first) continue;
        var end: usize = 0;
        while (end < path.len) {
            end = std.mem.indexOfScalarPos(u8, path, end + 1, '.') orelse path.len;
            const after = matchPathTokens(tree, t, last, path[0..end]) orelse continue;
            const effect = useEffect(tree, t, after, last, end == path.len, kind);
            if (effect == .none) continue;
            // The length of an array is part of its type.
            if (kind == .container and
                (try scan.index.isFixedArray(tree, scan.body, path, t) or
                    try scan.index.isFixedArray(tree, scan.body, path, scan.use))) continue;
            out = out.then(effect);
        }
    }
    // A removal next to a loop may be the loop's body, run any number of times.
    if (loops and out == .removes) return .unknown;
    return out;
}

/// Does the `continue` at `t` go back to a labeled `switch` that starts in
/// [first,t]?  What the switch holds may then run any number of times.
fn continuesSwitch(tree: *const Ast, first: Ast.TokenIndex, t: Ast.TokenIndex) bool {
    const tags = tree.tokens.items(.tag);
    if (tags[t + 1] != .colon) return false;
    const label = tree.tokenSlice(t + 2);
    var i = first;
    while (i + 2 < t) : (i += 1) {
        if (tags[i] == .identifier and tags[i + 1] == .colon and tags[i + 2] == .keyword_switch and
            std.mem.eql(u8, tree.tokenSlice(i), label)) return true;
    }
    return false;
}

/// Is `t` inside a labeled `switch` that starts after `from` and continues
/// itself?
fn inContinuedSwitch(tree: *const Ast, from: Ast.TokenIndex, t: Ast.TokenIndex) bool {
    const tags = tree.tokens.items(.tag);
    var i = from + 1;
    while (i + 2 < t) : (i += 1) {
        if (tags[i] != .identifier or tags[i + 1] != .colon or tags[i + 2] != .keyword_switch) continue;
        // Past the operand's parentheses, then to the closing brace.
        var j = i + 3;
        var parens: u32 = 0;
        var braces: u32 = 0;
        while (j < tags.len) : (j += 1) {
            switch (tags[j]) {
                .l_paren => parens += 1,
                .r_paren => parens -= 1,
                .l_brace => if (parens == 0) {
                    braces += 1;
                },
                .r_brace => if (parens == 0) {
                    braces -= 1;
                    if (braces == 0) break;
                },
                else => {},
            }
        }
        if (j <= t) continue;
        var c = i + 3;
        while (c < j) : (c += 1) {
            if (tags[c] == .keyword_continue and continuesSwitch(tree, i, c) and
                std.mem.eql(u8, tree.tokenSlice(c + 2), tree.tokenSlice(i))) return true;
        }
    }
    return false;
}

/// Is the path spelled by the tokens [t, after) handed to a call by pointer:
/// `f(&s)`, `f(a, &s.items)`, `f(.{ &s })`?  The callee can shrink it.
fn isPointerArgument(tags: []const std.zig.Token.Tag, t: Ast.TokenIndex, after: Ast.TokenIndex) bool {
    if (t < 2 or tags[t - 1] != .ampersand) return false;
    switch (tags[after]) {
        .r_paren, .r_brace, .comma => {},
        else => return false,
    }
    // Walk out through `.{ … }` literals to the call's parenthesis.
    var i = t - 1;
    while (i > 0) {
        switch (tags[i - 1]) {
            .l_paren, .l_brace, .comma, .equal => {},
            else => return false,
        }
        var depth: u32 = 0;
        while (i > 0) {
            i -= 1;
            switch (tags[i]) {
                .r_paren, .r_brace, .r_bracket => depth += 1,
                .l_paren, .l_brace, .l_bracket => {
                    if (depth == 0) break;
                    depth -= 1;
                },
                else => {},
            }
        }
        if (i == 0) return false;
        switch (tags[i]) {
            .l_paren => return switch (tags[i - 1]) {
                .keyword_if, .keyword_for, .keyword_while, .keyword_switch => false,
                else => true,
            },
            .l_brace => {
                if (i < 2 or tags[i - 1] != .period) return false;
                i -= 1;
            },
            else => return false,
        }
    }
    return false;
}

/// What the declarations say about one path in one function, read once.
const ArrayCache = struct {
    arena: std.heap.ArenaAllocator,
    functions: std.AutoHashMapUnmanaged(Ast.Node.Index, std.StringHashMapUnmanaged(Entry)) = .empty,

    const Entry = union(enum) {
        /// A name: the same answer wherever it is written.
        name: bool,
        /// A field: the declarations of its root, in token order.
        field: []const Decl,
    };

    const Decl = struct {
        at: Ast.TokenIndex,
        /// The `}` that ends the block around it.
        end: Ast.TokenIndex,
        /// Does its type give the field as an array?
        array: bool,
    };
};

/// `ArrayCache.Entry` for `path` in the function around `body`.
fn arrayEntry(
    arena: std.mem.Allocator,
    tree: *const Ast,
    body: Ast.Node.Index,
    path: []const u8,
) error{OutOfMemory}!ArrayCache.Entry {
    var fn_first = tree.firstToken(body);
    while (fn_first > 0 and tree.tokenTag(fn_first) != .keyword_fn) fn_first -= 1;
    const fn_last = tree.lastToken(body);
    const dot = std.mem.indexOfScalar(u8, path, '.') orelse return .{
        .name = arrayDecls(tree, fn_first, fn_last, path) orelse containerDeclIsArray(tree, path),
    };
    const root = path[0..dot];
    const field = path[dot + 1 ..];
    if (std.mem.indexOfScalar(u8, field, '.') != null) return .{ .name = false };

    const tags = tree.tokens.items(.tag);
    var decls: std.ArrayListUnmanaged(ArrayCache.Decl) = .empty;
    // The declarations whose block is still open, and how deep each is.
    var open: std.ArrayListUnmanaged(struct { decl: usize, depth: i32 }) = .empty;
    var types: std.StringHashMapUnmanaged(bool) = .empty;
    var depth: i32 = 0;
    var t = fn_first;
    while (t < fn_last) : (t += 1) {
        switch (tags[t]) {
            .l_brace => depth += 1,
            .r_brace => {
                depth -= 1;
                while (open.items.len > 0 and open.items[open.items.len - 1].depth > depth) {
                    decls.items[open.pop().?.decl].end = t;
                }
            },
            .identifier => {
                if (tags[t + 1] != .colon or !std.mem.eql(u8, tree.tokenSlice(t), root)) continue;
                switch (tags[t + 2]) {
                    // A label, not a declaration.
                    .l_brace, .keyword_while, .keyword_for, .keyword_switch, .keyword_inline => continue,
                    else => {},
                }
                var array = false;
                if (typeNameAt(tree, t + 2)) |type_name| {
                    const known = try types.getOrPut(arena, type_name);
                    if (!known.found_existing) known.value_ptr.* = fieldIsArray(tree, body, type_name, field);
                    array = known.value_ptr.*;
                }
                try open.append(arena, .{ .decl = decls.items.len, .depth = depth });
                try decls.append(arena, .{ .at = t, .end = std.math.maxInt(Ast.TokenIndex), .array = array });
            },
            else => {},
        }
    }
    return .{ .field = decls.items };
}

/// `T` of a type written `T`, `*T` or `*const T` from `at`.
fn typeNameAt(tree: *const Ast, at: Ast.TokenIndex) ?[]const u8 {
    const tags = tree.tokens.items(.tag);
    var t = at;
    if (tags[t] == .asterisk) t += 1;
    if (tags[t] == .keyword_const) t += 1;
    return if (tags[t] == .identifier and tags[t + 1] != .period) tree.tokenSlice(t) else null;
}

/// Does every struct that `type_name` can mean here have `field` as an array?
fn fieldIsArray(tree: *const Ast, body: Ast.Node.Index, type_name: []const u8, field: []const u8) bool {
    var out: ?bool = null;
    const self_name = std.mem.eql(u8, type_name, "Self");
    var i: u32 = 0;
    while (i < tree.nodes.len) : (i += 1) {
        const node: Ast.Node.Index = @enumFromInt(i);
        var buf: [2]Ast.Node.Index = undefined;
        const container = tree.fullContainerDecl(&buf, node) orelse continue;
        if (self_name) {
            // The containers around the function.
            if (node != .root and (tree.firstToken(node) > tree.firstToken(body) or
                tree.lastToken(node) < tree.lastToken(body))) continue;
        } else {
            const first = tree.firstToken(node);
            if (node == .root or first < 2 or !std.mem.eql(u8, tree.tokenSlice(first - 2), type_name)) continue;
        }
        for (container.ast.members) |member| {
            const decl = tree.fullContainerField(member) orelse continue;
            if (!std.mem.eql(u8, tree.tokenSlice(decl.ast.main_token), field)) continue;
            var type_node = decl.ast.type_expr.unwrap() orelse return false;
            if (tree.fullPtrType(type_node)) |pointer| {
                if (pointer.size != .one) return false;
                type_node = pointer.ast.child_type;
            }
            switch (tree.nodeTag(type_node)) {
                .array_type, .array_type_sentinel => out = true,
                else => return false,
            }
        }
    }
    return out orelse false;
}

/// Are the container-level declarations of `name` arrays (and is there one)?
fn containerDeclIsArray(tree: *const Ast, name: []const u8) bool {
    var out = false;
    var i: u32 = 0;
    while (i < tree.nodes.len) : (i += 1) {
        const node: Ast.Node.Index = @enumFromInt(i);
        var buf: [2]Ast.Node.Index = undefined;
        const container = tree.fullContainerDecl(&buf, node) orelse continue;
        for (container.ast.members) |member| {
            const decl = tree.fullVarDecl(member) orelse continue;
            if (!std.mem.eql(u8, tree.tokenSlice(decl.ast.mut_token + 1), name)) continue;
            if (!(arrayDecls(tree, decl.ast.mut_token, tree.lastToken(member), name) orelse false)) return false;
            out = true;
        }
    }
    return out;
}

/// Are all declarations of `name` in [first,last] arrays?  Null when none.
fn arrayDecls(tree: *const Ast, first: Ast.TokenIndex, last: Ast.TokenIndex, name: []const u8) ?bool {
    const tags = tree.tokens.items(.tag);
    var out: ?bool = null;
    var t = first;
    while (t < last) : (t += 1) {
        if (tags[t] != .identifier or !std.mem.eql(u8, tree.tokenSlice(t), name)) continue;
        const declared = t > 0 and (tags[t - 1] == .keyword_var or tags[t - 1] == .keyword_const);
        var at = t + 2;
        if (tags[t + 1] == .colon) {
            // `name: *const [4]u8`
            if (at < last and tags[at] == .asterisk) at += 1;
            if (at < last and tags[at] == .keyword_const) at += 1;
        } else if (!(declared and tags[t + 1] == .equal)) {
            // A capture declares the name too.
            if (t > 0 and (tags[t - 1] == .pipe or (tags[t - 1] == .asterisk and t > 1 and tags[t - 2] == .pipe))) return false;
            continue;
        }
        const array = if (tags[t + 1] == .equal and tags[at] == .identifier)
            breaksWithArray(tree, at, last)
        else
            // Not `[]T`, `[*]T` or `[:0]T`.
            at < last and tags[at] == .l_bracket and tags[at + 1] != .r_bracket and
                tags[at + 1] != .asterisk and tags[at + 1] != .colon;
        if (!array) return false;
        out = true;
    }
    return out;
}

/// Is `label` the start of `label: { … break :label x; }` with every such `x`
/// an array declared in the block?
fn breaksWithArray(tree: *const Ast, label: Ast.TokenIndex, last: Ast.TokenIndex) bool {
    const tags = tree.tokens.items(.tag);
    if (label + 2 >= last or tags[label + 1] != .colon or tags[label + 2] != .l_brace) return false;
    const end = deferEnd(tree, label + 1, last);
    var found = false;
    var t = label + 3;
    while (t + 3 < end) : (t += 1) {
        if (tags[t] != .keyword_break or tags[t + 1] != .colon or
            !std.mem.eql(u8, tree.tokenSlice(t + 2), tree.tokenSlice(label))) continue;
        if (tags[t + 3] != .identifier or tags[t + 4] != .semicolon) return false;
        if (!(arrayDecls(tree, label + 3, end, tree.tokenSlice(t + 3)) orelse false)) return false;
        found = true;
    }
    return found;
}

/// Methods that only read what they are called on.
const reading_methods: std.StaticStringMap(void) = .initComptime(.{
    .{"contains"}, .{"count"},         .{"getLast"}, .{"getLastOrNull"},
    .{"isEmpty"},  .{"constSlice"},    .{"sort"},    .{"reverse"},
    .{"empty"},
});

/// What the use of the path (or a parent of it, when not `whole`) spelled by
/// the tokens [t, after) can do to it.  Deny by default: a use not listed here
/// is `.unknown`.  An assignment counts only when its operator is in the range,
/// which ends at `last`: the target of `c.n = c.items[c.n - 1]` is stored after
/// the right side has run.
fn useEffect(
    tree: *const Ast,
    t: Ast.TokenIndex,
    after: Ast.TokenIndex,
    last: Ast.TokenIndex,
    whole: bool,
    kind: Kind,
) Mutation {
    const tags = tree.tokens.items(.tag);
    // A use is inside a function body.
    std.debug.assert(t > 0);
    const before = tags[t - 1];
    switch (before) {
        // `var x = …` declares `x`.
        .keyword_var, .keyword_const => return .none,
        else => {},
    }
    // A capture declares a new binding.
    if (tags[after] == .pipe and (before == .pipe or before == .comma or before == .asterisk)) return .none;
    const address = addressTakenAt(tags, 0, t);
    if (address and isPointerArgument(tags, t, after)) return .unknown;

    // Follow `.field`, `.*` and `.?` to what is done with the result.
    var i = after;
    while (true) {
        switch (tags[i]) {
            // An element or a slice of it: the length stays.
            .l_bracket => return .none,
            .period_asterisk => i += 1,
            .period => {
                if (tags[i + 1] == .question_mark) {
                    i += 2;
                    continue;
                }
                if (tags[i + 1] != .identifier) return .unknown;
                const member = tree.tokenSlice(i + 1);
                if (tags[i + 2] == .l_paren) {
                    if (methods.get(member)) |method| return switch (method) {
                        .removes_one => .{ .removes = 1 },
                        .shrinks => .unknown,
                        // Growing a parent says nothing about this path.
                        .grows => if (whole) .grows else .none,
                    };
                    return if (reading_methods.has(member)) .none else .unknown;
                }
                if (i == after) {
                    // Another field of the parent.  The field the path goes on
                    // to is matched as a longer prefix.
                    if (!whole) return .none;
                    if (std.mem.eql(u8, member, "len") and i + 2 <= last and isAssignOp(tags[i + 2]))
                        return lengthWrite(tree, i + 2);
                }
                i += 2;
            },
            else => break,
        }
    }

    const written = i <= last and isAssignOp(tags[i]);
    // `+=` cannot lower an unsigned integer: it panics instead of wrapping.
    if (written) return if (tags[i] == .plus_equal) .grows else .unknown;
    // The range stops before the operator of an assignment to the path.
    if (isAssignOp(tags[i])) return .none;
    if (address) return .unknown;
    if (tags[i] == .comma and isDestructureTarget(tags, i)) return .unknown;
    // What was followed to here is a copy of a field.
    if (i != after) return .none;
    if (kind == .scalar and whole) return .none;
    switch (tags[i]) {
        .equal_equal, .bang_equal, .angle_bracket_left, .angle_bracket_right, .angle_bracket_left_equal,
        .angle_bracket_right_equal, .keyword_and, .keyword_or, .plus, .minus, .asterisk, .slash, .percent,
        .plus_plus,
        => return .none,
        // A label or a field declared with the same name.
        .colon => switch (before) {
            .l_brace, .r_brace, .comma, .semicolon, .l_paren => return .none,
            else => {},
        },
        else => {},
    }
    switch (before) {
        .keyword_return, .l_bracket, .ellipsis2, .equal_equal, .bang_equal, .angle_bracket_left,
        .angle_bracket_right, .angle_bracket_left_equal, .angle_bracket_right_equal, .plus, .minus,
        .keyword_and, .keyword_or, .bang, .plus_plus,
        => return .none,
        // `_ = x;`
        .equal => if (std.mem.eql(u8, tree.tokenSlice(t - 2), "_")) return .none,
        else => {},
    }
    if (readByParentheses(tree, t, whole)) return .none;
    // A slice passed on by value keeps its length here.
    if (whole and isValueSlice(tree, t)) return .none;
    return .unknown;
}

/// `c.len = …`, `c.len += …`, `c.len -= …`, with the operator at `op`.
fn lengthWrite(tree: *const Ast, op: Ast.TokenIndex) Mutation {
    const tags = tree.tokens.items(.tag);
    if (tags[op] == .plus_equal) return .grows;
    if (tags[op] != .minus_equal or tags[op + 1] != .number_literal) return .unknown;
    // Only a literal that is the whole subtrahend: not `1 + k`.
    switch (tags[op + 2]) {
        .semicolon, .comma, .r_paren, .r_brace, .keyword_else => {},
        else => return .unknown,
    }
    const k = std.fmt.parseInt(u64, tree.tokenSlice(op + 1), 0) catch return .unknown;
    return .{ .removes = k };
}

/// Is `t` directly inside the parentheses of an `if`, `while`, `for`, `switch`
/// or `@TypeOf`, with no capture that could write it?
fn readByParentheses(tree: *const Ast, t: Ast.TokenIndex, whole: bool) bool {
    const tags = tree.tokens.items(.tag);
    var depth: u32 = 0;
    var i = t;
    while (i > 0) {
        i -= 1;
        switch (tags[i]) {
            .r_paren, .r_bracket, .r_brace => depth += 1,
            .l_bracket, .l_brace => {
                if (depth == 0) return false;
                depth -= 1;
            },
            .l_paren => {
                if (depth != 0) {
                    depth -= 1;
                    continue;
                }
                if (i == 0) return false;
                switch (tags[i - 1]) {
                    // Elements are captured, not the container.
                    .keyword_for => return true,
                    .keyword_if, .keyword_while, .keyword_switch => {
                        const close = matchingParenToken(tree, i) orelse return false;
                        if (tags[close + 1] != .pipe) return true;
                        return whole and tags[close + 2] != .asterisk;
                    },
                    .builtin => return std.mem.eql(u8, tree.tokenSlice(i - 1), "@TypeOf"),
                    else => return false,
                }
            },
            .semicolon => if (depth == 0) return false,
            else => {},
        }
    }
    return false;
}

/// Is the bare name at `t` bound to a slice or array that handing it on cannot
/// shorten: declared `[]T` or `[N]T`, or a `const`, parameter or capture that
/// is not a pointer?  A local of an unknown `var` type, a global or a field is
/// not taken to be one.
fn isValueSlice(tree: *const Ast, t: Ast.TokenIndex) bool {
    const tags = tree.tokens.items(.tag);
    std.debug.assert(t > 0);
    if (tags[t - 1] == .period) return false;
    const name = tree.tokenSlice(t);
    // Search backwards for the declaration in scope: skip blocks that closed.
    var depth: u32 = 0;
    var i = t;
    while (i > 1) {
        i -= 1;
        switch (tags[i]) {
            .r_brace => depth += 1,
            .l_brace => depth -|= 1,
            .keyword_fn => if (tags[i + 1] == .identifier) return false,
            .identifier => {
                if (!std.mem.eql(u8, tree.tokenSlice(i), name)) continue;
                const before = tags[i - 1];
                if (depth == 0 and (before == .keyword_const or before == .keyword_var)) {
                    if (tags[i + 1] == .colon) return isValueType(tree, i + 2, before == .keyword_const);
                    if (before != .keyword_const) return false;
                    // `const a, const b = …;`
                    return tags[i + 1] == .comma or (tags[i + 1] == .equal and tags[i + 2] != .ampersand);
                }
                // A capture.
                if (before == .pipe and (tags[i + 1] == .pipe or tags[i + 1] == .comma)) return true;
                if (before == .asterisk and tags[i - 2] == .pipe) return false;
                // A parameter.
                if (tags[i + 1] == .colon and (before == .l_paren or before == .comma or
                    before == .keyword_comptime or before == .keyword_noalias or before == .doc_comment))
                    return isValueType(tree, i + 2, true);
            },
            else => {},
        }
    }
    return false;
}

/// Is the type written at `at` one whose length a copy cannot change?  With
/// `fixed` (a `const` or parameter), also any type that is not a pointer.
fn isValueType(tree: *const Ast, at: Ast.TokenIndex, fixed: bool) bool {
    const tags = tree.tokens.items(.tag);
    var i = at;
    if (tags[i] == .question_mark) i += 1;
    return switch (tags[i]) {
        // `[]T`, `[N]T`; not the pointers `[*]T` and `[*c]T`.
        .l_bracket => tags[i + 1] != .asterisk,
        .asterisk => tags[i + 1] == .keyword_const,
        .keyword_anytype => false,
        else => fixed,
    };
}

/// Apply [first,last] to the container facts.  Removing elements lowers a
/// proven minimum length; every other mutation drops the fact.
fn applyMutations(o: *Oracle, first: Ast.TokenIndex, last: Ast.TokenIndex, st: *State) error{OutOfMemory}!void {
    try dropFieldScalar(o, first, last, st);
    if (st.containers.keys.items.len == 0 and st.aliases.items.len == 0) return;
    const scan = try o.scan();
    var i: usize = 0;
    while (i < st.containers.keys.items.len) {
        const path = st.containers.keys.items[i];
        const min = st.minLenOf(path) orelse 1;
        switch (try mutationIn(scan, first, last, path, .container)) {
            .none => {
                i += 1;
                continue;
            },
            .removes => |k| if (min > k) {
                st.dropMinLen(path);
                if (min - k >= 2) try st.setMinLen(o.gpa, path, min - k);
                i += 1;
                continue;
            },
            .grows, .unknown => {},
        }
        st.dropMinLen(path);
        _ = st.containers.keys.swapRemove(i);
    }
    try dropStaleAliases(scan, first, last, st);
}

/// A mutated container stales any `n = c.len` length snapshot.
fn dropStaleAliases(
    scan: Scan,
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
    st: *State,
) error{OutOfMemory}!void {
    var i: usize = 0;
    while (i < st.aliases.items.len) {
        if (try mutationIn(scan, first, last, st.aliases.items[i].container, .container) != .none) {
            _ = st.aliases.swapRemove(i);
        } else i += 1;
    }
}

/// Drop every fact about a container the token range mutates (used where
/// the range may run any number of times).
fn dropContainersMutatedInTokens(
    scan: Scan,
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
    st: *State,
) error{OutOfMemory}!void {
    var i: usize = 0;
    while (i < st.containers.keys.items.len) {
        if (try mutationIn(scan, first, last, st.containers.keys.items[i], .container) != .none) {
            _ = st.containers.keys.swapRemove(i);
        } else i += 1;
    }
    var m: usize = 0;
    while (m < st.min_lens.items.len) {
        if (try mutationIn(scan, first, last, st.min_lens.items[m].path, .container) != .none) {
            _ = st.min_lens.swapRemove(m);
        } else m += 1;
    }
    try dropStaleAliases(scan, first, last, st);
}

/// Where each path of one function body may shrink (a container) or be lowered
/// (an integer), by the same check the oracle uses.  The body is scanned once
/// per path, however many subscripts ask.
pub const Shrinks = struct {
    gpa: std.mem.Allocator,
    tree: *const Ast,
    cache: *file_cache_mod.FileCache,
    body: Ast.Node.Index,
    by_path: [2]std.StringHashMapUnmanaged(std.ArrayListUnmanaged(Ast.TokenIndex)) = .{ .empty, .empty },

    pub fn deinit(self: *Shrinks) void {
        for (&self.by_path) |*map| {
            var it = map.valueIterator();
            while (it.next()) |list| list.deinit(self.gpa);
            map.deinit(self.gpa);
        }
    }

    fn tokensFor(self: *Shrinks, path: []const u8, kind: Kind) error{OutOfMemory}![]const Ast.TokenIndex {
        const entry = try self.by_path[@intFromEnum(kind)].getOrPut(self.gpa, path);
        if (entry.found_existing) return entry.value_ptr.items;
        entry.value_ptr.* = .empty;
        const last = self.tree.lastToken(self.body);
        var t = self.tree.firstToken(self.body);
        while (t < last) : (t += 1) {
            if (!isShrinkAt(self.tree, t, last, path, kind)) continue;
            // A same-named variable elsewhere may hold an array.
            const index = try flowIndexOf(self.cache, self.tree);
            if (kind == .container and try index.isFixedArray(self.tree, self.body, path, t)) continue;
            try entry.value_ptr.append(self.gpa, t);
        }
        return entry.value_ptr.items;
    }

    /// The last token from which the length of `path` may have gone down by
    /// the time `use` runs, or null when it cannot have.  That is the latest
    /// shrink written before the use that reaches it, or the start of a loop
    /// that holds the use and shrinks after it (the next pass).
    pub fn lastBefore(self: *Shrinks, path: []const u8, use: Ast.TokenIndex, kind: Kind) error{OutOfMemory}!?Ast.TokenIndex {
        const shrinks = try self.tokensFor(path, kind);
        if (shrinks.len == 0) return null;
        const index = try flowIndexOf(self.cache, self.tree);
        if (kind == .container and try index.isFixedArray(self.tree, self.body, path, use)) return null;
        const split = std.sort.lowerBound(Ast.TokenIndex, shrinks, use, struct {
            fn order(at: Ast.TokenIndex, t: Ast.TokenIndex) std.math.Order {
                return std.math.order(at, t);
            }
        }.order);
        var out: ?Ast.TokenIndex = null;
        var i = split;
        while (i > 0) {
            i -= 1;
            if (!index.reaches(shrinks[i], use)) continue;
            out = shrinks[i];
            break;
        }
        for (shrinks[split..]) |t| {
            if (t == use or index.leavesBefore(t, use)) continue;
            // The innermost loop around both starts last.
            var loop = index.loops.at(use);
            while (loop) |span| {
                if (t <= span.last) {
                    if (out == null or span.first > out.?) out = span.first;
                    break;
                }
                loop = if (span.parent == FlowIndex.none) null else index.loops.spans.items[span.parent];
            }
            break;
        }
        return out;
    }
};

fn isShrinkAt(tree: *const Ast, t: Ast.TokenIndex, last: Ast.TokenIndex, path: []const u8, kind: Kind) bool {
    if (t > 0 and tree.tokenTag(t - 1) == .period) return false;
    var end: usize = 0;
    while (end < path.len) {
        end = std.mem.indexOfScalarPos(u8, path, end + 1, '.') orelse path.len;
        const after = matchPathTokens(tree, t, last, path[0..end]) orelse continue;
        if (useEffect(tree, t, after, last, end == path.len, kind).mayShrink()) return true;
    }
    return false;
}

/// If the source spelling `path` matches the contiguous token run starting at
/// `t`, return the token index just past it; else null.  Handles dotted paths
/// like "self.items" (identifier period identifier).
fn matchPathTokens(tree: *const Ast, t: Ast.TokenIndex, last: Ast.TokenIndex, path: []const u8) ?Ast.TokenIndex {
    var cur = t;
    var rest = path;
    while (rest.len > 0) {
        if (cur > last) return null;
        if (tree.tokens.items(.tag)[cur] == .identifier) {
            const slice = tree.tokenSlice(cur);
            if (!std.mem.startsWith(u8, rest, slice)) return null;
            rest = rest[slice.len..];
            cur += 1;
        } else if (rest[0] == '.') {
            if (tree.tokens.items(.tag)[cur] != .period) return null;
            rest = rest[1..];
            cur += 1;
        } else return null;
    }
    return cur;
}

fn dropContainersRootedAt(st: *State, root: []const u8) void {
    var i: usize = 0;
    while (i < st.containers.keys.items.len) {
        const p = st.containers.keys.items[i];
        // root match: p == root, or p starts with `root.`
        const rooted = std.mem.eql(u8, p, root) or
            (p.len > root.len and std.mem.startsWith(u8, p, root) and p[root.len] == '.');
        if (rooted) _ = st.containers.keys.swapRemove(i) else i += 1;
    }
}

// ── small AST predicates ────────────────────────────────────

fn identName(tree: *const Ast, node: Ast.Node.Index) ?[]const u8 {
    if (tree.nodeTag(node) != .identifier) return null;
    return tree.tokenSlice(tree.nodeMainToken(node));
}

/// For a slice expression `base[0..N]` (start literal 0, end an identifier),
/// return N's name — the slice's length equals N.  Null for non-slices,
/// non-zero starts, open-ended slices, or non-identifier ends.
fn sliceLenScalarName(o: *Oracle, node: Ast.Node.Index) ?[]const u8 {
    const tree = o.tree;
    const sl = tree.fullSlice(node) orelse return null;
    if (!isIntLiteralValue(tree, sl.ast.start, 0)) return null;
    const end = sl.ast.end.unwrap() orelse return null;
    return identName(tree, end);
}

fn isAssignOp(tag: std.zig.Token.Tag) bool {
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

fn isPositiveIntLiteral(tree: *const Ast, node: Ast.Node.Index) bool {
    if (tree.nodeTag(node) != .number_literal) return false;
    const v = std.fmt.parseInt(u64, tree.tokenSlice(tree.nodeMainToken(node)), 0) catch return false;
    return v > 0;
}

fn isIntLiteralValue(tree: *const Ast, node: Ast.Node.Index, want: u64) bool {
    if (tree.nodeTag(node) != .number_literal) return false;
    const v = std.fmt.parseInt(u64, tree.tokenSlice(tree.nodeMainToken(node)), 0) catch return false;
    return v == want;
}

/// Returns the unsigned value of a number-literal node, or null if not a literal.
fn intLiteralVal(tree: *const Ast, node: Ast.Node.Index) ?u64 {
    if (tree.nodeTag(node) != .number_literal) return null;
    return std.fmt.parseInt(u64, tree.tokenSlice(tree.nodeMainToken(node)), 0) catch null;
}

/// Source substring spanning a node (for canonical container-path keys).
fn nodeSrc(tree: *const Ast, node: Ast.Node.Index) []const u8 {
    const starts = tree.tokens.items(.start);
    const ft = tree.firstToken(node);
    const lt = tree.lastToken(node);
    const start: usize = starts[ft];
    const end: usize = starts[lt] + tree.tokenSlice(lt).len;
    return tree.source[start..end];
}

fn unwrapGrouped(tree: *const Ast, node: Ast.Node.Index) Ast.Node.Index {
    var n = node;
    while (tree.nodeTag(n) == .grouped_expression) n = tree.nodeData(n).node_and_token[0];
    return n;
}

/// True iff `node` is a pure field-access chain rooted at an identifier
/// (`self.bit_length`, `a.b.c`) — no calls, no subscripts.
fn isPureFieldPath(tree: *const Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .identifier => true,
        .field_access => isPureFieldPath(tree, tree.nodeData(node).node_and_token[0]),
        else => false,
    };
}

/// Source spelling of a pure field-access path with at least one `.`, else null.
fn fieldPathSrc(o: *Oracle, node: Ast.Node.Index) ?[]const u8 {
    const tree = o.tree;
    if (tree.nodeTag(node) != .field_access) return null;
    if (!isPureFieldPath(tree, node)) return null;
    return nodeSrc(tree, node);
}

/// Is the call argument `arg` provably non-zero in `st`?  A simple identifier is
/// looked up in the nonzero set; a field-path is matched against a value-alias
/// (`const local = path`) whose local is non-zero.
fn argProvablyNonzero(o: *Oracle, st: *const State, arg: Ast.Node.Index) bool {
    const tree = o.tree;
    if (identName(tree, arg)) |nm| return st.scalars.contains(nm);
    if (fieldPathSrc(o, arg)) |psrc| {
        if (st.scalars.contains(psrc)) return true;
        for (st.value_aliases.items) |va|
            if (std.mem.eql(u8, va.path, psrc) and st.scalars.contains(va.local)) return true;
    }
    return false;
}

/// Cross-fn: is `init` a call `callee(arg)` whose result is provably non-zero?
/// True when `callee` is an in-file single-return function whose return is
/// non-zero given its first parameter non-zero (e.g. ceil-division), AND `arg`
/// is proven non-zero at the call.  Single-argument callees only (v1).
fn callResultNonzero(o: *Oracle, init: Ast.Node.Index, st: *const State) bool {
    const tree = o.tree;
    var buf: [1]Ast.Node.Index = undefined;
    const call = tree.fullCall(&buf, init) orelse return false;
    const callee = identName(tree, call.ast.fn_expr) orelse return false;
    if (call.ast.params.len != 1) return false;
    if (!argProvablyNonzero(o, st, call.ast.params[0])) return false;
    return calleeReturnsNonzeroGivenArg(o, callee);
}

/// Every in-file function (top-level or method) named `name` has a single
/// `return EXPR` whose value is provably non-zero given its first parameter
/// non-zero.  Conservative: false if no such function is found, or ANY same-named
/// function fails (so it holds whichever overload is actually called).
fn calleeReturnsNonzeroGivenArg(o: *Oracle, name: []const u8) bool {
    const tree = o.tree;
    var found = false;
    var ni: u32 = 0;
    while (ni < tree.nodes.len) : (ni += 1) {
        const fnode: Ast.Node.Index = @enumFromInt(ni);
        if (tree.nodeTag(fnode) != .fn_decl) continue;
        const fdata = tree.nodeData(fnode).node_and_node;
        var pbuf: [1]Ast.Node.Index = undefined;
        const proto = tree.fullFnProto(&pbuf, fdata[0]) orelse continue;
        const nt = proto.name_token orelse continue;
        if (!std.mem.eql(u8, tree.tokenSlice(nt), name)) continue;
        found = true;
        const ret = fn_summary.singleReturnExpr(tree, fdata[1]) orelse return false;
        var it = proto.iterate(tree);
        const p0 = it.next() orelse return false;
        const pname = if (p0.name_token) |t| tree.tokenSlice(t) else return false;
        if (!exprNonzeroPostcond(o, ret, pname)) return false;
    }
    return found;
}

/// Is `expr` provably non-zero assuming the single parameter `pname` is non-zero?
/// Handles: positive literals, the parameter itself, unsigned addition (either
/// operand non-zero), and ceil-division `(A + C) / D` with A non-zero and
/// comptime constants `C >= D - 1` (⟹ `A + C >= D` ⟹ quotient >= 1).
fn exprNonzeroPostcond(o: *Oracle, expr: Ast.Node.Index, pname: []const u8) bool {
    const tree = o.tree;
    const e = unwrapGrouped(tree, expr);
    switch (tree.nodeTag(e)) {
        .number_literal => return isPositiveIntLiteral(tree, e),
        .identifier => return std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(e)), pname),
        .add, .add_wrap, .add_sat => {
            const d = tree.nodeData(e).node_and_node;
            return exprNonzeroPostcond(o, d[0], pname) or exprNonzeroPostcond(o, d[1], pname);
        },
        .div => {
            const d = tree.nodeData(e).node_and_node;
            const div_node = d[1];
            const num = unwrapGrouped(tree, d[0]);
            if (tree.nodeTag(num) != .add) return false;
            const ad = tree.nodeData(num).node_and_node;
            return ceilDivBase(o, ad[0], ad[1], div_node, pname) or
                ceilDivBase(o, ad[1], ad[0], div_node, pname);
        },
        else => return false,
    }
}

/// `(base + addend) / divisor` is non-zero when `base` is non-zero and
/// `addend >= divisor - 1` (⟹ `base + addend >= divisor` ⟹ quotient >= 1).
/// The bound is proven two ways: (1) comptime values `C >= D - 1`; (2) STRUCTURAL
/// — `addend` is syntactically `divisor - 1` (e.g. ceil-div idiom
/// `(x + (@bitSizeOf(T) - 1)) / @bitSizeOf(T)`), which holds for ANY value of the
/// divisor even when the engine can't evaluate it (`@bitSizeOf` isn't a literal).
fn ceilDivBase(o: *Oracle, base: Ast.Node.Index, addend: Ast.Node.Index, div_node: Ast.Node.Index, pname: []const u8) bool {
    if (!exprNonzeroPostcond(o, base, pname)) return false;
    if (comptimeValOf(o, div_node)) |dval| {
        if (dval != 0) {
            if (comptimeValOf(o, addend)) |cval| {
                if (cval + 1 >= dval) return true;
            }
        }
    }
    return addendIsDivisorMinusOne(o, addend, div_node);
}

/// True iff `addend` is syntactically `<X> - 1` where `<X>` has the same source
/// spelling as `div_node` — so `addend == divisor - 1` exactly, regardless of
/// the (possibly engine-opaque) value.
fn addendIsDivisorMinusOne(o: *Oracle, addend: Ast.Node.Index, div_node: Ast.Node.Index) bool {
    const tree = o.tree;
    const a = unwrapGrouped(tree, addend);
    if (tree.nodeTag(a) != .sub) return false;
    const sd = tree.nodeData(a).node_and_node;
    if (!isIntLiteralValue(tree, sd[1], 1)) return false;
    const left = unwrapGrouped(tree, sd[0]);
    const div = unwrapGrouped(tree, div_node);
    return std.mem.eql(u8, nodeSrc(tree, left), nodeSrc(tree, div));
}

/// Comptime value of `node` via the type engine, or null (also null without a
/// resolver — keeps the cross-fn check sound in token-only mode).
fn comptimeValOf(o: *Oracle, node: Ast.Node.Index) ?u64 {
    const cache = o.cache orelse return null;
    return cache.comptimeIntValueOf(unwrapGrouped(o.tree, node));
}

fn blockStmts(
    tree: *const Ast,
    block_node: Ast.Node.Index,
    buf: *[2]Ast.Node.Index,
) []const Ast.Node.Index {
    return switch (tree.nodeTag(block_node)) {
        .block, .block_semicolon => tree.extraDataSlice(tree.nodeData(block_node).extra_range, Ast.Node.Index),
        .block_two, .block_two_semicolon => blk: {
            const data = tree.nodeData(block_node);
            buf[0] = data.opt_node_and_opt_node[0].unwrap() orelse break :blk &.{};
            if (data.opt_node_and_opt_node[1].unwrap()) |second| {
                buf[1] = second;
                break :blk buf[0..2];
            }
            break :blk buf[0..1];
        },
        else => &.{},
    };
}

test {
    _ = @import("value_range_tests.zig");
}
