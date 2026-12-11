// ericsssan/zbc#47 — `index-minus-one-without-zero-guard` must treat a
// dominating assert / early exit that bounds the index away from zero as a
// zero guard.  Shapes from lbb00/xperf
// (packages/zperf/examples/p04_labeled_switch.zig), which had to disable the
// rule on lines such as `std.debug.assert(sp >= 2); sp -= 1; stack[sp - 1] += stack[sp];`.

const std = @import("std");
const assert = std.debug.assert;

const Op = enum { push, add, pop, halt };

// Guarded — the xperf labeled-switch interpreter shape.  Must NOT fire.
fn run(code: []const Op, stack: []u64) u64 {
    var sp: usize = 0;
    var pc: usize = 0;
    dispatch: switch (code[pc]) {
        .push => {
            stack[sp] = pc;
            sp += 1;
            pc += 1;
            continue :dispatch code[pc];
        },
        .add => {
            std.debug.assert(sp >= 2);
            sp -= 1;
            stack[sp - 1] += stack[sp]; // zbc-expect-not: index-minus-one-without-zero-guard
            pc += 1;
            continue :dispatch code[pc];
        },
        .pop => {
            assert(sp > 0);
            sp -= 1;
            pc += 1;
            continue :dispatch code[pc];
        },
        .halt => {
            std.debug.assert(sp >= 1);
            return stack[sp - 1]; // zbc-expect-not: index-minus-one-without-zero-guard
        },
    }
}

// Guarded — `assert(x != 0)` through the `const assert` alias.
fn lastNe(buf: []const u8, n: usize) u8 {
    assert(n != 0);
    return buf[n - 1]; // zbc-expect-not: index-minus-one-without-zero-guard
}

// Guarded — `std.debug.assert(x >= N)` with N > 1.
fn lastGe3(buf: []const u8, n: usize) u8 {
    std.debug.assert(n >= 3);
    return buf[n - 1]; // zbc-expect-not: index-minus-one-without-zero-guard
}

// Guarded — `if (x == 0) unreachable;` early exit.
fn lastUnreachable(buf: []const u8, n: usize) u8 {
    if (n == 0) unreachable;
    return buf[n - 1]; // zbc-expect-not: index-minus-one-without-zero-guard
}

// Guarded — `if (x == 0) continue;` early exit in a loop body.
fn sumPrev(buf: []const u8, idxs: []const usize) u64 {
    var total: u64 = 0;
    for (idxs) |i| {
        if (i == 0) continue;
        total += buf[i - 1]; // zbc-expect-not: index-minus-one-without-zero-guard
    }
    return total;
}

// Bug — no guard at all.  Should fire.
fn lastUnguarded(buf: []const u8, n: usize) u8 {
    return buf[n - 1]; // zbc-expect: index-minus-one-without-zero-guard
}

// Bug — the assert bounds a different variable.  Should fire.
fn lastOtherVar(buf: []const u8, n: usize, m: usize) u8 {
    std.debug.assert(m >= 1);
    return buf[n - 1]; // zbc-expect: index-minus-one-without-zero-guard
}

// Bug — the assert comes after the index.  Should fire.
fn lastAssertAfter(buf: []const u8, n: usize) u8 {
    const v = buf[n - 1]; // zbc-expect: index-minus-one-without-zero-guard
    std.debug.assert(n >= 1);
    return v;
}

// Bug — the assert is in the other branch, so it does not dominate.  Should fire.
fn lastOtherBranch(buf: []const u8, n: usize, flag: bool) u8 {
    if (flag) {
        std.debug.assert(n >= 1);
        return 0;
    } else {
        return buf[n - 1]; // zbc-expect: index-minus-one-without-zero-guard
    }
}

// Bug — the variable is reassigned between the assert and the index.  Should fire.
fn lastReassigned(buf: []const u8, n_in: usize, k: usize) u8 {
    var n = n_in;
    std.debug.assert(n >= 1);
    n = k;
    return buf[n - 1]; // zbc-expect: index-minus-one-without-zero-guard
}

// Bug — decremented between the assert and the index.  Should fire.
fn lastDecremented(buf: []const u8, n_in: usize) u8 {
    var n = n_in;
    assert(n > 0);
    n -= 1;
    return buf[n - 1]; // zbc-expect: index-minus-one-without-zero-guard
}

pub fn main() void {
    var stack: [8]u64 = undefined;
    _ = run(&.{ .push, .push, .add, .halt }, &stack);
    _ = lastNe("ab", 1);
    _ = lastGe3("abc", 3);
    _ = lastUnreachable("a", 1);
    _ = sumPrev("ab", &.{ 0, 1 });
    _ = lastUnguarded("a", 1);
    _ = lastOtherVar("a", 1, 1);
    _ = lastAssertAfter("a", 1);
    _ = lastOtherBranch("a", 1, false);
    _ = lastReassigned("a", 1, 1);
    _ = lastDecremented("ab", 2);
}
