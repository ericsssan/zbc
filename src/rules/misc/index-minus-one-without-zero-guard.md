# index-minus-one-without-zero-guard

**Severity:** error  
**Category:** misc / bounds  
**Tier:** 1 (token walk)

## What this checks

`buf[idx - 1]` where the subtraction `idx - 1` is not guarded against
`idx == 0`.  When `idx` is a `usize` (or any unsigned integer) and equals
zero, `idx - 1` wraps to `maxInt(usize)`, producing an out-of-bounds
index that panics in Debug/Safe builds or reads arbitrary memory in
ReleaseFast.

## Example (fires)

```zig
// BUG: pi could be 0; pi - 1 wraps to maxInt(usize)
if (npa_str[pi - 1] != '/') { ... }

// BUG: self.current could be 0; current - 1 is OOB
return self.items[self.current - 1];
```

## Fix

Add a zero-guard before the subtraction:

```zig
if (pi == 0 or npa_str[pi - 1] != '/') { ... }

// Or restructure:
if (self.current > 0) return self.items[self.current - 1];
```

A guard that dominates the subscript also counts, as long as the
variable is not reassigned in between (a constant decrement is
tracked, so a large enough bound survives it):

```zig
std.debug.assert(sp >= 2); // or assert(sp > 0) / assert(sp != 0)
sp -= 1;                   // sp >= 1 still holds
stack[sp - 1] += stack[sp];

if (n == 0) return;        // also unreachable
_ = buf[n - 1];
```

Every path to the subscript must execute the guard. If a return guard is
inside a conditional branch, a subscript reached by skipping that branch
can still warn. A loop exit or a break from a labelled block can guard
a later subscript inside its target body.

An empty-body `if (n == 0) {}` is not a guard.

An `and`/`or` guard counts where it decides whether the subscript runs
(`n > 0 and buf[n - 1]`, `n == 0 or buf[n - 1]`), not from one side of a
larger condition (`(q and n > 0) or buf[n - 1]`), and only for the same
variable or container.  A comparison with another value (`end > start and
buf[end - 1]`) counts when that value is known not to be negative: a literal,
a `.len`, a local or parameter written with an unsigned type, or a type zbc can
resolve.  `end != start` does not count.

Evaluating `c[0]` shows that `c` is not empty, so it counts for `c.len - 1` on
the paths that evaluate it:

```zig
_ = s.items[0];
_ = s.items[s.items.len - 1]; // silent

if (verbose) log(s.items[0]);
_ = s.items[s.items.len - 1]; // fires
```

`@TypeOf(c[0])` does not evaluate `c[0]`, and in `c = c[1 + c[0] ..];` the
access comes before the write, so neither counts afterwards.  A capture is a
new binding: nothing known about an earlier `s` holds for a later `|s|`.

It does not count from an `if` arm, a `switch` prong, a loop body, a `defer`,
or the right side of `and`, `or`, `orelse` or `catch` once that part is over.
It does not look at the type of `c`, so it also silences sentinel-terminated
slices, where `c[0]` is valid at length zero.

A guard on `c.len` does not survive a shrink of `c`:

```zig
if (s.items.len == 0) return;
_ = s.pop();
_ = s.items[s.items.len - 1]; // fires
```

A guard lasts only while every later use of the path is one the rule knows
leaves its length (or, for an index, its value) alone.  Anything else drops
it, including:

- a removing, clearing, resizing or ownership-taking method (`pop`,
  `swapRemove`, `resize`, `toOwnedSlice`, …), and any method the rule does not
  know, on `c` or on what holds it;
- a write to `c`, to `c.len` or through a parent (`self.* = .{};`), also in a
  destructure;
- taking its address (`const p = &c.items;`, `drain(.{ &s })`);
- copying or passing on what holds it (`const q = s;`, `drain(s)`,
  `@field(s, "items") = …`), since the other name may write it.

Uses that keep it: reading an element, a slice or a field, comparing it,
iterating it, a growing method, a short list of reading methods (`getLast`,
`getLastOrNull`, `count`, `contains`, `isEmpty`, `empty`, `constSlice`,
`sort`, `reverse`), and passing on a slice or array by value: a bare name
declared as one, or a `const`, parameter or capture that is not a pointer.
An integer passed on by value keeps its guard too, and `+=` keeps or raises it.

Removing one element keeps a guard of two or more
(`if (s.items.len < 2) return;`), and a new guard after the shrink counts.

A shrink on a path that leaves the function does not count after that path:

```zig
if (s.items.len == 0) return;
f() catch |err| {
    _ = s.pop();
    return err;
};
_ = s.items[s.items.len - 1]; // silent
```

Likewise a path that ends in `continue` reaches the rest of its loop only
through the next pass, so a guard at the top of the loop covers it:

```zig
while (more()) {
    if (s.items.len == 0) break;
    next() orelse {
        _ = s.pop();
        continue;
    };
    _ = s.items[s.items.len - 1]; // silent
}
```

A removal in a labelled `switch` that `continue`s itself may run any number
of times.

A fixed array cannot shrink, so `fill(&buf)` keeps a guard on `buf`.  It is
recognised by its declaration in this file: an `[N]T` type, an array literal,
or a labelled block that breaks with one of those.  For a field (`s.buf`) the
declaration of `s` in scope must write a type that names a struct in this file.

Not tracked: a pointer taken before the guard and written after it
(`const p = &s; if (s.items.len == 0) return; p.clearAndFree();`).

Reported although safe:

- an element is removed and one appended back (`_ = s.pop();
  s.appendAssumeCapacity(x);`);
- a loop drains to a length above zero (`while (s.items.len > 1) _ = s.pop();`);
- a resize grows the container (`try s.resize(gpa, s.items.len + 1);`);
- a fixed array is passed by `&` and its declaration is not recognised: an
  alias (`const Buf = [4]u8;`), a struct from another file, a field of a field.

After a shrink, guards, asserts and `c[0]` accesses that the value-range
oracle follows, a new `c.len += 1` and an element access in the previous
statement count.  The other looser heuristics do not, so a guard the oracle
cannot follow no longer counts.

A `const N = 64;` (any positive integer literal) in a container around the
subscript makes `N - 1` safe.

`c.len += 1;` (any positive integer literal) counts for `c.len - 1` in the
next statement of the same block, if that statement has no call, block, loop,
`defer`, `errdefer` or `asm`:

```zig
q.items.len += 1;
q.items[q.items.len - 1] = elem;
```

An element access in the previous statement of the same block counts for
the same slice's `len - 1`, because it only completes when the slice is not
empty:

```zig
const val = items[i];       // items: []T
items[i] = items[items.len - 1];
```

Only `const x = c[k];`, `const x = &c[k];` and `c[k] = v;` count, and only
when `c` is a parameter or a field of a `Self` parameter.  Its slice type
must be visible and have no sentinel (`c[0]` is valid on an empty `[:0]u8`).
Neither statement may contain a call, a builtin that writes memory (such as
`@atomicRmw` or `@memset`), `asm`, a block, a loop or `defer`.  `assert(` and
other builtins do not count as calls.

A write inside `defer` or `errdefer` runs later, so it drops no early-return
guard before it has run (the `assert` guard still counts a deferred assignment
where it is written):

```zig
if (s.n == 0) return;
defer s.* = undefined;
_ = s.buf[s.n - 1]; // silent
```

A `defer` in a block that ends before the subscript has run.  So has one in a
loop, or in a labelled `switch` that `continue`s itself, by the next pass, if
the loop or `switch` starts after the guard; a guard inside it is checked again
on every pass.  A write in an `errdefer` can still be reported when the
`errdefer` holds a loop with a `break`.

For a global, a field path (`self.n`), or a local whose address is taken
(`&n`) anywhere in the function, any call between the guard and the
subscript drops the guard: the callee may write the value.  A call inside
the guard's own exit (`if (gn == 0) return foo();`) does not count, and in
a loop a call after the subscript drops the guard for the next pass.
The rest of the guard's condition and its `else` arm do count
(`if (gn == 0 or bump()) return 0;`).  A call in a `defer` between the
guard and the subscript also drops the guard, even though it runs later
(a known false positive).

```zig
var gn: usize = 1;

fn f(buf: []const u8) u8 {
    if (gn == 0) return 0;
    reset();             // may set gn = 0
    return buf[gn - 1];  // fires
}
```

## Real-world instances

- oven-sh/bun#24561 — `src/install/hosted_git_info.zig`:
  `npa_str[pi - 1] != '/'` where `pi` is the payload of an optional that
  could be `0`; fix added `pi == 0 or` before the comparison.
- oven-sh/bun#28487 — `src/shell/braces.zig`:
  `return self.prev()` where `prev()` accesses `self.items[self.current - 1]`
  and `self.current` could be `0`; fix became
  `return if (self.current > 0) self.prev() else self.peek()`.
