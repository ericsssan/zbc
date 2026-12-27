# unreleased-refs-on-error

A loop body acquires refcounted references via `<obj>.<addref>()`
(where `addref ∈ {reference, retain, addRef, addref}`), and the
enclosing fn has a later `try` expression with NO `errdefer`
containing a release-class method call (`release`, `deref`, `unref`,
`removeRef`).  Every reference taken in the loop leaks if that later
`try` propagates its error.

## Why this matters

Refcounted resources don't have a Zig-level destructor that the
compiler can wire up — the rule "you took a ref, you owe a release"
is enforced only by code.  An `errdefer` registered before a fallible
operation is the canonical place for the matching release.  Without
it, every retry of the failing fallible op leaks one ref per loop
iteration; these accumulate silently until the underlying refcount
becomes unrecoverable (OOM on a GPU descriptor pool, Vulkan/D3D
validation crash, ObjC zombie objects).

The bug is *path-specific*: success leaves no trace.  Only the
fallible-error path leaks, so the symptom shows up rarely and far
from the cause — exactly the shape escape-analysis tools should
catch.

## Canonical example

```zig
pub fn init(allocator: std.mem.Allocator, parts: []const *Part) !*Assembly {
    const held = try allocator.alloc(*Part, parts.len);
    errdefer allocator.free(held);              // ← frees slice, not refs

    for (parts, 0..) |part, i| {
        part.manager.reference();               // ← refcount ↑ (LEAK SITE)
        held[i] = part;
    }

    const handle = try createHandle(held);      // ← fallible: leak path 1
    const self = try allocator.create(Assembly); // ← fallible: leak path 2
    ...
}
```

If either of the post-loop `try` calls returns an error, the existing
`errdefer allocator.free(held)` reclaims the slice's heap bytes but
never releases the references taken in the loop.  Each such error
leaks N refs.

## Fix

Add a release-class errdefer registered immediately after the loop
(or use a running counter the errdefer reads):

```zig
var taken: usize = 0;
errdefer for (held[0..taken]) |p| p.manager.release();
for (parts, 0..) |part, i| {
    part.manager.reference();
    held[i] = part;
    taken += 1;
}
const handle = try ...;
```

The errdefer fires only on the error path; on success the references
remain with the constructed object, which takes them over.

## Why the detector is precise

- Addref method list is narrow: `reference`, `retain`, `addRef`,
  `addref` — `ref` is excluded as too generic (collides with command-
  buffer "borrow a sub-reference" usage).
- The fn must contain a `try` somewhere (proxy for "returns an error
  union" — a fn with no `try` can't take the error path the rule
  describes).
- Any errdefer in the fn body containing a release-class call
  (`release` / `deref` / `unref` / `removeRef`) suppresses the
  report.  Over-broad on the suppression side keeps FPs at zero.
- The `try` must come *after* the loop in lexical order — only the
  post-loop fallible op exposes the leak path the rule describes.
