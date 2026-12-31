# tagged-union-payload-early-exit

An assignment of the shape `<path> = .{ .<Tag> = <expr> };` where `<expr>`
contains a `try` (or an early-exit `catch` block) causes Zig's compiler to
write the union tag to the result location **before** evaluating the payload
expression.  If the payload expression propagates an error and exits early, the
LHS is left with the new tag but with the **payload bytes from the previous
variant** — a corrupt state that subsequent code (including `errdefer` cleanup
handlers) may misinterpret as a valid value.

## Why this matters

Tagged unions in Zig are represented as `{ tag, payload }`.  When the compiler
lowers `x = .{ .NewTag = expr }`, it must:

1. Write the new tag to `x.tag` (flips the active variant).
2. Evaluate `expr`.
3. Write the result to `x.payload`.

If `expr` contains `try` and the attempted operation returns an error, execution
transfers out of the enclosing function **between steps 1 and 3**.  The tag has
been updated but the payload bytes still hold whatever the previous variant
stored — an aliased, potentially dangling interpretation of the data.

Any subsequent read of `x` (for example an `errdefer x.deinit()` registered
before the assignment, or a caller that inspects `x` on the error path) will
mis-dispatch on the new tag and read the old variant's payload bytes as if they
belonged to the new type.

## Example

```zig
// BUG: tag `.err` is written to `resolve.value.tag` BEFORE the `try`
// evaluates.  If `logger.Msg.fromJS` returns `error.JSError` the handler
// returns early — `.err` is the active tag but the payload is whatever
// `.ok` held before.
resolve.value = .{
    .err = logger.Msg.fromJS(globalObject, value) catch |err| switch (err) {
        error.JSError => {
            return globalObject.throwValue(globalObject.pendingException());
        },
    },
};

// FIX: hoist the fallible expression before the literal assignment
const msg = logger.Msg.fromJS(globalObject, value) catch |err| switch (err) {
    error.JSError => {
        return globalObject.throwValue(globalObject.pendingException());
    },
};
resolve.value = .{ .err = msg };
```

## When this might be a false positive

- **Untagged / plain struct literals**: if the type being assigned is an
  ordinary struct (not a tagged union) the tag-flip hazard doesn't apply.
  The rule suppresses multi-field literals (`.{ .a = …, .b = … }`) as a
  heuristic, because real tagged-union variant assignments are always
  single-field.  If your struct genuinely has only one field and includes a
  `try`, the rule will fire even though there is no union tag involved.  In
  that case you can safely ignore the diagnostic or hoist the `try` anyway
  for clarity.

- **`const`/`var` declarations**: `const x = .{ .tag = try f() };` is not an
  assignment to an existing location — no prior variant exists — so the rule
  skips it.  Only assignments to pre-existing paths (`self.field = …`,
  `ptr.* = …`) are checked.

- **Frame-local `var`s**. The rule follows the declaration visible at the
  assignment. A same-name local in a completed inner block has its own storage.
  A resolved function-pointer field call or a resolved by-value receiver
  method reads the local without implicitly borrowing it. The rule treats
  pointer receivers and unresolved dotted calls as possible escapes. It excludes
  a call based on source order only when the fallible assignment and the later
  standalone method call are both direct statements in the function body. An
  early exit from that assignment prevents the call from running. Earlier calls
  and calls with uncertain ordering, such as those involving loops, `defer`,
  `errdefer`, or labelled jumps, still count as possible escapes. The rule follows
  `x.payload[i].method()` when the indexed operand resolves to an array value,
  as with an inline array payload. Resolved by-value methods on array elements
  still count as reads. Indexing a slice or pointer accesses its backing storage,
  so the rule stops the receiver chain there. For `local.payload.?.method()`,
  the rule requires a bare local value, a resolved inline optional container
  field, and a resolved method with a pointer receiver. In these receiver
  chains, `@field(x, "payload")` with a string literal name counts as
  `x.payload`, also when the two forms are mixed. The rule does not match a
  name with an escape sequence. In either form, a chain that goes through a
  field, array element or captured payload that resolves to a pointer is not an
  escape, because the receiver is then outside the local. Apart from the array
  and optional forms above, a type that does not resolve is still a possible
  escape. So is a type chosen at compile time that has an inline branch, such as
  `if (shared) *Cell else Cell`, even when the pointer branch is the one chosen.
  Explicit address-taking in the dotted form, such as `&x` and
  `&(x.payload.field)`, also counts even when the address is passed to a
  function-pointer field callback. An address reached through a pointer, such as
  `&x.pointer.field`, is outside the local and does not count, while `&x.pointer`
  is the address of the pointer field itself and does.
  An address taken with `&@field(x, "payload")` is not tracked. For
  `switch (x)` with a bare local identifier `x` as its operand, an arm's
  `|*payload|` capture can also expose the local's storage when the arm passes
  or stores the pointer or calls a method with a pointer receiver. Reading a
  payload field through the capture, as in `(payload).field`, preserves the
  suppression. So does a method call through the capture whose receiver is
  outside the local, as in `payload.pointer.method()`. A `defer` or `errdefer`
  that mentions the local can observe it during exit.
  If neither an escape nor a deferred observation is possible, the rule
  skips the assignment because the half-written value dies with the local.
