# zbc 2.0: soundness-checked ownership analysis (design)

Status: design, not implemented. Tracks epic
[#49](https://github.com/ericsssan/zbc/issues/49) and milestones
[#50](https://github.com/ericsssan/zbc/issues/50) (M1),
[#51](https://github.com/ericsssan/zbc/issues/51) (M2),
[#52](https://github.com/ericsssan/zbc/issues/52) (M3) and
[#53](https://github.com/ericsssan/zbc/issues/53) (M4).

## Contents

1. [Summary](#1-summary)
2. [Terms](#2-terms)
3. [The subset](#3-the-subset)
4. [The analysis](#4-the-analysis)
5. [What "sound" is claimed relative to](#5-what-sound-is-claimed-relative-to)
6. [Test generation](#6-test-generation)
7. [Coexistence with today's rules](#7-coexistence-with-todays-rules)
8. [Prior art](#8-prior-art)
9. [Milestone plan](#9-milestone-plan)
10. [Open questions and risks](#10-open-questions-and-risks)

## 1. Summary

Today zbc is a heuristic bug finder. A clean run proves nothing, and a
finding can be a false positive (README, ["What zbc does and does not
guarantee"](https://github.com/ericsssan/zbc/blob/main/README.md#what-zbc-does-and-does-not-guarantee)). That is a deliberate
design: the flow analysis is tuned to avoid false positives, not to
avoid misses (see [4.1](#41-why-todays-flow-analysis-cannot-be-reused-as-is)).

zbc 2.0 adds a separate mode, `zbc --sound`, with a stated guarantee on
a defined subset of Zig. The bug classes are:

- use-after-free of allocator memory;
- double free and invalid free of allocator memory;
- leak of allocator memory, on normal and error exits;
- cleanup by `defer` / `errdefer` on every exit path (M3), which is how
  most leaks and double frees on error paths arise.

The guarantee has two halves:

1. **No silent misses in the subset.** If `zbc --sound` gives a function
   the verdict `safe`, none of these bugs can happen in that function
   under the assumptions in [section 5](#5-what-sound-is-claimed-relative-to).
2. **Every finding is reproduced.** A function gets the verdict `bug`
   only together with a generated Zig test that fails, under the pinned
   compiler, for the reason the finding states.

The two halves pull against each other. A sound analysis must
over-approximate, so it will flag paths that cannot actually run, and
no test exists for those. The design resolves this with a third
verdict, `undecided`: the analysis could not prove the function safe
and could not produce a failing test. `undecided` is never reported as
a bug and never counted as safe. Code outside the subset gets a fourth
verdict, `outside`. Nothing is silently treated as safe.

What this design does not offer: a mechanized proof. RustBelt proves
Rust's type system sound in Coq/Iris; zbc 2.0's soundness is a design
argument about a hand-written analyzer, backed by tests, a differential
oracle and review (see [section 5](#5-what-sound-is-claimed-relative-to)
and [risk R1](#10-open-questions-and-risks)). A bug in zbc can break the
guarantee. The doc says "sound" in that engineering sense throughout,
and section 5 states precisely enough what is claimed that a
counterexample can be judged.

## 2. Terms

zbc's existing code comments use "sound" for "never produces a false
positive" (for example `src/flow/cfg.zig` calls an unmodelled error-union
return "sound: a residual false-negative, never a false-positive"). This
doc uses the standard meaning, and the sound-mode code must too:

| Term | Meaning here |
| --- | --- |
| sound | No false negatives: every bug of the stated classes, in the subset, is reported (as `bug` or `undecided`). |
| complete / precise | No false positives. Not claimed; `undecided` is the price of soundness. |
| subset | The Zig constructs `--sound` analyzes. Decided syntactically per function ([section 3](#3-the-subset)). |
| tracked object | An allocation made through `std.mem.Allocator` (or an arena) inside the analyzed code, or passed in through a parameter the function's summary describes. |
| verdict | Per function: `safe`, `bug`, `undecided`, `outside`. |
| witness | A path through the function's CFG (branch choices, error edges taken, allocation-failure index) that leads to the bug. Input to test generation. |
| TCB | Trusted computing base: the parts whose correctness the guarantee rests on without checking them (section 5). |

Existing heuristic-mode findings keep their per-finding `verdict` field
from `src/problem.zig` (`unknown` / `confirmed` / `refuted`, added for
issue #18). M1 reuses it.

## 3. The subset

### 3.1 How membership is decided

Membership is decided **per function, syntactically**, before any flow
analysis, by a subset checker. A function is in the subset if every
construct in its body and signature is on the "in" list below. The
first construct that is not gives the function the verdict `outside`,
with the construct, its location and the reason. The checker never
guesses: a construct it does not recognise is out.

Some rows of 3.3 talk about "tracked" memory or pointers. Membership
never depends on which values the flow analysis later tracks. Where a
row needs to know whether a value may hold heap pointers, it uses a
**pointer-type pre-pass** that is also syntactic. The rule is
inverted: a type *may hold a pointer* unless the pre-pass proves it
holds none. A type is proved pointer-free only if it is a primitive
integer, float, `bool`, enum or `void`; an array or optional of a
pointer-free type; or a non-generic project struct/union whose declared
field types (read from the declarations in the AST) are all
pointer-free. A cycle in the type graph (a project type that reaches
itself through its fields, directly or through other types) counts as
*may hold a pointer*: the pre-pass never assumes the answer it is
computing. A generic project type (`fn List(comptime T: type) type`)
may hold a pointer, except at a use whose arguments are written out at
that use as literal type expressions (`List(u32)`), where the pre-pass
reads the returned struct's fields with those arguments substituted. An
argument that is a type parameter, an alias, or any other comptime
expression (`List(T)`, `List(Elem)`, `List(if (c) u32 else *u8)`)
makes that use *may hold a pointer*. Everything else
may hold a pointer, including error unions (`anyerror!*T`, `E![]u8`),
tuples and anonymous structs, vectors, types written with `@TypeOf` or
`@Type`, and every type not declared in the project (std types such as
`std.ArrayListUnmanaged(u8)`, so `[]std.ArrayListUnmanaged(u8)` may
hold a pointer) unless its std model table entry says it holds none.
A project type alias (`const T = U;`) is followed to its target; an
alias whose target the pre-pass cannot resolve in the project and any name reached through `@import`
of a module outside the project all count as *may hold a pointer*.
The type of an expression is taken from an explicit annotation, a
declared parameter, field or return type, or the std model table entry
of the call that produced it. When the pre-pass cannot name a type
this way (an inferred local with no annotation whose initializer is
not a modelled call), the type counts as *may hold a pointer*.
So every rule below that says "tracked" means "may hold a pointer by
the pre-pass", and errs towards `outside`.

The pointer-provenance builtins are stricter still: any `@ptrCast`,
`@alignCast`, `@ptrFromInt`, `@intFromPtr`, `@fieldParentPtr`,
`@constCast`, `@volatileCast`, `@addrSpaceCast`, or `@bitCast` to or
from a type that may hold a pointer by the pre-pass (so an extern
struct with a pointer field bitcast to `[16]u8` counts) anywhere in a
function makes it `outside`, whatever memory it touches. The same goes
for the std functions that reinterpret values as bytes or bytes as
values, which can launder pointer bytes without a banned builtin (for
example `@memcpy(&buf, std.mem.asBytes(&owner))` followed by
`std.mem.bytesToValue(Owner, &buf)`): any call to `std.mem.asBytes`,
`toBytes`, `sliceAsBytes`, `bytesAsSlice`, `bytesAsValue` or
`bytesToValue` makes the function `outside`, and the std model table
must mark any other std function with the same effect as
provenance-breaking, which also makes its caller `outside`. Examples
the table must mark, so the list above is not read as closed: struct
I/O that reads or writes a value as raw bytes (`readStruct` /
`writeStruct`-style reader and writer methods) and the byte view
`std.hash.autoHash` takes of its key. Callee names are resolved with
the same alias rules as types: `const mem = std.mem; const asB =
mem.asBytes;`, `const ab = std.mem.asBytes;`, `@import("std").mem.asBytes`
and a project re-export of any of these all name the banned function.
Calls through `@field(std.mem, "asBytes")` (or `@field` on any
namespace with a comptime-known name that resolves to a banned
function) name it too; a `@field` call whose namespace or name the
pre-pass cannot resolve is unresolved. **Every call whose callee the
pre-pass cannot resolve to a specific declaration makes the calling
function `outside`**, whatever the callee's name: there is no name
test, so `const f = unresolved_thing; f(x)` cannot evade the ban by
renaming. A function-typed constant that resolves to a std function
not in the model table also makes the caller `outside`. (`usingnamespace`
no longer exists in the pinned Zig 0.17, so it brings in no names.) A
project wrapper around `asBytes` (`fn view(x: *Owner) []u8 { return
std.mem.asBytes(x); }`) does not reopen the hole only because the
wrapper itself is `outside`, so every object its caller passes to it
goes to ⊤.

Calls to resolved callees are handled at the call site, not by
membership. A function in the subset may call a resolved function that
is `outside` ([4.6](#46-inter-procedural-calls-and-summaries)). That
is an outside call: every tracked object except fresh-local ones
(below), plus every block whose allocator chain is not exempt (below),
becomes "anything may have happened" (⊤). Any later use or free of such
an object can only be `undecided`, never `safe`. (An unresolved callee
makes the caller itself `outside`, above.) So an outside callee makes its callers lose
precision; it never makes them unsound.

"Reachable from its arguments" is not enough on its own, because a
pointer can cross the subset boundary as an integer. Example: outside
`X` calls in-subset `B(p, @intFromPtr(p))`; `B` calls outside
`C(addr)` and then writes `p.* = 1`; `C` runs
`alloc.destroy(@as(*T, @ptrFromInt(addr)))`. Inside `B`, `addr` is a
plain `usize`, so `C(addr)` reaches no tracked object, `p` keeps its
state, and the write would be reported `safe` although it is a
use-after-free. The same happens when the integer comes from a global
or is returned by an outside function. The same holds for objects a callee
returns after publishing them (`fn F(h: *Holder) { const o = make(h);
c(); o.x = 1; }` where `make` stores `h.item = o` and an outside `c`
frees `g_holder.item`), and for objects loaded from memory reachable
from a parameter (`const q = p.child; c(); q.* = 1;`). So the rule is
inverted: what stays precise must be proved, not what goes to ⊤.

**After any call to an outside function, every tracked
object goes to ⊤ except *fresh-local* objects.** An object is
fresh-local at a call if all of these hold:

- it was allocated by an allocation call (`create`, `alloc`, `dupe`,
  ...) written in this function's body, not returned by any other
  callee;
- up to that call, on any path reaching it, it has never been stored
  anywhere other than this function's own locals (no store into a
  parameter-reachable, global, or heap location, including the field
  of another tracked object), and no pointer into a local whose
  storage reaches the object through any chain of locals has been
  stored anywhere other than this function's locals. "Pointer into a
  local" means `&loc` followed by any chain of `.f` / `[i]` (e.g.
  `&loc`, `&loc.f`, `&loc[i]`, `&loc.f.g`), plus `loc[a..b]`, and any
  of these inside an optional or error union; "reaches through a chain of locals"
  uses the same containers as *passed to a callee* below (structs,
  tuples, arrays, slices of local arrays, optionals, error unions, and
  multi-level pointers such as `&&loc` or `&ptr_to_loc`). So
  `var loc = o; p.ptr = &loc; c(); o.* = 1;` leaves `o` escaped, and
  so does `var arr = [_]*T{o}; p.s = arr[0..];`;
- it has never been returned, including through an error union or
  optional payload;
- it has never been *passed to any callee* (below), inside or
  outside the subset, including the outside call itself.

Objects reachable from a parameter, from a global, or from an object
that is not fresh-local are never fresh-local, so they always go to ⊤
(the `p.child` case above).

*Passed to a callee* (any callee, in-subset ones included) means
reachable from any argument of the call (for `@call(mod, f, .{...})`
the elements of the argument tuple are the call's arguments):
the argument is the object's pointer or a derived pointer; or a struct,
tuple, array, optional or error-union value (by value or by pointer)
that holds it at any depth, including a struct that holds `&local`
where that local holds the object; or a `self` receiver that reaches
it. The escape set is cumulative: an object that has been passed,
stored or returned at any earlier point on any path to the call has
escaped, even if the store was later overwritten. It is a
may-analysis: at a join, and at a loop head over its back-edge, an
object is escaped if it is escaped on any incoming edge. Escape
is a flag per allocation site, carried by both its most-recent and
its summary object (4.3), so passing or storing either one escapes
the site. Passing or storing a pointer escapes every allocation site
in its points-to set: `const q = if (cond) a else b; keep(q);`
escapes the sites of both `a` and `b`. In `while (...) { if (i > 0)
inside_keep(prev); const p = alloc.create(T); prev = p; c(); p.* = 1; }`
the loop-back edge carries the escaped flag of the site into the
loop head, and since the fixpoint gives one state for every iteration,
`p` is not fresh-local at `c()` in any iteration (the write is not
`safe`). The rule applies to
every call that executes on a path, including calls in `defer` /
`errdefer` bodies spliced onto each exit edge (4.4), and calls inside
the bodies of `inline fn` callees, which are analysed as if written at
the call site.

The argument: an outside function can only reach an object if some
code other than the current function can obtain its address. For a
fresh-local object that is impossible: its address came from an
allocation call this function made, and it has only lived in this
function's locals, which no callee can read, since every pointer to a
local that crosses a call makes everything it reaches escaped; it was
never handed to a callee, stored where other code can load it, or
returned; and the builtins and std functions that turn a pointer into
an integer or bytes make the function `outside` (above). Any other
object (from a parameter, loaded from memory, returned by a callee,
or published) may be known to other code by address or by integer,
so it goes to ⊤. The integer route is closed without tracking
integers, so no rule has to decide which `usize` values may hold an
address.

Freeing does not always need the object's address: an arena's
`deinit` or `reset` frees every block allocated through it, and an
allocator wrapping another may pass such a reset through. So, in
addition, **after any call to an outside function, every
block goes to ⊤, even if it is otherwise fresh-local, unless the whole
allocator chain it was allocated through is exempt.** Exempt is
defined recursively:

- `std.heap.c_allocator` and `std.heap.smp_allocator`, named
  directly, are exempt: they have no user-reachable state that can
  free blocks wholesale or list live blocks. `std.heap.page_allocator`
  is exempt only when the root module of every build and test
  artifact analysed (including any custom test runner) declares no
  `os.heap.page_allocator` override (Zig 0.17.0
  `lib/std/heap.zig:339-342` lets the root swap in its own
  allocator). Without an override it is assumed stateless to user
  code on the targets checked: `PageAllocator`, and `WasmAllocator`
  on wasm (Zig 0.17.0);
- `std.testing.allocator` is **not** exempt: its state,
  `std.testing.allocator_instance` (Zig 0.17.0 `lib/std/testing.zig:20`),
  is a `pub var` `SafeAllocator`, so any code can read its bookkeeping
  to find live blocks and free them, call `deinit` on it (freeing
  every live block), or reassign or save and restore it. It is treated
  like a global allocator. Tests lose precision only across outside
  calls;
- the `.allocator()` of an `ArenaAllocator`, `DebugAllocator` or
  `SafeAllocator` this function initialised itself in a local is
  exempt if its state value (and every pointer to it) satisfies the
  fresh-local conditions above *and* the backing (child) allocator it
  was initialised with is itself exempt;
- nothing else is exempt: an allocator from a parameter, a field, a
  global, or returned by any callee (`const a = getAlloc();`), and a
  local arena or wrapper over such an allocator
  (`ArenaAllocator.init(param_alloc)`, a local `SafeAllocator` over a
  parameter allocator), are not.

No other function can reach the state of an exempt wrapper, so none
can reset it or read the addresses it records. The fresh-local test
on a wrapper applies to its state value: a copy (`var b = arena;
b.allocator()`) is a second state that aliases the same blocks, so
any by-value copy of a wrapper's state makes the function `outside`
(3.3, struct copies that duplicate an owner), even if only one copy
is used afterwards. Calls to the methods in the `Allocator` API row
of the std model table (`create`, `destroy`, `alloc`, `free`,
`realloc`, `dupe`, `dupeZ`, and `resize`/`remap` when modelled), and
the wrapper's own `deinit`/`reset` on the local, do not escape the
wrapper's state; every other call does: passing
`arena.allocator()` to any callee, in the subset or not, escapes the
arena, so its chain is no longer exempt.

The cost is precision: in-subset code that calls an outside function
loses `safe` verdicts on everything except objects it allocated
itself and kept to itself.

### 3.2 In the subset

| Area | In | Notes |
| --- | --- | --- |
| Functions | Non-generic functions: no `comptime` parameters, no `anytype`, return type not computed at comptime. Inferred error sets (`!T`) are in, and so are `@This()` / `Self` return and parameter types inside a non-generic struct, since both name a type the AST fixes. Methods of non-generic structs declared in the project. Recursion and mutual recursion. | Calls *into* std generic types (e.g. `std.ArrayListUnmanaged(u8)`) are in when the std model table covers them (below). |
| Allocators | Values of type `std.mem.Allocator` from: parameters, struct fields of type `std.mem.Allocator` reachable within depth k (e.g. `self.allocator.free(self.buf)`; the field's declared type is read from the struct declaration), `std.testing.allocator` (not exempt, see 3.1), `std.heap.page_allocator` (exempt only without a root `os.heap.page_allocator` override), `std.heap.c_allocator`, `std.heap.smp_allocator`, `std.heap.ArenaAllocator.allocator()`, `std.heap.DebugAllocator(..).allocator()`, `std.heap.SafeAllocator.allocator()` (names as in the pinned Zig version, today `0.17.0-dev.607+456b2ec07` from `build.zig.zon`; see A1). Allocator identity tracked per value. Only the allocator chains 3.1 calls exempt keep their blocks across outside calls; allocators from parameters, fields or globals (including `std.testing.allocator`), allocators returned by a callee, and local arenas or wrappers over any of these are in but not exempt. | The allocator *implementation* is trusted, not checked (A2). |
| Allocator API | `create`, `destroy`, `alloc`, `free`, `dupe`, `dupeZ`, `realloc`. M2 stretch: `allocSentinel`, `alignedAlloc`, `resize`, `remap`. | Exact list is the std model table for the pinned Zig version. |
| Arenas | `ArenaAllocator.init`, `.allocator()`, `.deinit()`, and `free` through an arena. Every arena allocation dies at `deinit`. A `free` through an arena ends that block's lifetime for use-after-free and double-free purposes, because std's `ArenaAllocator.free` gives the most recent allocation back to the arena and the next allocation reuses it (0.17.0: `lib/std/heap/ArenaAllocator.zig:608-630`). For leak purposes a `free` through an arena is not required: the block is released by `deinit`. `deinit`/`reset` need no block address, so after an outside call every block goes to ⊤ unless its whole allocator chain is exempt (3.1): an arena is exempt only if this function initialised it in a local, kept it fresh-local, and its backing allocator is exempt (page without a root override, c, smp, or recursively another such local arena, `DebugAllocator` or `SafeAllocator`); an arena over a parameter, field, global or callee-returned allocator is not. | `reset` added if M2 time allows; otherwise `outside`. |
| Ownership transfer | Returning a tracked object (or a struct holding one); writing it through an out-parameter pointer; storing it in a field of `self` or of a local struct; passing it to a callee whose summary stores it into parameter-reachable memory or frees it. Whether ownership has left the function is decided at each exit from the state at that exit (4.5), not from the fact that a store happened once. | Field contents of objects reachable from parameters are modelled up to a fixed depth k (planned k = 2: `self.a.b`). Deeper chains are `outside`. |
| Owner structs | Project structs whose fields hold tracked objects, with `deinit`-style methods. Summaries say which fields each method frees. | Same mechanism as today's `may_free_fields`, but computed soundly. |
| Containers (M2, limited) | `std.ArrayListUnmanaged(T)` / `std.ArrayList(T)` with `T` holding no tracked objects: init, `deinit`, `append`, `appendSlice`, `items`, `toOwnedSlice`. `append*` may reallocate, so a slice from `items` taken before it is stale after it. | Elements that own memory, and hash maps, are `outside` until a later milestone adds models. The element type `T` is read from the type expression written at the declaration (`std.ArrayListUnmanaged(Foo)`) and judged by the pointer-type pre-pass of 3.1; an element type that is not written out is treated as holding tracked objects, so the container is `outside`. |
| Control flow | `if`/`else`, `switch` (no `inline` prongs), `while`, `for`, labeled blocks, `break`, `continue`, `return`, `try`, `catch`, `orelse`, `unreachable`, `@panic`, calls to `noreturn` functions. | `unreachable` is taken as unreachable (A4). |
| Errors | Error unions and error sets; `try`, `catch`, `catch \|e\|`, `if (x) \|v\| ... else \|e\|`, `return error.X`, returning an error union from a call. | Any callee that can return an error is assumed to be able to return it on any call (no reasoning about *which* inputs fail). |
| Cleanup | `defer`, `errdefer`, `errdefer \|err\|`, nested scopes. | M3 makes these exact on every exit; M2 handles them where today's CFG already does. |
| Pointers | Single-item pointers and slices to tracked objects; sub-slicing (`buf[a..b]`) and field pointers (`&obj.f`) as derived pointers of the same object; optionals of pointers; `null` checks; `@constCast`. | A free must name the allocation base (the binding returned by the allocator, or a field holding it). Freeing a derived pointer is `bug` (invalid free) when provable, else `outside`. |
| Comptime | `comptime` constants, and `if` on `builtin.os.tag` / `builtin.mode` style target checks (both branches analysed). | Over-approximates across targets; both branches must parse. |
| Data | Integers, bools, enums, tagged unions whose payloads hold no tracked objects, arrays and structs of those. | |

### 3.3 Outside the subset

Each of these makes the containing function `outside`. Reasons are
given so that each can later move in, one at a time, without weakening
the rest.

| Construct | Why it is out |
| --- | --- |
| Generic function bodies (`comptime T: type`, `anytype`, `inline` params), `inline for` / `inline while`, `inline else` prongs, comptime-computed types and control flow beyond target checks | The analysis works on source without Sema ([4.2](#42-which-ir)): it cannot know what each instantiation does. |
| `async`/`await`, `std.Io` async/concurrent APIs, `std.Thread.spawn` or atomics on any operand whose type may hold a pointer (3.1 pre-pass), any value whose type may hold a pointer passed to a thread entry point | Assumption A5 is single-threaded access to tracked memory. |
| Any `@ptrCast`, `@alignCast`, `@ptrFromInt`, `@intFromPtr`, `@fieldParentPtr`, `@constCast`, `@volatileCast`, `@addrSpaceCast`, or `@bitCast` to or from a type that may hold a pointer (3.1 pre-pass), anywhere in the function (no exception for untracked memory, see 3.1); calls to `std.mem.asBytes`, `toBytes`, `sliceAsBytes`, `bytesAsSlice`, `bytesAsValue`, `bytesToValue` or any std function the model table marks provenance-breaking; `[*]` pointer arithmetic; extern/packed/untagged unions with a field type that may hold a pointer (3.1 pre-pass) | Breaks provenance: the analysis can no longer tell which object a pointer refers to. |
| `extern` functions, `@cImport`, `export`/`callconv(.c)` functions called from outside Zig, inline `asm`, raw syscalls (`mmap`, `munmap`) on tracked memory | No body to analyse and no Zig-level contract. A call to one with a tracked object as argument also forces ⊤ on that object. |
| Function pointers and user vtables (indirect calls), except the `std.mem.Allocator` vtable, which A2 trusts | Target unknown without a points-to analysis over code. |
| User-defined `std.mem.Allocator` implementations (the implementation code) | Trusted by A2 when used; their own bodies are not checked. |
| Tracked objects stored in globals, `threadlocal`s, or in heap objects beyond the field-depth bound k | The abstract state is per-call; globals would need whole-program state. |
| Tracked objects inside containers other than the modelled ones, or as container elements | Needs per-container models with element ownership. |
| `@memcpy`, `@memset`, `std.mem.copyForwards`, `std.mem.copyBackwards`, or any std function the model table marks element-copying, whose element type may hold a pointer (3.1 pre-pass) (a call to a std function not in the model table is an outside call (3.1): global ⊤ except fresh-local objects and exempt-chain blocks, so `const p = try std.testing.allocator.create(T); std.testing.allocator_instance.deinit(); p.* = 1;` sends `p` to ⊤); struct copies that duplicate an owner (e.g. `var b = a;` for an owner struct; for allocator wrapper state any by-value copy, even if only one copy is used) | Duplicates ownership silently. Plain byte copies are in. |
| Any allocator not on the in-list of 3.2 (in 0.17.0 that includes `FixedBufferAllocator`, `BufferFirstAllocator`, `BrkAllocator` and `MemoryPool`) | Different free and reuse semantics; out until a model table entry exists for the pinned version. |
| Files that do not parse, or a project whose `minimum_zig_version` differs from the pinned version | A1. Today a file that does not parse gets `parse-error` diagnostics and exit 1, and no rules run on it (#42); in `--sound` it is `outside`. |

### 3.4 What "outside" produces

- Per function: verdict `outside`, the construct, its source span, and
  the rule above it broke.
- Per call to a resolved outside function from an in-subset function:
  every tracked object except fresh-local ones, plus every block whose
  allocator chain is not exempt, becomes ⊤ (3.1). A call to an
  unresolved callee makes the caller itself `outside`. The caller's verdict says how many of
  its decisions depended on such calls.
- Per run: a coverage line, e.g.
  `sound: 412 functions; safe 301, bug 3, undecided 27, outside 81`.
- Exit status treats `outside` as "not proven" ([7.3](#73-output-and-exit-status)).

The subset checker is the first thing built (M2) and is tested on its
own: each "out" row above has a fixture that must come out `outside`.

## 4. The analysis

### 4.1 Why today's flow analysis cannot be reused as is

The existing flow track (`src/flow/`) is a worklist fixpoint over a
per-function CFG lowered from the AST, with an origin domain
(`plain`, `arena`, `arena_borrow`, `stack`, `heap`, `undef`,
`composite`). It is built to avoid false positives, and several of its
choices are unsound by design:

- `AbstractState.join` (`src/flow/abstract_state.zig`) sets a local to
  `.plain` (untracked) when two predecessors disagree on its origin. A
  pointer that may be heap object A or heap object B stops being
  tracked, so a later use-after-free through it is missed.
- `transferGap` (`src/flow/cfg_transfer.zig`) keeps `.heap` origins
  alive across statements the CFG could not lower, i.e. it assumes an
  unknown call does not free its arguments.
- `cfg.zig` documents that `return foo()` of an error union is not
  forked into success and error paths, so `errdefer`s are not replayed
  there (the false negative deferred from #17).
- `FnSummary` (`src/model/fn_summary.zig`) is inferred syntactically,
  and `.unknown` is read as "assume nothing happened", not "assume
  anything happened".
- Receiver types come from the ZLS-derived type engine
  (`src/type_engine/`), which degrades to null on failure, and from name
  heuristics (`method_names.zig`: `isAllocatorishName`, ...).

These are the right choices for a low-noise bug finder. Sound mode
needs the opposite choice at each point, so it gets its own domain,
transfer functions, join and summaries. It reuses the parser, the file
and project caches, import resolution, the CFG skeleton (blocks, edges,
defer replay) where it is exact, and the reporter (see
[7.1](#71-shared-parts)).

### 4.2 Which IR

The three candidates:

| IR | What it gives | Cost to zbc |
| --- | --- | --- |
| **AST** (`std.zig.Ast`, what zbc uses today) | Exact source structure, works on code that does not compile, no compiler needed. | No types beyond what the source states, no comptime evaluation, no monomorphization. zbc must expand `defer`/`errdefer` itself and resolve names and receivers itself. |
| **ZIR** (`std.zig.AstGen`, in std) | Produced by std without a compiler fork. AstGen resolves scopes, and (to be verified on the pinned version) encodes `defer` per exit. | Still untyped: a method call's receiver type and comptime control flow are unknown. Undocumented, changes every release. zbc would rebuild its pipeline on it and gain little over the AST for this subset. |
| **AIR** (after Sema) | Typed, monomorphized, comptime evaluated, `defer`/`errdefer` expanded into every exit (Zirakzigil's `docs/phase3.md` makes the same point). The right level for full Zig. | Not exposed by the stock compiler: needs a compiler patch or fork, as CLR (fork) and Zirakzigil (a pinned patched build, `zig-zv`) both do. Code that does not compile cannot be analysed. Per-release rework. |

**Decision for M1-M3: AST, with the subset restricted to what the AST
decides exactly.** Reasons:

1. zbc today is a single binary that runs from `build.zig` with no
   compiler of its own (README, "Build integration"). A fork would
   change what zbc is: it would need to build or download a patched
   compiler per Zig version and per platform. CLR's README says the
   vendored compiler and the plugin must be built with matching
   optimization levels, and Zirakzigil's README says only the layers
   that read AIR need real rework per release. That cost is real and
   recurring.
2. The subset in [section 3](#3-the-subset) was chosen so that every
   fact the analysis needs is syntactically evident: allocator values
   come from typed parameters or named std calls, functions are not
   generic, receivers are project structs or modelled std types. Where
   the AST cannot decide a fact, the function is `outside`. AIR would
   enlarge the subset (generics, comptime), not make the AST subset
   more correct.
3. zbc already lowers `defer`/`errdefer` and `try`/`catch` from the AST
   (`src/flow/cfg_builder.zig`), so the remaining gaps are known and
   listed (4.4).

What this costs: user generic code is out, and it is common in real
Zig. M4 measures how much of real projects is `outside` for this
reason. **Decision point at the end of M4:** if generics or comptime
make the subset cover too little of the evaluated projects to be
useful (the threshold is an open question, Q1), the next step is an AIR
front end. A fork is acceptable for that step only as an optional
backend (`zbc --sound --ir=air`, needing a patched compiler the user
installs) with the AST mode staying the default. The AIR backend would
reuse the domain, summaries, test generator and output; only lowering
changes. Cost estimate for it, to be refined then: one compiler patch
that writes per-function AIR (Zirakzigil's Phase 1 is this), CI that
builds the patched compiler per pinned version, and an AIR-to-CFG
lowering, maintained per release.

The type engine (`src/type_engine/`) is **not** used to decide subset
membership or facts in sound mode. It is heuristic and fails soft. If a
fact needs it, that fact is not available and the function is
`outside`.

### 4.3 Abstract domain

Per program point, per function:

- **Abstract objects.** One per allocation site, with the recency
  abstraction: for a site inside a loop, a "most recent" object (strong
  updates) and a "summary" object for all older ones (weak updates).
  Memory reachable from parameters at entry gets entry objects, created
  lazily per (parameter, field chain) up to depth k. An arena is an
  object; its allocations are objects that belong to it.
- **Entry aliasing.** Two pointer parameters (or field chains reachable
  from them) whose types could refer to the same memory may alias at
  entry. Their entry objects are therefore not assumed distinct: each
  points-to set at entry includes the entry objects of every
  type-compatible parameter, unless the function's printed precondition
  (A6) says they are disjoint. zbc emits such a precondition only when
  it is needed for precision, and checks it at every in-subset call
  site. This applies to writes as well as frees: a write through one
  parameter is a weak update to every entry object it may alias.
- **Object state**: a subset of `{live, freed}` (so `{live}`,
  `{freed}`, `{live, freed}` = may be freed), plus the allocator
  identity it came from (an allocator parameter, a named std
  allocator, or an arena object), and for arenas `{alive, deinit}`.
- **Pointer values**: for each local, a points-to set of abstract
  objects, plus `null` and `untracked` (provably not allocator memory:
  stack, comptime data). Derived pointers (sub-slices, field pointers)
  point to their base object.
- **Field contents** are kept per (abstract object, field), never per
  access path: the store `x.f = p` and the load `x.f` resolve `x`
  through `pts(x)` first. A store is a strong update (replaces the
  field's contents) only when `pts(x)` is exactly one object and that
  object stands for a single concrete block (a most-recent object, or
  an entry object no other parameter may alias). Otherwise it is a weak
  update (union with the old contents). So `x = a; x.f = p;` updates
  the object `a` points to, and a later read of `a.f` sees `p`. Local
  structs on the stack are objects too, so the same rule covers
  `s.buf = ...` for a local `s`.
- **Must edges.** Alongside the may-contents above, the state keeps the
  field edges known to hold on every path: an edge is added only by a
  strong update and removed by any store that may write that field
  (strong or weak) and by freeing the object that holds it. The exit
  leak check (4.5) needs these, because "may still be reachable" is not
  enough to rule a leak out.
- **⊤ (unknown)**: an object an unknown call may have touched. It may
  be live, freed, or reallocated, and a pointer into it may have been
  stored anywhere.

Checks at each statement:

| Event | `safe` requires | Otherwise |
| --- | --- | --- |
| use (load, store, slice, pass to a callee that reads) of `p` | every object in `pts(p)` is `{live}` | `{freed}` on all objects: candidate `bug` (UAF). Any `freed` or ⊤ in the set: `undecided`. |
| `free`/`destroy`/`deinit` of `p` | `pts(p)` is a single object, `{live}`, base pointer, same allocator | `{freed}`: candidate double free. Wrong allocator or derived pointer: candidate invalid free. Anything weaker: `undecided`. |
| function exit (every exit, including error exits) | every object allocated in this call (other than arena blocks, which are released by `deinit`) is `{freed}`, or is must-reachable at that exit from the return value or a parameter (4.5) | `{live}` and not even may-reachable: candidate leak. Anything weaker: `undecided`. |

A "candidate `bug`" becomes `bug` only when a test reproduces it
([section 6](#6-test-generation)); otherwise it is `undecided` with the
witness attached.

Join is set union on points-to sets, field contents and object states
(so `{live} ⊔ {freed} = {live, freed}`), and intersection on must
edges; the opposite of today's join. The domain is finite for a given
function (finitely many sites and entry objects up to depth k, finite
state sets), so the fixpoint terminates without widening.

Path sensitivity: the join loses correlations between branches (the
classic `if (c) free(p); ... if (!c) use(p);`). Sound mode does not
hide that: such code ends `undecided`, and test generation will fail to
produce a reproducer, which is correct. A later refinement (open
question Q3) could add a bounded path-sensitive pass over the
`undecided` cases only, to move some of them to `safe` or `bug`.

### 4.4 Loops, error unions, defer and errdefer

**Loops.** Standard fixpoint; recency abstraction keeps the common
"allocate, use, free in the same iteration" pattern precise (the most
recent object is strongly updated). Objects that survive iterations
(appended to a list, linked into a structure) go to the summary object,
whose state can only weaken.

**Error unions.** Every call to a function whose return type is an
error union forks into a success edge and an error edge, whatever the
syntax around it (`try`, `catch`, `if ... else |e|`, `return f()`,
assignment to an `!T` local inspected later). The error edge is taken
whenever the callee's error set is non-empty; the analysis does not
reason about which inputs fail. The `return f()` case that the
heuristic CFG leaves unforked (#17) is forked here. Allocator calls
fork on `error.OutOfMemory`, which is what test generation drives with
a failing allocator.

**defer / errdefer.** Each exit edge of each scope (fallthrough,
`break`, `continue`, `return`, error return through `try`) gets the
scope's pending `defer`s spliced in, innermost first. `errdefer`s are
spliced only on edges that leave the function with an error, including
`try` and `return error.X` and `return <error union>` on its error
edge, and `errdefer |err|` binds the error. A `defer` body is
analysed separately on each edge it is spliced into, so a free in a
`defer` that runs after an `errdefer` already freed the same object is
a double free on that edge only. Today's `cfg_builder.zig` does most of
this; M3's job is to make it exact and test every combination
([9](#9-milestone-plan)).

### 4.5 Ownership states and transfer

Ownership is tracked through the points-to sets and field contents,
not by naming conventions, and it is decided at each exit, from the
state at that exit. There is no "transferred" flag that a single store
sets once and for all.

At each exit (normal return, error return, each with its spliced
`defer`/`errdefer` bodies applied first), for each object allocated
during this call:

- `{freed}`: fine.
- must-reachable from the return value or from a parameter's entry
  object, through must edges whose holders are all `{live}` (a holder
  in state `{live, freed}` or ⊤ does not count as part of a must
  path): ownership has left the function; fine.
- `{live}` and not may-reachable from any of those roots: candidate
  leak.
- otherwise (`{live, freed}`, ⊤, or reachable only on some paths):
  `undecided`.

Consequences, all of which make the check fail closed:

- Overwriting the last owning path loses ownership. In
  `s.buf = try a.alloc(u8, 4); s.buf = &.{};` the second store is a
  strong update that removes the only edge to the block, so the block
  is unreachable at exit: candidate leak.
- Freeing or overwriting the container that holds the only owning path
  does the same: freed objects are not traversed, and an overwritten
  field no longer holds the edge.
- A weak store (to a field of an object that may be one of several)
  cannot create a must edge, so the stored block is at best
  `undecided` at exit, never silently "transferred".

A callee's effect reaches the caller through its summary as stores
into parameter-reachable fields and frees (4.6), applied at the call
site like the caller's own stores, so the caller's exit check sees
them. After transfer, uses are still checked.

### 4.6 Inter-procedural calls and summaries

zbc has no call graph today (summaries are per callee, computed on
demand; see #20). Sound mode builds one: the call graph of in-subset
functions in the analysed project, from direct calls whose target is
resolved by import resolution without the heuristic type engine.
A call whose target cannot be resolved that way makes the calling
function `outside` (3.1); it is not treated as an unknown call. A call
to a resolved `outside` function is an outside call: every tracked
object except fresh-local ones, plus every block whose allocator chain
is not exempt, goes to ⊤ (3.1).

Summaries are computed bottom-up over strongly connected components;
within a recursive SCC, summaries start at ⊥ and iterate to a fixpoint
(the summary lattice is finite). A summary records, per pointer
parameter and per tracked field path reachable from it:

- **reads / writes**: the callee reads or writes the object (caller
  must have it `{live}`); writes are recorded per field, as the stores
  the caller must apply (strong or weak, per the rule in 4.3);
- **frees / may-free**: the callee frees it on all / some paths,
  separately for success and error returns;
- **consumes / may-consume**: ownership moves out of the caller's
  hands: the callee stores the object into a field reachable from
  another parameter (recorded as that store), or frees it. Storing a
  tracked object in a global is not in the subset (3.3), so a callee
  that does so is `outside`;
- **return**: fresh object from allocator parameter i; borrows from
  parameter j's object; untracked; or a struct with these per field;
- **error behaviour**: which of the above hold on the error return
  (needed for `errdefer` correctness at the caller);
- **preconditions**: e.g. two pointer parameters must not alias when
  the callee frees or writes through one and reads, writes or frees
  through the other. Without such a precondition the callee is
  analysed with the parameters possibly aliased (4.3). Preconditions
  are checked at every in-subset call site and assumed at entry points
  (A6).

No annotations are required. Two escape hatches, both printed in the
output as assumptions and counted in the coverage line:

- `// zbc-sound-assume: <summary>` on an `extern` or `outside` function,
  giving it a summary the caller then trusts. A wrong assumption is the
  user's, and section 5 excludes it from the guarantee by name.
- The std model table (A3): summaries for the std functions in the
  subset, written by hand and versioned with the pinned Zig version.
  Each entry cites the std source lines it was written from, so a
  reviewer can check it. For example, the entry for an arena `free`
  cites `lib/std/heap/ArenaAllocator.zig:608-630` (0.17.0), which is
  why it ends the block's lifetime rather than being a no-op (3.2).

## 5. What "sound" is claimed relative to

### 5.1 The claim

Let `S` be the set of functions given the verdict `safe` by a run of
`zbc --sound` on a project. Then, for every execution of the program
that satisfies assumptions A1-A8 below:

> No use-after-free, double free, invalid free, or leak (as defined in
> 5.2) has its triggering operation inside the body of a function in
> `S`, during a call to that function.

"Triggering operation" is the use, the second free, the invalid free,
or (for a leak) the function exit after which an object allocated
during that call is unreachable and unfreed.

The claim is per function and modular: it relies on the summaries of
callees, which are themselves either computed (callees in the subset)
or trusted (std models, `zbc-sound-assume`, A3 and A7). A `safe`
function whose callee is `outside` is possible only if none of its
tracked objects reaches that callee; otherwise it is `undecided`.

### 5.2 Bug definitions

Over a trace of allocator events (`alloc(a) -> b`, `free(a, b)`,
`arena_deinit(r)`) and memory accesses (`access(p)`, `p` derived from
block `b`):

- **use-after-free**: `access(p)` with `p` derived from `b` after
  `free(_, b)` or after `arena_deinit(r)` for the arena that produced
  `b`, whether or not the memory has since been reused. Out-of-bounds
  accesses are not covered.
- **double free**: `free(_, b)` when `b` is already freed.
- **invalid free**: `free(a, p)` where `p` is not the base of a live
  block allocated by `a` (wrong allocator, derived pointer, or a
  pointer not from any allocator).
- **leak**: on exit from a call to `f` (normal or error), a block
  allocated during that call through a non-arena allocator that is
  not freed, not reachable from `f`'s return value, its parameters, or
  memory reachable from them. Arena allocations leak only if the arena
  itself is leaked (not `deinit`ed and unreachable). This is a
  per-function definition: a block stored into a caller's struct is
  the caller's to free, and is a leak in the caller if the caller
  exits with it unreachable. A block that stays reachable from code
  zbc did not analyse (another package, C) is not covered.

### 5.3 Assumptions

- **A1 Pinned Zig.** The program is compiled by the exact Zig version
  zbc pins (today `build.zig.zon` says
  `0.17.0-dev.607+456b2ec07`, the version 3.2's std names are
  checked against; the sound mode will pin one tagged
  version and record it in its output), with its own std. A project
  whose `minimum_zig_version` names another version is `outside`.
- **A2 Allocator contract.** Every `std.mem.Allocator` implementation
  in use obeys the std contract as modelled: `alloc`/`create` return a
  fresh block disjoint from every live block, or `error.OutOfMemory`;
  `free`/`destroy` end the block's lifetime; `realloc` either ends the
  old block and returns a new one or extends in place as specified;
  `ArenaAllocator.free` ends the freed block's lifetime (std gives the
  block back when it is the most recent allocation, so the next
  allocation may reuse it; 0.17.0 `lib/std/heap/ArenaAllocator.zig:608-630`),
  calling it is not required, and `deinit` ends all the arena's blocks.
  A2 trusts that each allocator behaves as the contract says. It does
  not assume that an allocator keeps block addresses to itself:
  `DebugAllocator` and user allocators may record every address they
  hand out, so other code holding such an allocator may obtain them.
  3.1 does not need that assumption: blocks of any non-exempt chain go
  to ⊤ after outside calls, and an exempt chain is either a std
  allocator named directly that keeps no user-readable record of its
  blocks (`c_allocator`, `smp_allocator`, `page_allocator` without a
  root override; not `std.testing.allocator`, whose
  `allocator_instance` is a `pub var` any code can read, `deinit`, or
  replace) or a wrapper whose state never left this function.
  Obtaining a block's address by guessing it or deriving it by pointer
  arithmetic from another address is excluded by A4 (no forged
  pointers), not by A2. Nor does A2 assume that no other code owns or resets an
  arena (that case is
  handled by sending such blocks to ⊤ after outside calls, 3.1).
  Allocator implementations themselves are not checked.
- **A3 std models.** The std functions zbc models behave as their
  model entries say. A3 is checkable, not a free assumption: a model
  entry that disagrees with std's source at the pinned version is a
  soundness bug in zbc, handled like any other counterexample (5.4).
- **A4 No other undefined behaviour.** The execution has no undefined
  or illegal behaviour outside the stated bug classes: no
  out-of-bounds access, no data race, no reaching `unreachable`, no
  integer overflow in `ReleaseFast`, no corruption of tracked memory
  through untracked pointers, and no forged pointers: no code obtains
  a pointer to a tracked block by guessing its address or deriving it
  by arithmetic from a pointer to other memory. (In safe build modes many of these panic,
  which ends the execution and is consistent with the claim.)
- **A5 Single-threaded tracked memory.** No other thread accesses a
  tracked object. Code that shares one is `outside` (3.3), but code
  outside the analysed project could still do it.
- **A6 Entry-point preconditions.** Every call into a function in `S`
  from code zbc did not analyse (another package, C, a test harness)
  satisfies that function's printed summary preconditions: pointer
  arguments point to live blocks of the stated kind, and the stated
  non-aliasing holds.
- **A7 User assumptions.** Every `zbc-sound-assume` summary is true.
  Each one is listed in the output.
- **A8 What is compiled is what was analysed.** The source zbc read is
  the source compiled; no build step generates or rewrites Zig source
  that zbc did not see; `@import` resolution matches the build's
  (zbc follows `build.zig` module wiring as today; unresolved imports
  make dependent calls unknown).

The TCB is: `std.zig.Ast` (the parser) at the pinned version, zbc's
subset checker, CFG lowering, transfer functions, summary inference,
std model table, and the assumptions above. None of it is mechanically
verified.

### 5.4 Judging a counterexample

A report that the guarantee is broken is a **counterexample** when it
has all of:

1. a Zig source that `zbc --sound` (at a stated zbc commit) gives the
   verdict `safe` for some function `f`, listing no assumptions the
   counterexample relies on;
2. a `zig test` (or `zig run`) under the pinned Zig version, using an
   allocator that obeys A2 (for example the guard allocator of 6.2),
   in which one of the bugs of 5.2 is triggered inside `f`;
3. the safe output lists no `zbc-sound-assume` (A7) entry that the
   execution violates, and the execution violates none of A4-A6 and A8.

A3 and A1-A2 are not on that exclusion list on purpose: if the
execution only shows the bug because a std model entry disagrees with
std's source at the pinned version, that is still a counterexample. The
entry is wrong, not the report.

A counterexample is a soundness bug: it blocks releases of `--sound`
until fixed, gets a regression fixture, and is listed in the changelog.
A report that needs an assumption broken is not a counterexample, but
if the assumption was not stated clearly enough to see that, the doc
is fixed.

## 6. Test generation

### 6.1 From finding to test

For each candidate `bug`, the analysis emits a witness: the function,
the sequence of branch decisions and error edges on the path, the
allocation sites involved, and, for errors that come from allocation
failure, which allocation (by count along the path) must fail.

The generator writes a test into a **scratch copy** of the file
(never the user's tree) so private functions are callable, then runs
`zig test` on it with the pinned Zig:

```zig
// Appended to a scratch copy of src/owner.zig by `zbc --sound --confirm`.
test "zbc: heap-double-free in Owner.reset (src/owner.zig:41)" {
    var guard = zbc_check.GuardAllocator.init(std.testing.allocator);
    defer guard.deinit(); // fails the test on leaks
    const gpa = guard.allocator();

    var o = try Owner.init(gpa);
    o.reset(gpa); // witness: takes the `else` at line 38
    // expected failure: double free of the block allocated at line 22
}
```

Inputs come from the witness:

- **Allocators**: the guard allocator can only be used where the
  test can inject it. An allocator that the function under test takes
  as a parameter, or that sits in a field the test fills through
  `init`, is injected. An allocator the code names directly
  (`std.heap.page_allocator`, `std.heap.c_allocator`,
  `std.heap.smp_allocator`) or reads from a global or from a struct
  field the test cannot set is not. The rewrite is all-or-nothing: in
  the scratch copy the generator rewrites every reference to that
  allocator reachable from the test (in the function under test and in
  everything it calls) to the guard allocator. If any one of those
  references is not a plain expression it can replace (a reference
  inside std or any other non-project code counts as not replaceable),
  nothing is
  rewritten and the finding is `undecided` with the reason "allocator
  not injectable".
- Every injectable allocator parameter gets the guard allocator,
  optionally wrapped in `std.testing.FailingAllocator` with the
  `fail_index` the witness names. For "leak or double free on some
  error path" findings where the index is not pinned down,
  `std.testing.checkAllAllocationFailures` runs the function with every
  allocation failing in turn (it exists in std today; its exact
  signature is checked against the pinned version).
- **Scalars and slices**: the witness's branch conditions over
  integer, bool, enum, optional-null and slice-length parameters are
  solved by a small enumerative search over boundary values (0, 1,
  len-1, max, null, empty). No SMT solver in M1-M3.
- **Receivers and struct parameters**: built by calling the struct's
  own `init` (or a struct literal when every field has a default),
  with the same rules applied to `init`'s parameters.
- **Errors from non-allocator callees**: only when the callee is in
  the subset and the witness also fixes its inputs; otherwise no test.

A test **confirms** a finding only if it fails for the stated reason:
the failure must be the expected panic or fault, attributed to the
expected allocation site (the guard allocator records the allocating
source location). A test that fails differently, or passes, does not
confirm.

### 6.2 The checking allocator

`std.testing.allocator` is not enough on its own. In Zig 0.17.0 and
the 0.18 dev line it is backed by `std.heap.SafeAllocator` (earlier
versions used `DebugAllocator`). Double frees and leaks are reported,
but a read after free is not guaranteed to be caught; SafeAllocator's
own header says most writes after free fault or are eventually
detected. The testing allocator's implementation also changes between
Zig versions.

So zbc ships a small `GuardAllocator` in a test-support module the
generated test imports:

- one or more fresh pages per allocation, never reused during the test;
- `free` marks the pages inaccessible (`mprotect`/`PROT_NONE` on POSIX,
  `VirtualProtect` on Windows), so any later read or write faults;
- a table of live and freed blocks, so a double free or invalid free
  panics with the allocation's source location;
- a fault handler (a `SIGSEGV`/`SIGBUS` handler on POSIX, a vectored
  exception handler on Windows) that maps the faulting address back to
  the guard table, so a use-after-free fault is attributed to the
  block, its allocation site and its free site. Without that mapping a
  segfault cannot be told apart from any other crash and would not
  confirm the finding (6.1). The handler is part of `GuardAllocator`
  and is installed only in generated tests. std installs its own
  segfault handler by default in safe builds (0.17.0:
  `std.options.enable_segfault_handler`, `lib/std/debug.zig:571` and
  `:1539-1540`), which would print a generic message and never consult
  the guard table. Under `zig test` the root module is the test runner,
  not the test file, so a `std_options` declared in the generated test
  is ignored (0.17.0: `lib/std/std.zig:119` reads `root.std_options`,
  and `lib/compiler/test_runner.zig:12` declares its own). zbc
  therefore runs generated tests with its own test runner
  (`zig test --test-runner <zbc runner>`), a copy of std's whose
  `std_options` sets `.enable_segfault_handler = false`, so the guard
  handler is the only one. If a later Zig version makes that
  impossible, the fallback is to install the guard handler after
  std's and chain to std's for addresses the guard table does not own;
- page use is capped per test (planned: 64 MiB of address space, set
  in the generated test); an allocation past the cap makes the test
  stop with a distinct "guard budget exceeded" result, and the finding
  stays `undecided` with that reason rather than being confirmed or
  refuted;
- `deinit` fails the test on any live block, with its allocation site;
- it forwards to a backing allocator (the testing allocator) for its
  own metadata.

It is slow and memory-hungry, which is fine for one test per finding.

### 6.3 What `--confirm` executes

Confirmation compiles and runs the project's own code. `zig test` on
the scratch copy evaluates the project's `comptime` code, reads files
through `@embedFile`, runs `build.zig` logic if the generator needs the
project's module wiring, and then executes the functions under test
with the privileges of the user running zbc. Static analysis alone
(`zbc --sound` without `--confirm`) does none of this: it parses source
and never runs it.

So `--confirm` is off by default, and turning it on is a decision about
trust, not only about speed:

- run it only on code you would already build and test;
- in CI on pull requests from untrusted forks, run it in a job with no
  secrets, no write tokens and no network access (or not at all), the
  same as you would treat `zig build test` on that code;
- the scratch directory is created fresh per run and removed after; it
  is not a sandbox.

### 6.4 When no test can be generated

The finding becomes `undecided` with the reason (for example
"witness needs an I/O error from `std.fs.File.read`", "branch
condition over a struct field the generator cannot set", "test passed:
path appears infeasible"). It is printed with its witness, is never
reported as `bug`, and still prevents the function from being `safe`.
Users can turn an `undecided` into a `bug` by writing the reproducer
themselves, or into `safe` by restructuring the code (CLR's README
makes the same recommendation: prefer code shapes whose resource state
is locally evident).

### 6.5 M1: tests for today's findings

M1 applies the same generator to the heuristic rules' findings (this is
#50), setting the existing `Problem.verdict` to `confirmed` with the
test as `witness`, or leaving it `unknown`. It is never set to
`refuted` by a passing test; a passing test does not prove absence
(the comment on `Verdict` in `src/problem.zig` already says this).

The ceiling is known from the #18 assessment (closed): most heuristic
rules describe bugs that neither panic nor touch the allocator
(borrow, logic, ordering), so no allocator-based test can confirm
them. M1 targets the rules whose bugs a checking allocator can observe:
`heap-use-after-free`, `heap-double-free`, `heap-leak`,
`arena-use-after-kill`, `allocator-mismatch`,
`missing-errdefer-between-tries`, `missing-errdefer-on-out-param`,
`free-then-try-realloc`, `defer-and-errdefer-free-overlap`,
`duplicate-defer-free`, `interior-pointer-destroy`. The final list is
part of M1's output, with every other rule marked "no oracle". The
heuristic findings have no witness path today, so M1 also adds one to
the flow rules (the CFG path the worklist took to the report).

## 7. Coexistence with today's rules

### 7.1 Shared parts

| Shared | Separate |
| --- | --- |
| CLI entry, file discovery, parallel per-file driver (`src/main.zig`) | Subset checker |
| Parser (`std.zig.Ast`), `FileCache`, `ProjectCache`, `@import` and `build.zig` module resolution | Call graph and bottom-up summary computation |
| CFG blocks/edges and defer/errdefer replay from `cfg_builder.zig`, after M3 makes them exact; shared code gets the stricter behaviour, the heuristic transfer functions keep theirs | Abstract domain, join and transfer functions (`src/sound/`) |
| `Problem`, `Note`, `Verdict`, rich/compact/JSON/SARIF printers | std model table, `GuardAllocator`, test generator |
| Suppression syntax | — |

The heuristic type engine, name classifiers and `FnSummary` stay in
heuristic mode only (4.1).

### 7.2 Modes

- `zbc src/`: unchanged. Heuristic rules, exit 1 on findings.
- `zbc --sound src/`: sound mode only. Does not run heuristic rules.
- `zbc --sound --confirm src/`: also generates and runs tests, needs
  the pinned `zig` on `PATH` (or `--zig=<path>`). Without `--confirm`,
  candidate bugs are reported as `undecided (not confirmed: --confirm
  not given)`, so the "every `bug` has a test" half still holds.
  `--confirm` compiles and executes the project's code (6.3), so it is
  never on by default and is not implied by `--sound`.
- `zbc --confirm src/` (M1): heuristic mode, with confirmation for the
  rules in 6.5.

Suppressions: `// zbc-disable-line: <rule>` does not turn an `undecided`
or `bug` into `safe`. A sound-mode suppression is an assumption
(`zbc-sound-assume`) and is listed as one.

### 7.3 Output and exit status

Per function, one of: `safe`, `bug` (with message, witness, path of the
generated test), `undecided` (with reason and witness when there is
one), `outside` (with construct and span). The coverage line from 3.4
ends every run, followed by the list of assumptions in force (A1's
version, std model table version, every `zbc-sound-assume`).

- JSON: one object per function verdict.
- SARIF: `bug` as a result of `kind: "fail"`, `undecided` as
  `kind: "open"`, `outside` as `kind: "notApplicable"`, `safe` as
  `kind: "pass"` (omitted unless `--sarif-pass`).

Exit status: 1 if any `bug`; otherwise 1 if `--strict` and any
`undecided` or `outside` in the requested paths; otherwise 0. The
default is not strict, because adopting `--sound` on an existing
project will start with many `outside` functions.

### 7.4 CI usage

- `zbc --sound --confirm --baseline=sound.baseline src/` fails if a
  function's verdict gets worse than the committed baseline (a `safe`
  function becomes `undecided`/`outside`/`bug`, or counts of
  `undecided` grow), and suggests rewriting the baseline when it
  improves. (Zirakzigil's `zv-own` has a similar `--baseline` gate
  for its counted-open items.)
  The `--confirm` part executes the project's code (6.3): on pull
  requests from untrusted forks, run that job without secrets, write
  tokens or network, or run `--sound` without `--confirm` there.
- New code can be required to be `safe` by path:
  `--strict-paths=src/core/`.
- The generated tests for `bug` verdicts can be written out with
  `--emit-tests=<dir>` so CI artifacts carry the reproducers.
- zbc's own CI adds: subset-checker fixtures, a seeded-bug suite
  (every seeded bug in the subset must be `bug` or `undecided`, never
  `safe`), and the differential oracle (9, M2).

## 8. Prior art

Each entry states only what the project's own README or docs say, read
on 2026-12-11. Where a summary could be wrong it is marked.

**CLR** ([ityonemo/clr](https://github.com/ityonemo/clr), "Checker of
Lifetimes and other Refinement types"). Its README describes a Zig
compiler plugin that transforms AIR into Zig source which performs the
analysis, catching use-after-free, double free, leaks, allocator
mismatch, stack escapes, undefined use, optional, union-variant and
`@fieldParentPtr` misuse, and file descriptor misuse. It depends on a
forked Zig compiler (a submodule) that routes AIR to external plugins
(`-ofmt=air -fair-out=<plugin.so>`); the README lists Zig 0.15.2 and
Linux as prerequisites. Its stated goal is "Rust-level memory safety
guarantees" for Zig without changing the language, and it deliberately
rejects some valid code whose lifecycle is ambiguous (for example
conditionally closing a non-optional file). `LIMITATIONS.md` describes
privileged models of std allocators, file descriptors and `HashMap`.
zbc 2.0 takes from CLR: the strict-by-default stance on ambiguous
lifecycles, base-pointer-only frees, and the evidence that AIR is the
natural level for full Zig. We did not find a formal soundness statement
in its README; one may exist elsewhere in the repository.

**Zirakzigil** ([hotschmoe/zirakzigil](https://github.com/hotschmoe/zirakzigil)).
Its README describes "a formalization layer for multi-contributor Zig":
contracts (`zv.requires`/`ensures`), refinement and brand types,
runtime ownership backstops (`zv.Linear`, generational handles), a
static ownership checker `zv-own` over AIR, a Verus-style verifier
`zvc` using Z3, and an assurance manifest. It says it needs no language
fork and no new syntax; its AIR-reading layers use a pinned patched
compiler build, `zig-zv` (its Phase 1, "one small compiler patch"). Its
`docs/phase3.md` defines four verdicts for `zv-own` (`clean`,
`COUNTED`, `FINDINGS`, `UNPROVEN` for constructs outside its supported
fragment) and says `clean` is "a statement about the constructs the
checker validated, not about the program", lists known silent classes,
and reports, of 225 seeded mistakes, 211 found, 4 unproven, 7 missed
and 3 counted in the run's footer.
zbc 2.0's `safe`/`bug`/`undecided`/`outside` verdicts and the
baseline gate are close to this design; the main differences are that
zbc reads the AST of unannotated code with no patched compiler, and
requires a generated failing test for every `bug`.

**zwanzig** ([forketyfork/zwanzig](https://github.com/forketyfork/zwanzig)).
Its README describes a static analyzer and linter for Zig combining
AST/token rules with CFG-based, path-sensitive checkers, including a
`store-violations-engine` for double free, leaks and use-after-free or
use-after-close. Its docs say it reads types from the syntax tree, does
not run Sema, and "does not generate or read ZIR"; interprocedural
analysis is limited to simple direct calls within one file. (Two
third-party summaries, ledger-calculus's proposal and xperf's lint
guide, describe zwanzig's analysis as ZIR-based; zwanzig's own
`docs/IMPLEMENTATION.md` says otherwise, and this doc follows it.) We did
not find a soundness claim in its README.

**RustBelt and Iris.** RustBelt (Jung, Jourdan, Krebbers, Dreyer,
"RustBelt: Securing the Foundations of the Rust Programming Language",
POPL 2018, <https://plv.mpi-sws.org/rustbelt/popl18/>) is a machine-checked
(Coq) proof that a realistic subset of Rust's type system is sound,
including the verification of some standard-library modules that use
`unsafe`, built on the Iris separation-logic framework
(<https://iris-project.org>). It is the reference point for what a
proven soundness claim looks like: a formal semantics, a semantic
model of types, and a proof. zbc 2.0 does none of that. It borrows the
discipline of stating exactly what is trusted (5.3) and what a
counterexample is (5.4).

**ledger-calculus** ([rickyraz/ledger-calculus](https://github.com/rickyraz/ledger-calculus)).
Rocq proofs of cut admissibility for a small linear-logic calculus of
cancellable futures; its README says the repository has no Zig code
and lists a longer roadmap targeting a Zig project's io_uring buffer
protocol. Its proposal (`docs/ledger-calculus.md`, "Position") says
Rust has a formal foundation (RustBelt, on Iris) and that "Zig does not
yet have a RustBelt counterpart", and surveys CLR, Zirakzigil, zbc and
zwanzig, noting that neither the zbc nor the zwanzig README states a
soundness claim. That observation is accurate for zbc today and is
part of the motivation for this document. zbc 2.0 does not change the
first point: it is not a RustBelt counterpart for Zig.

**Background techniques** (standard, cited for orientation):
abstract interpretation (Cousot and Cousot, POPL 1977); the recency
abstraction for heap allocation sites (Balakrishnan and Reps, SAS 2006);
incorrectness logic for "every reported bug is real" (O'Hearn, POPL
2020), which is the property the test-generation half gives by
construction rather than by proof.

## 9. Milestone plan

Each milestone ends with a measurable exit check. No milestone claims
more than its exit check shows.

### M1 ([#50](https://github.com/ericsssan/zbc/issues/50)): subset spec and test generation for existing findings

- This document, reviewed and merged.
- Witness paths for flow-rule findings (CFG path to the report).
- Test generator (6.1) and `GuardAllocator` (6.2), in a test-support
  module; scratch-copy build with the pinned Zig.
- `zbc --confirm`: sets `verdict = confirmed` with the test as witness
  for the rules in 6.5, JSON and SARIF carry it (the fields exist).
- Exit check: on `test/fixtures` and the external corpus in
  `tools/metrics/external_corpus.json`, report per rule how many
  findings were confirmed. Where the external corpus pins both a buggy
  and a fixed upstream revision, the generated test must fail on the
  buggy revision and pass (or not be generated) on the fixed one; any
  generated test that fails on a fixed revision is a generator bug.
  The confirmation rate is reported as is, whatever it is.

### M2 ([#51](https://github.com/ericsssan/zbc/issues/51)): sound allocator-lifetime analysis

- Subset checker with one fixture per row of 3.3.
- Call graph and SCC summary computation (4.6); std model table v1
  (Allocator, ArenaAllocator, the ArrayList subset).
- Domain and transfer functions of 4.3 in `src/sound/`; UAF, double
  free, invalid free, leak on normal exits.
- `zbc --sound [--confirm]`, verdicts and output of 7.3.
- **Differential oracle**: a generator of random in-subset programs
  (allocations, frees, branches, loops, calls), each run under the
  guard allocator over many inputs. Any dynamic bug in a function
  zbc called `safe` is a soundness bug and blocks the milestone. This
  is the main evidence for the claim, and it is only as good as the
  generator's coverage of the subset; the generator's construct
  coverage is reported alongside.
- Exit check: zero oracle soundness failures over an agreed budget
  (open question Q4); seeded-bug suite fully `bug`/`undecided`; the
  `undecided` rate on the suite reported.

### M3 ([#52](https://github.com/ericsssan/zbc/issues/52)): sound defer/errdefer cleanup

- Exact defer/errdefer splicing on every exit (4.4), including
  `return f()` of an error union (the #17 residue), `errdefer |err|`,
  nested scopes, and `break`/`continue` out of scopes with defers.
- Leak and double-free checks on error exits; error-edge summaries.
- Test generation drives error paths with `FailingAllocator` and
  `checkAllAllocationFailures`.
- Reword the remark in `src/flow/cfg.zig` (the comment on
  unmodelled error-union returns, "a residual false-negative") once
  this lands: the heuristic engine's "sound" there means "no false
  positive", which is not the guarantee this document defines.
- Exit check: a fixture matrix over {defer, errdefer} × {return,
  try, return error.X, return f(), break, continue} × {free, no free,
  double free}, each with an expected verdict; the oracle extended to
  error paths with injected allocation failures.

### M4 ([#53](https://github.com/ericsssan/zbc/issues/53)): evaluation on real projects

- Run on [lbb00/xperf](https://github.com/lbb00/xperf) (which already runs
  zbc in CI; its lint guide runs it with
  `zig run scripts/repo.zig -- lint-all`) and on the repositories
  in the `tools/metrics` external corpus.
- Report per project: functions per verdict (subset coverage), the top
  reasons for `outside`, confirmed `bug`s (each checked by a human and,
  where possible, reported upstream by the maintainer), `undecided`
  rate and its main causes, run time.
- "False positive rate" for sound mode means: `undecided` verdicts
  that a human judges safe. `bug` verdicts cannot be false positives
  unless the test generator is wrong, and each one is checked.
- Decision on the AIR backend (4.2) based on how much is `outside`
  because of generics and comptime.

## 10. Open questions and risks

Open questions:

- **Q1** What subset coverage on M4's projects makes the AST approach
  worth continuing, and what triggers the AIR backend? Proposed: if
  generics/comptime account for most `outside` functions in the
  allocation-heavy parts of the evaluated projects, start the AIR
  spike. A number is to be agreed before M4 runs, not after.
- **Q2** Which exact Zig version to pin for sound mode. zbc's
  `build.zig.zon` currently names a 0.17 dev build. 0.17.0 is now
  tagged, and the std citations in this doc were checked against it,
  so it is the proposed pin for A1. std APIs keep changing on the 0.18
  dev line, so the pin is a real constraint on users.
- **Q3** Whether to add a bounded path-sensitive pass for `undecided`
  cases caused by correlated branches, and how much it moves.
- **Q4** The oracle budget for M2/M3 exit (programs × inputs), and
  whether oracle findings against `safe` are tracked as issues
  publicly.
- **Q5** Whether `zbc-sound-assume` is a comment or a separate file
  (comments travel with code; a file is easier to audit).
- **Q6** Whether entry-point preconditions (A6) should be checked at
  runtime in generated tests or by a debug-mode shim.

Risks:

- **R1 zbc itself is unverified.** The guarantee is only as good as
  the subset checker, lowering and transfer functions, and
  `cfg_builder.zig` alone is over 6,000 lines. Mitigations: the sound
  path is separate and smaller than the heuristic one; the
  differential oracle; seeded-bug suites; adversarial review rounds
  (Zirakzigil's `phase3.md` reports that each of its review rounds
  found silent misses, which is the realistic expectation). The doc
  and the output say "sound by design, not by proof".
- **R2 The subset may be too small to matter.** Real Zig code uses
  generics and containers of owning elements everywhere. If M4 shows
  low coverage, the honest result is a narrow tool or an AIR backend,
  not a widened claim.
- **R3 `undecided` may dominate.** A sound analysis without path
  sensitivity can leave many functions `undecided` on correct code.
  If that happens, users will ignore the mode; Q3 is the response.
- **R4 Zig churn.** The std allocator API, container APIs and the
  testing allocator change between versions (`DebugAllocator` was
  previously `GeneralPurposeAllocator`; `ArrayList` became unmanaged by
  default). Each version bump means re-checking the model table and
  generator. An AIR backend would add compiler-internal churn on top.
- **R5 Test generation coverage.** Many witnesses need inputs the
  generator cannot build (I/O errors, complex structs), so many
  candidates will stay `undecided`. This weakens usefulness, not
  soundness.
- **R6 Guard allocator portability.** Page protection is POSIX and
  Windows only; WASI and freestanding targets cannot run confirmation
  tests and get `undecided` for every candidate.
- **R7 Scope creep from heuristic mode.** Sharing code with the
  heuristic path risks importing its false-positive-avoiding shortcuts
  into sound mode. Shared code is limited to what 7.1 lists, and the
  sound path's tests fail on any `.plain`-on-disagreement join or
  "unknown call frees nothing" assumption.
