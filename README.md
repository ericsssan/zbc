# zbc

Infers Zig lifetime, ownership, and cleanup bugs from your code — no
annotations, no runtime instrumentation.

## What zbc does and does not guarantee

zbc is a heuristic bug finder, not a proof of safety. It reports likely
lifetime, ownership and cleanup bugs (the [rules](#rules) below) by
reading your code as written, with no annotations.

It is not sound. A clean run does not prove the code is free of these
bugs, and a finding can be a false positive. Silence a false positive
with `// zbc-disable-line: <rule-id>` (see [Suppressions](#suppressions)).

Known limits, all tracked in the open:

- Rules miss bugs. On zbc's own labeled fixtures, recall is 97.3%
  (73 of 75) and precision 100% (no false positives); these are the
  cases the rules were written for. On the pinned 60-file external
  sample, zbc found 23 of 44 labeled bugs (52.3% recall). Only labeled
  lines in those files are scored, so the sample says nothing about
  precision on real code, and it is too small and too skewed to infer
  overall accuracy. The two fixture
  misses are the original
  [bun#29422](https://github.com/oven-sh/bun/pull/29422) Decompressor
  and Body shapes for `partial-union-write`: the half-written union is
  read by another function, and zbc does not follow calls for this rule
  yet ([#20](https://github.com/ericsssan/zbc/issues/20),
  [`tools/metrics`](tools/metrics/README.md)).
- Some guards are not understood. For example,
  `index-minus-one-without-zero-guard` drops a zero guard on a global or a
  field when a `defer` between the guard and the subscript makes a call,
  although that call runs later.

Proof-based verification establishes that a property holds on every
path. zbc only flags paths that look wrong, so treat its output as a
review aid, not as a guarantee.

To report a false positive or a missed bug, see
[False positives and missed bugs](#false-positives-and-missed-bugs).

## Example

```zig
const Owner = struct {
    data: []u8,
    pub fn deinit(self: *Owner, gpa: Allocator) void { gpa.free(self.data); }
};

var owner = Owner{ .data = try gpa.alloc(u8, 16) };
const x = owner.data;
owner.deinit(gpa);   // frees self.data — zbc reads the body to know this
_ = x;               // → heap-use-after-free
```

## Build integration

Requires Zig 0.17.0.

```sh
zig fetch --save https://github.com/ericsssan/zbc/archive/refs/tags/v0.3.0.tar.gz
```

```zig
// build.zig
const zbc_dep = b.dependency("zbc", .{
    .target = target,
    .optimize = .ReleaseFast,
});

const zbc_run = b.addRunArtifact(zbc_dep.artifact("zbc"));
zbc_run.addArg("src/");

b.default_step.dependOn(&zbc_run.step);
```

## CLI

For standalone use:

```sh
zig build -Doptimize=ReleaseFast
zbc src/
zbc --format=compact src/   # grep-friendly
zbc --list-rules
zbc --explain <rule-id>
```

Exit 0 if clean, 1 if problems found. A file that does not parse with
the Zig grammar zbc was built with is reported as `parse-error`
diagnostics (file:line:col of each syntax error) and counts as a
problem; zbc runs no other rules on it
([#42](https://github.com/ericsssan/zbc/issues/42)). `parse-error` is listed by
`--list-rules` and `--explain`, but it is not an invariant: it cannot
be enabled, disabled or suppressed.
After the first syntax error a file may show follow-on parse errors.

## Rules

`--enable` replaces the default rule set with the rules you name. To run
the default rules and the opt-in `index-minus-one-without-zero-guard`
rule, run these commands separately.

```sh
zbc src/
zbc --enable=index-minus-one-without-zero-guard src/
```

The library's default `Config` and the self-scan run by `zig build` use
the same default rule set.

113 rules (10 flow-analysis invariants, 103 pattern detectors) in two families:

**Flow analysis** — must-not-escape / must-not-free-twice guarantees via
per-fn CFG and abstract interpretation:

`heap-use-after-free`, `heap-double-free`, `arena-use-after-kill`,
`arena-escape`, `stack-escape`, `use-undefined`, `allocator-mismatch`,
`interior-pointer-destroy`

**Pattern detectors** — catches recurring bug shapes from real Zig PRs:

- Heap leak / aliasing: `heap-leak`, `partial-union-write`,
  `aliased-heap-dupe`, `clobbered-by-struct-reset`, `realloc-byte-count`,
  `asymmetric-field-free`, `free-without-null-then-check`,
  `overwrite-without-deinit`
- Error-path cleanup: `missing-errdefer-between-tries`,
  `free-then-try-realloc`, `destroy-after-deinit-in-loop`,
  `dead-errdefer-in-result-fn`, `duplicate-errdefer`,
  `missing-errdefer-on-out-param`, `unreleased-refs-on-error`,
  `unreleased-factory-handle`
- Pointer / slice stability: `hashmap-getptr-rehash`,
  `arraylist-items-slice`, `fd-write-after-close`,
  `stack-fallback-escape`, `slice-of-arena-into-heap`,
  `borrowed-slice-into-out-param`,
  `borrowed-slice-into-stack-buffer-returned`,
  `memset-undef-after-len-truncation`,
  `sentinel-strip-free-size-mismatch`
- Tagged-union semantics: `tagged-union-retag-with-old-payload-read`,
  `union-deinit-without-inert-reset`, `self-undefined-after-destroy`,
  `return-borrowed-payload`
- Lifecycle / sibling consistency: `reset-skips-pooled-resource-release`,
  `missing-deinit-on-composed-owner`, `owned-field-no-outer-cleanup`,
  `deinit-order-violates-construction-dep`,
  `defer-and-errdefer-free-overlap`, `move-out-without-restore`
- Concurrency: `publish-then-touch-self`

`zbc --explain <rule-id>` prints the rationale, canonical bug, and fix.

## False positives and missed bugs

If zbc fires on correct code (false positive) or misses a real bug (false
negative), please [open an issue](https://github.com/ericsssan/zbc/issues)
with a minimal reproducer.  Both matter — FP reports drive suppression
improvements, FN reports drive new rules and deeper inference.

Precision and recall are measured per rule on a labeled corpus, and CI
fails if recall drops; see [`tools/metrics/README.md`](tools/metrics/README.md).

## Suppressions

Silence a false positive with a source comment:

```zig
buf[idx - 1] // zbc-disable-line: index-minus-one-without-zero-guard

// zbc-disable-next-line: heap-use-after-free
_ = ptr;

_ = val; // zbc-disable-line: *   (all rules on this line)
```

## Sponsor

If zbc saves you debugging time, consider [sponsoring development](https://github.com/sponsors/ericsssan).

## Acknowledgements

- [ZLS](https://github.com/zigtools/zls) — type-resolution internals
  (`DocumentStore`, `InternPool`, `Analyser`) extracted and adapted into
  `src/type_engine/` as zbc's embedded type engine.  Not imported as a
  package; vendored and modified in-tree.
