# Changelog

All notable changes to this project are documented here. Versions follow [Semantic Versioning](https://semver.org/) (0.x: minor versions may break).

## [Unreleased]

## [0.3.0] - 2027-01-04

### Changed

- `index-minus-one-without-zero-guard` is opt-in. Since `--enable` replaces
  the default rule set, run `zbc src/` and
  `zbc --enable=index-minus-one-without-zero-guard src/` separately to run
  both. The library's default `Config` also omits the rule, and the
  `zig build` self-scan follows the default CLI rule set.
- Code that shrinks a container after a length check (for example clears it and
  fills it again, or passes `&` of it to a function) can now get a
  `divmod-by-len-without-nonempty-guard` error although it is safe.
- A file using syntax newer than Zig 0.17.0 that the parser rejects now fails
  the run with `parse-error`.

### Fixed

- zbc no longer panics when it joins two different optional single-item or
  many-item pointer types, such as `?*u32` and `?*const u32`, or the branches in
  `.a => if (c) null else "yes", .b => if (c) null else "maybe"`. In a Debug or
  ReleaseSafe build one such expression ended the whole run; a ReleaseFast build
  carried on unchecked. The type of joined branches now follows Zig's rules more
  closely for optionals, error unions and sentinels, and includes every `break`
  of a labeled block or loop and the right side of `orelse` and `catch`. Where
  Zig needs a declared type to join the branches, the type is unknown.
- The accuracy baseline gate uses the base revision's comparator, requires
  separate approval for gate changes and recall drops, and accepts a push
  trailer only when the pushed commits have no associated PR
  ([#45](https://github.com/ericsssan/zbc/issues/45)).
- Index-minus-one: a zero guard that leaves with a bare `break` or `continue`
  now covers only uses inside that loop, an early-exit guard is dropped when
  the guarded name is assigned before the use, and a guard has to run on every
  path to the subscript. Subscripts these guards hid are now reported
  ([#78](https://github.com/ericsssan/zbc/issues/78),
  [#81](https://github.com/ericsssan/zbc/issues/81)).
- `tagged-union-payload-early-exit` no longer counts these as borrowing the
  local: a call on a field that shares its name (`self.buf.ready.borrow()`), a
  by-value method or function-pointer field call, and a same-named local in an
  inner block that has ended. It now reports a pointer borrow through a
  `switch` pointer capture, a parenthesized receiver
  (`(state).ready.register(save)`) and an element of an inline array
  (`state.ready[i].borrow()`)
  ([#65](https://github.com/ericsssan/zbc/issues/65)).
- `tagged-union-payload-early-exit` now recognizes a possible borrow in
  `local.payload.?.method()` when the analyzer resolves a direct inline optional
  payload and a pointer receiver ([#65](https://github.com/ericsssan/zbc/issues/65)).
- `tagged-union-payload-early-exit` now excludes a later standalone method call
  as a possible escape when the call and fallible assignment are both direct
  statements in the function body. Calls with uncertain order still count as
  possible escapes ([#65](https://github.com/ericsssan/zbc/issues/65)).
- `tagged-union-payload-early-exit` now treats `@field(local, "payload")` with a
  string literal name as `local.payload` when it looks for a method call that
  may borrow the local, so `@field(local, "payload").method()` with a pointer
  receiver is reported ([#65](https://github.com/ericsssan/zbc/issues/65)).
- Index-minus-one: a `c[0]` access or an `and`/`or` guard now counts only on the paths that evaluate it, so `s.items[s.items.len - 1]` after `if (k) log(s.items[0]);` or after `(q and s.items.len > 0) or …` is reported, with or without a removal. They also have to name the same container: `other.items.len > 0 and …` no longer counts. `end > start and buf[end - 1]` needs `start` to be known not to be negative, and `end != start` no longer counts ([#101](https://github.com/ericsssan/zbc/issues/101)).
- Index-minus-one: an early-return guard is no longer dropped by a write to the index inside a `defer` or `errdefer` that has not run yet, so `s.buf[s.n - 1]` after `if (s.n == 0) return;` and `defer s.* = undefined;` is no longer reported. A `defer` whose block ends before the access still counts, as does one that ran on an earlier pass of a loop or of a labelled `switch` that `continue`s itself, when that starts after the guard. The `assert` guard still counts a deferred assignment where it is written, and a write in an `errdefer` can still be reported when the `errdefer` holds a loop with a `break` ([#96](https://github.com/ericsssan/zbc/issues/96)).
- Index-minus-one, divide-by-len, `ptr-slice-without-bounds-check` and `slice-from-fixed-offset-without-len-check`: a length guard no longer survives a shrink of the container, so `s.items[s.items.len - 1]` after `s.pop()` behind `if (s.items.len == 0) return;` is reported. A shrink is a removing, clearing, resizing or ownership-taking method on the container or on what holds it, a write to it, to its `len` or through a parent, or `&` of it passed to a call. A shrink on a path that leaves the function does not count after it, and a fixed array cannot shrink. Removing one element keeps a guard of two or more, and a new guard after the shrink still counts. After a shrink, a guard the value-range oracle cannot follow no longer counts for index-minus-one, even when the access is safe. A call that receives a pointer without `&` is not tracked ([#95](https://github.com/ericsssan/zbc/issues/95)).
- Index-minus-one and the other length-guard rules, after a shrink: a same-named array in an earlier block no longer hides a shrink of a slice field, a removal in a labelled `switch` that `continue`s itself is unbounded, and a removal on a path that ends in `continue` counts only from the next pass of the loop ([#99](https://github.com/ericsssan/zbc/issues/99)).
- Index-minus-one now proves two more cases, which removes some false positives: a positive integer literal `const` of an enclosing container, and an access in the statement right after `slice.len += <positive literal>`, if that statement has no call, block, loop, `defer`, `errdefer` or `asm` ([#23](https://github.com/ericsssan/zbc/issues/23)).
- Index-minus-one and divide-by-len: a length guard is now dropped when the container is replaced through a parent (`self.* = .{};`) ([#23](https://github.com/ericsssan/zbc/issues/23)).
- Index-minus-one: an element access in the previous statement now counts as proof that a slice without a sentinel is not empty, which removes some false positives ([#43](https://github.com/ericsssan/zbc/issues/43)).
- A file with syntax errors is no longer reported as clean: each parse error is a `parse-error` diagnostic at its file:line:col (in every output format, including SARIF) and zbc exits 1; no other rules run on a file that does not parse ([#42](https://github.com/ericsssan/zbc/issues/42)).
- Index-minus-one: the token guards no longer fail open on an empty-body zero check (`if (n == 0) {}`), a subscript inside a tautological guard's own arm (`if (n != 0 or n == 0) return buf[n - 1];`), an `and` guard whose subscript sits beyond an `or` or outside its group (`assert((n != 0 and q) or q)`, `if (q or (n > 0 and q))`), or a `break :blk` out of a labelled block; value-range tests now cover `!`, the `or` then-arm join and the `and` else-arm join ([#63](https://github.com/ericsssan/zbc/issues/63)).
- `build.zig.zon` `minimum_zig_version` is now `0.17.0`, matching the documented requirement ([#68](https://github.com/ericsssan/zbc/issues/68)). Index-minus-one and related assert-fact rules: an indirect call (`fp.*()`, `fns[i]()`, `(f)()`) now drops facts on globals and field paths, a `fn (...)` parameter type no longer hides the earlier parameters from the locality check, and the cross-rule precision change from #62 is covered by tests ([#63](https://github.com/ericsssan/zbc/issues/63)).
- Index-minus-one: a parameter or local whose address is taken (`&n`) is no longer treated as call-safe, a parameter name inside a `fn (...)` parameter type no longer shadows a global, and an `if`-guard fact (early return or flow-derived) on a global or field path is dropped at an intervening call: a call earlier in the subscript's own statement counts, a call anywhere in a loop drops the fact on the back edge, a call in the rest of the guard's condition or its `else` arm counts, and a call inside the guard's own exit (`if (gn == 0) return foo();`) does not ([#70](https://github.com/ericsssan/zbc/issues/70)).
- Accuracy-baseline workflow: `tools/metrics/resolve_base.sh` fails closed (runs under `set -e`, and a PR merge commit with no first parent, as in a shallow checkout, fails the step instead of skipping the check); its test now checks the script's exit status ([#75](https://github.com/ericsssan/zbc/issues/75)).
- Accuracy-baseline workflow: the base-revision logic (including the force-push merge-base and HEAD^ fallback paths) moved to `tools/metrics/resolve_base.sh`, tested against throwaway repos by `tools/metrics/test_resolve_base.sh` in CI; `actions/checkout` and `mlugg/setup-zig` are pinned to commit SHAs ([#72](https://github.com/ericsssan/zbc/issues/72)).
- Accuracy harness: a label removed at one end and added at the other no longer passes as a uniform line shift (which could hide a lost true positive or report a caught one as lost); the report and baselines now carry a hash of each label line with its neighbours, a shift needs those hashes to move unchanged and be distinct, a report without hashes is never trusted as shifted, and a normal run fails (exit 1, after the numbers) if a label's committed hash differs from the live one ([#59](https://github.com/ericsssan/zbc/issues/59)).

## [0.2.0] - 2026-12-13

Covers everything since the v0.1.3 release, including the commits under the unreleased `v0.1.4` tag.

### Added

- `lock-held-across-early-exit` rule: a `lock()` released by a later `unlock()` with a `return`/`try` in between can exit holding the lock; `lock(); defer unlock();` is recognized as safe. ([#21](https://github.com/ericsssan/zbc/issues/21), [419d153](https://github.com/ericsssan/zbc/commit/419d153))
- Finding-regression harness `tools/metrics/regress.py`: runs `zbc --format=sarif` over a corpus and diffs findings against a committed baseline; CI runs it on every push and PR. ([#19](https://github.com/ericsssan/zbc/issues/19), [9069f02](https://github.com/ericsssan/zbc/commit/9069f02), [cdb4992](https://github.com/ericsssan/zbc/commit/cdb4992))
- `--format=sarif` emits a SARIF 2.1.0 document; findings carry a three-valued `verdict` and optional `witness`, also shown in `--format=json`. ([#25](https://github.com/ericsssan/zbc/pull/25))
- Cross-file ownership summaries: cross-file `may_free_fields` and transitive `takes_ownership_of`. ([#26](https://github.com/ericsssan/zbc/pull/26))
- Labeled fixture corpus (`// zbc-expect:` / `// zbc-expect-not:`) with a precision/recall harness; CI fails when a change stops catching a labeled bug. ([#44](https://github.com/ericsssan/zbc/pull/44))
- README section on what zbc does and does not guarantee. ([#48](https://github.com/ericsssan/zbc/pull/48))
- `docs/SOUNDNESS.md`: design for the zbc 2.0 sound ownership mode. ([#54](https://github.com/ericsssan/zbc/pull/54))

### Changed

- Requires Zig 0.17.0 (ported to its std and AST API changes; CI builds with 0.17.0). ([dd5f557](https://github.com/ericsssan/zbc/commit/dd5f557), [e212962](https://github.com/ericsssan/zbc/commit/e212962))
- Value-range analysis proves a minimum length from `len >= N` guards (and the else branch of `len < N`), used by the ptr-slice check. ([#23](https://github.com/ericsssan/zbc/issues/23), [16ffa49](https://github.com/ericsssan/zbc/commit/16ffa49))
- Transitive effect flags (`may_grow_collections`, `may_invoke_gc`, `may_run_on_any_thread`) propagate across `@import` edges and through method calls. ([#20](https://github.com/ericsssan/zbc/issues/20), [3916abd](https://github.com/ericsssan/zbc/commit/3916abd))
- build.zig named-module resolution follows `addImport("name", <var>)` to the variable's `createModule`/`addModule` declaration. ([#20](https://github.com/ericsssan/zbc/issues/20), [5336e91](https://github.com/ericsssan/zbc/commit/5336e91))
- Invariant and detector lists are derived from one registry; `--enable`/`--disable` accept the kebab-case id printed in findings, and every id resolves via `--explain`. ([#29](https://github.com/ericsssan/zbc/pull/29))
- The registry owns each detector's id and toggle; a detector emitting another rule's id is an error in non-ReleaseFast builds; renamed ids keep an alias. ([#30](https://github.com/ericsssan/zbc/pull/30))
- `index-minus-one-without-zero-guard` treats a dominating assert as a zero guard. ([#56](https://github.com/ericsssan/zbc/pull/56))

### Fixed

- `errdefer` bodies are replayed on `return err` from `catch`/`else` captures. ([#24](https://github.com/ericsssan/zbc/pull/24))
- Method lookup falls through to `@import` traversal on a global-index miss. ([#27](https://github.com/ericsssan/zbc/pull/27))
- Cross-file `TypeInfo` tokens are read through the tree that owns them (panic on `std/Io/Uring.zig`). ([#37](https://github.com/ericsssan/zbc/pull/37))
- `summaryByMethodCrossFile` no longer re-analyses its own file without end. ([#38](https://github.com/ericsssan/zbc/pull/38))
- Undefined behaviour in `originOfInit` writing through a `*const` state; CI runs ReleaseFast tests. ([#39](https://github.com/ericsssan/zbc/pull/39))
- Rule misses and false positives on fixtures from #41 (precision 95.9% → 100%, recall 85.5% → 96.5% on in-repo fixtures). ([#55](https://github.com/ericsssan/zbc/pull/55))
- Accuracy-harness review fixes: labels in multiline strings, exit codes, (rule, line) matching, unlabeled fixtures. ([#58](https://github.com/ericsssan/zbc/pull/58))
- `index-minus-one-without-zero-guard`: `or`/negation, escape, non-local and binding gaps. ([#62](https://github.com/ericsssan/zbc/pull/62); issues [#57](https://github.com/ericsssan/zbc/issues/57), [#61](https://github.com/ericsssan/zbc/issues/61))
- `tagged-union-payload-early-exit`: method chains through payload fields count as escapes. ([#64](https://github.com/ericsssan/zbc/pull/64); issue [#60](https://github.com/ericsssan/zbc/issues/60))

### Security

Robustness fixes for crafted or unusual input (see Fixed):

- Undefined behaviour in optimized builds from a write through a `*const` state in `originOfInit`. ([#39](https://github.com/ericsssan/zbc/pull/39))
- Endless mutual recursion in `summaryByMethodCrossFile`, a denial of service. ([#38](https://github.com/ericsssan/zbc/pull/38))
- Panic from indexing the local tree with a cross-file token index. ([#37](https://github.com/ericsssan/zbc/pull/37))

[0.3.0]: https://github.com/ericsssan/zbc/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ericsssan/zbc/compare/v0.1.3...v0.2.0
