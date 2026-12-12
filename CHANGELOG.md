# Changelog

All notable changes to this project are documented here. Versions follow [Semantic Versioning](https://semver.org/) (0.x: minor versions may break).

## [0.2.0] - 2026-12-13

Covers everything since the v0.1.3 release, including the commits under the unreleased `v0.1.4` tag.

### Added

- `--format=sarif` emits a SARIF 2.1.0 document; findings carry a three-valued `verdict` and optional `witness`, also shown in `--format=json`. ([#25](https://github.com/ericsssan/zbc/pull/25))
- Cross-file ownership summaries: cross-file `may_free_fields` and transitive `takes_ownership_of`. ([#26](https://github.com/ericsssan/zbc/pull/26))
- Labeled fixture corpus (`// zbc-expect:` / `// zbc-expect-not:`) with a precision/recall harness; CI fails when a change stops catching a labeled bug. ([#44](https://github.com/ericsssan/zbc/pull/44))
- README section on what zbc does and does not guarantee. ([#48](https://github.com/ericsssan/zbc/pull/48))
- `docs/SOUNDNESS.md`: design for the zbc 2.0 sound ownership mode. ([#54](https://github.com/ericsssan/zbc/pull/54))

### Changed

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
- `index-minus-one-without-zero-guard`: `or`/negation, escape, non-local and binding gaps. ([#62](https://github.com/ericsssan/zbc/pull/62))
- `tagged-union-payload-early-exit`: method chains through payload fields count as escapes. ([#64](https://github.com/ericsssan/zbc/pull/64))

### Security

Robustness fixes for crafted or unusual input (see Fixed):

- Undefined behaviour in optimized builds from a write through a `*const` state in `originOfInit`. ([#39](https://github.com/ericsssan/zbc/pull/39))
- Endless mutual recursion in `summaryByMethodCrossFile`, a denial of service. ([#38](https://github.com/ericsssan/zbc/pull/38))
- Panic from indexing the local tree with a cross-file token index. ([#37](https://github.com/ericsssan/zbc/pull/37))

[0.2.0]: https://github.com/ericsssan/zbc/compare/v0.1.3...v0.2.0
