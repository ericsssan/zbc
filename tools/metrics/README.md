# Measuring zbc (issue #19)

Two tools, both run in CI on every push and PR:

```
tools/metrics/accuracy.py     # precision/recall against labeled ground truth
tools/metrics/regress.py      # exact finding diff against a snapshot
```

`accuracy.py` answers "is zbc right?": every corpus file says which
lines each rule should and should not fire on, and the harness counts
true positives, false positives and false negatives. It fails CI when
recall drops, so a suppression that kills a real catch can't land
quietly.

`regress.py` answers "did anything change?": it fails on any added or
removed finding, labeled or not, and leaves it to the reviewer to say
whether the change is good.

Both tools select every rule, including opt-in rules, to measure detector
behavior independently of the CLI defaults.

## Labels

Ground truth lives next to the code, as trailing comments on the line
zbc reports:

```zig
    items[0] = 99; // zbc-expect: arraylist-items-slice
    items[0] = 99; // zbc-expect-not: arraylist-items-slice
    x = .{ .a = try f() }; // zbc-expect-not: partial-union-write, tagged-union-payload-early-exit
```

- `zbc-expect: <rule>` — the rule should fire on this line. If it does,
  that's a true positive (TP); if not, a false negative (FN).
- `zbc-expect-not: <rule>` — a known non-finding, usually a fixture's
  "should NOT fire" control. If the rule fires here, that's a false
  positive (FP).
- Several rule ids can be listed, comma-separated. A label can follow
  another comment on the same line. If the line also has a
  `zbc-disable-line` suppression, the suppression must come first.
- Matching is by (rule, file, line). The column is ignored, and several
  findings of one rule on one line count once.
- Rule ids are checked against `zbc --list-rules`. A typo is a harness
  error, not a silent miss.
- A line inside a multiline string literal (`\\ ...`) is string
  content, so a `zbc-expect` there is not a label.
- Every in-repo file needs at least one label; a file with none could
  only count false positives. A file that is deliberately unlabeled
  (zbc should report nothing in it) says so with `// zbc-expect-none` on
  a line of its own.
- A file that is not UTF-8 is a harness error (exit 2).

In-repo corpus files are **closed-world**: a finding on a line with no
`zbc-expect` for that rule is a false positive, whether or not the line
also has a `zbc-expect-not`. The report lists the two separately
(`fp_known` and `fp_unlabeled`).

Label a bug at the line zbc reports for that rule. If the rule misses
the bug today, label the line the rule would report: look at where the
rule's sibling fixtures fire. If a fix later makes the rule fire on a
neighbouring line, move the label in the same PR.

## The corpus

**In repo (gated in CI):** `test/fixtures/`, 41 files. Each fixture
reduces a real bun, ghostty, TigerBeetle or Zig bug to its shape (see
`test/fixtures/README.md` for the PR behind each one), with fires-cases
labeled `zbc-expect` and controls labeled `zbc-expect-not`. Pass other
paths to score a different set: `accuracy.py test/fixtures path/to/more`.

**External corpus.** `external_corpus.json` lists real files
from upstream projects at pinned revisions. It includes pre-fix bug
sites (`expect`) and fixed sites as controls (`expect_not`). `--external` downloads each file
from `raw.githubusercontent.com` into a cache outside the repo
(`$ZBC_CORPUS_CACHE`, else `$XDG_CACHE_HOME/zbc-corpus`, else
`~/.cache/zbc-corpus`). It checks the
pinned SHA-256 on every run and only caches verified downloads.
Each entry records the upstream licence (MIT or Apache-2.0). The harness
reads the files in place in the cache.

External files are **open-world** by default: only labeled lines are
scored. Other findings are listed as `unlabeled` and left out of
precision, because nobody has triaged them yet. An entry with
`"closed": true` says every finding in the file has been triaged, so
it's scored like an in-repo file.

The **External accuracy (advisory)** workflow runs nightly at 02:23 UTC
and can be dispatched from Actions. It builds zbc with ReleaseSafe,
checks the corpus hashes even on a cache hit, reports precision and recall
without enforcing a baseline, and uploads `external-accuracy.json`, which holds counts only. A
completed report has
`"status": "complete"`. A failed run uploads `"status": "error"` with a
`phase` of `setup`, `fetch`, or `scan`. When the harness reports an error,
the JSON includes its message and, for per-file failures, the corpus
filename. The failed step log also shows the error. The workflow runs
independently of pull request checks.

```
tools/metrics/accuracy.py --external                 # fetch if needed, score
tools/metrics/accuracy.py --external --fetch-only    # just fill the cache
tools/metrics/accuracy.py --external --offline       # never touch the network
tools/metrics/accuracy.py --external --details FILE  # list each finding
```

For the external corpus, the checked-in baseline and the `--json` report
hold only the file and label totals and the per-rule and overall counts.
`--details` writes the per-finding lists to a file outside the repo; keep
it local. With a counts-only baseline, a run compares recall and counts
but can't list which findings changed.

To add an external case, take the upstream commit the fix was applied to
(the first parent of the PR's merge commit), find the bug line in that
revision, and add an entry with the repo, rev, path, `sha256` (`shasum -a 256`),
licence, PR link and labels. Then run `--external --update-baseline`.

## Running it

```
zig build
python3 tools/metrics/accuracy.py              # compare with the baseline
python3 tools/metrics/accuracy.py --no-baseline  # just the table
python3 tools/metrics/accuracy.py --json r.json  # full report, machine-readable
python3 tools/metrics/test_accuracy.py         # the harness's own tests
```

The text table has one row per rule (TP, FP, FN, precision, recall).
Rows that changed since the baseline show `old → new` and are marked
`*`, and the newly caught, newly false, fixed and **lost** findings are
listed under the table. In CI the same per-rule deltas go to the job
summary.

The JSON report (`--json`, same shape as the baseline) has the overall
and per-rule counts, precision and recall. For the in-repo corpus (and
in the external `--details` file) it also has every finding sorted into
`tp`, `fn`, `fp_known`, `fp_unlabeled` and `unlabeled` as
`rule<TAB>file:line`. `label_lines` maps each `tp` and `fn` key to a
12-hex sha256 of its label line and the line on each side (whitespace
trimmed); the gate uses it to check line shifts. A normal run also
fails (exit 1, after printing the numbers) if a label present in both
the baseline and the live report has a different hash there: the label
line or a neighbour changed, or the hash was edited by hand. Rerun with
`--update-baseline`. Only keys on both sides are compared, so a
label that is only added or removed doesn't trip it; a shift that lands
a label on another label's old line can.

**Harness errors are not zero findings.** zbc crashing, running past
`--timeout` (default 300 s), printing `cannot analyze`, or producing no
SARIF; a corpus file that doesn't parse; a bad label; or a pinned file
that can't be fetched or fails its hash all exit with code 2 and print
no numbers. The parse check runs `zig fmt --stdin`, because zbc analyzes
a file with syntax errors without saying so (#42). Use the Zig that zbc is
built with (0.17.0, or pass `--zig`): the grammar differs between
releases.

Exit codes: `0` no recall drop, `1` recall dropped or a stale
label hash, `2` harness error.

## The gate, and why

CI fails when, against `accuracy_baseline.json`:

1. **a baseline true positive is no longer caught**, or
2. **any rule's recall, or overall recall, is lower.**

(1) is the case #19 exists for: a suppression that removes a real catch.
It is checked per finding, so losing one TP while gaining another in the
same rule still fails. Lines move when a fixture is edited above a
label. Labels are matched per rule and file: when that rule's
`zbc-expect` labels in the file differ from the baseline's only by a
uniform shift (the same number of labels, every one moved by the same
line offset) **and** each paired label line's hash (`label_lines`) is
unchanged and distinct within the group, the k-th label then is matched
with the k-th label now. The hash check stops a label removed at one end
and added at the other from passing as a shift (#59). If the baseline
has hashes and the report doesn't, no shift is accepted. Editing a label
line or its neighbours during a real shift also falls back to exact
matching: re-baseline in that case. Any other difference (a label
added, removed, or moved by its own offset) falls back to matching by exact line, so a TP whose line
changed reads as lost. Order alone isn't enough: a new caught label
could otherwise stand in for a lost one.

(2) also catches new `zbc-expect` labels that zbc
misses. That isn't a regression in zbc, but it lowers recall, so it
should be acknowledged with a baseline update in the same PR.

### The baseline can't be lowered quietly

That check compares zbc with the baseline the change itself checks in.
On its own it would let a PR weaken a rule, run `--update-baseline`, and
pass. So a second workflow, `.github/workflows/accuracy-baseline.yml`,
compares the checked-in `accuracy_baseline.json` with the one on the
base revision:

```
python3 tools/metrics/accuracy.py --compare-baselines OLD NEW
```

It applies the same two rules (no lost TP, no lower recall per rule or
overall) to the two baseline files, prints the per-rule deltas and the
findings that changed category, and needs no Zig, so it takes seconds.

- **On a PR** the base is the base branch tip the PR is merged onto (the
  first parent of the merge commit CI checks out).
- **On a push to main** the base is main as it was before the push. The
  gate checks PR associations for the pushed commits. For a label
  override, every commit must have an associated PR, and every
  associated PR must be merged into this repository's main branch and
  carry the label for the approval being checked. A trailer can allow a
  recall drop only when every lookup confirms no associated PR. A failed lookup or a mix of
  associated and unassociated commits grants neither override.
- If the base has no baseline yet (the PR that adds it), the check is
  skipped. After a force push to main the pre-push commit is no longer
  on a branch; `tools/metrics/resolve_base.sh` fetches it by SHA and
  compares with its merge-base with the pushed tip. The workflow fails
  if it can't establish the pre-push revision, since it needs that
  revision to load the trusted resolver and identify the pushed commits.
  On a PR, a merge commit without a first parent (a shallow checkout)
  fails the step instead of skipping the check. CI tests these paths
  with `tools/metrics/test_resolve_base.sh` (in `ci.yml`).
- The trailer only counts in a commit's trailer block (what
  `git interpret-trailers` reads), not as any line of a message body.

**Override for an intended drop.** When recall is meant to go down (a
label was wrong, a fixture changed, a rule is narrowed on purpose to cut
false positives), make it visible:

- on a PR, add the **`accuracy-baseline-change`** label and say why in
  the PR. The workflow re-runs when labels change, still prints every
  lost TP and recall drop, and passes;
- on a direct push to main, add a commit trailer
  `Accuracy-Baseline-Change: <reason>`.

Moving a labeled line (for example, editing a fixture above it) does not
need the override as long as the file's labels for that rule all move
by the same offset. Moving labels by different offsets, or moving labels and adding or removing one for the same rule in
the same file in one change still reads as a lost TP: split the change
or use the override. The baseline
still lists the old line, so run `--update-baseline` to refresh it.

The workflow runs the base revision's comparator and reads the
candidate baseline as JSON. Changes under `.github/workflows/` or
`tools/metrics/` require the `accuracy-gate-change` PR label even when
recall holds. This excludes the three metrics baseline JSON files and
this README. A PR that changes protected paths and lowers recall needs
both labels. The direct-push trailer applies only to recall drops.

GitHub labels are attached to the PR and persist across new pushes.
Each new push re-runs the workflow with the PR's labels. Reviewers
should re-check the latest diff and remove any label whose approval no
longer applies.

GitHub's `pull_request` workflow definition still comes from the PR
merge revision, so edits to workflows need review. Making **Baseline
vs base revision** a required check can block merging when the check
fails or its result is missing. A required check name alone does not
make the workflow definition immutable. Branch protection and review
requirements are repository owner decisions.

Precision is reported but **not gated**, for now:

- New false positives on the fixtures already fail CI through
  `regress.py`, which fails on any new finding.
- On the in-repo corpus every FP is on a hand-written control, so a
  precision gate would mostly gate edits to the controls. Precision on
  real code is what matters, and that needs the external corpus to grow
  first.
- A rule that catches new real bugs at the cost of a known FP is
  sometimes the right trade, and a hard gate would block it.

Once the external corpus is big enough, gating precision per rule
(or on real-code FPs) can be added.

## Updating the baselines on purpose

When a change is meant to move the numbers (a rule catches more, a
suppression fixes FPs, a label is added or corrected):

```
zig build
python3 tools/metrics/accuracy.py --update-baseline
python3 tools/metrics/regress.py --update
# if external_corpus.json or a rule it covers changed:
python3 tools/metrics/accuracy.py --external --update-baseline
```

Commit the baseline files with the change. Their diff is the record of
what moved: per-rule counts and, for the in-repo corpus, the exact
findings that changed category. If recall goes down on purpose (a label was wrong, or a rule is
narrowed to cut FPs), say so in the PR and add the
`accuracy-baseline-change` label, or the baseline guard above fails.

When the numbers improve without a baseline update, the gate passes but
says so. Update the baseline anyway, or a later regression back to the
old numbers won't be caught.

## Baselines

`accuracy_baseline.json` (in-repo corpus, gated):

| | TP | FP | FN | precision | recall |
|---|---:|---:|---:|---:|---:|
| overall | 71 | 0 | 2 | 100.0% | 97.3% |

Both FNs are `partial-union-write`, where the half-written union is read
by another function.

`accuracy_baseline_external.json` (pinned 60-file external sample):

| Run | TP | FP | FN | precision | recall |
|---|---:|---:|---:|---:|---:|
| Current baseline | 23 | 0 | 21 | n/a | 52.3% |

The sample is too small and too skewed to estimate zbc's precision or
recall in general:

- Most known bugs come from the fix PRs the rules were written from, so
  recall is optimistic.
- Every file is open-world, so a false positive is counted only on a
  labeled fixed site. A precision figure would say nothing about
  precision on real code, so none is quoted.
- Some upstream files, such as those using bun's `#private` field syntax,
  don't parse with stock Zig 0.17.0, so the harness can't score them.
- Five Zig standard library files carry no labels. They add scan coverage
  only.

## regress.py

```
tools/metrics/regress.py            # diff current findings vs baseline.json
tools/metrics/regress.py --update   # (re)write baseline.json
```

A finding is keyed by `(rule_id, file, line, col)`. An added finding is
a new catch or a new FP; a removed one is a fixed FP or a lost catch.
`regress.py` can't tell which, but `accuracy.py` can for every labeled
line. Exit code `0` when findings match, `1` when they differ, `2` on a
harness error (including a crash or a run past `--timeout`).

zbc's own `src/` produces no findings, so it isn't a useful corpus.
