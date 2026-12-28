#!/usr/bin/env python3
"""Precision/recall harness for zbc over a labeled corpus (issue #19).

Each corpus file carries its own ground truth as trailing comments:

    foo();  // zbc-expect: rule-id            the rule must fire on this line
    bar();  // zbc-expect-not: rule-id        known non-finding: it must not

Several rule ids may be listed, comma-separated.  Files are closed-world:
a finding on a line with no `zbc-expect` for that rule is a false
positive whether or not the line also has a `zbc-expect-not`.  The
`zbc-expect-not` labels document the controls and are counted
separately in the report ("known" vs "unlabeled" false positives).

The harness runs zbc on every file, matches findings to labels by
(rule, file, line), and reports TP/FP/FN with precision and recall per
rule and overall, as a text table and (with --json) a JSON document.

With a baseline (the default) it then compares against it and fails if
recall dropped: any baseline true positive that is no longer caught, or
any rule whose recall is lower than in the baseline.  Precision changes
are reported but do not fail the run.

The external corpus (--external) is a manifest of real-world files at
pinned upstream revisions, labeled in the manifest rather than inline,
and fetched into a cache outside the repo. In open-world files only
labeled findings are scored. In closed-world files all findings are
scored. The external baseline and --json report hold counts only; the
per-finding lists are written only to a local --details file. See
tools/metrics/README.md.

Usage:
    accuracy.py [PATH ...]            # default PATH: test/fixtures
    accuracy.py --update-baseline     # rewrite the checked-in baseline
    accuracy.py --json report.json    # also write the full report
    accuracy.py --no-baseline         # just print the numbers
    accuracy.py --external            # the pinned real-world corpus
    accuracy.py --external --details FILE   # per-finding lists, local only

Exit code: 0 ok, 1 recall dropped against the baseline, 2 harness error
(zbc crashed, timed out, could not analyze a file, a file does not
parse, a label is malformed / names an unknown rule, or a pinned file
could not be fetched or fails its sha256).
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from collections import defaultdict
from http.client import HTTPException

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
DEFAULT_BASELINE = os.path.join(HERE, "accuracy_baseline.json")
DEFAULT_CORPUS = ["test/fixtures"]
DEFAULT_MANIFEST = os.path.join(HERE, "external_corpus.json")
DEFAULT_EXTERNAL_BASELINE = os.path.join(HERE, "accuracy_baseline_external.json")

# `// zbc-expect: a, b` or `// zbc-expect-not: a`, anywhere in a line
# comment (so it can follow an existing trailing comment).
LABEL_RE = re.compile(r"//.*?\bzbc-expect(-not)?:\s*([^/]*)")
# `// zbc-expect-none` on a line of its own: the file is deliberately
# unlabeled (zbc should report nothing in it).  Without it a fixture with
# no labels is an error, since it would only ever count false positives.
NONE_RE = re.compile(r"^\s*//\s*zbc-expect-none\s*$", re.M)
RULE_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


class HarnessError(Exception):
    pass


class CorpusErrors(HarnessError):
    def __init__(self, errors):
        self.errors = [{"file": name, "message": message}
                       for name, message in sorted(errors)]
        super().__init__("\n".join(error["message"] for error in self.errors))


# ── labels ────────────────────────────────────────────────────────────

def parse_labels(path, text, known_rules):
    """Return (expect, expect_not): sets of (rule, line)."""
    expect, expect_not = set(), set()
    errors = []
    for lineno, line in enumerate(text.split("\n"), 1):
        if "zbc-expect" not in line or NONE_RE.match(line):
            continue
        if line.lstrip().startswith("\\\\"):
            # A multiline string literal line: `//` there is string
            # content, not a comment, so it can't carry a label.
            continue
        matches = list(LABEL_RE.finditer(line))
        if len(matches) != line.count("zbc-expect"):
            errors.append(f"{path}:{lineno}: malformed label (want "
                          "`// zbc-expect: rule-id` or `// zbc-expect-not: rule-id`)")
            continue
        for m in matches:
            target = expect_not if m.group(1) else expect
            rules = [r.strip() for r in m.group(2).split(",")]
            if any(not r for r in rules):
                errors.append(f"{path}:{lineno}: empty rule id in label")
                continue
            for r in rules:
                if not RULE_ID_RE.match(r):
                    errors.append(f"{path}:{lineno}: malformed rule id `{r}`")
                elif known_rules is not None and r not in known_rules:
                    errors.append(f"{path}:{lineno}: unknown rule id `{r}` "
                                  "(see `zbc --list-rules`)")
                else:
                    target.add((r, lineno))
    for r, ln in sorted(expect & expect_not):
        errors.append(f"{path}:{ln}: `{r}` is labeled both expect and expect-not")
    if errors:
        raise HarnessError("\n".join(errors))
    return expect, expect_not


# ── running zbc ───────────────────────────────────────────────────────

def known_rule_ids(zbc):
    r = subprocess.run([zbc, "--list-rules"], capture_output=True, text=True,
                       timeout=60)
    ids = set()
    for line in (r.stdout + r.stderr).splitlines():
        head = line.split(" ", 1)[0]
        if RULE_ID_RE.match(head):
            ids.add(head)
    if r.returncode != 0 or not ids:
        raise HarnessError("could not read rule ids from `zbc --list-rules`")
    return ids


def all_rules_arg(rule_ids):
    """Select every invariant, including opt-in rules."""
    return "--enable=" + ",".join(sorted(rule_ids - {"parse-error"}))


def check_parses(zig, path, name=None):
    """zbc analyzes a file with syntax errors without saying so, which
    would read as "no findings".  `zig fmt --stdin` fails on a parse
    error and on nothing else, so use it as the syntax check.  It must be
    the Zig zbc is built with: the grammar changes between releases."""
    with open(path, "rb") as f:
        r = subprocess.run([zig, "fmt", "--stdin"], stdin=f,
                           capture_output=True, timeout=60)
    if r.returncode != 0:
        err = r.stderr.decode(errors="replace").strip()
        raise HarnessError(f"{name or path}: does not parse with {zig} (use the "
                           f"Zig zbc is built with, via --zig):\n{err[:1000]}")


def run_zbc(zbc, path, timeout, name=None, rule_args=()):
    """Findings for one file as a set of (rule, line)."""
    name = name or path
    try:
        r = subprocess.run([zbc, *rule_args, "--format=sarif", path], capture_output=True,
                           text=True, cwd=REPO, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise HarnessError(f"{name}: zbc did not finish within {timeout} s (hang?)")
    if r.returncode < 0:
        raise HarnessError(f"{name}: zbc died with signal {-r.returncode}:\n"
                           f"{r.stderr[-2000:]}")
    if r.returncode not in (0, 1):
        raise HarnessError(f"{name}: zbc exited {r.returncode}:\n{r.stderr[-2000:]}")
    # zbc writes everything (SARIF included) to stderr.
    blob = r.stdout + r.stderr
    if "zbc: cannot analyze" in blob:
        msg = next(l for l in blob.splitlines() if "zbc: cannot analyze" in l)
        raise HarnessError(f"{name}: {msg}")
    i = blob.find("{")
    if i < 0:
        raise HarnessError(f"{name}: no SARIF from zbc:\n{blob[:500]}")
    try:
        sarif = json.loads(blob[i:])
    except json.JSONDecodeError as e:
        raise HarnessError(f"{name}: malformed SARIF: {e}")
    found = set()
    for res in sarif["runs"][0]["results"]:
        loc = res["locations"][0]["physicalLocation"]
        found.add((res["ruleId"], int(loc["region"].get("startLine", 0))))
    if r.returncode == 1 and not found:
        raise HarnessError(f"{name}: zbc exited 1 with no findings:\n{blob[:500]}")
    return found


def corpus_files(paths):
    files = []
    for p in paths:
        if os.path.isdir(os.path.join(REPO, p)):
            for root, dirs, names in os.walk(os.path.join(REPO, p)):
                dirs.sort()
                for n in sorted(names):
                    if n.endswith(".zig"):
                        files.append(os.path.relpath(os.path.join(root, n), REPO))
        elif os.path.isfile(os.path.join(REPO, p)):
            files.append(os.path.relpath(os.path.join(REPO, p), REPO))
        else:
            raise HarnessError(f"corpus path not found: {p}")
    return sorted(set(files))


# ── external corpus ───────────────────────────────────────────────────

def default_cache():
    if os.environ.get("ZBC_CORPUS_CACHE"):
        return os.environ["ZBC_CORPUS_CACHE"]
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(base, "zbc-corpus")


def read_text(path, name=None):
    """A corpus file as text; not UTF-8 is a harness error, not a crash."""
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except UnicodeDecodeError as e:
        raise HarnessError(f"{name or path}: not UTF-8 ({e})")


def sha256_of(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def safe_segments(s, n=None):
    """True if `s` is a relative path of ordinary segments: no empty,
    `.` or `..` segment, and (when `n` is given) exactly `n` segments."""
    parts = s.split("/")
    return ((n is None or len(parts) == n)
            and all(p not in ("", ".", "..") and re.fullmatch(r"[\w.+-]+", p)
                    for p in parts))


def fetch(entry, cache, offline):
    """Path of the pinned file in the cache, downloading it if needed.
    The pinned sha256 is checked either way, and a download is only
    written to the cache once it matches."""
    repo, rev, path = entry["repo"], entry["rev"], entry["path"]
    if (not safe_segments(repo, 2) or not safe_segments(path)
            or not re.fullmatch(r"[0-9a-f]{40}", rev)):
        raise HarnessError(f"bad manifest entry: {repo} {rev} {path}")
    want = entry["sha256"]
    local = os.path.join(cache, repo, rev, path)
    if not os.path.exists(local):
        if offline:
            raise HarnessError(f"{repo}@{rev[:12]}/{path}: not in cache {cache} "
                               "(run without --offline to fetch it)")
        url = f"https://raw.githubusercontent.com/{repo}/{rev}/{path}"
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                data = r.read()
        except (HTTPException, OSError) as e:
            raise HarnessError(f"fetching {url}: {e}")
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            raise HarnessError(f"{url}: sha256 {got} does not match the "
                               f"manifest's {want} (not cached)")
        os.makedirs(os.path.dirname(local), exist_ok=True)
        tmp = f"{local}.{os.getpid()}.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, local)
    got = sha256_of(local)
    if got != want:
        raise HarnessError(f"{local}: sha256 {got} does not match the "
                           f"manifest's {want} (delete the file to refetch it)")
    return local


def load_external(manifest, cache, known, offline):
    """Entries for the external corpus: labels from the manifest, files
    from the cache.  Open-world unless the entry says `"closed": true`
    (every finding in the file has been triaged)."""
    with open(manifest) as f:
        data = json.load(f)
    entries, errors = [], []
    for e in data["files"]:
        name = f"{e.get('repo')}@{str(e.get('rev'))[:12]}/{e.get('path')}"
        try:
            local = fetch(e, cache, offline)
            n_lines = read_text(local, name).count("\n") + 1
        except (HarnessError, KeyError, OSError) as err:
            errors.append((name, str(err)))
            continue
        sets = {}
        for kind in ("expect", "expect_not"):
            sets[kind] = set()
            for lab in e.get(kind, []):
                r, ln = lab.get("rule"), lab.get("line")
                if r not in known:
                    errors.append((name, f"{name}: unknown rule id `{r}`"))
                elif not isinstance(ln, int) or not 1 <= ln <= n_lines:
                    errors.append((name, f"{name}: line {ln} is outside the file"))
                else:
                    sets[kind].add((r, ln))
        for r, ln in sorted(sets["expect"] & sets["expect_not"]):
            errors.append((name, f"{name}:{ln}: `{r}` is labeled both expect and expect-not"))
        entries.append({"name": name, "path": local, "expect": sets["expect"],
                        "expect_not": sets["expect_not"],
                        "closed": e.get("closed") is True})
    if errors:
        raise CorpusErrors(errors)
    return entries


def load_in_repo(paths, known):
    """Entries for in-repo files: closed-world, labels inline."""
    files = corpus_files(paths)
    if not files:
        raise HarnessError(f"no .zig files under {' '.join(paths)}")
    entries, errors = [], []
    for f in files:
        try:
            text = read_text(os.path.join(REPO, f), f)
            expect, expect_not = parse_labels(f, text, known)
        except HarnessError as e:
            errors.append(str(e))
            continue
        if not (expect or expect_not or NONE_RE.search(text)):
            errors.append(f"{f}: no `zbc-expect` / `zbc-expect-not` labels (a "
                          "fixture with none only counts false positives; add "
                          "labels, or `// zbc-expect-none` if zbc should report "
                          "nothing in it)")
            continue
        entries.append({"name": f, "path": os.path.join(REPO, f), "expect": expect,
                        "expect_not": expect_not, "closed": True})
    if errors:
        raise HarnessError("\n".join(errors))
    return entries


# ── scoring ───────────────────────────────────────────────────────────

def ratio(num, den):
    return round(num / den, 4) if den else None


def item_order(k):
    """Sort `rule\tpath:line` keys by rule, path, then numeric line."""
    rule, where = k.split("\t")
    path, line = where.rsplit(":", 1)
    return rule, path, int(line)


def line_hash(src, i):
    """A short fingerprint of label line src[i] and the line on each side
    (surrounding space ignored), so two identical label lines in
    different places usually hash apart."""
    ctx = [src[j].strip() if 0 <= j < len(src) else "" for j in (i - 1, i, i + 1)]
    return hashlib.sha256("\n".join(ctx).encode()).hexdigest()[:12]


def score(per_file, texts=None):
    """per_file: {path: (expect, expect_not, found[, closed])} -> report.

    texts: optional {path: file text}; when given, the report's
    `label_lines` maps each TP/FN key to a hash of its line's text and
    the line on each side, which
    `moved_tps` uses to tell a real line shift from a remove-plus-add.

    In a closed-world file (the default) every finding without a matching
    `expect` label is a false positive.  In an open-world file (the
    external corpus's per-bug entries) a finding is a
    false positive only on an `expect-not` line; findings elsewhere are
    listed as "unlabeled" and left out of precision.
    """
    items = {"tp": [], "fn": [], "fp_known": [], "fp_unlabeled": [],
             "unlabeled": []}
    for path, entry in sorted(per_file.items()):
        expect, expect_not, found = entry[:3]
        closed = entry[3] if len(entry) > 3 else True

        def key(rl):
            return f"{rl[0]}\t{path}:{rl[1]}"
        items["tp"] += [key(x) for x in expect & found]
        items["fn"] += [key(x) for x in expect - found]
        items["fp_known"] += [key(x) for x in (found - expect) & expect_not]
        rest = [key(x) for x in found - expect - expect_not]
        items["fp_unlabeled" if closed else "unlabeled"] += rest
    for k in items:
        items[k].sort(key=item_order)

    rules = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for kind, field in (("tp", "tp"), ("fn", "fn"),
                        ("fp_known", "fp"), ("fp_unlabeled", "fp")):
        for k in items[kind]:
            rules[k.split("\t", 1)[0]][field] += 1
    # Rules that are labeled but have no outcome yet still get a row.
    for entry in per_file.values():
        for r, _ in entry[0] | entry[1]:
            rules[r]
    out_rules = {}
    for r in sorted(rules):
        c = rules[r]
        out_rules[r] = {**c, "precision": ratio(c["tp"], c["tp"] + c["fp"]),
                        "recall": ratio(c["tp"], c["tp"] + c["fn"])}
    label_lines = {}
    for path, text in (texts or {}).items():
        src = text.split("\n")
        for k in items["tp"] + items["fn"]:
            p, ln = k.split("\t", 1)[1].rsplit(":", 1)
            if p == path and int(ln) <= len(src):
                label_lines[k] = line_hash(src, int(ln) - 1)
    tp = sum(c["tp"] for c in rules.values())
    fp = sum(c["fp"] for c in rules.values())
    fn = sum(c["fn"] for c in rules.values())
    return {
        "files": len(per_file),
        "labels": {
            "expect": sum(len(e[0]) for e in per_file.values()),
            "expect_not": sum(len(e[1]) for e in per_file.values()),
        },
        "overall": {"tp": tp, "fp": fp, "fn": fn,
                    "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn)},
        "rules": out_rules,
        "items": items,
        **({"label_lines": label_lines} if texts is not None else {}),
    }


# ── output ────────────────────────────────────────────────────────────

def pct(x):
    return "   -  " if x is None else f"{100 * x:5.1f}%"


def arrow(old, new):
    if old == new:
        return pct(new)
    return f"{pct(old).strip()} → {pct(new).strip()}"


def print_table(report, base=None):
    rows = []
    base_rules = (base or {}).get("rules", {})
    names = sorted(set(report["rules"]) | set(base_rules))
    for r in names + ["OVERALL"]:
        cur = report["overall"] if r == "OVERALL" else report["rules"].get(r)
        old = (base or {}).get("overall") if r == "OVERALL" else base_rules.get(r)
        cur = cur or {"tp": 0, "fp": 0, "fn": 0, "precision": None, "recall": None}
        changed = base is not None and (old is None or any(
            old.get(k) != cur.get(k) for k in ("tp", "fp", "fn")))
        if old is None:
            old = cur if base is None else {"precision": None, "recall": None}
        rows.append((r, cur["tp"], cur["fp"], cur["fn"],
                     arrow(old["precision"], cur["precision"]),
                     arrow(old["recall"], cur["recall"]),
                     "*" if changed else ""))
    w = max(len(r[0]) for r in rows)
    wp = max(9, max(len(r[4]) for r in rows))
    wr = max(9, max(len(r[5]) for r in rows))
    print(f"  {'rule':<{w}}  {'TP':>3} {'FP':>3} {'FN':>3}  "
          f"{'precision':>{wp}}  {'recall':>{wr}}")
    for r in rows:
        if r[0] == "OVERALL":
            print("  " + "-" * (w + 14 + wp + wr + 4))
        print(f"  {r[0]:<{w}}  {r[1]:>3} {r[2]:>3} {r[3]:>3}  "
              f"{r[4]:>{wp}}  {r[5]:>{wr}} {r[6]}".rstrip())


def markdown_summary(report, base, lost, dropped):
    lines = ["## zbc accuracy (labeled corpus)", ""]
    o, bo = report["overall"], (base or {}).get("overall", report["overall"])
    lines.append(f"Overall precision {arrow(bo['precision'], o['precision']).strip()}, "
                 f"recall {arrow(bo['recall'], o['recall']).strip()} "
                 f"(TP {o['tp']}, FP {o['fp']}, FN {o['fn']}).")
    lines.append("")
    if lost or dropped:
        lines.append("**Recall dropped against the baseline.**")
        lines += [f"- lost true positive: `{k.replace(chr(9), '` at `')}`" for k in lost]
        lines += [f"- recall dropped: `{r}`" for r in dropped]
        lines.append("")
    base_rules = (base or {}).get("rules", {})
    changed = [r for r in sorted(set(report["rules"]) | set(base_rules))
               if report["rules"].get(r) != base_rules.get(r)]
    if changed:
        lines += ["| rule | TP | FP | FN | precision | recall |",
                  "|---|---:|---:|---:|---:|---:|"]
        for r in changed:
            c = report["rules"].get(r, {"tp": 0, "fp": 0, "fn": 0,
                                        "precision": None, "recall": None})
            b = base_rules.get(r, {"precision": None, "recall": None})
            lines.append(f"| `{r}` | {c['tp']} | {c['fp']} | {c['fn']} | "
                         f"{arrow(b['precision'], c['precision']).strip()} | "
                         f"{arrow(b['recall'], c['recall']).strip()} |")
    else:
        lines.append("No per-rule change against the baseline.")
    return "\n".join(lines) + "\n"


# ── baseline comparison ───────────────────────────────────────────────

def moved_tps(report, base):
    """Return (lost, moved): baseline TPs that are gone, and the current
    TPs that are those baseline TPs on a new line.

    A key is `rule\tpath:line`.  Lines move when a fixture is edited above
    a label, so where a (rule, file)'s `expect` labels differ from the
    baseline's purely by a uniform shift (as many labels, every one moved
    by the same line offset), the k-th label then is matched with the k-th
    label now: a TP is lost only if that label is no longer caught.  Any
    other difference (a label added, removed or moved on its own) falls
    back to the exact line, so a moved TP then reads as lost.  Matching by
    order alone would let a new caught label hide a lost one.

    Labels alone can't tell a shift from a label removed at one end and
    added at the other (TP@10, FN@20 -> TP@20, FN@30), so when both
    reports carry `label_lines` a shift also needs every paired label
    line's hash to match and the group's hashes to be distinct; otherwise
    matching is by exact line.  If the base has `label_lines` and the
    report doesn't, no shift is accepted (fail closed); only when the base
    has none (an older baseline) is the label-only rule used."""
    old_txt, cur_txt = base.get("label_lines"), report.get("label_lines")

    def text_moved(was, now):
        if old_txt is None:
            return True
        if cur_txt is None:
            return False
        hs = [old_txt.get(w[2]) for w in was]
        if None in hs or len(set(hs)) != len(hs):
            return False
        return all(h == cur_txt.get(n[2]) for h, n in zip(hs, now))
    def by_group(r):
        g = defaultdict(list)
        for kind in ("tp", "fn"):
            for k in r["items"][kind]:
                g[k.rsplit(":", 1)[0]].append((item_order(k)[2], kind == "tp", k))
        return {rp: sorted(v) for rp, v in g.items()}
    cur, old = by_group(report), by_group(base)
    cur_tp = set(report["items"]["tp"])
    lost, moved = [], set()
    for rp, was in old.items():
        now = cur.get(rp, [])
        shifts = {n[0] - w[0] for w, n in zip(was, now)}
        if (len(now) == len(was) and len(shifts) == 1
                and text_moved(was, now)):
            for (_, was_tp, k_old), (_, is_tp, k_new) in zip(was, now):
                if was_tp and not is_tp:
                    lost.append(k_old)
                elif was_tp and k_new != k_old:
                    moved.add(k_new)
        else:
            lost += [k for _, was_tp, k in was if was_tp and k not in cur_tp]
    return sorted(lost, key=item_order), moved


def stale_label_lines(report, base):
    """Keys in both the baseline's and the report's `label_lines` whose
    hashes differ: a stale or hand-edited hash.  Added, removed or moved
    labels have keys on one side only and don't count."""
    old, cur = base.get("label_lines") or {}, report.get("label_lines") or {}
    return sorted((k for k in old.keys() & cur.keys() if old[k] != cur[k]),
                  key=item_order)


def compare(report, base):
    """Return (lost_tps, rules_with_recall_drop).  A counts-only baseline
    lists no findings, so only recall is compared."""
    lost = moved_tps(report, base)[0] if "items" in base else []
    dropped = []
    rows = dict(report["rules"])
    rows["OVERALL"] = report["overall"]
    base_rows = dict(base["rules"])
    base_rows["OVERALL"] = base["overall"]
    for r, b in base_rows.items():
        c = rows.get(r)
        if b["recall"] is None:
            continue
        if c is None or c["recall"] is None or c["recall"] < b["recall"]:
            dropped.append(r)
    return lost, sorted(dropped)


def baseline_view(report, corpus):
    """The report plus the corpus it was taken over (what gets checked in)."""
    return {"corpus": corpus, **report}


def counts_only(view):
    """A view without anything that identifies a single finding."""
    return {k: view[k] for k in ("corpus", "files", "labels", "overall", "rules")}


def print_changes(report, base, lost):
    """List the findings that changed category since `base`."""
    _, moved = moved_tps(report, base)
    new_tp = sorted(set(report["items"]["tp"]) - set(base["items"]["tp"]) - moved,
                    key=item_order)
    fp_now = set(report["items"]["fp_known"] + report["items"]["fp_unlabeled"])
    fp_was = set(base["items"]["fp_known"] + base["items"]["fp_unlabeled"])
    for title, keys in (("newly caught (TP)", new_tp),
                        ("new false positive(s)", sorted(fp_now - fp_was, key=item_order)),
                        ("fixed false positive(s)", sorted(fp_was - fp_now, key=item_order)),
                        ("LOST true positive(s)", lost)):
        if keys:
            print(f"\n{title}:")
            for k in keys:
                rule, where = k.split("\t")
                print(f"    {where}  {rule}")


def compare_baselines(old_path, new_path, allow):
    """Fail if `new_path` (the baseline a change checks in) loses a true
    positive or any recall that `old_path` (the base branch's) had.  This
    is what stops a PR from weakening a rule and re-baselining in one go.
    `allow` (the visible override) reports the drop without failing."""
    with open(old_path) as fh:
        old = json.load(fh)
    with open(new_path) as fh:
        new = json.load(fh)
    lost, dropped = compare(new, old)
    print(f"baseline {new_path} against {old_path}:")
    print_table(new, old)
    print_changes(new, old, lost)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write(markdown_summary(new, old, lost, dropped)
                     .replace("(labeled corpus)", "baseline vs base branch", 1))
    if not (lost or dropped):
        print("\n✓ the baseline keeps every true positive and recall of the base")
        return 0
    what = (f"recall dropped in the checked-in baseline"
            + (f" (rules: {', '.join(dropped)})" if dropped else ""))
    if allow:
        print(f"\n! {what}; allowed by the explicit override")
        return 0
    print(f"\n✗ {what}.  If this is intended, say why in the PR and add the "
          "`accuracy-baseline-change` label (see tools/metrics/README.md).")
    return 1


def die(msg):
    """A harness error outside the analysis loop: exit 2, as documented."""
    print(f"accuracy: {msg}", file=sys.stderr)
    sys.exit(2)


# ── main ──────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("paths", nargs="*", default=None,
                    help="corpus files/dirs, repo-relative (default: test/fixtures)")
    ap.add_argument("--external", nargs="?", const=DEFAULT_MANIFEST, metavar="MANIFEST",
                    help="score the pinned real-world corpus instead (default "
                         "manifest: tools/metrics/external_corpus.json); fetches "
                         "into --cache")
    ap.add_argument("--cache", default=default_cache(),
                    help="where --external keeps fetched files (default: "
                         "$ZBC_CORPUS_CACHE, else $XDG_CACHE_HOME/zbc-corpus, "
                         "else ~/.cache/zbc-corpus)")
    ap.add_argument("--offline", action="store_true",
                    help="with --external, fail instead of downloading")
    ap.add_argument("--fetch-only", action="store_true",
                    help="with --external, fetch and verify the files, then stop")
    ap.add_argument("--zbc", default=os.path.join(REPO, "zig-out", "bin", "zbc"))
    ap.add_argument("--zig", default=shutil.which("zig"),
                    help="zig binary for the parse check (default: zig on PATH)")
    ap.add_argument("--baseline", default=None,
                    help="baseline file (default: accuracy_baseline.json, or "
                         "accuracy_baseline_external.json with --external)")
    ap.add_argument("--no-baseline", action="store_true",
                    help="report only; don't compare against a baseline")
    ap.add_argument("--update-baseline", action="store_true",
                    help="write the current numbers as the new baseline")
    ap.add_argument("--json", metavar="FILE",
                    help="write the report as JSON (counts only with --external)")
    ap.add_argument("--details", metavar="FILE",
                    help="with --external, write the full per-finding report to "
                         "FILE, which must be outside the repo; don't publish it")
    ap.add_argument("--timeout", type=float, default=300,
                    help="seconds before a zbc run counts as hung (default 300)")
    ap.add_argument("-j", "--jobs", type=int, default=4,
                    help="files analyzed in parallel (default 4)")
    ap.add_argument("--compare-baselines", nargs=2, metavar=("OLD", "NEW"),
                    help="don't run zbc; fail if baseline NEW lost a true "
                         "positive or recall that baseline OLD had")
    ap.add_argument("--allow-drop", action="store_true",
                    help="with --compare-baselines, report a drop but exit 0")
    args = ap.parse_args()
    if args.compare_baselines:
        try:
            sys.exit(compare_baselines(*args.compare_baselines, args.allow_drop))
        except (OSError, ValueError, KeyError) as e:
            die(f"--compare-baselines: {e}")
    if args.external and args.paths:
        ap.error("give either corpus paths or --external, not both")
    if args.details:
        if not args.external:
            ap.error("--details needs --external")
        inside = os.path.realpath(REPO) + os.sep
        if os.path.realpath(args.details).startswith(inside):
            ap.error("--details must be outside the repo")
    if args.external:
        corpus = [os.path.relpath(os.path.abspath(args.external), REPO)]
        args.baseline = args.baseline or DEFAULT_EXTERNAL_BASELINE
    else:
        corpus = args.paths or DEFAULT_CORPUS
        args.baseline = args.baseline or DEFAULT_BASELINE

    if not os.path.exists(args.zbc):
        die(f"zbc not built at {args.zbc} (run `zig build`)")
    if not args.zig:
        die("no `zig` on PATH for the parse check (pass --zig)")

    phase = "setup"
    try:
        known = known_rule_ids(args.zbc)
        if args.external:
            phase = "fetch"
            entries = load_external(args.external, args.cache, known, args.offline)
            if args.fetch_only:
                print(f"{len(entries)} files fetched and verified in {args.cache}")
                return
        else:
            entries = load_in_repo(corpus, known)

        phase = "scan"
        rule_args = (all_rules_arg(known),)

        def analyze(e):
            check_parses(args.zig, e["path"], e["name"])
            findings = run_zbc(args.zbc, e["path"], args.timeout, e["name"], rule_args)
            return findings, read_text(e["path"], e["name"])

        found, texts, errors = {}, {}, []
        with concurrent.futures.ThreadPoolExecutor(max(1, args.jobs)) as ex:
            futs = {ex.submit(analyze, e): e["name"] for e in entries}
            for fut in concurrent.futures.as_completed(futs):
                name = futs[fut]
                try:
                    found[name], texts[name] = fut.result()
                except (HarnessError, subprocess.TimeoutExpired, OSError,
                        ValueError, KeyError, IndexError, TypeError) as e:
                    errors.append((name, str(e)))
        if errors:
            raise CorpusErrors(errors)
    except (HarnessError, subprocess.TimeoutExpired, OSError, ValueError, KeyError) as e:
        errors = e.errors if isinstance(e, CorpusErrors) else [{"message": str(e)}]
        text = str(e)
        if args.external:
            # Later lines can quote zbc's output, findings included.
            errors = [{**err, "message": err["message"].split("\n")[0]}
                      for err in errors]
            text = "\n".join(err["message"] for err in errors)
        print(f"accuracy: harness error — no numbers reported:\n{text}", file=sys.stderr)
        if args.external and args.json:
            with open(args.json, "w") as fh:
                json.dump({"status": "error", "phase": phase, "errors": errors}, fh, indent=2)
                fh.write("\n")
        sys.exit(2)

    report = score({e["name"]: (e["expect"], e["expect_not"], found[e["name"]],
                                e["closed"]) for e in entries},
                   {e["name"]: texts[e["name"]] for e in entries})

    view = baseline_view(report, corpus)
    if args.details:
        with open(args.details, "w") as fh:
            json.dump(view, fh, indent=2)
            fh.write("\n")
    if args.external:
        view = counts_only(view)
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(view, fh, indent=2)
            fh.write("\n")

    o = report["overall"]
    print(f"corpus {' '.join(corpus)}: {report['files']} files, "
          f"{report['labels']['expect']} expected findings, "
          f"{report['labels']['expect_not']} known non-findings")
    if report["items"]["unlabeled"]:
        print(f"{len(report['items']['unlabeled'])} finding(s) on unlabeled lines "
              "of the open-world corpus, not scored (see --details)")

    if args.update_baseline:
        with open(args.baseline, "w") as fh:
            json.dump(view, fh, indent=2)
            fh.write("\n")
        print_table(report)
        print(f"\nbaseline written to {os.path.relpath(args.baseline, REPO)}: "
              f"precision {pct(o['precision']).strip()}, "
              f"recall {pct(o['recall']).strip()}")
        return

    if args.no_baseline:
        print_table(report)
        return

    if not os.path.exists(args.baseline):
        die(f"no baseline at {args.baseline} "
                 "(run with --update-baseline first)")
    with open(args.baseline) as fh:
        base = json.load(fh)
    if base.get("corpus") != corpus:
        die(f"baseline was taken over {base.get('corpus')}, "
                 f"this run is over {corpus}; pass --baseline or --no-baseline")

    lost, dropped = compare(report, base)
    print_table(report, base)

    if "items" in base:
        print_changes(report, base, lost)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write(markdown_summary(report, base, lost, dropped))

    stale = stale_label_lines(report, base)
    if stale:
        print(f"\n✗ {len(stale)} label hash(es) in "
              f"{os.path.relpath(args.baseline, REPO)} differ from this run for "
              "the same label (a label line or its neighbour changed, or the "
              "hash was edited by hand); rerun with --update-baseline")
        for k in stale[:10]:
            print(f"    {k.replace(chr(9), '  ')}")
    if lost or dropped:
        print(f"\n✗ recall dropped against {os.path.relpath(args.baseline, REPO)}"
              + (f" (rules: {', '.join(dropped)})" if dropped else ""))
        print("  If this is intended (e.g. a label was wrong), say why in the PR "
              "and rerun with --update-baseline.")
        sys.exit(1)
    if stale:
        sys.exit(1)
    if (report["rules"] != base["rules"]
            or ("items" in base and report["items"] != base["items"])):
        print("\n✓ no recall drop; the numbers differ from the baseline, so "
              "run with --update-baseline to lock them in")
    else:
        print("\n✓ matches the baseline")


if __name__ == "__main__":
    main()
