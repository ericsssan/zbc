#!/usr/bin/env python3
"""Tests for accuracy.py: label parsing, scoring, the baseline gate, and
the harness-error paths (crash, hang, unanalyzable file, parse error).

Run: python3 tools/metrics/test_accuracy.py
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import accuracy as acc  # noqa: E402

RULES = {"rule-a", "rule-b", "rule-c"}


def labels(text):
    return acc.parse_labels("f.zig", text, RULES)


class ParseLabels(unittest.TestCase):
    def test_expect_and_expect_not(self):
        e, n = labels("a(); // zbc-expect: rule-a\n"
                      "b(); // zbc-expect-not: rule-b, rule-c\n")
        self.assertEqual(e, {("rule-a", 1)})
        self.assertEqual(n, {("rule-b", 2), ("rule-c", 2)})

    def test_label_after_another_comment(self):
        e, _ = labels("a(); // old note // zbc-expect: rule-a\n")
        self.assertEqual(e, {("rule-a", 1)})

    def test_rule_list_stops_at_next_comment(self):
        e, _ = labels("a(); // zbc-expect: rule-a // trailing note\n")
        self.assertEqual(e, {("rule-a", 1)})

    def test_unknown_rule_is_an_error(self):
        with self.assertRaisesRegex(acc.HarnessError, "unknown rule id `rule-z`"):
            labels("a(); // zbc-expect: rule-z\n")

    def test_malformed_label_is_an_error(self):
        with self.assertRaisesRegex(acc.HarnessError, "malformed label"):
            labels("a(); // zbc-expect rule-a\n")
        with self.assertRaisesRegex(acc.HarnessError, "empty rule id"):
            labels("a(); // zbc-expect: rule-a,\n")

    def test_expect_and_expect_not_on_same_line_is_an_error(self):
        with self.assertRaisesRegex(acc.HarnessError, "both expect and expect-not"):
            labels("a(); // zbc-expect: rule-a // zbc-expect-not: rule-a\n")

    def test_multiline_string_line_is_not_a_label(self):
        e, n = labels("const s =\n"
                      "    \\\\ x(); // zbc-expect: rule-a\n"
                      ";\n"
                      "a(); // zbc-expect: rule-b\n")
        self.assertEqual(e, {("rule-b", 4)})
        self.assertEqual(n, set())

    def test_expect_none_marker_is_not_malformed(self):
        self.assertEqual(labels("// zbc-expect-none\na();\n"), (set(), set()))


class LoadInRepo(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def load(self, data):
        with open(os.path.join(self.dir, "f.zig"), "wb") as f:
            f.write(data)
        return acc.load_in_repo([self.dir], RULES)

    def test_fixture_without_labels_is_an_error(self):
        with self.assertRaisesRegex(acc.HarnessError, "no `zbc-expect`"):
            self.load(b"pub fn main() void {}\n")

    def test_expect_none_allows_an_unlabeled_fixture(self):
        (e,) = self.load(b"// zbc-expect-none\npub fn main() void {}\n")
        self.assertEqual((e["expect"], e["expect_not"]), (set(), set()))

    def test_labeled_fixture_loads(self):
        (e,) = self.load(b"a(); // zbc-expect: rule-a\n")
        self.assertEqual(e["expect"], {("rule-a", 1)})

    def test_non_utf8_is_a_harness_error(self):
        with self.assertRaisesRegex(acc.HarnessError, "not UTF-8"):
            self.load(b"a(); // zbc-expect: rule-a \xff\n")


def report(**files):
    """files: name -> (expect, expect_not, found) as sets of (rule, line)."""
    return acc.score({f"{k}.zig": v for k, v in files.items()})


class Score(unittest.TestCase):
    def test_counts(self):
        r = report(x=({("rule-a", 1), ("rule-a", 5)},   # expect
                      {("rule-a", 9)},                  # expect-not
                      {("rule-a", 1), ("rule-a", 9), ("rule-b", 3)}))
        self.assertEqual(r["items"]["tp"], ["rule-a\tx.zig:1"])
        self.assertEqual(r["items"]["fn"], ["rule-a\tx.zig:5"])
        self.assertEqual(r["items"]["fp_known"], ["rule-a\tx.zig:9"])
        self.assertEqual(r["items"]["fp_unlabeled"], ["rule-b\tx.zig:3"])
        a = r["rules"]["rule-a"]
        self.assertEqual((a["tp"], a["fp"], a["fn"]), (1, 1, 1))
        self.assertEqual((a["precision"], a["recall"]), (0.5, 0.5))
        b = r["rules"]["rule-b"]
        self.assertEqual((b["precision"], b["recall"]), (0.0, None))
        o = r["overall"]
        self.assertEqual((o["tp"], o["fp"], o["fn"]), (1, 2, 1))

    def test_labeled_rule_with_no_outcome_still_listed(self):
        r = report(x=(set(), {("rule-c", 2)}, set()))
        self.assertEqual(r["rules"]["rule-c"]["recall"], None)

    def test_items_sort_by_numeric_line(self):
        r = report(x=({("rule-a", 10), ("rule-a", 9)}, set(),
                      {("rule-a", 10), ("rule-a", 9)}))
        self.assertEqual(r["items"]["tp"], ["rule-a\tx.zig:9", "rule-a\tx.zig:10"])


class OpenWorld(unittest.TestCase):
    def test_unlabeled_findings_are_not_false_positives(self):
        r = acc.score({"ext.zig": ({("rule-a", 1)}, {("rule-a", 9)},
                                   {("rule-a", 1), ("rule-a", 9), ("rule-b", 3)},
                                   False)})
        self.assertEqual(r["items"]["fp_known"], ["rule-a\text.zig:9"])
        self.assertEqual(r["items"]["fp_unlabeled"], [])
        self.assertEqual(r["items"]["unlabeled"], ["rule-b\text.zig:3"])
        self.assertNotIn("rule-b", r["rules"])
        self.assertEqual(r["overall"]["fp"], 1)


class ExternalCache(unittest.TestCase):
    entry = {"repo": "o/r", "rev": "a" * 40, "path": "src/x.zig",
             "sha256": "0" * 64, "expect": [{"rule": "rule-a", "line": 1}]}

    def setUp(self):
        self.cache = tempfile.mkdtemp()
        self.manifest = os.path.join(self.cache, "m.json")

    def tearDown(self):
        shutil.rmtree(self.cache)

    def write(self, entry, content=None):
        with open(self.manifest, "w") as f:
            json.dump({"files": [entry]}, f)
        if content is not None:
            p = os.path.join(self.cache, "o/r", "a" * 40, "src/x.zig")
            os.makedirs(os.path.dirname(p))
            with open(p, "w") as f:
                f.write(content)

    def test_offline_and_missing(self):
        self.write(self.entry)
        with self.assertRaisesRegex(acc.HarnessError, "not in cache"):
            acc.load_external(self.manifest, self.cache, RULES, offline=True)

    def test_sha_mismatch(self):
        self.write(self.entry, "pub fn f() void {}\n")
        with self.assertRaisesRegex(acc.HarnessError, "does not match"):
            acc.load_external(self.manifest, self.cache, RULES, offline=True)

    def test_good_entry_and_bad_line(self):
        text = "pub fn f() void {}\n"
        good = dict(self.entry, sha256=hashlib.sha256(text.encode()).hexdigest())
        self.write(good, text)
        [e] = acc.load_external(self.manifest, self.cache, RULES, offline=True)
        self.assertEqual(e["expect"], {("rule-a", 1)})
        self.assertFalse(e["closed"])
        with open(self.manifest, "w") as f:
            json.dump({"files": [dict(good, closed=True)]}, f)
        [e] = acc.load_external(self.manifest, self.cache, RULES, offline=True)
        self.assertTrue(e["closed"])
        os.remove(self.manifest)
        with open(self.manifest, "w") as f:
                json.dump({"files": [dict(good, expect=[{"rule": "rule-a", "line": 99}])]}, f)
        with self.assertRaisesRegex(acc.HarnessError, "outside the file"):
            acc.load_external(self.manifest, self.cache, RULES, offline=True)

    def test_path_traversal_rejected(self):
        for bad in ({"path": "../../etc/passwd"}, {"path": "src/./x.zig"},
                    {"path": "/etc/passwd"}, {"path": "src//x.zig"},
                    {"repo": "../evil"}, {"repo": "o/.."}, {"repo": "./r"},
                    {"repo": "o/r/x"}):
            self.write(dict(self.entry, **bad))
            with self.assertRaisesRegex(acc.HarnessError, "bad manifest entry",
                                        msg=str(bad)):
                acc.load_external(self.manifest, self.cache, RULES, offline=True)

    def test_bad_download_is_not_cached(self):
        from unittest import mock
        import io
        self.write(self.entry)  # pinned sha256 is all zeros: never matches
        with mock.patch.object(acc.urllib.request, "urlopen",
                               return_value=io.BytesIO(b"tampered")):
            with self.assertRaisesRegex(acc.HarnessError, "not cached"):
                acc.load_external(self.manifest, self.cache, RULES, offline=False)
        self.assertFalse(os.path.exists(
            os.path.join(self.cache, "o/r", "a" * 40, "src/x.zig")))
        with self.assertRaisesRegex(acc.HarnessError, "not in cache"):
            acc.load_external(self.manifest, self.cache, RULES, offline=True)

    def check_fetch_error_names_file(self, exc):
        from unittest import mock

        self.write(self.entry)
        report_path = os.path.join(self.cache, "report.json")
        argv = ["accuracy.py", "--external", self.manifest, "--cache", self.cache,
                "--zbc", sys.executable, "--zig", sys.executable,
                "--fetch-only", "--json", report_path]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(acc, "known_rule_ids", return_value=RULES), \
                mock.patch.object(acc.urllib.request, "urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.side_effect = exc
            with self.assertRaises(SystemExit) as raised:
                acc.main()
        self.assertEqual(raised.exception.code, 2)
        with open(report_path) as f:
            data = json.load(f)
        self.assertEqual((data["status"], data["phase"]), ("error", "fetch"))
        [error] = data["errors"]
        self.assertEqual(error["file"], "o/r@aaaaaaaaaaaa/src/x.zig")
        self.assertIn(str(exc), error["message"])
        self.assertFalse(os.path.exists(
            os.path.join(self.cache, "o/r", "a" * 40, "src/x.zig")))

    def test_truncated_download_names_file_in_error_json(self):
        from http.client import IncompleteRead
        self.check_fetch_error_names_file(IncompleteRead(b"pub", 12))

    def test_malformed_response_names_file_in_error_json(self):
        from http.client import BadStatusLine
        self.check_fetch_error_names_file(BadStatusLine("junk"))


class CountsOnly(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        entry = {"name": "o/r@abc/secret.zig", "path": __file__,
                 "expect": {("rule-a", 1)}, "expect_not": set(), "closed": True}
        for name, value in (("known_rule_ids", RULES),
                            ("load_external", [entry]),
                            ("check_parses", None),
                            ("run_zbc", {("rule-a", 1), ("rule-b", 2)})):
            patch = mock.patch.object(acc, name, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

    def run_main(self, *extra):
        out = io.StringIO()
        argv = ["accuracy.py", "--external", "--zbc", __file__, "--zig", "zig",
                "--baseline", os.path.join(self.dir, "base.json"), *extra]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                contextlib.redirect_stdout(out):
            acc.main()
        return out.getvalue()

    def read(self, name):
        with open(os.path.join(self.dir, name)) as f:
            return f.read()

    def test_published_outputs_name_no_finding(self):
        report = os.path.join(self.dir, "report.json")
        out = self.run_main("--update-baseline", "--json", report)
        out += self.run_main()
        for text in (out, self.read("base.json"), self.read("report.json")):
            self.assertNotIn("secret.zig", text)
        self.assertEqual(json.loads(self.read("report.json"))["overall"]["tp"], 1)

    def test_error_report_drops_quoted_zbc_output(self):
        report = os.path.join(self.dir, "report.json")
        error = acc.HarnessError("o/r: zbc exited 3:\nsecret.zig:7: finding")
        err = io.StringIO()
        with mock.patch.object(acc, "run_zbc", side_effect=error), \
                contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            self.run_main("--json", report)
        for text in (err.getvalue(), self.read("report.json")):
            self.assertIn("zbc exited 3", text)
            self.assertNotIn("secret.zig:7", text)

    def test_details_keeps_the_findings(self):
        self.run_main("--no-baseline", "--details",
                      os.path.join(self.dir, "details.json"))
        items = json.loads(self.read("details.json"))["items"]
        self.assertEqual(items["tp"], ["rule-a\to/r@abc/secret.zig:1"])

    def test_details_inside_the_repo_is_refused(self):
        path = os.path.join(acc.REPO, "details.json")
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit):
            self.run_main("--no-baseline", "--details", path)
        self.assertFalse(os.path.exists(path))


class Compare(unittest.TestCase):
    base = report(x=({("rule-a", 1), ("rule-a", 2), ("rule-a", 3)}, set(),
                     {("rule-a", 1), ("rule-a", 2)}))

    def test_same_is_clean(self):
        self.assertEqual(acc.compare(self.base, self.base), ([], []))

    def test_lost_tp_caught_even_when_recall_is_unchanged(self):
        # A suppression kills line 2 while an unrelated change catches
        # line 3: recall stays 2/3, but a true positive was lost.
        cur = report(x=({("rule-a", 1), ("rule-a", 2), ("rule-a", 3)}, set(),
                        {("rule-a", 1), ("rule-a", 3)}))
        lost, dropped = acc.compare(cur, self.base)
        self.assertEqual(lost, ["rule-a\tx.zig:2"])
        self.assertEqual(dropped, [])

    def test_recall_drop_from_new_missed_label(self):
        cur = report(x=({("rule-a", 1), ("rule-a", 2), ("rule-a", 3),
                         ("rule-a", 4)}, set(), {("rule-a", 1), ("rule-a", 2)}))
        lost, dropped = acc.compare(cur, self.base)
        self.assertEqual(lost, [])
        self.assertEqual(dropped, ["OVERALL", "rule-a"])

    def test_precision_drop_does_not_gate(self):
        cur = report(x=({("rule-a", 1), ("rule-a", 2), ("rule-a", 3)}, set(),
                        {("rule-a", 1), ("rule-a", 2), ("rule-b", 7)}))
        self.assertEqual(acc.compare(cur, self.base), ([], []))

    def test_line_shift_is_not_a_lost_tp(self):
        # A comment added near the top moves every label down two lines.
        cur = report(x=({("rule-a", 3), ("rule-a", 4), ("rule-a", 5)}, set(),
                        {("rule-a", 3), ("rule-a", 4)}))
        self.assertEqual(acc.compare(cur, self.base), ([], []))

    def test_shift_does_not_cross_files_or_rules(self):
        cur = report(x=({("rule-a", 1), ("rule-a", 3)}, set(), {("rule-a", 1)}),
                     y=({("rule-a", 9)}, set(), {("rule-a", 9)}))
        lost, _ = acc.compare(cur, self.base)
        self.assertEqual(lost, ["rule-a\tx.zig:2"])

    def test_new_caught_label_cannot_hide_a_lost_tp(self):
        # Base: TP at 10, FN at 20.  The PR drops the label at 20, adds a
        # caught label at 5, and stops catching 10.  The count and the
        # kind per position are unchanged, but it is no uniform shift, so
        # matching is by exact line and line 10 reads as lost.
        base = report(x=({("rule-a", 10), ("rule-a", 20)}, set(), {("rule-a", 10)}))
        cur = report(x=({("rule-a", 5), ("rule-a", 10)}, set(), {("rule-a", 5)}))
        lost, _ = acc.compare(cur, base)
        self.assertEqual(lost, ["rule-a\tx.zig:10"])

    def test_non_uniform_shift_falls_back_to_exact_line(self):
        # Same count, but the labels moved by different offsets: a TP
        # that moved on its own reads as lost (conservative).
        cur = report(x=({("rule-a", 1), ("rule-a", 4), ("rule-a", 9)}, set(),
                        {("rule-a", 1), ("rule-a", 4)}))
        lost, _ = acc.compare(cur, self.base)
        self.assertEqual(lost, ["rule-a\tx.zig:2"])


def text_report(lines, expect, found):
    """One file x.zig whose line n holds lines[n] (others blank)."""
    n = max(lines)
    text = "\n".join(lines.get(i, "") for i in range(1, n + 1))
    return acc.score({"x.zig": (expect, set(), found)}, {"x.zig": text})


class CompareLineText(unittest.TestCase):
    # Issue #59: a label removed at one end and added at the other can
    # look like a uniform shift; the label line's text tells them apart.

    def test_remove_plus_add_cannot_hide_a_lost_tp(self):
        # Base TP@10, FN@20; head deletes the caught label at 10, now
        # catches 20, and adds an uncaught label at 30.
        base = text_report({10: "a();", 20: "b();"},
                           {("rule-a", 10), ("rule-a", 20)}, {("rule-a", 10)})
        cur = text_report({20: "b();", 30: "c();"},
                          {("rule-a", 20), ("rule-a", 30)}, {("rule-a", 20)})
        lost, _ = acc.compare(cur, base)
        self.assertEqual(lost, ["rule-a\tx.zig:10"])

    def test_remove_plus_add_is_no_false_alarm(self):
        # Base FN@10, TP@20; head drops 10 and adds an uncaught label at
        # 30.  Line 20 is still caught.
        base = text_report({10: "a();", 20: "b();"},
                           {("rule-a", 10), ("rule-a", 20)}, {("rule-a", 20)})
        cur = text_report({20: "b();", 30: "c();"},
                          {("rule-a", 20), ("rule-a", 30)}, {("rule-a", 20)})
        lost, _ = acc.compare(cur, base)
        self.assertEqual(lost, [])

    def test_real_overlapping_shift_still_matches(self):
        # Two lines inserted above dense labels: old 3 and new 3 overlap.
        base = text_report({1: "a();", 2: "b();", 3: "c();"},
                           {("rule-a", 1), ("rule-a", 2), ("rule-a", 3)},
                           {("rule-a", 1), ("rule-a", 2)})
        cur = text_report({3: "a();", 4: "b();", 5: "c();"},
                          {("rule-a", 3), ("rule-a", 4), ("rule-a", 5)},
                          {("rule-a", 3), ("rule-a", 4)})
        self.assertEqual(acc.compare(cur, base), ([], []))

    def test_report_without_hashes_fails_closed(self):
        # Base has label_lines, the new report has none: no shift is
        # trusted, so the TP that "moved" from 1 to 3 reads as lost.
        base = text_report({1: "a();", 2: "b();"},
                           {("rule-a", 1), ("rule-a", 2)}, {("rule-a", 1)})
        cur = report(x=({("rule-a", 3), ("rule-a", 4)}, set(), {("rule-a", 3)}))
        self.assertNotIn("label_lines", cur)
        lost, _ = acc.compare(cur, base)
        self.assertEqual(lost, ["rule-a\tx.zig:1"])

    def test_identical_label_lines_are_not_trusted_as_a_shift(self):
        # Two identical label lines with identical neighbours hash alike,
        # so the pairing can't be checked: exact-line matching.
        lines = {1: "", 2: "f();", 3: "", 4: "f();", 5: ""}
        base = text_report(lines, {("rule-a", 2), ("rule-a", 4)}, {("rule-a", 2)})
        cur = text_report({k + 2: v for k, v in lines.items()},
                          {("rule-a", 4), ("rule-a", 6)}, {("rule-a", 4)})
        lost, _ = acc.compare(cur, base)
        self.assertEqual(lost, ["rule-a\tx.zig:2"])

    def test_hash_covers_neighbouring_lines(self):
        a = acc.line_hash(["x();", "f();", "y();"], 1)
        b = acc.line_hash(["z();", "f();", "y();"], 1)
        self.assertNotEqual(a, b)


class StaleLabelLines(unittest.TestCase):
    base = text_report({1: "a();", 2: "b();"},
                       {("rule-a", 1), ("rule-a", 2)}, {("rule-a", 1)})

    def test_added_label_does_not_trip(self):
        cur = text_report({1: "a();", 2: "b();", 4: "c();"},
                          {("rule-a", 1), ("rule-a", 2), ("rule-a", 4)},
                          {("rule-a", 1)})
        self.assertEqual(acc.stale_label_lines(cur, self.base), [])

    def test_hand_edited_shared_hash_trips(self):
        edited = json.loads(json.dumps(self.base))
        edited["label_lines"]["rule-a\tx.zig:1"] = "0" * 12
        self.assertEqual(acc.stale_label_lines(self.base, edited),
                         ["rule-a\tx.zig:1"])


class CompareBaselines(unittest.TestCase):
    """The CI guard that compares a PR's checked-in baseline with the base
    branch's, so weakening a rule and re-baselining in one PR still fails."""
    old = report(x=({("rule-a", 1), ("rule-a", 2)}, set(),
                    {("rule-a", 1), ("rule-a", 2)}))

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        os.environ.pop("GITHUB_STEP_SUMMARY", None)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def run_guard(self, new, allow=False):
        paths = []
        for name, data in (("old.json", self.old), ("new.json", new)):
            paths.append(os.path.join(self.dir, name))
            with open(paths[-1], "w") as f:
                json.dump(data, f)
        with open(os.devnull, "w") as devnull:
            saved, sys.stdout = sys.stdout, devnull
            try:
                return acc.compare_baselines(*paths, allow)
            finally:
                sys.stdout = saved

    def test_unchanged_passes(self):
        self.assertEqual(self.run_guard(self.old), 0)

    def test_rebaselined_weakening_fails(self):
        # The PR's rule change stops catching line 2 and its new baseline
        # records that: the PR's own run would pass, this guard must not.
        new = report(x=({("rule-a", 1), ("rule-a", 2)}, set(), {("rule-a", 1)}))
        self.assertEqual(self.run_guard(new), 1)

    def test_dropping_the_label_fails_too(self):
        new = report(x=({("rule-a", 1)}, set(), {("rule-a", 1)}))
        self.assertEqual(self.run_guard(new), 1)

    def test_override_reports_but_passes(self):
        new = report(x=({("rule-a", 1), ("rule-a", 2)}, set(), {("rule-a", 1)}))
        self.assertEqual(self.run_guard(new, allow=True), 0)

    def test_improvement_passes(self):
        new = report(x=({("rule-a", 1), ("rule-a", 2), ("rule-a", 3)}, set(),
                        {("rule-a", 1), ("rule-a", 2), ("rule-a", 3)}))
        self.assertEqual(self.run_guard(new), 0)

    def test_shifted_baseline_passes(self):
        new = report(x=({("rule-a", 5), ("rule-a", 6)}, set(),
                        {("rule-a", 5), ("rule-a", 6)}))
        self.assertEqual(self.run_guard(new), 0)


class HarnessErrors(unittest.TestCase):
    def test_missing_zbc_exits_2(self):
        import subprocess
        r = subprocess.run([sys.executable, acc.__file__, "--zbc",
                            os.path.join(self.dir, "nope"), "--no-baseline"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("zbc not built", r.stderr)

    def test_unreadable_compare_baselines_file_exits_2(self):
        import subprocess
        bad = os.path.join(self.dir, "bad.json")
        with open(bad, "w") as f:
            f.write("{not json")
        for old in (bad, os.path.join(self.dir, "missing.json")):
            r = subprocess.run([sys.executable, acc.__file__, "--compare-baselines",
                                old, bad], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("--compare-baselines", r.stderr)

    def test_missing_baseline_exits_2(self):
        import subprocess
        with open(self.src, "w") as f:
            f.write("pub fn main() void {} // zbc-expect: rule-a\n")
        zbc = self.fake_zbc('[ "$1" = --list-rules ] && { echo rule-a; exit 0; }; '
                            'echo \'{"runs":[{"results":[]}]}\' >&2; exit 0')
        zig = os.path.join(self.dir, "zig")
        with open(zig, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(zig, 0o755)
        r = subprocess.run([sys.executable, acc.__file__, "--zbc", zbc, "--zig", zig,
                            "--baseline", os.path.join(self.dir, "none.json"),
                            self.src], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("no baseline at", r.stderr)

    def test_external_errors_report_filenames(self):
        import subprocess
        content = b"pub fn main() void {}\n"
        digest = hashlib.sha256(content).hexdigest()
        manifest = os.path.join(self.dir, "manifest.json")
        report = os.path.join(self.dir, "report.json")
        rev = "a" * 40
        paths = ["src/a.zig", "src/b.zig"]
        with open(manifest, "w") as f:
            json.dump({"files": [{"repo": "o/r", "rev": rev, "path": path,
                                  "sha256": digest} for path in paths]}, f)
        zbc = self.fake_zbc('[ "$1" = --list-rules ] && { echo rule-a; exit 0; }; '
                            'echo rejected >&2; exit 7')
        cmd = [sys.executable, acc.__file__, "--external", manifest, "--offline",
               "--cache", self.dir, "--zbc", zbc, "--zig", zbc, "--json", report,
               "--no-baseline"]

        for phase, options, message in (("fetch", ["--fetch-only"], "not in cache"),
                                        ("scan", [], "does not parse")):
            with self.subTest(phase=phase):
                if phase == "scan":
                    for path in paths:
                        cached = os.path.join(self.dir, "o/r", rev, path)
                        os.makedirs(os.path.dirname(cached), exist_ok=True)
                        with open(cached, "wb") as f:
                            f.write(content)
                r = subprocess.run(cmd + options, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(message, r.stderr)
                with open(report) as f:
                    data = json.load(f)
                self.assertEqual(data["status"], "error")
                self.assertEqual(data["phase"], phase)
                self.assertEqual([e["file"] for e in data["errors"]],
                                 [f"o/r@{rev[:12]}/{path}" for path in paths])
                self.assertTrue(all(message in e["message"] for e in data["errors"]))

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.src = os.path.join(self.dir, "x.zig")
        with open(self.src, "w") as f:
            f.write("pub fn main() void {}\n")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def fake_zbc(self, body):
        p = os.path.join(self.dir, "zbc")
        with open(p, "w") as f:
            f.write("#!/bin/sh\n" + body + "\n")
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
        return p

    def test_crash(self):
        zbc = self.fake_zbc("kill -SEGV $$")
        with self.assertRaisesRegex(acc.HarnessError, "died with signal"):
            acc.run_zbc(zbc, self.src, 10)

    def test_hang(self):
        zbc = self.fake_zbc("sleep 5")
        with self.assertRaisesRegex(acc.HarnessError, "did not finish"):
            acc.run_zbc(zbc, self.src, 0.5)

    def test_cannot_analyze(self):
        zbc = self.fake_zbc('echo "zbc: cannot analyze $2: FileNotFound" >&2; '
                            'echo \'{"runs":[{"results":[]}]}\' >&2; exit 1')
        with self.assertRaisesRegex(acc.HarnessError, "cannot analyze"):
            acc.run_zbc(zbc, self.src, 10)

    def test_no_sarif(self):
        zbc = self.fake_zbc("echo nothing")
        with self.assertRaisesRegex(acc.HarnessError, "no SARIF"):
            acc.run_zbc(zbc, self.src, 10)

    def test_findings_read_from_sarif(self):
        sarif = ('{"runs":[{"results":[{"ruleId":"rule-a","locations":[{'
                 '"physicalLocation":{"artifactLocation":{"uri":"x.zig"},'
                 '"region":{"startLine":4,"startColumn":2}}}]}]}]}')
        zbc = self.fake_zbc(f"echo '{sarif}' >&2; exit 1")
        self.assertEqual(acc.run_zbc(zbc, self.src, 10), {("rule-a", 4)})

    @unittest.skipUnless(shutil.which("zig"), "zig not on PATH")
    def test_parse_error(self):
        acc.check_parses(shutil.which("zig"), self.src)  # parses fine
        with open(self.src, "w") as f:
            f.write("pub fn main( void {}\n")
        with self.assertRaisesRegex(acc.HarnessError, "does not parse"):
            acc.check_parses(shutil.which("zig"), self.src)


if __name__ == "__main__":
    unittest.main()
