#!/usr/bin/env python3
"""Exercise the workflow with local Git history, JSON baselines, and API fixtures."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
METRICS = Path("tools/metrics")
BASELINE = METRICS / "accuracy_baseline.json"
LABEL_GATE = "accuracy-gate-change"
LABEL_RECALL = "accuracy-baseline-change"
REPOSITORY = "fixture/zbc"


class BaselinePolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Use Ruby's standard YAML parser to read the same commands CI runs.
        steps = subprocess.check_output([
            "ruby", "-ryaml", "-rjson", "-e",
            'puts YAML.load_file(ARGV[0]).fetch("jobs").fetch("baseline").fetch("steps").to_json',
            ROOT / ".github/workflows/accuracy-baseline.yml",
        ])
        cls.resolve, cls.policy, cls.compare = [
            step["run"] for step in json.loads(steps) if "run" in step
        ]

    def check_policy(self, event, labels, expected, *, protected=True, drop=True,
                     direct=False, lookup_failed=False):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            (repo / METRICS).mkdir(parents=True)
            output = Path(temp) / "output"
            env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=repo, env=env, text=True).strip()

            git("init", "-q")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            for path in [BASELINE, METRICS / "resolve_base.sh", METRICS / "accuracy.py"]:
                (repo / path).write_bytes((ROOT / path).read_bytes())
            git("add", ".")
            git("commit", "-qm", "Base baseline")
            base = git("rev-parse", "HEAD")
            if event == "pull_request":
                git("checkout", "-qb", "candidate")
            if drop:
                data = json.loads((repo / BASELINE).read_text())
                lost = data["items"]["tp"].pop()
                data["items"]["fn"].append(lost)
                for row in (data["overall"], data["rules"][lost.split("\t")[0]]):
                    row["tp"] -= 1
                    row["fn"] += 1
                    row["recall"] = row["tp"] / (row["tp"] + row["fn"])
                (repo / BASELINE).write_text(json.dumps(data))
            if protected:
                (repo / METRICS / "fixture.json").write_text("{}\n")
            git("add", ".")
            message = ["-m", "Update fixture data"]
            if direct:
                message += ["-m", "Accuracy-Baseline-Change: Planned fixture correction"]
            git("commit", "-q", *message)
            if event == "pull_request":
                git("checkout", "-q", "--detach", base)
                git("merge", "-q", "--no-ff", "-m", "Fixture merge", "candidate")
            pr = {"merged_at": "2026-01-01", "base": {"ref": "main", "repo": {"full_name": REPOSITORY}},
                  "labels": [{"name": label} for label in labels]}
            env.update(
                RUNNER_TEMP=temp, GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(Path(temp) / "summary"),
                GITHUB_EVENT_NAME=event, GITHUB_SHA=git("rev-parse", "HEAD"), GITHUB_REPOSITORY=REPOSITORY,
                BEFORE=base if event == "push" else "", PR_HAS_GATE_LABEL=str(LABEL_GATE in labels).lower(),
                PR_HAS_RECALL_LABEL=str(LABEL_RECALL in labels).lower(),
                PR_PAGES=json.dumps([[]] if direct else [[pr]]),
                LOOKUP_FAILED=str(lookup_failed).lower(),
            )

            def run(code):
                return subprocess.run(["bash", "-e", "-c", code], cwd=repo, env=env,
                                      capture_output=True, text=True)

            result = run(self.resolve)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            resolved = dict(line.split("=", 1) for line in output.read_text().splitlines())
            env.update(TRUSTED_SHA=resolved["trusted"], BASE_SHA=resolved["sha"])
            result = run('gh() { [ "$LOOKUP_FAILED" = false ] && printf "%s\n" "$PR_PAGES"; }\n' + self.policy)
            if result.returncode:
                self.assertEqual(expected, "protected", result.stdout + result.stderr)
                self.assertIn("require the accuracy-gate-change PR label", result.stdout)
                return
            self.assertNotEqual(expected, "protected")
            policy = dict(line.split("=", 1) for line in output.read_text().splitlines())
            env["ALLOW_DROP"] = policy["allow_drop"]
            result = run(self.compare)
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_labels_are_independent_on_pr_and_merged_push(self):
        for event in ("pull_request", "push"):
            for labels, expected in [
                ([], "protected"),
                ([LABEL_RECALL], "protected"),
                ([LABEL_GATE], 1),
                ([LABEL_GATE, LABEL_RECALL], 0),
            ]:
                with self.subTest(event=event, labels=labels):
                    self.check_policy(event, labels, expected)

    def test_gate_approval_allows_preserved_recall(self):
        self.check_policy("pull_request", [LABEL_GATE], 0, drop=False)

    def test_recall_approval_allows_baseline_data_change(self):
        self.check_policy("pull_request", [LABEL_RECALL], 0, protected=False)

    def test_unknown_push_association_grants_no_gate_approval(self):
        self.check_policy("push", [LABEL_GATE, LABEL_RECALL], "protected", lookup_failed=True)

    def test_direct_push_trailer_only_allows_recall_drop(self):
        self.check_policy("push", [], "protected", direct=True)
        self.check_policy("push", [], 0, direct=True, protected=False)
        self.check_policy("push", [], 1, direct=True, protected=False, lookup_failed=True)


if __name__ == "__main__":
    unittest.main()
