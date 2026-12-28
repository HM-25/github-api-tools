"""Offline tests for the file that GitHub's Security tab reads."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import repo_audit
from audit.core import File, Repo


def sarif(files):
    repo = Repo("octo/app", [File(p, len(c), c.encode()) for p, c in files.items()])
    return repo_audit.render_sarif(repo_audit.run_rules(repo))["runs"][0]


def run(*args):
    with mock.patch("sys.argv", ["repo_audit.py", *args]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        repo_audit.main()


class SarifTest(unittest.TestCase):
    def test_findings_point_to_their_line(self):
        out = sarif({"my page.php": "<?php\n\neval($_GET['x']);\n"})
        found = [r["locations"][0]["physicalLocation"] for r in out["results"] if r["level"] == "error"]
        self.assertIn({"artifactLocation": {"uri": "my%20page.php"}, "region": {"startLine": 3}}, found)

    def test_every_result_has_a_rule_and_a_file(self):
        out = sarif({"a.php": "<?php\neval($_GET['x']);\n", "b.py": "import os\n"})
        rules = {r["id"]: r for r in out["tool"]["driver"]["rules"]}
        self.assertEqual(rules.keys(), {r["ruleId"] for r in out["results"]})
        self.assertNotIn("readme", rules)  # it is missing, so there is no file to show
        for result in out["results"]:
            place = result["locations"][0]["physicalLocation"]
            self.assertTrue(place["artifactLocation"]["uri"])
            self.assertGreaterEqual(place["region"]["startLine"], 1)
        self.assertTrue(any("security-severity" in r["properties"] for r in rules.values()))

    def test_written_next_to_the_normal_output(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.php").write_text("<?php\neval($_GET['x']);\n", encoding="utf-8")
            target = Path(folder, "out.sarif")
            with self.assertRaises(SystemExit) as stop:
                run("--path", folder, "--sarif", str(target), "--fail-on", "error")
            self.assertEqual(stop.exception.code, 1)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_not_for_a_whole_account(self):
        with self.assertRaises(SystemExit) as stop:
            run("octocat", "--sarif", "out.sarif")
        self.assertEqual(stop.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
