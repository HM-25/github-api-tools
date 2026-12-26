"""Offline tests for profile_readme: no network, the GitHub API is replaced by fixtures."""

import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import profile_readme as pr


def repo(name, pushed, **extra):
    return {"name": name, "html_url": f"https://github.com/octocat/{name}", "description": "One | two",
            "language": "Python", "stargazers_count": 1, "pushed_at": f"{pushed}T10:00:00Z", **extra}


PROFILE = {"login": "octocat"}
REPOS = [repo("old", "2026-01-01"), repo("new", "2026-12-01", language=None, description=None),
         repo("fork", "2026-12-02", fork=True), repo("done", "2026-12-03", archived=True),
         repo("Octocat", "2026-12-04"), repo("hidden", "2026-12-05")]
README = f"# Hi\n\n{pr.START}\nstale\n{pr.END}\n\nBye\n"


class SectionTest(unittest.TestCase):
    def test_original_repos_newest_first(self):
        items = pr.build_section(PROFILE, REPOS, exclude=["Hidden"])
        self.assertEqual([i["repo"] for i in items], ["new", "old"])
        self.assertEqual(len(pr.build_section(PROFILE, REPOS, top=1)), 1)

    def test_render(self):
        items = pr.build_section(PROFILE, REPOS, exclude=["hidden"])
        md = pr.render_markdown(items)
        self.assertIn(r"| [old](https://github.com/octocat/old) | One \| two | Python | 2026-01-01 |", md)
        self.assertIn("| [new](https://github.com/octocat/new) |  |  | 2026-12-01 |", md)
        self.assertIn("new  2026-12-01  n/a", pr.render_text(items))
        self.assertIn("No repositories", pr.render_text([]))

    def test_replace_keeps_the_rest(self):
        self.assertEqual(pr.replace_section(README, "X"), f"# Hi\n\n{pr.START}\nX\n{pr.END}\n\nBye\n")

    def test_markers_must_be_one_ordered_pair(self):
        for text in ("none", pr.START, f"{pr.END}{pr.START}", README + README):
            with self.subTest(text=text), self.assertRaises(ValueError):
                pr.replace_section(text, "X")


class FileTest(unittest.TestCase):
    def run_main(self, *argv):
        with mock.patch("sys.argv", ["profile_readme.py", "octocat", *argv]), \
                mock.patch("profile_readme.collect", return_value=(PROFILE, REPOS)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            pr.main()
        return out.getvalue()

    def test_check_then_write_then_up_to_date(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "README.md")
            with open(path, "w", newline="") as f:
                f.write(README)
            with self.assertRaises(SystemExit):
                self.run_main("--check", path)
            with open(path, newline="") as f:
                self.assertEqual(f.read(), README)
            self.assertIn("updated", self.run_main("--write", path))
            self.assertIn("up to date", self.run_main("--check", path))

    def test_missing_markers_leave_the_file_alone(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "README.md")
            with open(path, "w") as f:
                f.write("# Hi\n")
            with self.assertRaises(SystemExit):
                self.run_main("--write", path)
            with open(path) as f:
                self.assertEqual(f.read(), "# Hi\n")


if __name__ == "__main__":
    unittest.main()
