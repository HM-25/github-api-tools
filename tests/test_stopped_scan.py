"""Offline tests: a scan that stops never leaves an older report behind that looks like the new one."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import repo_audit
from audit.core import File, Repo

LIMIT = SystemExit("GitHub API rate limit reached, try again after 10:13")


def scan(infos, collected):
    """Run the command for an account, and return the exit message and the page."""
    with tempfile.TemporaryDirectory() as folder:
        page = Path(folder, "report.html")
        page.write_text("OLD REPORT", encoding="utf-8")
        message = None
        with mock.patch("sys.argv", ["x", "octo", "--html", str(page)]), mock.patch("repo_audit.repositories", side_effect=[infos]), \
                mock.patch("repo_audit.collect", side_effect=collected), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                repo_audit.main()
            except SystemExit as e:
                message = e.code
        return message, page.read_text(encoding="utf-8")


class StoppedTest(unittest.TestCase):
    def test_stopped_before_the_first_result(self):
        for infos, collected in ((LIMIT, []), ([{"full_name": "octo/a"}], [LIMIT])):
            message, page = scan(infos, collected)
            self.assertEqual(message, LIMIT.code)
            self.assertNotIn("OLD REPORT", page)
            self.assertIn("The scan was stopped, there is no new report", page)
            self.assertIn("try again after 10:13", page)

    def test_stopped_in_the_middle(self):
        repo = Repo("octo/a", [File("a.py", 2, b"1\n")])
        message, page = scan([{"full_name": "octo/a"}, {"full_name": "octo/b"}], [repo, LIMIT])
        self.assertIsNone(message)
        self.assertIn("This report is not complete", page)
        self.assertIn("Stopped after 1 of 2 repositories", page)
        self.assertIn("octo/a", page)

    def test_complete_report_shows_when_it_was_made(self):
        _, page = scan([{"full_name": "octo/a"}], [Repo("octo/a", [File("a.py", 2, b"1\n")])])
        self.assertNotIn('class="stopped"', page)
        self.assertRegex(page, r"Made on \d\d \w+ \d{4} at \d\d:\d\d with glpi-plugin-audit " + repo_audit.VERSION.replace(".", r"\."))


if __name__ == "__main__":
    unittest.main()
