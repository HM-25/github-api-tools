"""Offline tests for release_watch: no network, the GitHub API is replaced by fixtures."""

import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import release_watch as rw


def rel(tag, date, **extra):
    return {"tag_name": tag, "name": tag, "published_at": f"{date}T10:00:00Z", "body": "",
            "html_url": f"https://github.com/o/r/releases/tag/{tag}", **extra}


RELEASES = [rel("2.0.0-rc1", "2026-12-10", prerelease=True),
            rel("1.0.9", "2026-12-05", body="Fixes CVE-2026-12345"),
            rel("1.1.0", "2026-12-01"),
            rel("1.0.8", "2026-10-01")]
SEEN = {"o/r": "2026-10-01T10:00:00Z"}


class ReportTest(unittest.TestCase):
    def test_first_check_records_without_reporting_new(self):
        r = rw.build_report({"O/r": RELEASES}, {})[0]
        self.assertEqual((r["status"], r["new"], r["latest"]["tag"]), ("first check", [], "1.0.9"))

    def test_new_releases_newest_first_without_prereleases(self):
        r = rw.build_report({"O/r": RELEASES}, SEEN)[0]
        self.assertEqual([x["tag"] for x in r["new"]], ["1.0.9", "1.1.0"])
        self.assertEqual([x["security"] for x in r["new"]], [True, False])

    def test_prereleases_on_request(self):
        r = rw.build_report({"o/r": RELEASES}, SEEN, prereleases=True)[0]
        self.assertEqual(r["new"][0]["tag"], "2.0.0-rc1")

    def test_since_includes_that_day_and_ignores_state(self):
        r = rw.build_report({"o/r": RELEASES}, {"o/r": "2030-01-01T00:00:00Z"}, since="2026-12-01")[0]
        self.assertEqual([x["tag"] for x in r["new"]], ["1.0.9", "1.1.0"])

    def test_up_to_date_after_saving(self):
        state = rw.next_state(SEEN, rw.build_report({"o/r": RELEASES}, SEEN))
        self.assertEqual(rw.build_report({"o/r": RELEASES}, state)[0]["status"], "up to date")

    def test_first_ever_release_counts_as_new(self):
        state = rw.next_state({}, rw.build_report({"o/r": []}, {}))
        self.assertEqual(rw.build_report({"o/r": RELEASES[-1:]}, state)[0]["status"], "new")

    def test_state_never_moves_back_or_loses_repositories(self):
        state = {"o/r": "2027-01-01T00:00:00Z", "o/gone": "2026-01-01T00:00:00Z"}
        report = rw.build_report({"o/r": RELEASES, "o/gone": None}, state)
        self.assertEqual(rw.next_state(state, report), state)


class ListTest(unittest.TestCase):
    def test_comments_blanks_and_duplicates(self):
        repos = rw.parse_repo_list("# mine\nO/r\n\na/b  # note\no/R\n")
        self.assertEqual(rw.unique(repos), ["O/r", "a/b"])


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.report = rw.build_report({"o/r": RELEASES, "o/none": [], "o/gone": None}, SEEN)

    def test_text(self):
        text = rw.render_text(self.report)
        self.assertIn("2026-12-05  1.0.9 [security]", text)
        self.assertIn("o/none: first check, no releases", text)
        self.assertIn("o/gone: not found", text)
        self.assertIn("New releases: 2 | Repositories checked: 3", text)

    def test_markdown(self):
        md = rw.render_markdown(self.report)
        self.assertIn("| o/r | [1.0.9](https://github.com/o/r/releases/tag/1.0.9) | 2026-12-05 | **yes** |", md)
        self.assertIn("No new releases.", rw.render_markdown([]))


class MainTest(unittest.TestCase):
    def run_main(self, *argv):
        out = io.StringIO()
        with mock.patch("sys.argv", ["release_watch.py", *argv]), \
                mock.patch("release_watch.api_try", return_value=RELEASES), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rw.main()
        return out.getvalue()

    def test_state_file_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            self.run_main("o/r", "--state", path, "--no-save")
            self.assertFalse(os.path.exists(path))
            self.assertIn("first check", self.run_main("o/r", "--state", path))
            self.assertIn("up to date", self.run_main("o/r", "--state", path))
            self.assertEqual(os.listdir(d), ["state.json"])

    def test_broken_state_is_reported_and_kept(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            with open(path, "w") as f:
                f.write("{")
            with self.assertRaises(SystemExit):
                self.run_main("o/r", "--state", path)
            with open(path) as f:
                self.assertEqual(f.read(), "{")
            with open(path, "w") as f:
                f.write('{"o/r": 5}')
            with self.assertRaises(SystemExit):
                self.run_main("o/r", "--state", path)

    def test_state_that_cannot_be_saved(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit) as caught:
            self.run_main("o/r", "--state", os.path.join(d, "missing", "state.json"))
        self.assertIn("Cannot save the state", caught.exception.code)

    def test_repo_file_from_windows(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "repos.txt")
            with open(path, "wb") as f:
                f.write(b"\xef\xbb\xbfo/r\r\na/b\r\n")
            self.assertIn("Repositories checked: 2", self.run_main("--file", path, "--no-save"))
            with open(path, "wb") as f:
                f.write("o/r".encode("utf-16"))
            with self.assertRaises(SystemExit):
                self.run_main("--file", path, "--no-save")

    def test_bad_arguments(self):
        for argv in ([], ["nope"], ["o/r/x"], ["o/r", "--since", "yesterday"], ["--file", "/no/such/file"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                self.run_main(*argv)


if __name__ == "__main__":
    unittest.main()
