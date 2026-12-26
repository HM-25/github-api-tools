"""Offline tests for release_notes: no network, the GitHub API is replaced by fixtures."""

import unittest
from unittest import mock

import release_notes as rn


def commit(sha, message, *parents, login="hubot"):
    return {"sha": sha * 10, "html_url": f"https://github.com/o/r/commit/{sha * 10}",
            "parents": [{"sha": p * 10} for p in parents],
            "author": {"login": login} if login else None,
            "commit": {"message": message, "author": {"name": "Someone"}}}


def pull(number, title, sha, merged=True):
    return {"number": number, "title": title, "merge_commit_sha": sha * 10, "user": {"login": "octocat"},
            "merged_at": "2026-12-01T00:00:00Z" if merged else None,
            "html_url": f"https://github.com/o/r/pull/{number}"}


# a: direct commit | b: inside the branch of PR 1 | c: merge of PR 1 | d: squash merge of PR 2
COMMITS = [commit("a", "Fix typo\n\nlong text", "z", login=None), commit("b", "wip", "z"),
           commit("c", "Merge pull request #1", "a", "b"), commit("d", "Tidy up (#2)", "c")]
PULLS = [pull(1, "Add export", "c"), pull(2, "Tidy up", "d"), pull(3, "Rejected", "a", merged=False)]
DATA = {"repo": "o/r", "base": "1.0", "head": "main", "commits": COMMITS, "pulls": PULLS}


class GroupTest(unittest.TestCase):
    def test_first_word_decides(self):
        for title, group in [("Add x", "Added"), ("feat: x", "Added"), ("fix(auth): x", "Fixed"),
                             ("Security: x", "Security"), ("Drop PHP 8.1", "Removed"),
                             ("Address feedback", "Changed"), ("", "Changed"), ("123", "Changed")]:
            with self.subTest(title=title):
                self.assertEqual(rn.group_of(title), group)


class NotesTest(unittest.TestCase):
    def setUp(self):
        self.notes = rn.build_notes(DATA)

    def test_pulls_once_and_branch_commits_hidden(self):
        titles = {g: [e["title"] for e in items] for g, items in self.notes["groups"].items()}
        self.assertEqual(titles, {"Added": ["Add export"], "Changed": ["Tidy up"], "Fixed": ["Fix typo"]})
        self.assertEqual((self.notes["commits"], self.notes["pull_requests"]), (4, 2))

    def test_contributors_include_branch_and_unlinked_authors(self):
        self.assertEqual(self.notes["contributors"], ["hubot", "octocat", "Someone"])

    def test_render(self):
        text = rn.render_text(self.notes)
        self.assertIn("  Add export (#1, octocat)", text)
        self.assertIn("  Fix typo (aaaaaaa, Someone)", text)
        md = rn.render_markdown(self.notes)
        self.assertIn("### Added\n\n- Add export ([#1](https://github.com/o/r/pull/1))", md)
        self.assertIn("**Full changelog**: https://github.com/o/r/compare/1.0...main", md)

    def test_empty_range(self):
        notes = rn.build_notes({**DATA, "commits": [], "pulls": []})
        self.assertIn("No changes", rn.render_text(notes))
        self.assertIn("No changes", rn.render_markdown(notes))


class CollectTest(unittest.TestCase):
    def test_defaults_and_paging(self):
        def fake(path, token):
            if path == "/repos/o/r/releases/latest":
                return {"tag_name": "v/1"}
            self.assertTrue(path.startswith("/repos/o/r/compare/v%2F1...main?"))
            return {"total_commits": 4, "commits": COMMITS[:2] if path.endswith("page=1") else COMMITS[2:]}

        with mock.patch("release_notes.api_try", side_effect=fake), \
                mock.patch("release_notes.api_get", return_value={"default_branch": "main"}), \
                mock.patch("release_notes.paged", return_value=PULLS):
            data = rn.collect("o/r", None, None, None)
        self.assertEqual((data["base"], data["head"], data["commits"]), ("v/1", "main", COMMITS))

    def test_no_release_needs_from(self):
        with mock.patch("release_notes.api_try", return_value=None), self.assertRaises(SystemExit):
            rn.collect("o/r", None, None, None)

    def test_unknown_version(self):
        with mock.patch("release_notes.api_try", return_value=None), self.assertRaises(SystemExit) as caught:
            rn.collect("o/r", "nope", "main", None)
        self.assertIn("Cannot compare nope with main", caught.exception.code)


if __name__ == "__main__":
    unittest.main()
