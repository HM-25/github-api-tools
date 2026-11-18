"""Offline tests for repo_stats: no network, the GitHub API is replaced by fixtures."""

import unittest
from unittest import mock

import repo_stats

INFO = {
    "full_name": "octocat/hello",
    "description": "Test repo",
    "stargazers_count": 3,
    "forks_count": 1,
    "open_issues_count": 2,
    "license": {"spdx_id": "MIT"},
    "default_branch": "main",
    "created_at": "2026-01-05T10:00:00Z",
    "pushed_at": "2026-11-01T09:00:00Z",
}
LANGUAGES = {"Python": 750, "Shell": 250}
COMMITS = [
    {"author": {"login": "octocat"}, "commit": {"author": {"name": "Octo", "date": "2026-10-02T08:00:00Z"}}},
    {"author": {"login": "octocat"}, "commit": {"author": {"name": "Octo", "date": "2026-10-20T08:00:00Z"}}},
    {"author": None, "commit": {"author": {"name": "Guest", "date": "2026-11-01T08:00:00Z"}}},
]
RELEASES = [{"tag_name": "1.0.0", "published_at": "2026-10-21T12:00:00Z"}]


class BuildStatsTest(unittest.TestCase):
    def setUp(self):
        self.s = repo_stats.build_stats(INFO, LANGUAGES, COMMITS, RELEASES)

    def test_basics(self):
        self.assertEqual(self.s["repo"], "octocat/hello")
        self.assertEqual(self.s["license"], "MIT")
        self.assertEqual(self.s["created"], "2026-01-05")
        self.assertEqual(self.s["last_push"], "2026-11-01")

    def test_language_percentages(self):
        self.assertEqual(self.s["languages"], {"Python": 75.0, "Shell": 25.0})

    def test_commits_per_month(self):
        self.assertEqual(self.s["commits_in_window"], 3)
        self.assertEqual(self.s["commits_per_month"], {"2026-10": 2, "2026-11": 1})

    def test_contributor_falls_back_to_commit_author_name(self):
        self.assertEqual(self.s["top_contributors"], [("octocat", 2), ("Guest", 1)])

    def test_releases(self):
        self.assertEqual(self.s["latest_releases"], [{"tag": "1.0.0", "date": "2026-10-21"}])

    def test_no_license_and_no_languages(self):
        s = repo_stats.build_stats({**INFO, "license": None}, {}, [], [])
        self.assertIsNone(s["license"])
        self.assertEqual(s["languages"], {})
        self.assertEqual(s["commits_in_window"], 0)


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.s = repo_stats.build_stats(INFO, LANGUAGES, COMMITS, RELEASES)

    def test_text(self):
        text = repo_stats.render_text(self.s, 3)
        self.assertIn("octocat/hello | Test repo", text)
        self.assertIn("Licence MIT", text)
        self.assertIn("Commits in the last 3 months: 3", text)
        self.assertIn("Top contributors: octocat (2), Guest (1)", text)

    def test_text_without_commits(self):
        s = repo_stats.build_stats(INFO, {}, [], [])
        text = repo_stats.render_text(s, 12)
        self.assertIn("Commits in the last 12 months: 0", text)
        self.assertNotIn("Languages:", text)

    def test_markdown(self):
        md = repo_stats.render_markdown(self.s, 3)
        self.assertTrue(md.startswith("# octocat/hello"))
        self.assertIn("| Stars | 3 |", md)
        self.assertIn("| 2026-10 | 2 |", md)
        self.assertIn("- 1.0.0 (2026-10-21)", md)


class PagedTest(unittest.TestCase):
    def test_follows_pages_until_short_page(self):
        pages = [[{"n": i} for i in range(100)], [{"n": 100}]]
        with mock.patch.object(repo_stats, "api_get", side_effect=pages) as get:
            items = repo_stats.paged("/x?since=1", None)
        self.assertEqual(len(items), 101)
        self.assertEqual(get.call_args_list[0].args[0], "/x?since=1&per_page=100&page=1")
        self.assertEqual(get.call_args_list[1].args[0], "/x?since=1&per_page=100&page=2")

    def test_respects_limit(self):
        full = [{"n": i} for i in range(100)]
        with mock.patch.object(repo_stats, "api_get", return_value=full):
            self.assertEqual(len(repo_stats.paged("/x", None, limit=150)), 150)


class EmptyRepositoryTest(unittest.TestCase):
    def test_collect_returns_no_commits_for_empty_repo(self):
        def fake_get(path, token):
            if "/commits" in path:
                raise repo_stats.EmptyRepository(path)
            return {"/repos/o/r": INFO, "/repos/o/r/languages": {}}.get(path, [])

        with mock.patch.object(repo_stats, "api_get", side_effect=fake_get):
            info, languages, commits, releases = repo_stats.collect("o/r", 12, None)
        self.assertEqual(commits, [])
        self.assertEqual(info["full_name"], "octocat/hello")


if __name__ == "__main__":
    unittest.main()
