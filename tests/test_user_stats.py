"""Offline tests for user_stats: no network, the GitHub API is replaced by fixtures."""

import unittest
from unittest import mock

import user_stats

PROFILE = {
    "login": "octocat",
    "name": "The Octocat",
    "bio": "Testing things",
    "followers": 10,
    "following": 2,
    "created_at": "2020-03-01T00:00:00Z",
}
REPOS = [
    {"name": "alpha", "fork": False, "language": "Python", "stargazers_count": 5, "forks_count": 1,
     "pushed_at": "2026-10-01T00:00:00Z"},
    {"name": "beta", "fork": False, "language": "Python", "stargazers_count": 1, "forks_count": 0,
     "pushed_at": "2026-11-10T00:00:00Z"},
    {"name": "gamma", "fork": False, "language": None, "stargazers_count": 5, "forks_count": 2,
     "pushed_at": "2025-06-01T00:00:00Z"},
    {"name": "forked", "fork": True, "language": "Go", "stargazers_count": 900, "forks_count": 50,
     "pushed_at": "2026-11-12T00:00:00Z"},
]


class BuildStatsTest(unittest.TestCase):
    def setUp(self):
        self.s = user_stats.build_stats(PROFILE, REPOS, top=3)

    def test_counts_exclude_forks(self):
        self.assertEqual(self.s["public_repos"], 4)
        self.assertEqual(self.s["original_repos"], 3)
        self.assertEqual(self.s["forks_of_others"], 1)
        self.assertEqual(self.s["stars_received"], 11)
        self.assertEqual(self.s["forks_received"], 3)

    def test_languages_from_original_repos_only(self):
        self.assertEqual(self.s["languages"], [("Python", 2)])

    def test_most_starred_ties_sorted_by_name(self):
        self.assertEqual([r["repo"] for r in self.s["most_starred"]], ["alpha", "gamma", "beta"])

    def test_recently_pushed_includes_forks(self):
        self.assertEqual([r["repo"] for r in self.s["recently_pushed"]], ["forked", "beta", "alpha"])

    def test_most_starred_skips_repos_without_stars(self):
        repos = [dict(REPOS[0], stargazers_count=0), REPOS[1]]
        s = user_stats.build_stats(PROFILE, repos)
        self.assertEqual([r["repo"] for r in s["most_starred"]], ["beta"])

    def test_top_limits_lists(self):
        s = user_stats.build_stats(PROFILE, REPOS, top=1)
        self.assertEqual(len(s["most_starred"]), 1)
        self.assertEqual(len(s["recently_pushed"]), 1)

    def test_user_without_repos(self):
        s = user_stats.build_stats(PROFILE, [])
        self.assertEqual(s["public_repos"], 0)
        self.assertEqual(s["languages"], [])
        self.assertEqual(s["most_starred"], [])


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.s = user_stats.build_stats(PROFILE, REPOS)

    def test_text(self):
        text = user_stats.render_text(self.s)
        self.assertTrue(text.startswith("octocat (The Octocat)"))
        self.assertIn("Public repos 4 (3 original, 1 forked)", text)
        self.assertIn("Languages: Python (2)", text)

    def test_markdown(self):
        md = user_stats.render_markdown(self.s)
        self.assertTrue(md.startswith("# octocat"))
        self.assertIn("| Stars received | 11 |", md)
        self.assertIn("## Recently pushed", md)


class CollectTest(unittest.TestCase):
    def test_uses_profile_and_owned_repos_endpoints(self):
        with mock.patch.object(user_stats, "api_get", return_value=PROFILE) as get, \
             mock.patch.object(user_stats, "paged", return_value=REPOS) as pg:
            profile, repos = user_stats.collect("octocat", None)
        get.assert_called_once_with("/users/octocat", None)
        pg.assert_called_once_with("/users/octocat/repos?type=owner&sort=pushed", None)
        self.assertEqual(len(repos), 4)


if __name__ == "__main__":
    unittest.main()
