"""Offline tests for repo_health: no network, the GitHub API is replaced by fixtures."""

import unittest
from datetime import datetime, timezone
from unittest import mock

import repo_health

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)

INFO = {
    "full_name": "octocat/hello",
    "description": "Test repo",
    "license": {"spdx_id": "MIT"},
    "pushed_at": "2026-11-20T09:00:00Z",
    "fork": False,
    "archived": False,
    "private": False,
}
ROOT = [
    {"name": "README.md", "type": "file"},
    {"name": "LICENSE", "type": "file"},
    {"name": ".gitignore", "type": "file"},
    {"name": ".github", "type": "dir"},
    {"name": "src", "type": "dir"},
]
GITHUB_DIR = [
    {"name": "workflows", "type": "dir"},
    {"name": "SECURITY.md", "type": "file"},
    {"name": "CONTRIBUTING.md", "type": "file"},
]
RELEASE = {"tag_name": "1.2.0", "published_at": "2026-09-01T12:00:00Z"}


def data(info=INFO, root=ROOT, gh=GITHUB_DIR, release=RELEASE):
    folders = {".github": repo_health._names(gh)} if gh is not None else {}
    return {"info": info, "root": repo_health._names(root), "folders": folders,
            "empty": root is None, "release": release}


class EvaluateTest(unittest.TestCase):
    def test_healthy_repo_scores_100(self):
        r = repo_health.evaluate(data(), now=NOW)
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["missing"], [])
        self.assertEqual(r["latest_release"], {"tag": "1.2.0", "date": "2026-09-01"})

    def test_security_and_contributing_found_in_root_too(self):
        root = ROOT + [{"name": "SECURITY.md", "type": "file"}, {"name": "CONTRIBUTING", "type": "file"}]
        gh = [{"name": "workflows", "type": "dir"}]
        r = repo_health.evaluate(data(root=root, gh=gh), now=NOW)
        self.assertTrue(r["checks"]["security"])
        self.assertTrue(r["checks"]["contributing"])

    def test_security_found_in_docs(self):
        r = repo_health.evaluate(
            {**data(gh=[]), "folders": {"docs": repo_health._names([{"name": "security.md", "type": "file"}])}},
            now=NOW)
        self.assertTrue(r["checks"]["security"])

    def test_missing_files_are_listed(self):
        root = [{"name": "README.md", "type": "file"}]
        r = repo_health.evaluate(data(root=root, gh=None), now=NOW)
        self.assertEqual(r["missing"], ["SECURITY.md", "CONTRIBUTING", ".gitignore", "CI workflows"])
        self.assertEqual(r["score"], 56)

    def test_licence_from_api_field_or_file(self):
        no_file = [f for f in ROOT if f["name"] != "LICENSE"]
        self.assertTrue(repo_health.evaluate(data(root=no_file), now=NOW)["checks"]["license"])
        r = repo_health.evaluate(data(info=dict(INFO, license=None), root=no_file), now=NOW)
        self.assertFalse(r["checks"]["license"])
        r = repo_health.evaluate(data(info=dict(INFO, license=None)), now=NOW)
        self.assertTrue(r["checks"]["license"])

    def test_readme_not_confused_by_similar_names(self):
        root = [{"name": "readme_old_notes", "type": "file"}]
        self.assertFalse(repo_health.evaluate(data(root=root, gh=None), now=NOW)["checks"]["readme"])

    def test_old_or_missing_release_fails(self):
        old = dict(RELEASE, published_at="2025-01-01T00:00:00Z")
        self.assertFalse(repo_health.evaluate(data(release=old), now=NOW)["checks"]["release"])
        r = repo_health.evaluate(data(release=None), now=NOW)
        self.assertFalse(r["checks"]["release"])
        self.assertIsNone(r["latest_release"])

    def test_release_days_threshold(self):
        old = dict(RELEASE, published_at="2025-06-01T00:00:00Z")
        self.assertTrue(repo_health.evaluate(data(release=old), now=NOW, release_days=730)["checks"]["release"])

    def test_stale_repo_fails_activity(self):
        info = dict(INFO, pushed_at="2024-01-01T00:00:00Z")
        self.assertFalse(repo_health.evaluate(data(info=info), now=NOW)["checks"]["active"])
        self.assertTrue(repo_health.evaluate(data(info=info), now=NOW, stale_days=2000)["checks"]["active"])

    def test_blank_description_fails(self):
        r = repo_health.evaluate(data(info=dict(INFO, description="   ")), now=NOW)
        self.assertIn("Description", r["missing"])

    def test_empty_repository(self):
        r = repo_health.evaluate(data(root=None, gh=None, release=None), now=NOW)
        self.assertTrue(r["empty"])
        self.assertIn("README", r["missing"])


class ListReposTest(unittest.TestCase):
    REPOS = [
        {"full_name": "o/a", "fork": False, "archived": False},
        {"full_name": "o/b", "fork": True, "archived": False},
        {"full_name": "o/c", "fork": False, "archived": True},
    ]

    def test_single_repo(self):
        with mock.patch("repo_health.api_get", return_value=INFO) as get:
            self.assertEqual(repo_health.list_repos("octocat/hello", None, False, False), [INFO])
        get.assert_called_once_with("/repos/octocat/hello", None)

    def test_user_skips_forks_and_archived_by_default(self):
        with mock.patch("repo_health.api_get", return_value={"type": "User"}), \
                mock.patch("repo_health.paged", return_value=self.REPOS) as paged:
            repos = repo_health.list_repos("o", None, False, False)
        self.assertEqual([r["full_name"] for r in repos], ["o/a"])
        paged.assert_called_once_with("/users/o/repos?type=owner", None)

    def test_org_uses_org_endpoint_and_flags(self):
        with mock.patch("repo_health.api_get", return_value={"type": "Organization"}), \
                mock.patch("repo_health.paged", return_value=self.REPOS) as paged:
            repos = repo_health.list_repos("o", None, True, True)
        self.assertEqual(len(repos), 3)
        paged.assert_called_once_with("/orgs/o/repos?type=all", None)


class CollectRepoTest(unittest.TestCase):
    def test_lists_dot_github_and_skips_absent_docs(self):
        answers = {
            "/repos/octocat/hello/contents": ROOT,
            "/repos/octocat/hello/contents/.github": GITHUB_DIR,
            "/repos/octocat/hello/releases/latest": RELEASE,
        }
        with mock.patch("repo_health.api_try", side_effect=lambda path, token: answers[path]) as get:
            d = repo_health.collect_repo(INFO, None)
        self.assertEqual(get.call_count, 3)  # has its own files, so the shared ones are not looked up
        self.assertEqual(set(d["folders"]), {".github"})
        self.assertFalse(d["empty"])

    def test_empty_repository(self):
        with mock.patch("repo_health.api_try", return_value=None):
            d = repo_health.collect_repo(INFO, None)
        self.assertTrue(d["empty"])
        self.assertEqual(d["folders"], {})


class SharedFilesTest(unittest.TestCase):
    """SECURITY.md and CONTRIBUTING from the account's public .github repository."""

    def check(self, *names, private=False, own=(), extra=None):
        def file(name):
            return {"name": name, "type": "file"}

        answers = {
            "/repos/Octo/.github": {"private": private},
            "/repos/Octo/.github/contents": [{"name": "profile", "type": "dir"}, {"name": "docs", "type": "dir"}],
            "/repos/Octo/.github/contents/docs": [file(n) for n in names],
            "/repos/Octo/.github/contents/profile": [file("README.md")],
            "/repos/Octo/a/contents": [file("README.md"), *(file(n) for n in own)],
            "/repos/Octo/b/contents": [file("README.md")],
            **(extra or {}),
        }
        shared = {}
        with mock.patch("repo_health.api_try", side_effect=lambda path, token: answers.get(path)) as get:
            reports = [repo_health.evaluate(
                repo_health.collect_repo(dict(INFO, full_name=f"Octo/{name}"), None, shared), now=NOW)
                for name in ("a", "b", ".github")]
        self.lookups = [c.args[0] for c in get.call_args_list].count("/repos/Octo/.github")
        return reports

    def test_shared_files_count_and_are_looked_up_once(self):
        a, b, _ = self.check("SECURITY.md", "CONTRIBUTING.md")
        for r in (a, b):
            self.assertTrue(r["checks"]["security"] and r["checks"]["contributing"])
            self.assertEqual(r["inherited"], ["SECURITY.md", "CONTRIBUTING"])
        self.assertEqual(self.lookups, 1)
        self.assertIn("OK  SECURITY.md (from Octo/.github)", repo_health.render_text([a], details=True))

    def test_own_file_is_not_marked_as_shared(self):
        a, _, _ = self.check("SECURITY.md", own=["SECURITY.md"])
        self.assertEqual(a["inherited"], [])
        self.assertIn("CONTRIBUTING", a["missing"])

    def test_private_github_repository_does_not_count(self):
        a, _, _ = self.check("SECURITY.md", private=True)
        self.assertIn("SECURITY.md", a["missing"])

    def test_no_github_repository(self):
        a, _, _ = self.check(extra={"/repos/Octo/.github": None})
        self.assertIn("SECURITY.md", a["missing"])

    def test_profile_readme_counts_for_the_github_repository_only(self):
        _, _, dot = self.check("SECURITY.md")
        self.assertTrue(dot["checks"]["readme"] and dot["checks"]["security"])
        self.assertEqual(dot["inherited"], [])


class RenderTest(unittest.TestCase):
    def setUp(self):
        good = repo_health.evaluate(data(), now=NOW)
        bad = repo_health.evaluate(data(info=dict(INFO, full_name="octocat/old", archived=True),
                                        root=[{"name": "README.md", "type": "file"}], gh=None), now=NOW)
        self.reports = [good, bad]

    def test_text_sorted_worst_first_with_summary(self):
        text = repo_health.render_text(self.reports)
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("octocat/old"))
        self.assertIn("[archived]", lines[0])
        self.assertIn("all good", lines[1])
        self.assertIn("2 repositories, average score 78%", text)
        self.assertIn("Most often missing: SECURITY.md (1)", text)

    def test_text_details(self):
        text = repo_health.render_text(self.reports[:1], details=True)
        self.assertIn("OK  SECURITY.md", text)

    def test_markdown_table(self):
        md = repo_health.render_markdown(self.reports)
        self.assertIn("| Repository | Score | README |", md)
        self.assertIn("| octocat/old | 56% |", md)
        self.assertIn("**no**", md)

    def test_no_repositories(self):
        self.assertEqual(repo_health.render_text([]), "No repositories to check.")
        self.assertEqual(repo_health.summary([])["repos"], 0)


if __name__ == "__main__":
    unittest.main()
