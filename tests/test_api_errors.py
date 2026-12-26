"""Offline tests for the shared API helpers: what happens when GitHub refuses or cannot be reached."""

import io
import os
import subprocess
import sys
import unittest
import urllib.error
from email.message import Message
from unittest import mock

import repo_health
import repo_stats


def http_error(code, reason="Nope", **headers):
    msg = Message()
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    return urllib.error.HTTPError("https://api.github.com/x", code, reason, msg, io.BytesIO(b"{}"))


class ApiErrorTest(unittest.TestCase):
    def message(self, error, call=repo_stats.api_get, token=None):
        with mock.patch("urllib.request.urlopen", side_effect=error), self.assertRaises(SystemExit) as caught:
            call("/repos/o/r", token)
        return caught.exception.code

    def test_no_connection(self):
        for error in (urllib.error.URLError("no route"), TimeoutError("timed out"), ConnectionResetError("reset")):
            with self.subTest(error=error):
                self.assertIn("Cannot reach the GitHub API", self.message(error))

    def test_rate_limit_says_when_and_how_to_raise_it(self):
        limits = {"X_RateLimit_Remaining": "0", "X_RateLimit_Reset": "1798286400"}
        text = self.message(http_error(403, **limits))
        self.assertRegex(text, r"rate limit reached, try again after \d\d:\d\d\. Set GITHUB_TOKEN")
        self.assertNotIn("Set GITHUB_TOKEN", self.message(http_error(403, **limits), token="t"))

    def test_slow_down(self):
        self.assertIn("in 30 seconds", self.message(http_error(429, Retry_After="30")))

    def test_bad_token(self):
        self.assertIn("rejected the token", self.message(http_error(401), token="t"))

    def test_not_found_hint_depends_on_the_token(self):
        self.assertIn("private repositories need GITHUB_TOKEN", self.message(http_error(404)))
        self.assertIn("may not have access", self.message(http_error(404), token="t"))

    def test_token_is_never_printed(self):
        for code in (401, 403, 404, 429, 500):
            with self.subTest(code=code):
                self.assertNotIn("s3cret", self.message(http_error(code), token="s3cret"))

    def test_output_is_utf8_when_redirected(self):
        env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
        run = subprocess.run([sys.executable, "-c", r"import repo_stats; print('\u017e \U0001f680')"],
                             cwd=os.path.dirname(os.path.abspath(repo_stats.__file__)), env=env, capture_output=True)
        self.assertEqual(run.stdout.decode("utf-8").strip(), "\u017e \U0001f680")

    def test_empty_repository(self):
        with mock.patch("urllib.request.urlopen", side_effect=http_error(409)), \
                self.assertRaises(repo_stats.EmptyRepository):
            repo_stats.api_get("/repos/o/r/commits", None)

    def test_api_try_returns_none_only_for_missing(self):
        for code in (404, 409):
            with mock.patch("urllib.request.urlopen", side_effect=http_error(code)):
                self.assertIsNone(repo_health.api_try("/x", None))
        self.assertIn("error 500", self.message(http_error(500), call=repo_health.api_try))


if __name__ == "__main__":
    unittest.main()
