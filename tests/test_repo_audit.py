"""Offline tests for repo_audit: small made-up repositories, and the GitHub API replaced by fixtures."""

import contextlib
import io
import json
import os
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import Message
from unittest import mock

import repo_audit
from audit.core import RULES, File, Repo
from audit.dependencies import packages

EXPRESSION = "$" + "{{ %s }}"
SHA = "a" * 40


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make(files, facts=None, config=None):
    contents = {p: c if isinstance(c, bytes) else c.encode() for p, c in files.items()}
    return Repo("octo/app", [File(p, len(c), c) for p, c in contents.items()], facts, config)


def check(rule_id, files, facts=None, config=None):
    """'path:line' or the text of every finding, or the status if there are none."""
    report = repo_audit.run_rules(make(files, facts, config))
    result = next(r for r in report["results"] if r["id"] == rule_id)
    found = [f"{f['path']}:{f['line']}" if f["line"] else f["path"] or f["text"] for f in result["findings"]]
    return found or result["status"]


class RegistryTest(unittest.TestCase):
    def test_ids_are_unique_and_every_rule_has_a_fix(self):
        self.assertEqual(len({r.id for r in RULES}), len(RULES))
        self.assertTrue(all(r.fix and r.title and r.severity in ("error", "warning", "info") for r in RULES))

    def test_no_rule_crashes_on_odd_repositories(self):
        for files in ({}, {"a": ""}, {"b.py": b"\xff\xfe\0"}, {"c.json": "[" * 50}, {"package.json": "[]", "composer.lock": "{}"},
                      {"d.php": "<?php '", ".repo-audit.json": "[1]"}):
            with self.subTest(files=files):
                report = repo_audit.run_rules(make(files))
                self.assertEqual([r["id"] for r in report["results"] if r["status"] == "crashed"], [])


class CommunityTest(unittest.TestCase):
    def test_files_are_found_where_github_looks(self):
        self.assertEqual(check("security-policy", {".github/SECURITY.md": "x"}), "passed")
        self.assertEqual(check("security-policy", {"src/SECURITY.md": "x"}), ["missing"])
        self.assertEqual(check("security-policy", {"a": "x"}, {"shared": {"security"}}), "passed")
        self.assertEqual(check("issue-template", {".github/ISSUE_TEMPLATE/bug.yml": "x"}), "passed")

    def test_documentation_links(self):
        text = "[a](docs/a.md#top) [b](gone.md) [c](https://x.y) [d](#here) \x60[e](no.md)\x60 [f](docs) [g](My%20file.md)\n"
        self.assertEqual(check("doc-links", {"README.md": text, "docs/a.md": "[up](../README.md)", "My file.md": "x"}), ["README.md:1"])


class HistoryTest(unittest.TestCase):
    def test_settings_and_dates(self):
        self.assertEqual(check("branch-protection", {}, {"branch": {"name": "main", "protected": False}}), ["main is not protected"])
        self.assertEqual(check("branch-protection", {}), "skipped")
        self.assertEqual(check("release", {}, {"releases": []}), ["no releases"])
        self.assertEqual(check("release", {}, {"releases": [{"tag_name": "1.0.0", "published_at": ago(10)}]}), "passed")
        self.assertEqual(check("stale-pulls", {}, {"pulls": [{"number": 7, "created_at": ago(40)}]}), ["#7 open for 40 days"])

    def test_only_the_latest_run_of_a_workflow_counts(self):
        def run(name, conclusion):
            return {"name": name, "status": "completed", "conclusion": conclusion}
        runs = [run("a", "success"), run("a", "failure"), run("b", "cancelled"), run("b", "failure")]
        self.assertEqual(check("ci-passing", {}, {"runs": runs}), ["b: failure"])

    def test_commit_messages(self):
        def commit(message, parents=1):
            return {"sha": SHA, "commit": {"message": message, "author": {"email": "me@example.com"}}, "parents": [{}] * parents}
        commits = [commit("Fix"), commit("Fix login for new users"), commit("x" * 80), commit("Merge", 2)]
        self.assertEqual(len(check("commit-messages", {}, {"commits": commits})), 2)
        found = repo_audit.run_rules(make({}, {"commits": commits, "info": {"private": False}}))
        self.assertNotIn("me@example.com", json.dumps(found))


class WorkflowTest(unittest.TestCase):
    PATH = ".github/workflows/ci.yml"

    def flow(self, rule_id, text, facts=None):
        return check(rule_id, {self.PATH: text}, facts)

    def test_script_injection(self):
        title = EXPRESSION % "github.event.issue.title"
        self.assertEqual(self.flow("script-injection", f"      - run: echo {title}\n"), [self.PATH + ":1"])
        self.assertEqual(self.flow("script-injection", f"      - run: |\n          a\n          echo {title}\n      - uses: x\n"), [self.PATH + ":3"])
        self.assertEqual(self.flow("script-injection", f"      - env:\n          TITLE: {title}\n        run: |\n          echo \"$TITLE\"\n"), "passed")

    def test_pinned_actions(self):
        text = f"- uses: actions/checkout@v5\n- uses: other/tool@v1\n- uses: other/tool@{SHA} # v1\n- uses: ./local\n"
        self.assertEqual(self.flow("pinned-actions", text), [self.PATH + ":2"])
        self.assertEqual(self.flow("pinned-github-actions", text), [self.PATH + ":1"])

    def test_permissions_secrets_and_foreign_code(self):
        self.assertEqual(self.flow("workflow-permissions", "on: push\n"), [self.PATH])
        self.assertEqual(self.flow("workflow-permissions", "permissions:\n  contents: read\n"), "passed")
        self.assertEqual(self.flow("printed-secrets", "- run: echo " + EXPRESSION % "secrets.KEY" + "\n"), [self.PATH + ":1"])
        risky = "on: pull_request_target\njobs:\n  ref: " + EXPRESSION % "github.event.pull_request.head.sha" + "\n"
        self.assertEqual(self.flow("pull-request-target", risky), [self.PATH + ":3"])


class SecurityTest(unittest.TestCase):
    def test_tokens_are_found_and_never_shown(self):
        for secret in ("ghp_" + "a1B2" * 9, "AKIA" + "ABCDEFGH23456777", "xoxb-" + "1234567890-abc", "-----BEGIN RSA " + "PRIVATE KEY-----"):
            with self.subTest(kind=secret[:6]):
                repo = make({"config.txt": f"x\nkey {secret}\n"})
                report = repo_audit.run_rules(repo)
                found = next(r for r in report["results"] if r["id"] == "secrets")["findings"]
                self.assertEqual([(f["path"], f["line"]) for f in found], [("config.txt", 2)])
                for text in (json.dumps(report), repo_audit.render_text(report, None), repo_audit.render_html([report])):
                    self.assertNotIn(secret, text)

    def test_passwords(self):
        self.assertEqual(check("passwords", {"a.php": "<?php $db_password = 'h7Gk29xQpL';\n"}), ["a.php:1"])
        for harmless in ("$password = 'changeme123';", "$password = getenv('X');", "// $password = 'h7Gk29xQpL';", "$label = ['password' => 'your_password'];"):
            with self.subTest(harmless=harmless):
                self.assertEqual(check("passwords", {"a.php": "<?php " + harmless}), "passed")

    def test_files(self):
        names = {n: "x" for n in (".env", ".env.example", "certs/server.pfx", "tests/server.pfx", "app.exe", "backup-2026.sql")}
        self.assertEqual(check("sensitive-files", names), [".env", "certs/server.pfx"])
        self.assertEqual(check("programs", names), ["app.exe"])
        self.assertEqual(check("dumps", names), ["backup-2026.sql"])
        self.assertEqual(check("hidden-text", {"a.js": "let a = 1 // \u202e x"}), ["a.js:1"])


class FilesTest(unittest.TestCase):
    def test_form(self):
        self.assertEqual(check("json", {"a.json": '{"a": 1,}', "tsconfig.json": "{,}"}), ["a.json:1"])
        self.assertEqual(check("merge-conflicts", {"a.py": "<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n"}), ["a.py:1"])
        self.assertEqual(check("line-endings", {"a.py": b"a\r\nb\n", "b.py": b"a\r\nb\r\n"}), ["a.py"])
        self.assertEqual(check("final-newline", {"a.py": "a", "b.py": "a\n"}), ["a.py"])
        self.assertEqual(check("windows-names", {"aux.c": "", "Read.md": "", "read.md": "", "what?.txt": ""}), ["aux.c", "what?.txt", "read.md"])
        self.assertEqual(check("junk", {"src/.DS_Store": "", "x/__pycache__/a.pyc": "", "x/__pycache__/b.pyc": ""}), ["src/.DS_Store", "x/__pycache__/"])

    def test_broken_symbolic_link(self):
        repo = Repo("r", [File("docs/a", 0, None, "../b"), File("docs/c", 0, None, "gone"), File("b", 1, b"x")])
        found = next(r for r in repo_audit.run_rules(repo)["results"] if r["id"] == "broken-links")["findings"]
        self.assertEqual([f["path"] for f in found], ["docs/c"])


class CodeTest(unittest.TestCase):
    def test_php(self):
        bad = {
            "php-eval": "eval($x);",
            "php-output": "echo 'Hi ' . $_GET['name'];",
            "php-sql": "$q = \"SELECT * FROM t WHERE id = \" . $_GET['id'];",
            "php-sql-variables": "$q = \"SELECT * FROM t WHERE id = $id\";",
            "php-include": "include $_GET['page'] . '.php';",
            "php-shell": "exec($cmd);",
            "php-unserialize": "unserialize($x);",
            "php-password": "$h = md5($password);",
            "php-removed": "mysql_query($q);",
            "php-silence": "$x = @file($y);",
            "debug-code": "var_dump($x);",
        }
        good = {
            "php-eval": "$js->eval($x); // eval($x)",
            "php-output": "echo htmlspecialchars($_GET['name']); echo Page::show($_GET['id']);",
            "php-sql": "$q = \"SELECT * FROM t WHERE id = \" . (int)$_GET['id'];",
            "php-sql-variables": "$q = 'SELECT * FROM t WHERE id = ?';",
            "php-include": "include __DIR__ . '/a.php';",
            "php-shell": "curl_exec($c); $db->exec($q);",
            "php-unserialize": "unserialize($x, ['allowed_classes' => false]);",
            "php-password": "$h = password_hash($password, PASSWORD_DEFAULT);",
            "php-removed": "$js = \"form.find('a').each(\";",
            "php-silence": "/** @param (int) */ $mail = 'a@b(';",
            "debug-code": "$x = 'var_dump($x)';",
        }
        for rule_id in bad:
            with self.subTest(rule=rule_id):
                self.assertEqual(check(rule_id, {"a.php": "<?php\n" + bad[rule_id] + "\n"}), ["a.php:2"])
                self.assertEqual(check(rule_id, {"a.php": "<?php\n" + good[rule_id] + "\n"}), "passed")

    def test_javascript(self):
        text = "var a = 1;\nif (a == 1) eval(b);\nif (a == null) x.innerHTML = b;\nif (a === 1) x.innerHTML = '';\n// eval(b)\n"
        self.assertEqual(check("js-var", {"a.js": text}), ["a.js:1"])
        self.assertEqual(check("js-equality", {"a.js": text}), ["a.js:2"])
        self.assertEqual(check("js-eval", {"a.js": text}), ["a.js:2"])
        self.assertEqual(check("js-html", {"a.js": text}), ["a.js:3"])
        self.assertEqual(check("js-var", {"vendor/a.js": text}), "skipped")

    def test_shell_docker_and_html(self):
        self.assertEqual(check("remote-scripts", {"a.sh": "curl https://x.y/i.sh | sudo bash\n"}), ["a.sh:1"])
        self.assertEqual(check("sh-delete", {"a.sh": 'rm -rf "$DIR/"\nrm -rf build\n'}), ["a.sh:1"])
        docker = "FROM node:22 AS build\nFROM nginx\nFROM build\nFROM a.b:5000/c\n"
        self.assertEqual(check("docker-image", {"Dockerfile": docker}), ["Dockerfile:2", "Dockerfile:4"])
        self.assertEqual(check("docker-user", {"Dockerfile": docker, "x/Dockerfile": "FROM a:1\nUSER app\n"}), ["Dockerfile"])
        self.assertEqual(check("html-alt", {"a.html": '<img src="a">\n<img alt="" src="b">'}), ["a.html:1"])


class PythonTest(unittest.TestCase):
    def test_found(self):
        cases = {
            "py-syntax": "def (:",
            "py-eval": "eval(x)",
            "py-shell": "subprocess.run(f'ls {x}', shell=True)",
            "py-unsafe-load": "yaml.load(x)",
            "py-tls": "requests.get(u, timeout=1, verify=False)",
            "py-sql": "db.execute(f'SELECT {x}')",
            "py-timeout": "requests.get(u)",
            "py-mutable-default": "def f(a=[]): pass",
            "py-star-import": "from os import *",
            "py-none": "x == None",
            "py-encoding": "open('a')",
            "py-unused-imports": "import os",
            "py-names": "def badName(): pass",
        }
        for rule_id, text in cases.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(check(rule_id, {"a.py": text + "\n"}), ["a.py:1"])

    def test_not_found(self):
        text = ('"""Doc."""\nimport os\n# eval(x)\nX = "eval(x)"\nsubprocess.run(["ls", x])\nsubprocess.run("ls", shell=True)\n'
                'yaml.load(x, Loader=yaml.SafeLoader)\ndb.execute("SELECT ?", (x,))\nopen("a", "rb")\nopen("a", encoding="utf-8")\nos.sep\n')
        for rule_id in ("py-eval", "py-shell", "py-unsafe-load", "py-sql", "py-encoding", "py-unused-imports", "py-docstrings"):
            with self.subTest(rule=rule_id):
                self.assertEqual(check(rule_id, {"a.py": text}), "passed")

    def test_swallowed_errors_and_complexity(self):
        self.assertEqual(check("py-bare-except", {"a.py": "try:\n    x\nexcept:\n    y\n"}), ["a.py:3"])
        body = "".join(f"    if x == {i}:\n        pass\n" for i in range(20))
        self.assertEqual(check("py-complexity", {"a.py": "def f(x):\n" + body}), ["a.py:1"])


class DependenciesTest(unittest.TestCase):
    def test_versions_from_lock_files(self):
        repo = make({
            "package-lock.json": json.dumps({"packages": {"": {"version": "1.0.0"}, "node_modules/@a/b": {"version": "1.2.3"},
                                                          "node_modules/c/node_modules/d": {"version": "4.0.0"}}}),
            "composer.lock": json.dumps({"packages": [{"name": "Twig/Twig", "version": "v3.0.0"}], "packages-dev": []}),
            "requirements.txt": "Django==3.2.0 # old\nrequests>=2\n",
            "go.mod": "module x\nrequire (\n\tgolang.org/x/net v0.1.0\n)\n",
            "poetry.lock": '[[package]]\nname = "flask"\nversion = "1.0"\n',
        })
        self.assertEqual({e: sorted(v) for e, v in packages(repo).items()}, {
            "npm": [("@a/b", "1.2.3"), ("d", "4.0.0")], "composer": [("twig/twig", "3.0.0")],
            "pip": [("django", "3.2.0"), ("flask", "1.0")], "go": [("golang.org/x/net", "0.1.0")]})

    def test_advisories(self):
        repo = make({"requirements.txt": "django==3.2.0\n"})
        hit = {"package": {"ecosystem": "pip", "name": "Django"}, "first_patched_version": "3.2.1"}
        other = {"package": {"ecosystem": "npm", "name": "django"}, "first_patched_version": None}
        answer = [{"ghsa_id": "GHSA-1", "severity": "high", "vulnerabilities": [other, hit]}]
        with mock.patch("repo_audit.ask", return_value=answer) as ask:
            repo.facts["advisories"] = repo_audit.find_advisories(repo, None)
        self.assertIn("ecosystem=pip", ask.call_args.args[0])
        self.assertIn("affects=django@3.2.0", ask.call_args.args[0])
        found = next(r for r in repo_audit.run_rules(repo)["results"] if r["id"] == "vulnerable-packages")["findings"]
        self.assertEqual([f["text"] for f in found], ["django 3.2.0: high, GHSA-1, fixed in 3.2.1"])

    def test_lock_file_is_for_applications(self):
        app = {"private": True, "dependencies": {"a": "^1.0.0"}}
        self.assertEqual(check("lock-file", {"package.json": json.dumps(app)}), ["package.json"])
        self.assertEqual(check("lock-file", {"package.json": json.dumps({"main": "a.js", "dependencies": {"a": "1"}})}), "skipped")


class ScoreTest(unittest.TestCase):
    def test_own_rules(self):
        long_line = {"a.py": "x = '" + "a" * 140 + "'\n"}
        self.assertEqual(check("line-length", long_line), ["a.py:1"])
        self.assertEqual(check("line-length", {**long_line, ".repo-audit.json": '{"limits": {"line_length": 200}}'}), "passed")
        self.assertEqual(check("line-length", long_line, config={"disable": ["line-length"]}), "disabled")
        self.assertEqual(check("line-length", long_line, config={"exclude": ["*.py"]}), "skipped")
        self.assertEqual(check("py-eval", {"a.py": "eval(x)  # repo-audit: ignore[py-eval]\n"}), "passed")
        self.assertEqual(check("py-eval", {"a.py": "eval(x)  # repo-audit: ignore[py-sql]\n"}), ["a.py:1"])

    def test_wrong_rules_file_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "rules.json")
            for text in ("[]", '{"disabel": []}', '{"disable": ["nope"]}', '{"limits": {"nope": 1}}', "{"):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    repo_audit.load_rules(path)

    def test_an_error_limits_the_grade(self):
        def result(severity, status):
            return {"severity": severity, "status": status, "group": "g", "findings": []}
        self.assertEqual(repo_audit.share([result("error", "passed"), result("error", "passed"), result("warning", "failed"), result("info", "skipped")]), 86)
        self.assertIsNone(repo_audit.share([result("info", "skipped")]))
        self.assertEqual([repo_audit.grade(s) for s in (95, 85, 75, 65, 10, None)], ["A", "B", "C", "D", "F", "n/a"])
        self.assertLessEqual(repo_audit.run_rules(make({"a.py": "eval(x)\n"}))["score"], 79)


class ReportTest(unittest.TestCase):
    def test_html_escapes_and_links(self):
        info = {"html_url": "https://github.com/octo/app", "default_branch": "main"}
        report = repo_audit.run_rules(make({"<b>.py": "eval(x)\n"}, {"info": info}))
        page = repo_audit.render_html([report, report])
        self.assertNotIn("<b>.py", page)
        self.assertIn("https://github.com/octo/app/blob/main/%3Cb%3E.py#L1", page)
        self.assertNotIn("<script", page)
        self.assertIn("[&lt;b&gt;.py".replace("&lt;", "<").replace("&gt;", ">"), repo_audit.render_markdown(report))

    def test_text_shortens_long_lists(self):
        report = repo_audit.run_rules(make({"a.py": "eval(x)\n" * 9}))
        self.assertIn("and 4 more", repo_audit.render_text(report))
        self.assertIn("a.py:9", repo_audit.render_text(report, None))


class CollectTest(unittest.TestCase):
    def test_archive_is_read_in_memory(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, data in (("top/a.py", b"x\n"), ("top/big.bin", b"0" * (repo_audit.READ_LIMIT + 1))):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            link = tarfile.TarInfo("top/link")
            link.type, link.linkname = tarfile.SYMTYPE, "a.py"
            archive.addfile(link)
        opener = mock.Mock()
        opener.open.return_value = contextlib.nullcontext(io.BytesIO(buffer.getvalue()))
        with mock.patch("urllib.request.build_opener", return_value=opener):
            files = repo_audit.download("o/r", "main", None)
        self.assertEqual(files["a.py"].data, b"x\n")
        self.assertEqual((files["big.bin"].data, files["big.bin"].size), (None, repo_audit.READ_LIMIT + 1))
        self.assertEqual(files["link"].link, "a.py")

    def test_token_is_not_sent_to_another_server(self):
        request = urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer t"})
        moved = repo_audit.KeepTokenHome().redirect_request(request, None, 302, "Found", Message(), "https://codeload.github.com/x")
        self.assertFalse(moved.has_header("Authorization"))

    def test_missing_permission_is_skipped_but_a_limit_stops(self):
        def error(code, **headers):
            message = Message()
            for name, value in headers.items():
                message[name.replace("_", "-")] = value
            return urllib.error.HTTPError("u", code, "No", message, io.BytesIO())
        with mock.patch("repo_audit.fetch", side_effect=error(403)):
            self.assertIsNone(repo_audit.ask("/x", "t"))
        for refused in (error(403, X_RateLimit_Remaining="0", X_RateLimit_Reset="0"), error(401), error(500)):
            with mock.patch("repo_audit.fetch", side_effect=refused), self.assertRaises(SystemExit):
                repo_audit.ask("/x", "t")

    def test_files_left_out_of_the_archive_still_count(self):
        info = {"full_name": "o/r", "default_branch": "main"}
        answers = {"/repos/o/r/branches/main": {"name": "main", "commit": {"sha": SHA}},
                   f"/repos/o/r/git/trees/{SHA}?recursive=1": {"tree": [{"type": "blob", "path": "tests/a_test.py", "size": 5}]}}
        with mock.patch("repo_audit.ask", side_effect=lambda path, token: answers.get(path)), \
                mock.patch("repo_audit.download", return_value={"a.py": File("a.py", 2, b"x\n")}):
            repo = repo_audit.collect(info, None)
        self.assertEqual(set(repo.files), {"a.py", "tests/a_test.py"})
        self.assertIsNone(repo.text("tests/a_test.py"))

    def test_folder_and_exit_status(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "a.py"), "w", encoding="utf-8") as f:
                f.write("eval(x)\n")
            page = os.path.join(folder, "report.html")
            for limit, status in ((None, None), ("error", 1)):
                argv = ["repo_audit.py", "--path", folder, "--html", page] + (["--fail-on", limit] if limit else [])
                with mock.patch("sys.argv", argv), contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    if status:
                        with self.assertRaises(SystemExit) as caught:
                            repo_audit.main()
                        self.assertEqual(caught.exception.code, status)
                    else:
                        repo_audit.main()
                self.assertIn("a.py:1", out.getvalue())
            self.assertTrue(os.path.getsize(page) > 1000)


if __name__ == "__main__":
    unittest.main()
