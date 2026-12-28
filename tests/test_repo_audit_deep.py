"""Offline tests for the deeper rules of repo_audit: structure, input, plugins, history, and the options for reports."""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import repo_audit
from audit import history
from audit.core import RULES, SECURITY, TEAM, File, Repo
from audit.problems import PROBLEMS

KEY = "ghp_" + "a1B2" * 9


def make(files, facts=None, name="octo/app"):
    return Repo(name, [File(p, len(c), c.encode()) for p, c in files.items()], facts)


def check(rule_id, files, facts=None, name="octo/app"):
    report = repo_audit.run_rules(make(files, facts, name))
    result = next(r for r in report["results"] if r["id"] == rule_id)
    found = [f"{f['path']}:{f['line']}" if f["line"] else f["path"] or f["text"] for f in result["findings"]]
    return found or result["status"]


def php(*lines):
    return {"a.php": "<?php\n" + "\n".join(lines) + "\n"}


class ProblemsTest(unittest.TestCase):
    def test_every_rule_says_what_is_wrong(self):
        self.assertEqual({r.id for r in RULES}, set(PROBLEMS))
        report = repo_audit.run_rules(make({"a.py": "x = 1\n"}))
        self.assertIn("  No tests  [tests]", repo_audit.render_text(report))
        self.assertIn("No tests", repo_audit.render_html([report]))


class StructureTest(unittest.TestCase):
    def test_functions_are_measured(self):
        body = "".join(f"    if ($a == {i} && $b) {{ x(); }}\n" for i in range(10))
        files = php("class A {", "public function big($a, $b = [1, 2], $c = null) {", body, "}", "abstract function none();", "function small() { return 1; }", "}")
        self.assertEqual(check("complex-functions", files), ["a.php:3"])
        self.assertEqual(check("many-arguments", files), "passed")
        self.assertEqual(check("many-arguments", php("function f(" + ", ".join(f"$a{i}" for i in range(9)) + ") {}")), ["a.php:2"])

    def test_inner_functions_do_not_count_for_the_outer_one(self):
        inner = "function in() {" + "if (a) {}" * 20 + "}"
        self.assertEqual(check("complex-functions", {"a.js": "function out() {\n" + inner + "\n}\n"}), ["a.js:2"])

    def test_brackets_in_strings_and_comments(self):
        self.assertEqual(check("long-functions", php("function a() { $x = '}'; // }", "}", "function b() {}")), "passed")

    def test_nesting(self):
        self.assertEqual(check("deep-nesting", php("function a() {" + "if (x) {" * 6 + "}" * 6 + "}")), ["a.php:2"])

    def test_copied_code(self):
        block = "".join(f"    $total_{i} = calculate_the_price($order, {i});\n" for i in range(14))
        files = {"a.php": "<?php\n" + block, "b.php": "<?php\n$other = 1;\n" + block}
        self.assertEqual(check("copied-code", files), ["b.php:3"])
        self.assertEqual(check("copied-code", {"a.php": files["a.php"]}), "passed")

    def test_comments_and_empty_catch(self):
        self.assertEqual(check("dead-comments", php("// $a = 1;", "// $b = 2;", "// foo($a);")), ["a.php:2"])
        self.assertEqual(check("dead-comments", php("// This explains the next", "// three lines, in words.", "// It is not code.")), "passed")
        self.assertEqual(check("empty-catch", php("try { a(); } catch (E $e) {}")), ["a.php:2"])
        self.assertEqual(check("empty-catch", php("try { a(); } catch (E $e) { /* not needed */ }")), "passed")


class FlowTest(unittest.TestCase):
    def test_input_is_followed_through_a_variable(self):
        cases = {
            "flow-sql": "$db->query(\"SELECT * FROM t WHERE id = $x\");",
            "flow-output": "echo '<b>' . $x;",
            "flow-files": "include $x . '.php';",
            "flow-shell": "exec('ls ' . $x);",
            "flow-redirect": "header('Location: ' . $x);",
        }
        for rule_id, sink in cases.items():
            for source in ("$x = $_GET['x'];", "$x = trim($_POST['x'] ?? '');", "$x = isset($_GET['x']) ? $_GET['x'] : '';"):
                with self.subTest(rule=rule_id, source=source):
                    self.assertEqual(check(rule_id, php("function f() {", source, sink, "}")), ["a.php:4"])

    def test_checked_or_changed_input_is_fine(self):
        for middle in ("$x = (int)$_GET['x'];", "$x = htmlspecialchars($_GET['x']);", "$x = isset($_GET['x']);", "$x = $page->load($_GET['x']);",
                       "$x = $_GET['x']; $x = 1;\n$x = 2;", "$x = $_GET['x'];\nif (!in_array($x, $list)) die;"):
            with self.subTest(middle=middle):
                self.assertEqual(check("flow-output", php("function f() {", middle, "echo $x;", "}")), "passed")

    def test_other_functions_have_their_own_variables(self):
        self.assertEqual(check("flow-output", php("function f() { $x = $_GET['x'];", "}", "function g($x) {", "echo $x;", "}")), "passed")


    def test_harmless_uses_of_input(self):
        self.assertEqual(check("php-output", php("echo $_SESSION['progress'][$_GET['key']];")), "passed")
        self.assertEqual(check("php-sql", php("$q = ['WHERE' => ['id' => $_POST['id']]];")), "passed")
        self.assertEqual(check("flow-redirect", php("$id = $_GET['id'];", "header('Location: /page.php?id=' . $id);")), "passed")


class SpeedTest(unittest.TestCase):
    def test_strange_files_do_not_stop_the_audit(self):
        # Each of these once took hours, or crashed Python's own parser.
        files = {"a.php": "<?php\n" + ("    " * 200 + "* text\n") * 5, "b.php": "<?php\n" + "wp_" * 3000, "c.py": "(" * 5000}
        report = repo_audit.run_rules(make(files))
        self.assertEqual([r["id"] for r in report["results"] if r["status"] == "crashed"], [])


class ProtectionTest(unittest.TestCase):
    def test_found(self):
        cases = {
            "tls-off": {"a.php": "<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);", "b.js": "x({rejectUnauthorized: false})", "c.sh": "curl -sk https://x.y"},
            "weak-random": {"a.php": "<?php $token = md5(uniqid());", "b.js": "const apiKey = Math.random()"},
            "debug-mode": {"a.php": "<?php ini_set('display_errors', 1);", "b.py": "app.run(debug=True)"},
            "open-cors": {"a.php": "<?php header('Access-Control-Allow-Origin: *');"},
            "twig-raw": {"a.twig": "{{ name|raw }}"},
            "script-integrity": {"a.html": '<script src="https://cdn.x.y/a.js"></script>'},
            "docker-secrets": {"Dockerfile": "ENV DB_PASSWORD=h7Gk29xQpL"},
            "container-rights": {"a.yml": "    hostNetwork: true"},
            "open-network": {"a.tf": 'cidr_blocks = ["0.0.0.0/0"]'},
        }
        for rule_id, files in cases.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(check(rule_id, files), [f"{path}:1" for path in files])

    def test_not_found(self):
        self.assertEqual(check("tls-off", {"a.sh": "curl -fsSL https://x.y\n"}), "passed")
        self.assertEqual(check("weak-random", php("$color = rand(1, 5);", "$token = bin2hex(random_bytes(16));")), "passed")
        self.assertEqual(check("script-integrity", {"a.html": '<script src="/a.js"></script>'}), "passed")


class PythonTest(unittest.TestCase):
    def test_found(self):
        cases = {
            "py-random": "token = ''.join(random.choices(x))",
            "py-extract": "tar.extractall(path)",
            "py-assert": "assert x",
            "py-loop-closure": "for i in x: a.append(lambda: i)",
            "py-unused-functions": "def nobody(): pass",
        }
        for rule_id, text in cases.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(check(rule_id, {"a.py": text + "\n"}), ["a.py:1"])
        self.assertEqual(check("py-unreachable", {"a.py": "def f():\n    return 1\n    f()\n"}), ["a.py:3"])

    def test_not_found(self):
        self.assertEqual(check("py-loop-closure", {"a.py": "for i in x: a.append(lambda i=i: i)\n"}), "passed")
        self.assertEqual(check("py-unused-functions", {"a.py": "def used(): pass\n\n\nused()\n"}), "passed")


class PluginTest(unittest.TestCase):
    SETUP = ("<?php\ndefine('PLUGIN_DEMO_VERSION', '%s');\nfunction plugin_init_demo() { %s }\nfunction plugin_version_demo() {\n"
             "return ['version' => PLUGIN_DEMO_VERSION, 'requirements' => ['glpi' => ['min' => '%s', 'max' => '12.0.99']]];\n}\n")
    HOOK = "<?php\nfunction plugin_demo_install() {}\nfunction plugin_demo_uninstall() {}\n"

    def plugin(self, version="1.2.0", init="", oldest="11.0.0", **files):
        return {"setup.php": self.SETUP % (version, init, oldest), "hook.php": self.HOOK, **{k.replace("__", "/").replace("_php", ".php"): v for k, v in files.items()}}

    def test_good_plugin(self):
        files = self.plugin(front__page_php="<?php Session::checkRight('config', READ);")
        files["CHANGELOG.md"] = "## 1.2.0\n"
        for rule_id in ("glpi-functions", "glpi-requirements", "glpi-version", "glpi-rights", "glpi-queries", "glpi-outdated"):
            with self.subTest(rule=rule_id):
                self.assertEqual(check(rule_id, files), "passed")
        self.assertEqual(check("glpi-csrf", files), "skipped")

    def test_problems(self):
        files = self.plugin(init="$PLUGIN_HOOKS['csrf_compliant']['demo'] = true;", front__page_php="<?php\n$DB->query('x');")
        files.update({"hook.php": "<?php\n", "CHANGELOG.md": "## 11.2.0\n## 1.2.01\n"})
        self.assertEqual(check("glpi-functions", files), ["plugin_demo_install() is missing", "plugin_demo_uninstall() is missing"])
        self.assertEqual(check("glpi-version", files), ["CHANGELOG.md"])
        self.assertEqual(check("glpi-rights", files), ["front/page.php"])
        self.assertEqual(check("glpi-queries", files), ["front/page.php:2"])
        self.assertEqual(check("glpi-outdated", files), ["setup.php:3"])
        self.assertEqual(check("glpi-csrf", self.plugin(oldest="10.0.0")), ["setup.php"])

    def test_other_projects_are_left_alone(self):
        self.assertEqual(check("glpi-rights", {"front/a.php": "<?php"}), "skipped")
        self.assertEqual(check("wp-nonce", php("$_POST['x'];")), "skipped")

    def test_wordpress(self):
        main = ("<?php\n/*\nPlugin Name: Demo\nVersion: 1.1\n*/\nadd_action('wp_ajax_save', 'save');\nfunction save() {\n$x = $_POST['x'];\n"
                "$wpdb->query(\"DELETE FROM {$wpdb->posts} WHERE id = $x\");\n}\n")
        files = {"demo.php": main, "readme.txt": "Stable tag: 1.0\n"}
        self.assertEqual(check("wp-nonce", files), ["demo.php"])
        self.assertEqual(check("wp-capability", files), ["demo.php:6"])
        self.assertEqual(check("wp-sql", files), ["demo.php:9"])
        self.assertEqual(check("wp-version", files), ["readme.txt"])


class HistoryTest(unittest.TestCase):
    def test_deleted_secrets_are_found_and_not_shown(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            def git(*args):
                subprocess.run(["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
                               check=True, capture_output=True)

            def write(name, text):
                with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
                    f.write(text)
            git("init", "-q")
            write("config.py", f"key = '{KEY}'\n")
            write(".env", "A=1\n")
            git("add", ".")
            git("commit", "-qm", "one")
            write("config.py", "key = None\n")
            os.remove(os.path.join(folder, ".env"))
            git("add", "-A")
            git("commit", "-qm", "two")
            result = history.scan(folder, 5)
            report = repo_audit.run_rules(repo_audit.read_folder(folder, None, True))
        self.assertEqual((result["commits"], [s[:2] for s in result["secrets"]]), (2, [("GitHub token", "config.py")]))
        status = {r["id"]: r["status"] for r in report["results"]}
        self.assertEqual((status["history-secrets"], status["history-files"], status["secrets"]), ("failed", "failed", "passed"))
        self.assertNotIn(KEY, json.dumps(report))

    def test_token_stays_out_of_the_command(self):
        with mock.patch("subprocess.run") as run:
            history.clone("o/r", "folder", "s3cret")
        self.assertNotIn("s3cret", " ".join(run.call_args.args[0]))
        self.assertIn("GIT_CONFIG_VALUE_0", run.call_args.kwargs["env"])

    def test_without_git_the_rest_still_works(self):
        with mock.patch("audit.history.scan", side_effect=OSError("no git")), contextlib.redirect_stderr(io.StringIO()):
            self.assertIsNone(repo_audit.read_history("x", {"file_megabytes": 5}))


class DocumentationTest(unittest.TestCase):
    def test_anchors(self):
        text = "# My Tool: v1.0!\n## Setup\n## Setup\n[a](#my-tool-v10) [b](#setup-1) [c](#gone) [d](other.md#x) [e](other.md#no)\n"
        self.assertEqual(check("doc-anchors", {"README.md": text, "other.md": "# X\n"}), ["README.md:4", "README.md:4"])


class OptionsTest(unittest.TestCase):
    INFO = [{"full_name": f"o/{n}", "default_branch": "main"} for n in ("a", "b")]

    def run_main(self, *argv, collect=None):
        with mock.patch("sys.argv", ["repo_audit.py", *argv]), mock.patch("repo_audit.repositories", return_value=self.INFO), \
                mock.patch("repo_audit.collect", side_effect=collect), contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            repo_audit.main()
        return out.getvalue(), err.getvalue()

    def test_finished_results_are_kept_when_the_limit_is_reached(self):
        out, err = self.run_main("o", collect=[make({"a.py": "x\n"}, name="o/a"), SystemExit("rate limit reached")])
        self.assertIn("o/a:", out)
        self.assertIn("Stopped after 1 of 2", err)
        with self.assertRaises(SystemExit):
            self.run_main("o", collect=[SystemExit("rate limit reached")])

    def test_solo(self):
        out, _ = self.run_main("o", "--solo", "--json", collect=[make({}), make({})])
        self.assertEqual({r["id"] for r in json.loads(out)[0]["results"] if r["status"] == "disabled"}, TEAM)

    def test_profile_repository(self):
        files = {"profile/README.md": "# Hi\n"}
        self.assertEqual(check("readme", files, name="o/.github"), "passed")
        self.assertEqual(check("license", files, name="o/.github"), "skipped")
        self.assertEqual(check("security-policy", files, name="o/.github"), ["missing"])

    def test_compare(self):
        old = repo_audit.run_rules(make({"a.py": "eval(x)\n", "b.py": "x == None\n"}))
        new = repo_audit.run_rules(make({"a.py": "\n\neval(x)\n", "c.py": "import os\n"}))
        repo_audit.compare(new, [old])
        self.assertIn("py-unused-imports", {r["id"] for r in repo_audit.failed(new)})
        self.assertIn("Unused imports", new["since"]["problems"])
        self.assertNotIn("eval or exec", new["since"]["problems"])
        self.assertGreaterEqual(new["since"]["fixed"], 1)
        self.assertIn("Since last time", repo_audit.render_text(new))

    def test_security_has_its_own_grade(self):
        self.assertLessEqual(SECURITY, {r.id for r in RULES})
        report = repo_audit.run_rules(make({"a.py": "import os\n", "b.json": "{,}"}))
        self.assertLessEqual(report["score"], 79)  # the invalid JSON is an error, but not about security
        self.assertGreater(report["security"], 79)
        report = repo_audit.run_rules(make({"a.py": "eval(x)\n"}))
        self.assertLessEqual(report["security"], 79)
        self.assertIn(", security ", repo_audit.render_text(report))

    def test_only_security(self):
        out, _ = self.run_main("o", "--security", "--json", collect=[make({"a.py": "eval(x)\n"}), make({})])
        self.assertLessEqual({r["id"] for r in json.loads(out)[0]["results"]}, SECURITY)
        report = repo_audit.run_rules(make({"a.py": "eval(x)\n"}), security=True)
        self.assertTrue(repo_audit.render_text(report).startswith("octo/app: security "))

    def test_compare_security_with_an_earlier_full_report(self):
        files = {"a.py": "eval(x)\nimport os\n"}
        full, only = repo_audit.run_rules(make(files)), repo_audit.run_rules(make(files), security=True)
        repo_audit.compare(only, [full])
        self.assertEqual(only["since"], {"score": full["security"], "fixed": 0, "new": 0, "problems": []})

    def test_earlier_report_saved_by_powershell(self):
        text = json.dumps([repo_audit.run_rules(make({}, name="o/a"))])
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "before.json")
            for encoding in ("utf-16", "utf-8-sig", "utf-8"):  # PowerShell 5 writes UTF-16
                with open(path, "w", encoding=encoding) as f:
                    f.write(text)
                with self.subTest(encoding=encoding):
                    out, _ = self.run_main("o", "--compare", path, collect=[make({}, name="o/a"), make({}, name="o/b")])
                    self.assertIn("Since last time", out)

    def test_private_repositories_with_your_own_token(self):
        repos = [{"full_name": "Me/x"}, {"full_name": "Me/fork", "fork": True}]
        with mock.patch("repo_audit.ask", return_value={"login": "Me"}), mock.patch("repo_audit.paged", return_value=repos) as paged:
            self.assertEqual(repo_audit.repositories("me", "t", False, False), repos[:1])
        self.assertIn("/user/repos", paged.call_args.args[0])
        with mock.patch("repo_audit.ask", return_value={"login": "Me"}), mock.patch("repo_audit.list_repos", return_value=[]) as others:
            repo_audit.repositories("someone", "t", False, False)
        others.assert_called_once()

    def test_unreadable_files_are_not_reported_as_missing(self):
        with mock.patch("repo_audit.ask", return_value=None), self.assertRaises(SystemExit) as caught:
            repo_audit.collect({"full_name": "o/r", "default_branch": "main", "size": 10}, "t")
        self.assertIn("Cannot read the files", caught.exception.code)


if __name__ == "__main__":
    unittest.main()
