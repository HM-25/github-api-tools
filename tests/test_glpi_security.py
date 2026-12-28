"""Offline tests for the security rules for GLPI plugins, with small made-up plugins."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import repo_audit
from audit import glpi_security
from audit.core import RULES, File, Repo

SETUP = """<?php
function plugin_init_demo() {
    %s
}
function plugin_version_demo() {
    return ['version' => '1.0.0', 'requirements' => ['glpi' => ['min' => '%s', 'max' => '11.0.99']]];
}
"""


def plugin(files, oldest="11.0.0", init=""):
    files = {"setup.php": SETUP % (init, oldest), **files}
    return Repo("octo/demo", [File(p, len(c), c.encode()) for p, c in files.items()])


def check(rule_id, files, **more):
    repo = plugin({"front/page.php": files} if isinstance(files, str) else files, **more)
    found = next(r for r in RULES if r.id == rule_id).check(repo)
    return [f"{f.path}:{f.line}" for f in found]


def tool(body):
    return {"src/Tools.php": "<?php\nclass Tools {\n    public static function run(array $args): array {\n" + body + "\n    }\n}\n"}


class WriteTest(unittest.TestCase):
    def test_write_without_a_check(self):
        self.assertEqual(check("glpi-write-check", "<?php\n$item = new Ticket();\n$item->update($_POST);\n"), ["front/page.php:3"])
        self.assertEqual(check("glpi-write-check", tool("$input = ['name' => $args['name']];\n$user = new User();\n$user->add($input);")), ["src/Tools.php:6"])

    def test_write_after_a_check(self):
        for code in ("Session::checkRight('ticket', UPDATE);\n$item = new Ticket();\n$item->update($_POST);",
                     "$item = new Ticket();\n$item->check($_POST['id'], UPDATE);\n$item->update($_POST);",
                     "$item = new Ticket();\nif (!$item->can($_POST['id'], UPDATE)) {\n    exit;\n}\n$item->update($_POST);",
                     "$item = new Ticket();\ntry {\n    $ok = $item->can(-1, CREATE, $_POST);\n} catch (Exception $e) {\n    $ok = false;\n}\nif ($ok) {\n    $item->add($_POST);\n}"):
            with self.subTest(code=code):
                self.assertEqual(check("glpi-write-check", "<?php\n" + code), [])

    def test_check_in_another_branch_does_not_count(self):
        code = "<?php\n$t = new Ticket();\nif (isset($_POST['add'])) {\n    $t->check(-1, CREATE, $_POST);\n    $t->add($_POST);\n} else {\n    $t->update($_POST);\n}\n"
        self.assertEqual(check("glpi-write-check", code), ["front/page.php:7"])

    def test_check_after_the_write_does_not_count(self):
        self.assertEqual(check("glpi-write-check", tool("$d = new Document();\n$d->add(['name' => $args['name']]);\n$d->check(1, READ);")), ["src/Tools.php:5"])

    def test_check_in_a_helper_or_at_the_caller(self):
        helper = {"src/A.php": "<?php\nclass A {\n    static function assertMine($id) {\n        Session::checkRight('ticket', READ);\n    }\n"
                               "    static function save(array $args) {\n        self::assertMine($args['id']);\n        $t = new Ticket();\n        $t->update($args);\n    }\n}\n"}
        self.assertEqual(check("glpi-write-check", helper), [])
        library = "<?php\nclass A {\n    static function save() {\n        $t = new Ticket();\n        $t->update($_POST);\n    }\n}\n"
        self.assertEqual(check("glpi-write-check", {"src/A.php": library, "front/a.php": "<?php\nSession::checkRight('ticket', UPDATE);\nA::save();\n"}), [])
        self.assertEqual(check("glpi-write-check", {"src/A.php": library, "front/a.php": "<?php\nA::save();\n"}), ["src/A.php:5"])

    def test_own_records_and_code_that_glpi_calls(self):
        self.assertEqual(check("glpi-write-check", "<?php\n$p = new PluginDemoPreference();\n$p->add(['users_id' => Session::getLoginUserID(), 'x' => $_POST['x']]);\n"), [])
        self.assertEqual(check("glpi-write-check", {"src/A.php": "<?php\nclass A {\n    function post_addItem() {\n        $t = new Ticket();\n        $t->update($_POST);\n    }\n}\n"}), [])

    def test_only_one_side_of_a_link(self):
        body = "$t = new Ticket();\n$doc = (int) $args['document_id'];\n$id = (int) $args['id'];\nif (!$t->can($id, UPDATE)) {\n    return [];\n}\n%s" \
               "$link = new Document_Item();\n$link->add([\n    'documents_id' => $doc,\n    'items_id' => $id,\n]);"
        self.assertEqual(check("glpi-second-item", tool(body % "")), ["src/Tools.php:11"])
        self.assertEqual(check("glpi-second-item", tool(body % "$d = new Document();\nif (!$d->can($doc, READ)) {\n    return [];\n}\n")), [])

    def test_link_that_changes_something(self):
        self.assertEqual(check("glpi-write-on-get", "<?php\nSession::checkRight('ticket', PURGE);\n$t = new Ticket();\nif (isset($_GET['delete'])) {\n    $t->delete(['id' => 1]);\n}\n"), ["front/page.php:5"])
        self.assertEqual(check("glpi-write-on-get", "<?php\n$t = new Ticket();\nif (isset($_POST['delete'])) {\n    $t->delete(['id' => $_POST['id']]);\n}\n"), [])


class ReadTest(unittest.TestCase):
    def test_private_notes(self):
        self.assertEqual(check("glpi-private-notes", tool("return (new ITILFollowup())->find(['items_id' => $args['id']]);")), ["src/Tools.php:4"])
        self.assertEqual(check("glpi-private-notes", tool("return (new ITILFollowup())->find(['items_id' => $args['id'], 'is_private' => 0]);")), [])

    def test_lists_of_all_entities(self):
        self.assertEqual(check("glpi-entity-list", tool("$u = new User();\nreturn $u->find(['name' => $args['name']]);")), ["src/Tools.php:5"])
        self.assertEqual(check("glpi-entity-list", tool("return (new Location())->find(getEntitiesRestrictCriteria('glpi_locations') + $args);")), [])

    def test_entity_from_the_input(self):
        body = "$t = new Ticket();\n%s$t->add([\n    'entities_id' => $args['entity'] ?? 0,\n]);"
        self.assertEqual(check("glpi-entity-input", tool(body % "")), ["src/Tools.php:6"])
        self.assertEqual(check("glpi-entity-input", tool(body % "if (!Session::haveAccessToEntity($args['entity'])) { return []; }\n")), [])


class CheckTest(unittest.TestCase):
    def test_checks_that_do_not_work(self):
        cases = {
            "glpi-lost-answer": ("$item->can($_POST['id'], READ);", "if ($item->can($_POST['id'], READ)) {}"),
            "glpi-switched-off-check": ("//Session::checkRight('config', UPDATE);", "// Session::checkRight() is called in the parent"),
            "glpi-open-default": ("$i = Session::getCurrentInterface() ?: 'central';", "$i = Session::getCurrentInterface() ?: null;"),
            "glpi-config-read": ("Session::checkRight('config', READ);", "Session::checkRight('config', UPDATE);"),
            "glpi-empty-id": ("$item->check((int) ($_POST['id'] ?? 0), UPDATE);", "$item->check((int) $_POST['id'], UPDATE);"),
            "glpi-class-from-input": ("$type = $_POST['itemtype'];\n$item = new $type();", "$type = $_POST['itemtype'];\nif (!in_array($type, ['Ticket'], true)) { exit; }\n$item = new $type();"),
        }
        for rule_id, (bad, good) in cases.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(check(rule_id, "<?php\n" + bad), [f"front/page.php:{2 + bad.count(chr(10))}"])
                self.assertEqual(check(rule_id, "<?php\n" + good), [])

    def test_page_without_a_session(self):
        self.assertEqual(check("glpi-late-stateless", {}, init="SessionManager::registerPluginStatelessPath('demo', '#^/front/api#');"), ["setup.php:3"])
        self.assertEqual(check("glpi-late-stateless", {"hook.php": "<?php\nfunction plugin_demo_boot() {\n    SessionManager::registerPluginStatelessPath('demo', '#x#');\n}\n"}), [])


class OutsideTest(unittest.TestCase):
    def test_address_from_the_input(self):
        body = "$url = $args['url'];\n%s$ch = curl_init($url);\ncurl_exec($ch);"
        self.assertEqual(check("glpi-fetch-address", tool(body % "")), ["src/Tools.php:5"])
        self.assertEqual(check("glpi-fetch-address", tool(body % "if (!Toolbox::isUrlSafe($url)) { return []; }\n")), [])

    def test_secrets(self):
        table = "<?php\nfunction plugin_demo_install() {\n    $sql = 'CREATE TABLE x (\n      `api_token` varchar(255)\n    )';\n}\n"
        self.assertEqual(check("glpi-saved-secrets", {"hook.php": table}), ["hook.php:4"])
        self.assertEqual(check("glpi-saved-secrets", {"hook.php": table, "src/A.php": "<?php\n$x = (new GLPIKey())->encrypt($y);\n"}), [])
        log = "<?php\nuse GuzzleHttp\\Exception\\RequestException;\n$webhook_url = $x;\ntrigger_error($e->getMessage());\n"
        self.assertEqual(check("glpi-secrets-in-errors", {"src/Hook.php": log}), ["src/Hook.php:4"])

    def test_output(self):
        page = "<script>\nvar a = {{ days|raw }};\nvar b = {{ days|json_encode|raw }};\n</script>\n<a href=\"{{ item.fields['url'] }}\">x</a>\n"
        self.assertEqual(check("glpi-script-values", {"templates/a.html.twig": page}), ["templates/a.html.twig:2"])
        self.assertEqual(check("glpi-link-address", {"templates/a.html.twig": page}), ["templates/a.html.twig:5"])
        self.assertEqual(check("glpi-raw-names", "<?php\necho $item->getName();\necho htmlescape($item->getName());\n"), ["front/page.php:2"])

    def test_forms_and_installation(self):
        form = {"templates/a.html.twig": "<form method=\"post\">\n</form>\n"}
        self.assertEqual(check("glpi-form-token", form), ["templates/a.html.twig:1"])
        self.assertEqual(check("glpi-form-token", {"templates/a.html.twig": form["templates/a.html.twig"] + "{{ csrf_token() }}"}), [])
        self.assertEqual(next(r for r in RULES if r.id == "glpi-form-token").check(plugin(form, oldest="12.0.0")), None)
        self.assertEqual(check("glpi-uninstall", {"hook.php": "<?php\nProfileRight::addProfileRights(['plugin_demo']);\n"}), ["hook.php:2"])
        self.assertEqual(check("glpi-install-scripts", {"composer.json": "{\n\"scripts\": {\n\"post-install-cmd\": \"x\",\n\"test\": \"y\"}}"}), ["composer.json:3"])


class WorksheetTest(unittest.TestCase):
    def test_every_write_is_listed_with_its_check(self):
        text = glpi_security.worksheet(plugin({"front/a.php": "<?php\n$t = new Ticket();\n$t->add($_POST);\n$t->check(1, UPDATE);\n$t->update($_POST);\n"}))
        self.assertIn("`front/a.php:3`: Ticket->add(), **no check found**", text)
        self.assertIn("`front/a.php:5`: Ticket->update(), check in line 4", text)
        self.assertIsNone(glpi_security.worksheet(Repo("octo/app", [])))

    def test_only_for_plugins(self):
        for rule in RULES:
            if rule.group == glpi_security.GROUP:
                self.assertIsNone(rule.check(Repo("octo/app", [File("a.php", 5, b"<?php")])), rule.id)

    def test_written_by_the_command(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "setup.php").write_text(SETUP % ("", "11.0.0"), encoding="utf-8")
            target = Path(folder, "list.md")
            with mock.patch("sys.argv", ["x", "--path", folder, "--review-list", str(target)]), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                repo_audit.main()
            self.assertIn("# Review list for demo", target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
