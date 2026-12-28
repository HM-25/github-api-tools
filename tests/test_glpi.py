"""Offline tests for the check whether a GLPI plugin is ready for GLPI 11 and 12."""

import re
import unittest

import repo_audit
from audit import glpi
from audit.core import File, Repo

SETUP = """<?php
define('PLUGIN_DEMO_MAX', '%s');
function plugin_init_demo() {}
function plugin_version_demo() {
    return ['version' => '1.0.0', 'requirements' => ['glpi' => ['min' => '%s', 'max' => PLUGIN_DEMO_MAX]]];
}
"""


def plugin(code, oldest="11.0.0", newest="11.0.99", path="src/Page.php", **more):
    files = {"setup.php": SETUP % (newest, oldest), path: "<?php\n" + code if path.endswith(".php") else code, **more}
    return Repo("octo/demo", [File(p, len(c), c.encode()) for p, c in files.items()])


def lines(findings):
    return [f.line for f in findings]


class ListTest(unittest.TestCase):
    def test_the_list_is_complete_enough_and_well_formed(self):
        self.assertGreater(len(glpi.API["removed"]), 350)
        for name, (version, _) in {**glpi.API["removed"], **glpi.API["deprecated"]}.items():
            with self.subTest(name=name):
                self.assertIn(version, glpi.VERSIONS)
                re.compile(glpi.pattern(name) or "")
        self.assertEqual(glpi.API["removed"]["DBmysql::insertOrDie()"], [12, "DBmysql::insert()"])

    def test_entries_that_still_exist_are_left_out(self):
        self.assertNotIn("DbUtils::getEntitiesRestrictRequest()", glpi.API["removed"])


class UseTest(unittest.TestCase):
    def test_removed_things_are_found(self):
        cases = {
            "Html::displayRightError();": 12,
            "$x = Toolbox::addslashes_deep($y);": 12,
            "$DB->insertOrDie('t', []);": 12,
            "$k = new KnowbaseItemCategory();": 12,
            "class A extends ComputerAntivirus {}": 12,
            "$x = ITILFollowup::ADDMYTICKET;": 12,
            "$DB->query('SELECT 1');": 11,
            "$migration->updateRight('a', 1);": 11,
            "regenerateTreeCompleteName();": 11,
            "$x = PLUGINS_DIRECTORIES;": 11,
            "include GLPI_ROOT . '/inc/config.php';": 11,
        }
        for code, version in cases.items():
            with self.subTest(code=code):
                found = glpi.problems(plugin(code))
                self.assertEqual({v: lines(f) for v, f in found.items()}, {11: [2] if version == 11 else [], 12: [2] if version == 12 else []})

    def test_harmless_code_is_left_alone(self):
        for code in ("// Html::displayRightError();", "$x = 'Html::displayRightError()';", "$this->query('x');", "MyHtml::displayRightError();",
                     "$timer->insertOrDie();", "class KnowbaseItemCategory {}\n$k = new KnowbaseItemCategory();",
                     "use My\\Timer;\n$t = new Timer();", "if (method_exists('Html', 'displayRightError')) {\n    Html::displayRightError();\n}",
                     "if (version_compare(GLPI_VERSION, '12.0', '<')) {\n    $DB->insertOrDie('t', []);\n}"):
            with self.subTest(code=code):
                self.assertEqual(glpi.problems(plugin(code)), {11: [], 12: []})

    def test_names_with_a_namespace(self):
        used = "use Glpi\\Toolbox\\Sanitizer;\nSanitizer::sanitize($x);"
        self.assertEqual(lines(glpi.problems(plugin(used))[12]), [3])
        self.assertEqual(glpi.problems(plugin("use My\\Sanitizer;\nSanitizer::sanitize($x);"))[12], [])

    def test_own_copy_of_a_library(self):
        code = "use GuzzleHttp\\Client;"
        self.assertEqual(lines(glpi.problems(plugin(code))[12]), [2])
        self.assertEqual(glpi.problems(plugin(code, **{"composer.json": '{"require": {"guzzlehttp/guzzle": "^7"}}'}))[12], [])

    def test_templates(self):
        found = glpi.problems(plugin("{{ name|verbatim_value }}\n{{ get_plugin_web_dir('demo') }}", path="templates/a.html.twig"))
        self.assertEqual(sorted(lines(found[12])), [1, 2])


class VersionTest(unittest.TestCase):
    def test_the_maximum_is_not_included(self):
        for text, version in (("11.0.99", 11), ("12.0.0", 11), ("11.1.0", 11), ("12.0.99", 12), ("13", 12)):
            with self.subTest(text=text):
                self.assertEqual(glpi.newest(plugin("", newest=text)), version)

    def test_broken_now_or_later(self):
        def status(repo):
            return {r["id"]: r["status"] for r in repo_audit.run_rules(repo)["results"] if r["id"] in ("glpi-broken", "glpi-next")}
        code = "Html::displayRightError();"
        self.assertEqual(status(plugin(code)), {"glpi-broken": "passed", "glpi-next": "failed"})
        self.assertEqual(status(plugin(code, newest="12.0.99")), {"glpi-broken": "failed", "glpi-next": "skipped"})

    def test_line_in_the_report(self):
        report = repo_audit.run_rules(plugin("Html::displayRightError();"))
        line = "GLPI 11: no problems found | GLPI 12: 1 problem (setup.php does not allow it yet)"
        for text in (repo_audit.render_text(report), repo_audit.render_markdown(report), repo_audit.render_html([report])):
            self.assertIn(line, text)
        other = repo_audit.run_rules(Repo("octo/app", []))
        self.assertIsNone(other["glpi"])
        self.assertNotIn("GLPI 11:", repo_audit.render_text(other))

    def test_older_versions_are_not_mentioned(self):
        self.assertEqual([v["version"] for v in glpi.readiness(plugin("", oldest="12.0.0", newest="12.0.99"))["versions"]], [12])

    def test_leftovers_and_deprecated(self):
        repo = plugin("global $LANG;\n$PLUGIN_HOOKS['csrf_compliant']['demo'] = true;\nHtml::link('a', 'b');")
        self.assertEqual(lines(glpi.glpi_leftovers(repo)), [2, 3])
        self.assertEqual(lines(glpi.glpi_deprecated(repo)), [4])
        self.assertEqual(glpi.problems(repo), {11: [], 12: []})


if __name__ == "__main__":
    unittest.main()
