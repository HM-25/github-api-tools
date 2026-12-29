"""Offline tests for the code style rules for GLPI plugins, and for the space between the parts of the report."""

import unittest

import repo_audit
from audit.core import RULES, File, Repo

SETUP = "<?php\nfunction plugin_init_demo() {}\nfunction plugin_version_demo() {\n    return ['version' => '1.0.0'];\n}\n"


def check(rule_id, path, code):
    files = {"setup.php": SETUP, path: code}
    repo = Repo("octo/demo", [File(p, len(c), c.encode()) for p, c in files.items()])
    return [f.line for f in next(r for r in RULES if r.id == rule_id).check(repo)]


class StyleTest(unittest.TestCase):
    def test_classes_in_the_old_folder(self):
        code = "<?php\n\nclass PluginDemoItem extends CommonDBTM {}\n"
        self.assertEqual(check("glpi-src-folder", "inc/item.class.php", code), [3])
        self.assertEqual(check("glpi-src-folder", "src/Item.php", code), [])
        self.assertEqual(check("glpi-src-folder", "inc/functions.php", "<?php\nfunction a() {}\n"), [])

    def test_html_in_php(self):
        self.assertEqual(check("glpi-twig-pages", "src/Item.php", "<?php\necho \"<td>\" . $x . '</td>';\necho $json;\n// echo '<b>';\n"), [2])
        self.assertEqual(check("glpi-twig-pages", "front/a.php", "<?php\n$x = 1;\n?>\n<div>\n</div>\n"), [4])

    def test_texts_in_php(self):
        for code, lines in (("echo '<th>Serial number</th>';", [2]), ("echo '<th>' . __('Serial number', 'demo') . '</th>';", []), ("echo '<b>GLPI</b>';", []),
                            ("Session::addMessageAfterRedirect('Item saved');", [2]), ("Session::addMessageAfterRedirect(__('Item saved', 'demo'));", []),
                            ("return ['id' => Computer::class, 'x' => $y['id']];", []), ("return $this->pdf->Output('a.pdf', 'S');", []),
                            ("class A {\n    static function getTypeName($nb = 0) {\n        return 'Demo item';\n    }\n}", [4]),
                            ("class A {\n    function rawSearchOptions() {\n        return [['name' => 'Serial number', 'id' => 1]];\n    }\n}", [4]),
                            ("$notification->add(['name' => 'New items']);", [])):
            with self.subTest(code=code):
                self.assertEqual(check("glpi-translated", "src/A.php", "<?php\n" + code + "\n"), lines)

    def test_texts_in_twig(self):
        page = "<h1>Settings</h1>\n<h1>{{ __('Settings', 'demo') }}</h1>\n<input placeholder=\"Search here\">\n{# <b>Hidden text</b> #}\n<script>\nif (a > Bcd) {}\n</script>\n<b>{{ a }} Items left</b>\n"
        self.assertEqual(check("glpi-translated", "templates/a.html.twig", page), [1, 3, 8])


class ReportTest(unittest.TestCase):
    def test_space_after_the_overview(self):
        report = repo_audit.run_rules(Repo("octo/app", []))
        page = repo_audit.render_html([report, report])
        self.assertRegex(page, r"table\+section\.repo,section\.repo\+section\.repo\{margin-top:\d\dpx;padding-top:\d\dpx;border-top:")
        self.assertIn('</table>\n<section class="repo"', page)
        self.assertNotIn("<b></b>", page)
        self.assertNotIn("<p></p>", page)

    def test_descriptions(self):
        self.assertEqual(set(repo_audit.GROUPS), {r.group for r in RULES})
        report = repo_audit.run_rules(Repo("octo/app", []))
        page = repo_audit.render_html([report, report])
        for text in (*repo_audit.COLUMNS.values(), *repo_audit.GROUPS.values()):
            self.assertIn(repo_audit.html.escape(text), page)
        self.assertIn("n/a: nothing to check here.", page)
        self.assertRegex(page, r"\d+ of \d+ rules passed\.")
        self.assertNotIn("<script", page)


if __name__ == "__main__":
    unittest.main()
