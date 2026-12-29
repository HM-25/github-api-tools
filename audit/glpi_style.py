"""How GLPI wants the code of a plugin: classes in src/, pages from Twig templates, every text translated."""

import re

from .core import Finding, rule
from .glpi_security import scopes
from .plugins import GLPI, glpi

# A text for people: a word with a capital letter and small letters, so no names such as GLPI, ID or px.
TEXT = r"[A-ZÀ-Ž][a-zà-ž]{2,}[^<>{}$\"'\\]*"
ATTRIBUTE = r"(?<![\w-])(?:title|placeholder|aria-label|alt)\s*=\s*\\?[\"']" + TEXT + r"\\?[\"']"


@rule("glpi-src-folder", GLPI, "warning", "Classes are in src/", "Move the class to src/ with the namespace GlpiPlugin\\Name, and call it by that name. The folder inc/ is the old way.")
def src_folder(repo):
    if not glpi(repo):
        return None
    found = []
    for path in repo.texts("php", tests=False):
        match = re.search(r"^\s*(?:(?:final|abstract|readonly)\s+)*(?:class|trait|interface|enum)\s+(\w+)", repo.masked(path), re.M) if path.startswith("inc/") else None
        if match:
            found.append(Finding(match.group(1), path, repo.masked(path).count("\n", 0, match.start(1)) + 1))
    return found


@rule("glpi-twig-pages", GLPI, "warning", "HTML comes from Twig templates",
      "Move the HTML to a file in templates/ and show it with TemplateRenderer::getInstance()->display('@name/page.html.twig', [...]). Twig also escapes the values.")
def twig_pages(repo):
    if not glpi(repo):
        return None
    paths = [p for p in repo.texts("php", tests=False) if re.match(r"(src|inc|front|ajax|report)/|(setup|hook)\.php", p)]
    found = list(repo.grep(r"\b(echo|print)\b[^;]*?[\"'][^\"']*</?[a-zA-Z]", paths, strings=True))
    for path in paths:  # HTML outside of <?php ... ?>
        text = repo.masked(path, False)
        found += [Finding("", path, text.count("\n", 0, m.start(1)) + 1) for m in re.finditer(r"\?>\s*(</?[a-zA-Z])", text)]
    return found


@rule("glpi-translated", GLPI, "warning", "Every text can be translated", "Use __('Text', 'name') in PHP and {{ __('Text', 'name') }} in Twig, with the name of the plugin.")
def translated(repo):
    if not glpi(repo):
        return None
    return sorted({(f.path, f.line): f for f in [*php_texts(repo), *twig_texts(repo)]}.values(), key=lambda f: (f.path, f.line))


def php_texts(repo):
    paths = [p for p in repo.texts("php", tests=False) if not p.startswith(("tools/", "RoboFile"))]
    yield from repo.grep(r"\b(echo|print|return)\b.*((?<![=-])>\s*" + TEXT + r"\s*(</|[\"'])|" + ATTRIBUTE + ")", paths, strings=True, unless=r"\b_[_nxe]\w*\s*\(.*>\s*$")
    yield from repo.grep(r"addMessageAfterRedirect\(\s*[\"'][A-Z][a-z]", paths, strings=True)
    for scope in scopes(repo):
        if scope.name in ("rawSearchOptions", "getSearchOptionsNew"):
            yield from (Finding("", scope.path, scope.line(m.start())) for m in re.finditer(r"[\"']name[\"']\s*\]?\s*=>?\s*[\"'][A-Z][a-z]+( [\w ]+)?[\"']\s*[,;]", scope.text))
    for path in paths:
        text = repo.masked(path, False)
        for match in re.finditer(r"function\s+(?:getTypeName|getMenuName)\s*\([^)]*\)[^{;]*\{\s*return\s+([\"'])[A-Z][a-z][^\"']*\1\s*;", text):
            yield Finding("", path, text.count("\n", 0, match.start(1)) + 1)


def twig_texts(repo):
    for path in repo.texts("twig"):
        text = repo.text(path)
        # Blank out what is no text, and keep the lines.
        for end, block in (("#}", r"\{#.*?#\}"), ("-->", r"<!--.*?-->"), *((f"</{tag}>", rf"<{tag}\b.*?</{tag}>") for tag in ("script", "style", "code", "pre"))):
            if end in text.lower():
                text = re.sub(block, lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S | re.I)
        if "}}" in text or "%}" in text:
            text = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", lambda m: "{" + re.sub(r"[^\n]", " ", m.group()[1:-1]) + "}", text, flags=re.S)
        for match in re.finditer(r"[>}]\s*(" + TEXT + r")(?=[<{])|" + ATTRIBUTE, text):
            start = match.start(1) if match.group(1) else match.start()
            yield Finding("", path, text.count("\n", 0, start) + 1)
