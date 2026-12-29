"""Is a GLPI plugin ready for the next GLPI version?

glpi_api.json lists what GLPI 11 and 12 removed or deprecated. It comes from GLPI's changelog,
without the entries that are still in the source of 12.0.
"""

import json
import re
from pathlib import Path

from .core import Finding, rule
from .plugins import GLPI, constant, glpi, oldest

VERSIONS = (11, 12)
API = json.loads((Path(__file__).parent / "glpi_api.json").read_text(encoding="utf-8"))
# Not in the lists of the changelog as one name: (version, pattern, what it is, what to use instead).
MORE = [
    (11, r"\$(DB|DBread|db)->(query|queryOrDie)\s*\(", "DBmysql::query()", "$DB->request() or $DB->doQuery()"),
    (11, r"[\"']migratetypes[\"']", "hook migratetypes", ""),
    (11, r"[\"']planning_scheduler_key[\"']", "hook planning_scheduler_key", ""),
    (11, r"inc/(autoload\.function|based_config|config|db\.function|define)\.php", "files in inc/", "nothing, GLPI loads them itself"),
    (11, r"(?<![\w>:$\\])PLUGINS_DIRECTORIES\b", "PLUGINS_DIRECTORIES", "GLPI_PLUGINS_DIRECTORIES"),
    (11, r"->updateRight\s*\(", "Migration::updateRight()", "replaceRight()"),
    (12, r"\bHooks?::(CSRF_COMPLIANT|SHOW_IN_TIMELINE)\b", "Hooks::CSRF_COMPLIANT and SHOW_IN_TIMELINE", "Hooks::TIMELINE_ITEMS for the second"),
    (12, r"\bGuzzleHttp\\Client\b", "library guzzlehttp/guzzle", "Glpi\\Toolbox\\HttpClient, or your own copy"),
    (12, r"\bLeague\\Csv\\", "library league/csv", "PhpSpreadsheet, or your own copy"),
]
TWIG = [
    (12, r"\bget_plugin_web_dir\s*\(", "get_plugin_web_dir()", "path('/plugins/name/')"),
    (12, r"\|\s*verbatim_value\b", "verbatim_value", "nothing, values are no longer encoded"),
]
# Objects whose class is known from the usual name of the variable.
OBJECTS = {"DBmysql": r"\$(?:DB|DBread|db)", "Migration": r"\$migration"}
GUARD = re.compile(r"(method|class|function|constant)_exists|defined\s*\(|version_compare\s*\(\s*GLPI_VERSION|GLPI_VERSION\s*[<>]", re.I)
WORD = re.compile(r"\$?\w+")


def newest(repo):
    """The newest GLPI version the plugin says it supports. The maximum in setup.php is not included."""
    text = repo.masked("setup.php", False)
    block = re.search(r"[\"']glpi[\"']\s*=>\s*(\[|array\()(.*?)[\])]", text, re.S)
    found = re.search(r"[\"']max[\"']\s*=>\s*(\w+|[\"'][^\"']*[\"'])", block.group(2)) if block else None
    version = constant(text, found.group(1)) if found else None
    numbers = [int(n) for n in re.findall(r"\d+", version or "")]
    if not numbers:
        return None
    return numbers[0] - 1 if not any(numbers[1:]) else numbers[0]


def pattern(name):
    """How code uses this name, or None if it cannot be recognised safely."""
    owner, _, member = name.rpartition("::")
    short = owner.rsplit("\\", 1)[-1] if owner else name.rsplit("\\", 1)[-1]
    if owner:
        end = re.escape(member[:-2]) + r"\s*\(" if member.endswith("()") else re.escape(member) + r"\b"
        if member.startswith("$"):
            return None
        call = r"(?<![\w$])" + short + "::" + end
        return call + "|" + OBJECTS[short] + "->" + end if short in OBJECTS and member.endswith("()") else call
    if name.endswith("()"):
        return r"(?<![\w>:$\\])(?<!function )" + name[:-2] + r"\s*\("
    if name.startswith("$"):
        return r"\bglobal\b[^;]*" + re.escape(name) + r"\b|\$GLOBALS\[[\"']" + name[1:]
    if name.isupper():
        return r"(?<![\w>:$\\])" + name + r"\b"
    return r"\b(?:new|extends|instanceof)\s+\\?" + short + r"\b|(?<![\w$\\])\\?" + short + "::"


def prepare(names):
    """[(version, words that must be in the file, pattern, name, replacement)]"""
    found = []
    for name, (version, new) in names.items():
        regex = pattern(name) if name not in ("DBmysql::query()", "DBmysql::queryOrDie()") else None  # in MORE, for GLPI 11
        if regex:
            words = {name.rsplit("::", 1)[-1].rsplit("\\", 1)[-1].removesuffix("()").lstrip("$")}
            found.append((version, words, re.compile(regex), name, new))
    return found


REMOVED, DEPRECATED = prepare(API["removed"]), prepare(API["deprecated"])
EXTRA = [(version, set(), re.compile(regex), name, new) for version, regex, name, new in MORE]


def uses(repo, table):
    """(version, finding) for every use of something in the table, unless the code asks first whether it exists."""
    composer = repo.text("composer.json") or "" if "composer.json" in repo.files else ""
    table = [row for row in table if not (row[3].startswith("library ") and row[3][8:] in composer)]
    own = {m for p in repo.texts("php") for m in re.findall(r"^\s*(?:(?:final|abstract)\s+)*(?:class|function|trait)\s+(\w+)", repo.masked(p), re.M)}
    paths = [p for p in repo.texts("php", tests=False) if not p.startswith(("tools/", "RoboFile"))]
    return [found for path in paths for found in uses_in(repo, path, table, own)]


def uses_in(repo, path, table, own):
    text = repo.masked(path, False)
    words = set(WORD.findall(text)) | {w.lstrip("$") for w in WORD.findall(text)}
    lines, code = text.split("\n"), repo.masked(path).split("\n")
    imported = {m.rsplit("\\", 1)[-1]: m for m in re.findall(r"^\s*use\s+\\?([\w\\]+)\s*;", text, re.M)}
    spaced = bool(re.search(r"^\s*namespace\s+\w", text, re.M))
    for version, needed, regex, name, new in table:
        if not needed <= words or another(name, own, imported, text):
            continue
        in_strings = "[\\\"']" in regex.pattern or "inc/" in regex.pattern
        for number, line in enumerate(lines, 1):
            if not regex.search(line) or not in_strings and not regex.search(code[number - 1]):
                continue
            if spaced and in_namespace(name, line, imported):
                continue
            if not any(GUARD.search(other) for other in lines[max(0, number - 6):number + 1]):
                yield version, Finding(f"{name} is gone in GLPI {version}" + (f", use {new}" if new else ""), path, number)


def another(name, own, imported, text):
    """Is this name a class or function of the plugin itself, or another class with the same short name?"""
    full = name.rpartition("::")[0] or name
    short = full.rsplit("\\", 1)[-1].removesuffix("()")
    if short in own or short in imported and imported[short] != full:
        return True
    return "\\" in full and short not in imported and full not in text


def in_namespace(name, line, imported):
    """Inside a namespace, Name:: without an import means a class of the plugin."""
    owner = name.rpartition("::")[0]
    return bool(owner) and "\\" not in owner and owner not in imported and not name.endswith("()") and "->" not in line and "\\" + owner not in line


def templates(repo):
    return [(version, Finding(f"{name} is gone in GLPI {version}, use {new}", f.path, f.line))
            for version, regex, name, new in TWIG for f in repo.grep(regex, repo.texts("twig"), strings=True)]


def problems(repo):
    """{11: findings, 12: findings}: what stops the plugin from working with each version."""
    if "glpi" not in repo._cache:
        everything = uses(repo, REMOVED + EXTRA) + templates(repo)
        repo._cache["glpi"] = {v: [f for version, f in everything if version == v and not harmless(f)] for v in VERSIONS}
        repo._cache["glpi leftovers"] = [f for _, f in everything if harmless(f)]
    return repo._cache["glpi"]


def harmless(finding):
    """GLPI ignores old hooks and global variables. They are useless, but nothing breaks."""
    return finding.text.startswith(("$", "hook "))


def readiness(repo):
    """What the report says at the top, or None if this is no GLPI plugin."""
    if not glpi(repo):
        return None
    found, first, last, total, versions = problems(repo), oldest(repo), newest(repo), 0, []
    for version in VERSIONS:
        total += len(found[version])
        if not first or version >= first[0]:  # nobody wants to go back
            versions.append({"version": version, "problems": total, "allowed": last is None or last >= version})
    return {"plugin": glpi(repo), "versions": versions}


@rule("glpi-broken", GLPI, "error", "Works with the GLPI versions it supports",
      "Replace the call. GLPI removed it, the page stops with an error there. Or correct the versions in setup.php.")
def glpi_broken(repo):
    if not glpi(repo):
        return None
    last = newest(repo) or VERSIONS[-1]
    return [f for version in VERSIONS if version <= last for f in problems(repo)[version]]


@rule("glpi-next", GLPI, "warning", "Ready for newer GLPI versions", "Replace the call before you raise the maximum version in setup.php.")
def glpi_next(repo):
    last = newest(repo) if glpi(repo) else None
    if not last or last >= VERSIONS[-1]:
        return None
    return [f for version in VERSIONS if version > last for f in problems(repo)[version]]


@rule("glpi-leftovers", GLPI, "info", "Nothing left over from older GLPI versions", "Delete the line, supported versions of GLPI no longer use it.")
def glpi_leftovers(repo):
    version = oldest(repo) if glpi(repo) else None
    if not version or version < (11,):
        return None
    problems(repo)
    found = list(repo._cache["glpi leftovers"])
    found += [Finding("hook csrf_compliant", f.path, f.line) for f in repo.grep(r"(?i)[\"']csrf_compliant[\"']", repo.texts("php"), strings=True)]
    if version >= (12,):
        found += [Finding("inc/includes.php", f.path, f.line) for f in repo.grep(r"inc/includes\.php", repo.texts("php"), strings=True)]
    return found


@rule("glpi-deprecated", GLPI, "warning", "Uses nothing that GLPI wants to remove", "It still works, but expect it to be gone in a later version.")
def glpi_deprecated(repo):
    if not glpi(repo):
        return None
    found = [Finding(f.text.replace("is gone in", "is deprecated since"), f.path, f.line) for _, f in uses(repo, DEPRECATED)]
    return found + [Finding(f"{name} is deprecated since GLPI 12", f.path, f.line) for name, regex in
                    (("csrf_token()", r"\bcsrf_token\s*\("), ("fields.csrfField()", r"\bcsrfField\s*\(")) for f in repo.grep(regex, repo.texts("twig"), strings=True)]
