"""Building blocks of the audit: rules, findings and the files they look at."""

import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatch

SEVERITIES = ("error", "warning", "info")
WEIGHTS = {"error": 10, "warning": 3, "info": 1}
LIMITS = {
    "file_lines": 600,
    "line_length": 120,
    "function_lines": 60,
    "function_arguments": 6,
    "complexity": 12,
    "nesting": 4,
    "condition_parts": 5,
    "comment_percent": 25,
    "file_megabytes": 5,
    "commit_subject": 72,
    "stale_days": 180,
    "open_pull_days": 14,
    "open_issue_days": 90,
}
CONFIG = ".repo-audit.json"

# Rules that only make sense when several people work on a repository. --solo leaves them out.
# More kinds of warnings than this, and the grade is B or C at best.
WARNINGS = {"A": 10, "B": 20}
TEAM = {"code-of-conduct", "codeowners", "issue-template", "pull-request-template", "contributing", "signed-commits"}
# Rules about security. They get a grade of their own, and --security shows nothing else.
SECURITY = set("""
    security-policy branch-protection security-features dependabot
    script-injection pull-request-target printed-secrets workflow-permissions pinned-actions pinned-github-actions self-hosted
    secrets passwords sensitive-files hidden-text programs dumps remote-scripts plain-http private-addresses
    history-secrets history-files history-messages
    flow-sql flow-output flow-files flow-shell flow-redirect tls-off weak-random debug-mode open-cors twig-raw script-integrity
    open-network container-rights docker-secrets docker-user docker-host web-storage-tokens
    php-eval php-output php-sql php-sql-variables php-include php-shell php-unserialize php-password php-extract
    glpi-write-check glpi-second-item glpi-private-notes glpi-entity-list glpi-entity-input glpi-lost-answer glpi-switched-off-check
    glpi-open-default glpi-config-read glpi-empty-id glpi-write-on-get glpi-class-from-input glpi-fetch-address glpi-late-stateless
    glpi-script-values glpi-raw-names glpi-link-address glpi-saved-secrets glpi-secrets-in-errors glpi-uninstall glpi-install-scripts
    js-eval js-html sh-permissions glpi-rights glpi-csrf wp-nonce wp-capability wp-sql wp-direct-access
    py-eval py-shell py-unsafe-load py-tls py-sql py-temp-file py-weak-hash py-random py-extract py-assert
    vulnerable-packages vulnerable-packages-minor install-scripts unsafe-sources
""".split())
# A repository named .github only holds the profile page and files for the other repositories.
NOT_FOR_PROFILES = {"readme-content", "license", "gitignore", "gitattributes", "editorconfig", "ci", "changelog", "release", "codeowners"}

# Code of others and generated files: listed, but not judged for style.
FOREIGN = re.compile(
    r"(^|/)(node_modules|vendor|third_party|bower_components|dist|build|\.venv|venv|site-packages|__pycache__)/"
    r"|(^|/)public/(lib|vendor)/|[-.]min\.(js|css)$|\.map$|\.lock$|(^|/)(package-lock|npm-shrinkwrap)\.json$|(^|/)(pnpm-lock\.yaml|go\.sum)$", re.I)
TESTS = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|fixtures|examples?)/|(^|/)test_[^/]+$|[._-](test|spec)\.\w+$|Test\.php$", re.I)
CODE = {"py", "php", "js", "mjs", "cjs", "jsx", "ts", "tsx", "vue", "java", "kt", "cs", "go", "rs", "rb", "c", "h", "cpp",
        "hpp", "swift", "scala", "sh", "bash", "ps1", "psm1", "sql", "css", "scss", "less"}
HASH_COMMENTS = {"py", "rb", "sh", "bash", "ps1", "psm1", "yml", "yaml", "toml", "dockerfile"}

STRING = r'"(?:\\.|[^"\\\n])*"|' + r"'(?:\\.|[^'\\\n])*'"
SLASH_TOKENS = re.compile(r"(?P<comment>//[^\n]*|/\*.*?\*/)|(?P<string>" + STRING + r"|\x60(?:\\.|[^\x60\\])*\x60)", re.S)
PHP_TOKENS = re.compile(r"(?P<comment>(?<!:)//[^\n]*|/\*.*?\*/|#(?!\[)[^\n]*)|(?P<string>" + STRING + ")", re.S)
HASH_TOKENS = re.compile(r"(?P<comment>(?<![^\s;])#[^\n]*)|(?P<string>" + STRING + ")")
IGNORE = re.compile(r"repo-audit:\s*ignore(?:\[([\w, -]+)\])?")


@dataclass(frozen=True)
class Finding:
    text: str = ""
    path: str = ""
    line: int = 0

    def __str__(self):
        where = f"{self.path}:{self.line}" if self.line else self.path
        return ": ".join(part for part in (where, self.text) if part)


@dataclass(frozen=True)
class Rule:
    id: str
    group: str
    severity: str
    title: str
    fix: str
    check: object = field(repr=False, compare=False)


RULES = []


def rule(rule_id, group, severity, title, fix):
    """Register a check. It returns None if it does not apply, otherwise its findings (none means passed)."""
    def register(check):
        RULES.append(Rule(rule_id, group, severity, title, fix, check))
        return check
    return register


@dataclass
class File:
    path: str
    size: int
    data: bytes | None = None  # None: known to exist, but not read (too large, or left out of the archive)
    link: str | None = None


def extension(path):
    name = path.rsplit("/", 1)[-1].lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    return name.rsplit(".", 1)[-1] if "." in name else ""


class Repo:
    """One repository: its files, and the facts GitHub knows about it (None when unknown)."""

    def __init__(self, name, files, facts=None, config=None):
        self.name = name
        self.files = {f.path: f for f in files}
        self.lower = {path.lower(): path for path in self.files}
        self.facts = facts or {}
        config = {**self.own_config(), **(config or {})}
        self.disabled = set(config.get("disable", ()))
        self.exclude = tuple(config.get("exclude", ()))
        self.limits = {**LIMITS, **config.get("limits", {})}
        self._cache = {}

    @property
    def is_profile(self):
        return self.name.rsplit("/", 1)[-1] == ".github"

    def own_config(self):
        file = self.files.get(CONFIG)
        if not file or not file.data:
            return {}
        try:
            config = json.loads(file.data)
        except ValueError:
            return {}
        return config if isinstance(config, dict) else {}

    def fact(self, name):
        return self.facts.get(name)

    def find(self, *names, folders=("", ".github/", "docs/")):
        """The first file with one of these names (any extension, any case) where GitHub looks for it."""
        for folder in folders:
            for name in names:
                for path, original in self.lower.items():
                    rest = path[len(folder):] if path.startswith(folder) else "/"
                    if rest == name or (rest.startswith(name + ".") and "/" not in rest):
                        return original
        return None

    def excluded(self, path):
        return any(fnmatch(path, pattern) for pattern in self.exclude)

    def text(self, path):
        """The text of a file, or None if it is binary, unread or not UTF-8."""
        if path not in self._cache:
            data = self.files[path].data
            text = None
            if data is not None and b"\0" not in data[:8000]:
                try:
                    text = data.decode("utf-8-sig").replace("\r\n", "\n")
                except UnicodeDecodeError:
                    pass
            self._cache[path] = text
        return self._cache[path]

    def texts(self, *extensions, tests=True, foreign=False):
        """Paths of readable text files, without the code of others."""
        return [p for p in self.files if (not extensions or extension(p) in extensions)
                and (foreign or not FOREIGN.search(p)) and (tests or not TESTS.search(p))
                and not self.excluded(p) and self.text(p) is not None]

    def code(self, tests=True):
        return self.texts(*CODE, tests=tests)

    def masked(self, path, strings=True):
        """The text with comments blanked out, and strings too unless they are wanted. Lines keep their numbers."""
        key = (path, strings)
        if key not in self._cache:
            ext = extension(path)
            tokens = PHP_TOKENS if ext == "php" else HASH_TOKENS if ext in HASH_COMMENTS else SLASH_TOKENS

            def blank(match):
                if match.group("string") and not strings:
                    return match.group()
                return re.sub(r"[^\n]", " ", match.group())
            self._cache[key] = tokens.sub(blank, self.text(path))
        return self._cache[key]

    def grep(self, pattern, paths, strings=False, unless=None):
        """Findings for every line that matches outside comments, and outside strings unless they are wanted."""
        pattern = re.compile(pattern) if isinstance(pattern, str) else pattern
        for path in paths:
            for number, line in enumerate(self.masked(path, not strings).split("\n"), 1):
                if len(line) < 2000 and pattern.search(line) and not (unless and re.search(unless, line)):
                    yield Finding("", path, number)

    def ignored(self, finding, rule_id):
        """True if the line carries a 'repo-audit: ignore' comment for this rule."""
        if not finding.line or self.text(finding.path) is None:
            return False
        lines = self.text(finding.path).split("\n")
        match = IGNORE.search(lines[finding.line - 1]) if finding.line <= len(lines) else None
        return bool(match) and (not match.group(1) or rule_id in re.split(r"[, ]+", match.group(1)))
