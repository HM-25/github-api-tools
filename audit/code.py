"""Code standards for every language, and the common mistakes in PHP, JavaScript, shell, Docker and HTML."""

import re

from .core import TESTS, Finding, extension, rule

GROUP = "Code standards"
SCRIPTS = ("js", "mjs", "cjs", "jsx", "ts", "tsx", "vue")
INPUT = r"\$_(GET|POST|REQUEST|COOKIE|SERVER)\b"


@rule("tests", GROUP, "warning", "There are tests", "Add tests for the most important behaviour first.")
def tests(repo):
    code = repo.code(tests=False)
    return None if not code else [] if any(TESTS.search(p) for p in repo.files) else [Finding("no test files")]


@rule("linter", GROUP, "info", "A linter is set up", "Add one and run it in a workflow: ruff, PHPStan or PHP_CodeSniffer, ESLint, ShellCheck.")
def linter(repo):
    if not repo.code(tests=False):
        return None
    known = re.compile(r"(^|/)(\.?ruff\.toml|\.flake8|\.pylintrc|mypy\.ini|tox\.ini|phpstan[^/]*\.neon(\.dist)?|\.?phpcs\.xml(\.dist)?|psalm\.xml"
                       r"|\.php-cs-fixer[^/]*|rector\.php|\.eslintrc[^/]*|eslint\.config\.\w+|biome\.jsonc?|\.stylelintrc[^/]*|\.pre-commit-config\.yaml"
                       r"|\.golangci\.ya?ml|\.rubocop\.yml|\.shellcheckrc|sonar-project\.properties)$")
    if any(known.search(p) for p in repo.lower):
        return []
    settings = "".join(repo.text(p) for p in repo.texts("toml", "cfg", "json") if p in ("pyproject.toml", "setup.cfg", "package.json"))
    flows = "".join(repo.text(p) for p in repo.texts("yml", "yaml") if p.startswith(".github/workflows/"))
    return [] if re.search(r"tool\.(ruff|pylint|mypy)|flake8|eslint|\bruff\b|phpstan|phpcs|shellcheck|codeql", settings + flows) else [Finding("none found")]


@rule("file-length", GROUP, "warning", "Files are not too long", "Split the file by topic.")
def file_length(repo):
    limit = repo.limits["file_lines"]
    counts = {p: repo.text(p).count("\n") for p in repo.code(tests=False)}
    return [Finding(f"{n} lines", p) for p, n in counts.items() if n > limit] if counts else None


@rule("line-length", GROUP, "info", "Lines are not too long", "Break the line, or put part of it in a variable.")
def line_length(repo):
    limit, paths = repo.limits["line_length"], [p for p in repo.code() if extension(p) not in ("css", "scss", "less", "sql")]
    return [Finding(f"{len(line)} characters", p, n) for p in paths for n, line in enumerate(repo.text(p).split("\n"), 1)
            if len(line) > limit and "://" not in line] if paths else None


@rule("todo", GROUP, "warning", "No open TODO notes", "Do it now, or open an issue for it.")
def todo(repo):
    paths = repo.code()
    return [Finding(m.group(1), p, n) for p in paths for n, line in enumerate(repo.text(p).split("\n"), 1)
            if (m := re.search(r"(?:#|//|/\*|\*|--|<!--)\s*@?(TODO|FIXME|XXX|HACK)\b", line))] if paths else None


@rule("debug-code", GROUP, "warning", "No forgotten debug code", "Remove it, or use proper logging.")
def debug_code(repo):
    php, js, py = repo.texts("php", tests=False), repo.texts(*SCRIPTS, tests=False), repo.texts("py", tests=False)
    if not php + js + py:
        return None
    return [*repo.grep(r"(?<![\w>:$.])(var_dump|var_export\s*\([^,]*\)\s*;|print_r\s*\([^,]*\)\s*;|dd|dump|xdebug_break|debug_zval_refcount)\b\s*\(?", php,
                       unless=r"function\s|return|=.*(var_export|print_r)"),
            *repo.grep(r"^\s*debugger\b|(?<![\w.])alert\s*\(|console\.(debug|trace)\s*\(", js),
            *repo.grep(r"\b(pdb\.set_trace|breakpoint)\s*\(|^\s*import i?pdb\b", py)]


def pattern_rule(rule_id, severity, title, fix, extensions, pattern, strings=False, unless=None, tests=False, group=GROUP):
    """A rule that looks for one pattern in the files of a language."""
    compiled = re.compile(pattern)

    def check(repo):
        paths = repo.texts(*extensions, tests=tests)
        return list(repo.grep(compiled, paths, strings=strings, unless=unless)) if paths else None
    rule(rule_id, group, severity, title, fix)(check)


# PHP
pattern_rule("php-eval", "error", "PHP: no eval", "Write the code out, or call a function by name from a fixed list.",
             ["php"], r"(?<![\w>:$.])(eval|create_function)\s*\(", unless=r"function\s+(eval|create_function)")
pattern_rule("php-output", "error", "PHP: input is escaped before output", "Wrap it in htmlspecialchars(), or let the template escape it.",
             ["php"], r"(\becho\b|\bprint\b|<\?=)[^;(]*(\b(trim|strtolower|strtoupper|ucfirst|urldecode|stripslashes|nl2br|sprintf|implode)\([^;(]*)*(?<!\[)" + INPUT + r"(\[[^\]]*\])*(?!\s*(::|->|\[))", strings=True,
             unless=r"htmlspecialchars|htmlentities|htmlescape|esc_\w+|intval|\(int\)|urlencode|json_encode|cleanInputs|isset\([^)]*\)\s*\?\s*[\"']")
pattern_rule("php-sql", "error", "PHP: no input inside SQL", "Use prepared statements or the query builder.",
             ["php"], r"(?i)\b(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from|where(?![\"']))\b[^;]*" + INPUT, strings=True,
             unless=r"intval|\(int\)|->(escape|quote|prepare)")
pattern_rule("php-sql-variables", "warning", "PHP: no variables glued into SQL", "Use prepared statements or the query builder.",
             ["php"], r"(?i)[\"']\s*(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b[^;]*(\$\w+|\{\$|[\"']\s*\.\s*\$)", strings=True,
             unless=r"intval|\(int\)|->(escape|quote|prepare)|\$table\b|getTable\(")
pattern_rule("php-include", "error", "PHP: input does not choose the file", "Compare the input with a fixed list of files.",
             ["php"], r"\b(include|require)(_once)?\b[^;]*\$_(GET|POST|REQUEST|COOKIE)\b", strings=True)
pattern_rule("php-shell", "warning", "PHP: no shell commands", "Use a PHP function. If you must, wrap every argument in escapeshellarg().",
             ["php"], r"(?<![\w>:$.])(shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(", unless=r"function\s+\w+\s*\(")
pattern_rule("php-unserialize", "warning", "PHP: no unserialize of unknown data", "Use json_decode(), or pass ['allowed_classes' => false].",
             ["php"], r"(?<![\w>:$.])unserialize\s*\(", strings=True, unless=r"allowed_classes|function\s+unserialize")
pattern_rule("php-password", "error", "PHP: passwords use password_hash", "md5 and sha1 are broken for passwords, use password_hash().",
             ["php"], r"(?i)\b(md5|sha1)\s*\([^)]*passw", strings=True)
pattern_rule("php-extract", "warning", "PHP: input does not create variables", "Read each value by name.",
             ["php"], r"\b(extract|parse_str)\s*\(\s*" + INPUT, strings=True)
pattern_rule("php-removed", "error", "PHP: no removed functions", "They are gone since PHP 7 or 8, use mysqli or PDO, preg_ and foreach.",
             ["php"], r"(?<![\w>:$.])(mysql_(query|connect|fetch_\w+|real_escape_string|num_rows)|ereg|eregi|each|get_magic_quotes_gpc)\s*\(",
             unless=r"function\s+\w+\s*\(")
pattern_rule("php-silence", "warning", "PHP: errors are not silenced with @", "Check for the error instead of hiding it.",
             ["php"], r"(?<![\w@])@\$?[a-zA-Z_]\w*\s*(\(|->|::)")
pattern_rule("php-short-tags", "warning", "PHP: full opening tags", "Write <?php, short tags are switched off on many servers.",
             ["php"], r"<\?(?!php\b|=|xml)", tests=True)


@rule("php-closing-tag", GROUP, "info", "PHP: no closing tag at the end", "Leave out the last ?>, text after it breaks headers (PSR-12).")
def php_closing_tag(repo):
    paths = repo.texts("php")
    return [Finding("", p) for p in paths if repo.text(p).lstrip().startswith("<?php") and repo.text(p).rstrip().endswith("?>")
            and repo.text(p).count("?>") == 1] if paths else None


# JavaScript and TypeScript
pattern_rule("js-eval", "error", "JavaScript: no eval", "Use JSON.parse() for data, and functions for code.",
             SCRIPTS, r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(|\bset(Timeout|Interval)\s*\(\s*[\"']")
pattern_rule("js-html", "warning", "JavaScript: no HTML from strings", "Use textContent, or clean the HTML first (DOMPurify).",
             SCRIPTS, r"\.(inner|outer)HTML\s*\+?=(?!=)|\bdocument\.write(ln)?\s*\(|\.insertAdjacentHTML\s*\(|dangerouslySetInnerHTML",
             strings=True, unless=r"=\s*([\"'])\1\s*;?\s*$|DOMPurify|sanitize")
pattern_rule("js-console", "warning", "JavaScript: no console.log", "Remove it, or use a logger.", SCRIPTS, r"\bconsole\.log\s*\(")
pattern_rule("js-var", "info", "JavaScript: let and const, not var", "Use const, or let if the value changes.", SCRIPTS, r"^\s*var\s+[\w$]+")
pattern_rule("js-equality", "warning", "JavaScript: === and not ==", "== converts types first. Use === and !==.",
             SCRIPTS, r"(?<![=!<>])[=!]=(?!=)(?!\s*null\b)")
pattern_rule("ts-ignore", "warning", "TypeScript: checks are not switched off", "Correct the type instead.",
             ["ts", "tsx"], r":\s*any\b|\bas\s+any\b")

# Shell and PowerShell
pattern_rule("sh-permissions", "warning", "Shell: no chmod 777", "Give only the rights that are needed, for example 755 or 640.",
             ["sh", "bash", "dockerfile", "yml", "yaml"], r"\bchmod\s+(-R\s+)?0?777\b", strings=True)
pattern_rule("sh-delete", "warning", "Shell: rm -rf never gets an empty variable", "Write \"\x24{name:?}\", the script then stops if it is empty.",
             ["sh", "bash"], r"\brm\s+-\w*r\w*\s+[^#]*[\"']?\$(\w+|\{\w+\})[\"']?(/|\s|$)", strings=True)


@rule("sh-strict", GROUP, "info", "Shell: scripts stop on errors", "Start with #!/usr/bin/env bash and set -euo pipefail.")
def sh_strict(repo):
    paths = repo.texts("sh", "bash")
    found = []
    for p in paths:
        if not repo.text(p).startswith("#!"):
            found.append(Finding("no #! line", p, 1))
        if not re.search(r"^\s*set\s+-\w*e|^#!.*\s-\w*e", repo.text(p), re.M):
            found.append(Finding("no set -e", p))
    return found if paths else None


# Docker
@rule("docker-image", GROUP, "warning", "Docker: fixed image versions", "Name a version, latest changes without notice.")
def docker_image(repo):
    files, composes = repo.texts("dockerfile"), [p for p in repo.texts("yml", "yaml") if re.search(r"(^|/)(docker-)?compose[^/]*$", p)]
    found = []
    for p in files:
        stages = {m.lower() for m in re.findall(r"(?im)^\s*FROM\s.*\sAS\s+(\S+)", repo.text(p))} | {"scratch"}
        for n, line in enumerate(repo.masked(p, False).split("\n"), 1):
            m = re.match(r"(?i)\s*FROM\s+(?:--\S+\s+)*(\S+)", line)
            if m and m.group(1).lower() not in stages and "$" not in m.group(1) and "@" not in m.group(1) \
                    and not re.search(r":(?!latest$)[^/]+$", m.group(1)):
                found.append(Finding(m.group(1), p, n))
    found += repo.grep(r"^\s*image:\s*[\"']?([^\s:@$\"']+(:\d+/[^\s:@$\"']+)?(:latest)?)[\"']?\s*$", composes, strings=True)
    return found if files or composes else None


@rule("docker-user", GROUP, "warning", "Docker: does not run as root", "Add a USER line before the start command.")
def docker_user(repo):
    paths = repo.texts("dockerfile")
    return [Finding("", p) for p in paths if not re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)", repo.text(p))] if paths else None


pattern_rule("docker-host", "warning", "Docker: containers do not control the host", "Remove privileged mode and the Docker socket.",
             ["yml", "yaml"], r"^\s*privileged:\s*true|/var/run/docker\.sock", strings=True)


# HTML
@rule("html-basics", GROUP, "info", "HTML: pages have a language, title and size", "Add <html lang>, <title>, <meta charset> and <meta name=viewport>.")
def html_basics(repo):
    pages = [p for p in repo.texts("html", "htm", tests=False) if re.search(r"(?i)<html\b", repo.text(p))]
    needed = [("lang", r"<html\b[^>]*\blang="), ("title", r"<title\b"), ("charset", r"<meta\b[^>]*charset"), ("viewport", r"<meta\b[^>]*viewport")]
    return [Finding(f"no {name}", p) for p in pages for name, pattern in needed
            if not re.search(pattern, repo.text(p), re.I)] if pages else None


@rule("html-alt", GROUP, "info", "HTML: images have alt text", "Describe the image, or write alt=\"\" if it is only decoration.")
def html_alt(repo):
    pages = repo.texts("html", "htm", "twig", "vue", tests=False)
    return [Finding("", p, repo.text(p).count("\n", 0, m.start()) + 1) for p in pages
            for m in re.finditer(r"(?is)<img\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>", repo.text(p)) if not re.search(r"(?i)\balt\s*=|:alt\s*=", m.group())] if pages else None
