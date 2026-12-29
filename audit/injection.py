"""Rules that follow input through the code, and look for switched-off protection in any language."""

import re

from .code import SCRIPTS, pattern_rule
from .core import Finding, rule
from .structure import functions

GROUP = "Input and protection"
INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE)\b"
ASSIGN = re.compile(r"(?<![\w>$])\$(\w+)\s*\.?=(?![=>])\s*(.*)")
CLEAN = re.compile(r"(?i)intval|floatval|\((int|integer|float|bool|boolean)\)|html(specialchars|entities|escape)|\besc_|sanitize|escape|filter_|quote\("
                   r"|password_|basename|in_array|array_key_exists|array_search|absint|is_(numeric|int|array)|ctype_|preg_match|count\(|hash\(|realpath|md5|sha1|match\s*\(")
TESTED = re.compile(r"(?i)\b(isset|empty|array_key_exists)\s*\([^()]*(\([^()]*\)[^()]*)*\)")
SQL = r"(?i)\b(?:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from|where(?![\"'])|order\s+by(?![\"']))\b[^;]*"


PASS_ON = re.compile(r"(trim|strtolower|strtoupper|ucfirst|urldecode|stripslashes|nl2br|sprintf|implode|str_replace|substr|array_merge)$")
CALL = re.compile(r"([\w>:\\$-]*\w)\s*\(((?:[^()]|\([^()]*\))*)\)")


def direct(value):
    """The value without the results of functions, which are no longer the input itself."""
    return CALL.sub(lambda m: m.group(2) if PASS_ON.search(m.group(1)) and ">" not in m.group(1) else "", value)


def tainted_uses(repo, sink):
    """Lines where a variable that came from the request reaches a sink, in the same function and unchecked."""
    found = []
    scopes = {}
    for f in functions(repo):
        scopes.setdefault(f.path, []).append((repo.masked(f.path).count("\n", 0, f.start) + 1, f.lines, f.start))
    for path in repo.texts("php", tests=False):
        dirty = {}
        for number, line in enumerate(repo.masked(path, False).split("\n"), 1):
            inside = [s for s in scopes.get(path, []) if s[0] <= number < s[0] + s[1]]
            scope = max(inside, default=None)
            for name in [n for (n, s) in dirty if s == scope and re.search(r"\$" + n + r"\b", line)]:
                if CLEAN.search(line):
                    del dirty[name, scope]
                elif re.search(sink.replace("INPUT", r"\{?\$" + name + r"\b"), line):
                    found.append(Finding(f"${name} comes from line {dirty[name, scope]}", path, number))
            match = ASSIGN.search(line)
            if match:
                name, value = match.group(1), TESTED.sub("", match.group(2))
                value = value if CLEAN.search(value) else direct(value)
                if re.search(INPUT, value) and not CLEAN.search(value) and not re.search(r"[=!]==?", value):
                    dirty[name, scope] = number
                elif not re.search(r"\$" + name + r"\b", value):
                    dirty.pop((name, scope), None)
    return found


def taint_rule(rule_id, severity, title, fix, sink):
    def check(repo):
        return tainted_uses(repo, sink) if repo.texts("php", tests=False) else None
    rule(rule_id, GROUP, severity, title, fix)(check)


taint_rule("flow-sql", "error", "PHP: input does not reach SQL", "Use prepared statements, or turn the value into a number first.", SQL + "INPUT")
taint_rule("flow-output", "error", "PHP: input does not reach the page unescaped", "Escape it with htmlspecialchars() where it is printed.",
           r"(?:\becho\b|\bprint\b|<\?=)[^;(]*INPUT")
taint_rule("flow-files", "error", "PHP: input does not choose files", "Compare it with a fixed list, or use basename().",
           r"\b(?:include|require|include_once|require_once|file_get_contents|fopen|readfile|unlink|file_put_contents|rmdir|copy|rename)\b[^;]*INPUT")
taint_rule("flow-shell", "error", "PHP: input does not reach a shell", "Use escapeshellarg() for every argument, or no shell at all.",
           r"(?<![\w>:$.])(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\([^;]*INPUT")
taint_rule("flow-redirect", "warning", "PHP: input does not choose the next page", "Allow only addresses of your own site.",
           r"(?:header\s*\(\s*[\"']Location:\s*(?:[\"']\s*\.\s*)?|wp_redirect\s*\(\s*|Html::redirect\s*\(\s*)INPUT")


def protection(rule_id, severity, title, fix, extensions, pattern, unless=None):
    pattern_rule(rule_id, severity, title, fix, extensions, pattern, strings=True, unless=unless, group=GROUP)


protection("tls-off", "error", "Certificates are checked", "Remove the option, and install the missing certificate instead.",
           ["php", *SCRIPTS, "go", "sh", "bash", "yml", "yaml", "java", "cs", "rb", "dockerfile"],
           r"CURLOPT_SSL_VERIFY(PEER|HOST)\W+(false|0)\b|[\"']verify(_peer(_name)?)?[\"']\s*=>\s*false|rejectUnauthorized\W+false|NODE_TLS_REJECT_UNAUTHORIZED\W+0"
           r"|InsecureSkipVerify:\s*true|\bcurl\b[^|;]*\s(-\w*k\w*|--insecure)\s|wget\b.*--no-check-certificate|sslverify\W+false|VERIFY_NONE")
protection("weak-random", "error", "Secrets are not made with a simple random function", "Use random_bytes(), crypto.randomUUID() or the secrets module.",
           ["php", *SCRIPTS, "java", "cs", "go"],
           r"(?i)(token|passw|secret|salt|nonce|session_?id|api_?key|otp)\w*[\"'\]]*\s*(=|=>|:)[^=].*(\b(mt_)?rand\s*\(|\buniqid\s*\(|Math\.random\s*\(|new Random\()")
protection("debug-mode", "warning", "Debug mode is off", "Switch it on only on your own computer, through the environment.",
           ["php", "py", "env", "yml", "yaml", "ini"],
           r"(?i)ini_set\s*\(\s*[\"']display_errors[\"']\s*,\s*[\"']?(1|on|true)|^\s*display_errors\s*=\s*(1|on)\b|WP_DEBUG[\"']?\s*,\s*true"
           r"|\bAPP_DEBUG\s*[=:]\s*[\"']?true|\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b")
protection("open-cors", "warning", "Other websites may not read everything", "Name the websites that may, instead of *.",
           ["php", *SCRIPTS, "py", "java", "cs", "go", "yml", "yaml"], r"(?i)Access-Control-Allow-Origin[\"']?\s*[:,=]\s*[\"']?\s*\*")
protection("twig-raw", "warning", "Twig: output is escaped", "Remove |raw, or clean the HTML before it reaches the template.", ["twig"], r"\|\s*raw\b")
protection("script-integrity", "warning", "HTML: scripts of others are fixed with a checksum", "Add integrity=\"sha384-...\" and crossorigin.",
           ["html", "htm", "twig", "php"], r"(?i)<script\b[^>]*\bsrc\s*=\s*[\"'](https?:)?//(?![^\"']*(localhost|\{))", unless=r"(?i)integrity\s*=")
protection("open-network", "warning", "Servers are not open to the whole internet", "Name the addresses that may connect.",
           ["tf"], r"cidr_blocks\s*=\s*\[[^\]]*\"(0\.0\.0\.0/0|::/0)\"")
protection("container-rights", "warning", "Containers do not get extra rights", "Remove the setting, or name the one capability you need.",
           ["yml", "yaml"], r"^\s*(-\s*)?(hostNetwork|hostPID|hostIPC|allowPrivilegeEscalation):\s*true|^\s*-\s*[\"']?(SYS_ADMIN|ALL)[\"']?\s*$")
protection("docker-secrets", "error", "Docker: no passwords in the image", "Pass them when the container starts, or use build secrets.",
           ["dockerfile"], r"(?i)^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_KEY)\w*[ =]\s*[\"']?[^\s\"'$]{6,}", unless=r"(?i)change|example|_FILE\b|/run/")


@rule("web-storage-tokens", GROUP, "warning", "JavaScript: no tokens in browser storage", "Use a cookie with HttpOnly, scripts cannot read it.")
def web_storage(repo):
    paths = repo.texts(*SCRIPTS, tests=False)
    return list(repo.grep(r"(?i)(local|session)Storage\.setItem\([^)]*(token|jwt|passw|secret)", paths, strings=True)) if paths else None
