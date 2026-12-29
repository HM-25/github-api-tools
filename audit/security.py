"""Rules for secrets and dangerous files. A secret that is found is never printed, only its place."""

import re

from .core import CODE, TESTS, Finding, extension, rule

GROUP = "Secrets and dangerous files"
TOKENS = [
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    ("Google API key", r"\bAIza[\w-]{35}\b"),
    ("Slack token", r"\bxox[abposr]-[\w-]{10,}|hooks\.slack\.com/services/T\w+/B\w+/\w+"),
    ("Stripe key", r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    ("GitLab token", r"\bglpat-[\w-]{20,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-AgE[\w-]{50,}"),
    ("SendGrid key", r"\bSG\.[\w-]{22}\.[\w-]{43}\b"),
    ("AI service key", r"\bsk-(?:ant-|proj-)?[\w-]{40,}\b"),
    ("Telegram bot token", r"\b\d{8,10}:AA[\w-]{33}\b"),
    ("private key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----\s*(?:$|[A-Za-z0-9+/=]{20})"),
    ("password in a URL", r"\b(?!https?://[^/\s]*(?:user|name|example))[a-z][a-z0-9+]*://[^\s:/@\"'<>{}$]+:(?![<{$*%])[^\s:/@\"'<>{}$]{6,}@"),
]
TOKENS = [(name, re.compile(pattern)) for name, pattern in TOKENS]
ASSIGNED = re.compile(r"""(?i)(passw(?:or)?d|passwd|secret|api_?key|access_?key|auth_?token|private_?key)["'\]]*\s*(?:=>|:=|[:=])\s*(["'])([^"'\s]{8,})\2""")
PLACEHOLDER = re.compile(r"(?i)example|change|your|xxx|placeholder|dummy|sample|test|secret|passw|token|key|\*{3}|\.{3}|[<>{}$%()\[\]]|^[a-z_.-]+$|^(.)\1+$")
SENSITIVE = re.compile(r"(?i)(^|/)(\.env(\.(?!example|sample|template|dist|test)[\w-]+)?|\.htpasswd|\.pgpass|\.netrc|id_(rsa|dsa|ecdsa|ed25519)"
                       r"|wp-config\.php|config_db\.php|glpicrypt\.key|credentials\.json|[^/]+\.(pfx|p12|jks|keystore|kdbx|ovpn|ppk))$")
LOCAL = re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b(?<!\.0\.0)")


@rule("secrets", GROUP, "error", "No keys or tokens in the files",
      "Revoke the key now, it stays in the history even after you delete it. Then load it from the environment.")
def secrets(repo):
    found = []
    for path in repo.texts(foreign=True):
        for number, line in enumerate(repo.text(path).split("\n"), 1):
            found += [Finding(name, path, number) for name, pattern in TOKENS if pattern.search(line[:5000])
                      and not (name in ("private key", "password in a URL") and TESTS.search(path))]  # made up for the tests
    return found


@rule("passwords", GROUP, "error", "No passwords written in the code",
      "Read it from the environment or from a file that is not in Git, and change the password.")
def passwords(repo):
    found = []
    for path in repo.texts(tests=False):
        if extension(path) in ("md", "txt", "rst", "po", "pot", "lock"):
            continue
        for number, line in enumerate(repo.masked(path, False).split("\n"), 1):
            match = ASSIGNED.search(line[:2000])
            if match and not PLACEHOLDER.search(match.group(3)):
                found.append(Finding(f"value given for {match.group(1).lower()}", path, number))
    return found


@rule("sensitive-files", GROUP, "error", "No credential files",
      "Remove the file, change what it contains and add its name to .gitignore.")
def sensitive_files(repo):
    return [Finding("", p) for p in repo.files if SENSITIVE.search(p) and not TESTS.search(p) and not repo.excluded(p)]


@rule("hidden-text", GROUP, "error", "No invisible direction characters",
      "Remove them. They can make code look different from what it does (Trojan Source, CVE-2021-42574).")
def hidden_text(repo):
    return [Finding("", p, n) for p in repo.code() for n, line in enumerate(repo.text(p).split("\n"), 1)
            if re.search("[\u202a-\u202e\u2066-\u2069]", line)]


@rule("programs", GROUP, "warning", "No compiled programs", "Attach programs to a GitHub Release instead.")
def programs(repo):
    return [Finding("", p) for p in repo.files if not repo.excluded(p)
            and extension(p) in ("exe", "dll", "msi", "so", "dylib", "jar", "class", "pyc", "pyd", "o", "obj", "apk", "scr", "com")]


@rule("dumps", GROUP, "warning", "No database dumps or backups",
      "Remove them. They often hold real data, and stay in the history.")
def dumps(repo):
    found = [Finding("", p) for p in repo.files if not repo.excluded(p)
             and re.search(r"(?i)\.(sql\.(gz|zip|bz2)|dump|bak|sqlite3?|mdb|rdb)$|(^|/)[^/]*(backup|dump)[^/]*\.sql$", p)]
    return found


@rule("remote-scripts", GROUP, "warning", "Downloads are not run unchecked",
      "Download the file, check its checksum, then run it.")
def remote_scripts(repo):
    paths = [p for p in repo.texts("sh", "bash", "yml", "yaml", "dockerfile", "ps1")]
    return list(repo.grep(r"(?i)\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(iex|invoke-expression)\b.*(downloadstring|iwr|invoke-webrequest)"
                          r"|(downloadstring|iwr|invoke-webrequest)\b.*\|\s*(iex|invoke-expression)\b", paths, strings=True)) if paths else None


@rule("plain-http", GROUP, "warning", "Links use https", "Change http:// to https:// where the site supports it.")
def plain_http(repo):
    paths = [p for p in repo.texts(tests=False) if extension(p) in CODE | {"md", "html", "yml", "yaml", "json", "twig"}]
    return list(repo.grep(r"\bhttp://(?!localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|\[|[\w.-]*example\b|[\w.-]*\.(?:test|local|localhost)\b"
                          r"|www\.w3\.org|schemas?\.|xmlns|json-schema\.org|purl\.org|[^\w])", paths, strings=True, unless=r"(?i)xmlns|namespace"))


@rule("private-addresses", GROUP, "warning", "No internal network addresses in a public repository",
      "Replace them with an example like 192.0.2.10, they describe a real network.")
def private_addresses(repo):
    info = repo.fact("info")
    if info and info.get("private"):
        return None
    return [Finding("", p, n) for p in repo.texts(tests=False) if extension(p) not in ("md", "rst", "txt")
            for n, line in enumerate(repo.text(p).split("\n"), 1) if LOCAL.search(line[:2000])]
