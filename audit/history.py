"""Rules for the whole Git history. They need a copy of it, so they only run with --deep."""

import base64
import os
import re
import subprocess

from .core import FOREIGN, TESTS, Finding, rule
from .security import SENSITIVE, TOKENS

GROUP = "Git history"
HINTS = (b"gh", b"AKIA", b"ASIA", b"AIza", b"xox", b"hooks.slack", b"k_live_", b"glpat-", b"npm_", b"pypi-", b"SG.", b"sk-", b":AA", b"PRIVATE KEY", b"://")
# The settings of a folder could start other programs, so they are switched off.
SAFE = ["-c", "core.fsmonitor=false", "-c", "log.showSignature=false", "-c", "core.quotePath=false"]


def clone(repo, folder, token):
    """Download the full history, without checking out any file."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    if token:  # in the environment, so it does not show up in the list of running programs
        login = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraheader", GIT_CONFIG_VALUE_0=f"Authorization: Basic {login}")
    subprocess.run(["git", "clone", "--quiet", "--bare", f"https://github.com/{repo}.git", folder], env=env, check=True,
                   stdin=subprocess.DEVNULL, capture_output=True, timeout=1800)


def scan(folder, megabytes):
    """Secrets, credential files and large files that were ever committed."""
    git = ["git", "-C", folder, *SAFE]
    result = {"secrets": [], "files": [], "large": [], "commits": 0}
    seen, commit, path = set(), "", ""
    log = subprocess.Popen([*git, "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--format=%x01%H"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    with log:
        for raw in log.stdout:
            if raw.startswith(b"\x01"):
                commit = raw[1:8].decode()
                result["commits"] += 1
            elif raw.startswith(b"+++ "):
                path = raw[4:].decode("utf-8", "replace").strip().strip('"').removeprefix("b/")
                if path != "/dev/null" and SENSITIVE.search(path) and not TESTS.search(path):
                    result["files"].append((path, commit))
            elif raw.startswith(b"+") and any(hint in raw for hint in HINTS):
                line = raw[1:5000].decode("utf-8", "replace")
                for name, pattern in TOKENS:
                    match = pattern.search(line)
                    if match and (name, match.group()) not in seen and not (name in ("private key", "password in a URL") and TESTS.search(path)):
                        seen.add((name, match.group()))
                        result["secrets"].append((name, path, commit))
    objects = subprocess.run([*git, "rev-list", "--objects", "--all"], capture_output=True, check=True).stdout
    sizes = subprocess.run([*git, "cat-file", "--batch-check=%(objecttype) %(objectsize) %(rest)"], input=objects, capture_output=True, check=True).stdout
    for line in sizes.decode("utf-8", "replace").splitlines():
        kind, size, name = (line.split(" ", 2) + ["", ""])[:3]
        if kind == "blob" and int(size) > megabytes * 1048576:
            result["large"].append((name, int(size)))
    return result


@rule("history-secrets", GROUP, "error", "No keys or tokens in earlier commits",
      "Revoke the key now. Everyone who has a copy of the repository has it too, deleting the file does not help.")
def history_secrets(repo):
    history = repo.fact("history")
    return [Finding(f"{name}, commit {commit}", path) for name, path, commit in history["secrets"]] if history else None


@rule("history-files", GROUP, "error", "No credential files in earlier commits",
      "Change what the file contained. To remove it from the history, use git filter-repo.")
def history_files(repo):
    history = repo.fact("history")
    if not history:
        return None
    first = {path: commit for path, commit in history["files"] if path not in repo.files}  # the oldest commit comes last
    return [Finding(f"added in commit {commit}", path) for path, commit in first.items()]


@rule("history-size", GROUP, "info", "No large files in earlier commits", "Every clone still downloads them. git filter-repo can remove them.")
def history_size(repo):
    history = repo.fact("history")
    if not history:
        return None
    return [Finding(f"{size / 1048576:.1f} MB", name) for name, size in sorted(history["large"], key=lambda x: -x[1])
            if name not in repo.files and not FOREIGN.search(name)]


@rule("history-messages", GROUP, "warning", "Commit messages name no secrets", "Change the password, a message cannot be edited without a new history.")
def history_messages(repo):
    commits = repo.fact("commits")
    if not commits:
        return None
    return [Finding(f"commit {c['sha'][:7]}") for c in commits
            if any(p.search(c["commit"]["message"]) for _, p in TOKENS) or re.search(r"(?i)\bpassword\s*[:=]\s*\S{6,}", c["commit"]["message"])]
