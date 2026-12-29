"""Rules for GitHub Actions, after GitHub's own security hardening guide."""

import re

from .core import Finding, rule

GROUP = "GitHub Actions"
OPEN = r"\$\{\{[^}]*"
UNTRUSTED = re.compile(OPEN + r"github\.(head_ref|event\.(issue|pull_request|comment|review|review_comment|discussion)\.(title|body)"
                       r"|event\.pull_request\.head\.(ref|label|repo\.default_branch)|event\.head_commit\.(message|author)"
                       r"|event\.(commits|pages)\b)")
STEP = re.compile(r"^(\s*)(?:-\s+)?(run|script):\s*(.*)$")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*[\"']?([\w.-]+)/([\w./-]+)@([^\s\"'#]+)")


def workflows(repo):
    return [p for p in repo.texts("yml", "yaml") if p.lower().startswith(".github/workflows/")]


def lines(repo, path):
    return enumerate(repo.masked(path, False).split("\n"), 1)


def script_lines(repo, path):
    """Lines that end up in a shell or in JavaScript: the value of run: and script:."""
    indent = None
    for number, line in lines(repo, path):
        if indent is not None and line.strip() and len(line) - len(line.lstrip()) <= indent:
            indent = None
        step = STEP.match(line)
        if indent is None and step:
            if re.match(r"[|>][+-]?\d?\s*$", step.group(3)):
                indent = len(line) - len(line.lstrip())
            else:
                yield number, step.group(3)
        elif indent is not None:
            yield number, line


def actions(repo):
    for path in workflows(repo):
        for number, line in lines(repo, path):
            match = USES.match(line)
            if match:
                yield path, number, *match.groups()


@rule("ci", GROUP, "warning", "Automatic checks", "Add a workflow in .github/workflows/ that runs the tests.")
def ci(repo):
    others = (".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "jenkinsfile", ".circleci/config.yml")
    return [] if workflows(repo) or any(name in repo.lower for name in others) else [Finding("no workflows")]


@rule("ci-pull-requests", GROUP, "info", "Pull requests are checked", "Run the tests on: pull_request.")
def ci_pull_requests(repo):
    paths = workflows(repo)
    if not paths:
        return None
    return [] if any(re.search(r"\bpull_request\b", repo.masked(p, False)) for p in paths) else [Finding("no such workflow")]


@rule("script-injection", GROUP, "error", "No outside text inside scripts",
      "Pass the value through env: and use the environment variable in the script.")
def script_injection(repo):
    paths = workflows(repo)
    return [Finding("anyone can choose this value", p, n) for p in paths for n, line in script_lines(repo, p)
            if UNTRUSTED.search(line)] if paths else None


@rule("pull-request-target", GROUP, "error", "Foreign code does not run with secrets",
      "Use pull_request instead, or do not check out the code of the pull request.")
def pull_request_target(repo):
    paths = [p for p in workflows(repo) if re.search(r"\bpull_request_target\b", repo.masked(p, False))]
    return [Finding("pull_request_target checks out the pull request", p, n) for p in paths for n, line in lines(repo, p)
            if re.search(r"\bref:.*(head\.(sha|ref)|head_ref|refs/pull)", line)] if paths else None


@rule("printed-secrets", GROUP, "error", "Secrets are not printed", "Remove the echo. Logs can be read by others.")
def printed_secrets(repo):
    paths = workflows(repo)
    return [Finding("", p, n) for p in paths for n, line in script_lines(repo, p)
            if re.search(r"\b(echo|printf|cat|print)\b[^|>]*" + OPEN + r"secrets\.[^|>]*$", line)] if paths else None


@rule("workflow-permissions", GROUP, "warning", "Workflows limit their permissions",
      "Add permissions: contents: read at the top, and more only for the job that needs it.")
def workflow_permissions(repo):
    paths = workflows(repo)
    found = []
    for p in paths:
        text = repo.masked(p, False)
        if not re.search(r"^\s*permissions:", text, re.M):
            found.append(Finding("no permissions set", p))
        found += [Finding("write-all", p, n) for n, line in lines(repo, p) if re.search(r"permissions:\s*write-all", line)]
    return found if paths else None


@rule("pinned-actions", GROUP, "warning", "Actions of others are pinned to a commit",
      "Replace the tag with the full commit SHA, and note the version in a comment.")
def pinned_actions(repo):
    others = [a for a in actions(repo) if a[2].lower() not in ("actions", "github")]
    return [Finding(f"{owner}/{name}@{ref}", p, n) for p, n, owner, name, ref in others
            if not re.fullmatch(r"[0-9a-f]{40}", ref)] if others else None


@rule("pinned-github-actions", GROUP, "info", "GitHub's own actions are pinned to a commit",
      "The strictest setting: use the full commit SHA here too.")
def pinned_github_actions(repo):
    own = [a for a in actions(repo) if a[2].lower() in ("actions", "github")]
    return [Finding(f"{owner}/{name}@{ref}", p, n) for p, n, owner, name, ref in own
            if not re.fullmatch(r"[0-9a-f]{40}", ref)] if own else None


@rule("workflow-timeout", GROUP, "warning", "Jobs have a time limit", "Add timeout-minutes, the default is 6 hours.")
def workflow_timeout(repo):
    paths = [p for p in workflows(repo) if "runs-on:" in repo.text(p)]
    return [Finding("", p) for p in paths if "timeout-minutes:" not in repo.text(p)] if paths else None


@rule("deprecated-commands", GROUP, "warning", "No switched-off workflow commands",
      "Write to $GITHUB_OUTPUT, $GITHUB_STATE or $GITHUB_ENV instead.")
def deprecated_commands(repo):
    paths = workflows(repo)
    return [Finding("", p, n) for p in paths for n, line in script_lines(repo, p)
            if re.search(r"::(set-output|save-state|set-env|add-path)\b", line)] if paths else None


@rule("self-hosted", GROUP, "warning", "Public repository does not use its own runners",
      "Anyone could run code on that machine through a pull request. Use GitHub's runners.")
def self_hosted(repo):
    info, paths = repo.fact("info"), workflows(repo)
    if not info or info.get("private") or not paths:
        return None
    return [Finding("", p, n) for p in paths for n, line in lines(repo, p) if re.search(r"runs-on:.*self-hosted", line)]


@rule("dependabot", GROUP, "info", "Dependabot keeps versions up to date", "Add .github/dependabot.yml.")
def dependabot(repo):
    manifests = ("package.json", "composer.json", "requirements.txt", "pyproject.toml", "go.mod", "cargo.toml", "gemfile")
    if not workflows(repo) and not any(name in repo.lower for name in manifests):
        return None
    bots = (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json", ".renovaterc")
    return [] if any(name in repo.lower for name in bots) else [Finding("missing")]
