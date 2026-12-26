#!/usr/bin/env python3
"""repo_health: check one repository, or every repository of a user or org, for the basics.

For each repository it checks: README, LICENSE, SECURITY.md (security policy),
CONTRIBUTING, .gitignore, CI workflows, a description, a release that is not
too old, and recent activity. It prints a score per repository and what is
missing, so gaps across many repositories are visible at a glance.

Usage:
    python repo_health.py owner/repo
    python repo_health.py some-org --details
    python repo_health.py some-org --markdown > HEALTH.md
    python repo_health.py some-org --fail-under 80   # exit 1 if any repo scores lower (CI)
"""

import argparse
import json
import os
import sys
import urllib.error
from datetime import datetime, timezone

from repo_stats import api_get, explain, fetch, paged

CHECKS = [
    ("readme", "README"),
    ("license", "LICENSE"),
    ("security", "SECURITY.md"),
    ("contributing", "CONTRIBUTING"),
    ("gitignore", ".gitignore"),
    ("ci", "CI workflows"),
    ("description", "Description"),
    ("release", "Recent release"),
    ("active", "Recent activity"),
]
SHARED = ("security", "contributing")  # an account can provide these for all its repositories


def api_try(path, token):
    """Like api_get, but returns None for 404 (a missing file or folder) instead of exiting."""
    try:
        return fetch(path, token)
    except urllib.error.HTTPError as e:
        if e.code in (404, 409):
            return None
        sys.exit(explain(path, e, token))


def _names(listing):
    return {item["name"].lower(): item["type"] for item in (listing or []) if isinstance(item, dict)}


def _has(names, *stems):
    """True if a file named like one of the stems exists, with or without an extension."""
    return any(n == s or n.startswith(s + ".") for n in names for s in stems)


def has_file(listing, *stems):
    """True if the root, .github/ or docs/ holds a file named like one of the stems."""
    return any(_has(names, *stems) for names in (listing["root"], *listing["folders"].values()))


def collect_files(repo, token):
    """List the root of a repository and the folders where GitHub looks for community files."""
    root = api_try(f"/repos/{repo}/contents", token)
    root_names = _names(root)
    folders = {}
    for folder in (".github", "docs"):
        if root_names.get(folder) == "dir":
            folders[folder] = _names(api_try(f"/repos/{repo}/contents/{folder}", token))
    return {"root": root_names, "folders": folders, "empty": root is None}


def shared_files(owner, token):
    """The community files an account shares with all its repositories through a public .github repository."""
    info = api_try(f"/repos/{owner}/.github", token)
    if info is None or info.get("private"):  # GitHub ignores a private one
        return set()
    listing = collect_files(f"{owner}/.github", token)
    return {key for key in SHARED if has_file(listing, key)}


def collect_repo(info, token, shared=None):
    """Fetch what the checks of one repository need (2 to 4 API calls).

    `shared` remembers the shared files per account, so they are looked up once
    and only when a repository lacks its own.
    """
    repo, shared = info["full_name"], {} if shared is None else shared
    owner, name = repo.lower().split("/")
    data = {"info": info, **collect_files(repo, token),
            "release": api_try(f"/repos/{repo}/releases/latest", token), "shared": set()}
    if name == ".github":
        if data["root"].get("profile") == "dir":  # the README shown on the account's page
            data["folders"]["profile"] = _names(api_try(f"/repos/{repo}/contents/profile", token))
    elif not all(has_file(data, key) for key in SHARED):
        if owner not in shared:
            shared[owner] = shared_files(repo.split("/")[0], token)
        data["shared"] = shared[owner]
    return data


def evaluate(data, now=None, stale_days=365, release_days=365):
    """Turn the raw data for one repository into check results and a score."""
    now = now or datetime.now(timezone.utc)
    info, root, gh = data["info"], data["root"], data["folders"].get(".github", {})
    inherited = [key for key in SHARED if key in data.get("shared", ()) and not has_file(data, key)]

    def age_days(iso):
        if not iso:
            return None
        return (now - datetime.fromisoformat(iso.replace("Z", "+00:00"))).days

    pushed_age = age_days(info.get("pushed_at"))
    release = data["release"]
    release_age = age_days(release.get("published_at")) if release else None

    results = {
        "readme": has_file(data, "readme"),
        "license": bool(info.get("license")) or _has(root, "license", "licence", "copying"),
        "security": has_file(data, "security") or "security" in inherited,
        "contributing": has_file(data, "contributing") or "contributing" in inherited,
        "gitignore": ".gitignore" in root,
        "ci": gh.get("workflows") == "dir",
        "description": bool((info.get("description") or "").strip()),
        "release": release_age is not None and release_age <= release_days,
        "active": pushed_age is not None and pushed_age <= stale_days,
    }
    passed = sum(results.values())
    return {
        "repo": info["full_name"],
        "private": bool(info.get("private")),
        "fork": bool(info.get("fork")),
        "archived": bool(info.get("archived")),
        "empty": data["empty"],
        "score": round(100 * passed / len(CHECKS)),
        "checks": results,
        "missing": [label for key, label in CHECKS if not results[key]],
        "inherited": [label for key, label in CHECKS if key in inherited],
        "last_push": (info.get("pushed_at") or "")[:10],
        "latest_release": {"tag": release["tag_name"], "date": (release.get("published_at") or "")[:10]}
        if release else None,
    }


def list_repos(target, token, include_forks, include_archived):
    """One repository for owner/repo, otherwise every repository of the user or organization."""
    if "/" in target:
        return [api_get(f"/repos/{target}", token)]
    owner = api_get(f"/users/{target}", token)
    path = f"/orgs/{target}/repos?type=all" if owner.get("type") == "Organization" else f"/users/{target}/repos?type=owner"
    repos = paged(path, token)
    return [r for r in repos
            if (include_forks or not r.get("fork")) and (include_archived or not r.get("archived"))]


def _count(n):
    return f"{n} repository" if n == 1 else f"{n} repositories"


def summary(reports):
    if not reports:
        return {"repos": 0, "average_score": 0, "most_missing": []}
    counts = {label: sum(label in r["missing"] for r in reports) for _, label in CHECKS}
    worst = sorted((c for c in counts.items() if c[1]), key=lambda c: -c[1])
    return {
        "repos": len(reports),
        "average_score": round(sum(r["score"] for r in reports) / len(reports)),
        "most_missing": worst[:5],
    }


def render_text(reports, details=False):
    if not reports:
        return "No repositories to check."
    width = max(len(r["repo"]) for r in reports)
    out = []
    for r in sorted(reports, key=lambda r: (r["score"], r["repo"].lower())):
        tags = [t for t, on in (("archived", r["archived"]), ("fork", r["fork"]), ("empty", r["empty"])) if on]
        tag = f" [{', '.join(tags)}]" if tags else ""
        missing = "all good" if not r["missing"] else "missing: " + ", ".join(r["missing"])
        out.append(f"{r['repo']:<{width}}  {r['score']:>3}%  {missing}{tag}")
        if details:
            for key, label in CHECKS:
                source = f" (from {r['repo'].split('/')[0]}/.github)" if label in r["inherited"] else ""
                out.append(f"    {'OK ' if r['checks'][key] else '-- '} {label}{source}")
    s = summary(reports)
    out += ["", f"{_count(s['repos'])}, average score {s['average_score']}%"]
    if s["most_missing"]:
        out.append("Most often missing: " + ", ".join(f"{label} ({n})" for label, n in s["most_missing"]))
    return "\n".join(out)


def render_markdown(reports):
    head = "| Repository | Score | " + " | ".join(label for _, label in CHECKS) + " |"
    sep = "|---|---|" + "---|" * len(CHECKS)
    rows = [f"| {r['repo']} | {r['score']}% | "
            + " | ".join("yes" if r["checks"][k] else "**no**" for k, _ in CHECKS) + " |"
            for r in sorted(reports, key=lambda r: (r["score"], r["repo"].lower()))]
    s = summary(reports)
    md = f"# Repository health\n\n{_count(s['repos'])}, average score {s['average_score']}%\n\n"
    return md + "\n".join([head, sep] + rows) + "\n"


def main():
    p = argparse.ArgumentParser(description="Check repositories for README, licence, security policy, CI and more.")
    p.add_argument("target", help="owner/repo for one repository, or a user or organization name for all of them")
    p.add_argument("--include-forks", action="store_true", help="also check forks (skipped by default)")
    p.add_argument("--include-archived", action="store_true", help="also check archived repositories")
    p.add_argument("--stale-days", type=int, default=365, help="no push for this many days counts as inactive (default 365)")
    p.add_argument("--release-days", type=int, default=365, help="a latest release older than this fails (default 365)")
    p.add_argument("--fail-under", type=int, metavar="SCORE", help="exit with status 1 if any repository scores below SCORE")
    p.add_argument("--details", action="store_true", help="list every check per repository (text output)")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--markdown", action="store_true", help="print a Markdown table")
    out.add_argument("--json", action="store_true", help="print the results as JSON")
    args = p.parse_args()
    if args.target.count("/") > 1 or args.target.strip("/") != args.target:
        p.error("target must be owner/repo or a user or organization name")
    if args.fail_under is not None and not 0 <= args.fail_under <= 100:
        p.error("--fail-under must be 0..100")

    token = os.environ.get("GITHUB_TOKEN")
    repos = list_repos(args.target, token, args.include_forks, args.include_archived)
    shared = {}
    reports = [evaluate(collect_repo(info, token, shared), stale_days=args.stale_days, release_days=args.release_days)
               for info in repos]

    if args.json:
        print(json.dumps({"summary": summary(reports), "repos": reports}, indent=2))
    elif args.markdown:
        print(render_markdown(reports))
    else:
        print(render_text(reports, args.details))

    if args.fail_under is not None and any(r["score"] < args.fail_under for r in reports):
        sys.exit(1)


if __name__ == "__main__":
    main()
