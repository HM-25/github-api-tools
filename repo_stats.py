#!/usr/bin/env python3
"""repo_stats: summarise any GitHub repository through the GitHub REST API.

Prints the basics (stars, forks, open issues, licence, default branch), the
language mix, commits per month for the last N months, top contributors in
that window and the latest releases.

Usage:
    python repo_stats.py owner/repo
    python repo_stats.py owner/repo --months 6 --markdown > STATS.md
    GITHUB_TOKEN=... python repo_stats.py owner/private-repo --json
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone

API = "https://api.github.com"

# With > on Windows, output uses an old code page that cannot hold every character.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


class EmptyRepository(Exception):
    """The repository has no commits yet (GitHub answers 409 Conflict)."""


def fetch(path, token):
    """GET a path of the API and return the parsed JSON. HTTP errors are left to the caller."""
    req = urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "glpi-plugin-audit",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError:
        raise
    except OSError as e:  # no network, DNS failure, timeout, dropped connection
        sys.exit(f"Cannot reach the GitHub API: {getattr(e, 'reason', None) or e}")


def explain(path, e, token):
    """Turn an HTTP error into a message that says what to do about it."""
    if e.code == 401:
        return "GitHub rejected the token in GITHUB_TOKEN: it is wrong, expired or revoked"
    if e.code in (403, 429):
        advice = "" if token else ". Set GITHUB_TOKEN to raise the limit from 60 to 5000 requests per hour"
        if e.headers.get("X-RateLimit-Remaining") == "0":
            reset = datetime.fromtimestamp(int(e.headers.get("X-RateLimit-Reset", 0))).strftime("%H:%M")
            return f"GitHub API rate limit reached, try again after {reset}{advice}"
        if e.code == 429 or e.headers.get("Retry-After"):
            return f"GitHub asks to slow down, try again in {e.headers.get('Retry-After', '60')} seconds{advice}"
    hint = ""
    if e.code in (403, 404):
        hint = " (the token may not have access to it)" if token else " (private repositories need GITHUB_TOKEN)"
    return f"GitHub API error {e.code} on {path}: {e.reason}{hint}"


def api_get(path, token):
    try:
        return fetch(path, token)
    except urllib.error.HTTPError as e:
        if e.code == 409:
            raise EmptyRepository(path) from None
        sys.exit(explain(path, e, token))


def paged(path, token, limit=1000):
    """Follow ?page= until a short page or `limit` items."""
    items, page = [], 1
    sep = "&" if "?" in path else "?"
    while len(items) < limit:
        batch = api_get(f"{path}{sep}per_page=100&page={page}", token)
        items += batch
        if len(batch) < 100:
            break
        page += 1
    return items[:limit]


def collect(repo, months, token):
    info = api_get(f"/repos/{repo}", token)
    languages = api_get(f"/repos/{repo}/languages", token)
    since = (datetime.now(timezone.utc) - timedelta(days=31 * months)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        commits = paged(f"/repos/{repo}/commits?since={since}", token)
    except EmptyRepository:
        commits = []
    releases = api_get(f"/repos/{repo}/releases?per_page=5", token)
    return info, languages, commits, releases


def build_stats(info, languages, commits, releases):
    total_bytes = sum(languages.values()) or 1
    per_month = Counter(c["commit"]["author"]["date"][:7] for c in commits)
    authors = Counter((c.get("author") or {}).get("login") or c["commit"]["author"]["name"] for c in commits)
    return {
        "repo": info["full_name"],
        "description": info.get("description"),
        "stars": info["stargazers_count"],
        "forks": info["forks_count"],
        "open_issues": info["open_issues_count"],
        "license": (info.get("license") or {}).get("spdx_id"),
        "default_branch": info["default_branch"],
        "created": info["created_at"][:10],
        "last_push": info["pushed_at"][:10],
        "languages": {k: round(100 * v / total_bytes, 1)
                      for k, v in sorted(languages.items(), key=lambda kv: -kv[1])},
        "commits_in_window": len(commits),
        "commits_per_month": dict(sorted(per_month.items())),
        "top_contributors": authors.most_common(5),
        "latest_releases": [{"tag": r["tag_name"], "date": (r.get("published_at") or "")[:10]} for r in releases],
    }


def render_text(s, months):
    out = [f"{s['repo']}" + (f" | {s['description']}" if s["description"] else ""), "",
           f"Stars {s['stars']} | Forks {s['forks']} | Open issues {s['open_issues']} | Licence {s['license'] or 'none'}",
           f"Default branch {s['default_branch']} | Created {s['created']} | Last push {s['last_push']}", ""]
    if s["languages"]:
        out.append("Languages: " + ", ".join(f"{k} {v}%" for k, v in s["languages"].items()))
    out += ["", f"Commits in the last {months} months: {s['commits_in_window']}"]
    top = max(s["commits_per_month"].values(), default=1)
    for month, n in s["commits_per_month"].items():
        out.append(f"  {month}  {'#' * max(1, round(20 * n / top)):<20} {n}")
    if s["top_contributors"]:
        out += ["", "Top contributors: " + ", ".join(f"{who} ({n})" for who, n in s["top_contributors"])]
    if s["latest_releases"]:
        out += ["", "Latest releases: " + ", ".join(f"{r['tag']} ({r['date']})" for r in s["latest_releases"])]
    return "\n".join(out)


def render_markdown(s, months):
    langs = ", ".join(f"{k} {v}%" for k, v in s["languages"].items()) or "n/a"
    rows = "\n".join(f"| {m} | {n} |" for m, n in s["commits_per_month"].items())
    md = (f"# {s['repo']}\n\n{s['description'] or ''}\n\n"
          f"| Metric | Value |\n|---|---|\n"
          f"| Stars | {s['stars']} |\n| Forks | {s['forks']} |\n| Open issues | {s['open_issues']} |\n"
          f"| Licence | {s['license'] or 'none'} |\n| Last push | {s['last_push']} |\n| Languages | {langs} |\n\n"
          f"## Commits, last {months} months ({s['commits_in_window']})\n\n| Month | Commits |\n|---|---|\n{rows}\n")
    if s["latest_releases"]:
        md += "\n## Latest releases\n\n" + "\n".join(f"- {r['tag']} ({r['date']})" for r in s["latest_releases"]) + "\n"
    return md


def main():
    p = argparse.ArgumentParser(description="Summarise a GitHub repository via the GitHub REST API.")
    p.add_argument("repo", help="owner/name, e.g. octocat/Hello-World")
    p.add_argument("--months", type=int, default=12, help="commit history window in months (default 12)")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--markdown", action="store_true", help="print a Markdown summary")
    out.add_argument("--json", action="store_true", help="print raw stats as JSON")
    args = p.parse_args()
    if args.repo.count("/") != 1:
        p.error("repo must be in the form owner/name")
    if not 1 <= args.months <= 120:
        p.error("--months must be 1..120")

    stats = build_stats(*collect(args.repo, args.months, os.environ.get("GITHUB_TOKEN")))
    if args.json:
        print(json.dumps(stats, indent=2))
    elif args.markdown:
        print(render_markdown(stats, args.months))
    else:
        print(render_text(stats, args.months))


if __name__ == "__main__":
    main()
