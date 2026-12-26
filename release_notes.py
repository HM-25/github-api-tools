#!/usr/bin/env python3
"""release_notes: draft release notes from the pull requests and commits between two versions.

Without --from it starts at the latest release, without --to it ends at the
default branch. Merged pull requests are listed once, commits pushed directly
to the branch are listed on their own, and everything is grouped into Added,
Fixed, Security, Removed and Changed by its first word.

Usage:
    python release_notes.py owner/repo
    python release_notes.py owner/repo --from 1.0.0 --to 1.1.0
    python release_notes.py owner/repo --markdown > NOTES.md
"""

import argparse
import json
import os
import re
import sys
from urllib.parse import quote

from repo_health import api_try
from repo_stats import api_get, paged

GROUPS = [
    ("Security", {"security", "secure", "harden"}),
    ("Added", {"add", "added", "adds", "feat", "feature", "implement", "introduce", "support"}),
    ("Fixed", {"fix", "fixed", "fixes", "bugfix", "hotfix", "correct", "resolve"}),
    ("Removed", {"remove", "removed", "removes", "delete", "drop"}),
]
ORDER = ["Security", "Added", "Changed", "Fixed", "Removed"]


def group_of(title):
    """Pick a group from the first word: 'Fix login' and 'fix(auth): login' are both Fixed."""
    match = re.match(r"\W*([A-Za-z]+)", title)
    word = match.group(1).lower() if match else ""
    return next((name for name, words in GROUPS if word in words), "Changed")


def collect(repo, base, head, token):
    """Resolve the range and fetch its commits and the pull requests merged into it."""
    if base is None:
        latest = api_try(f"/repos/{repo}/releases/latest", token)
        if latest is None:
            sys.exit(f"No release found for {repo}: pass --from with a tag, branch or commit")
        base = latest["tag_name"]
    if head is None:
        head = api_get(f"/repos/{repo}", token)["default_branch"]
    span = f"/repos/{repo}/compare/{quote(base, safe='')}...{quote(head, safe='')}"
    commits, page = [], 1
    while True:
        batch = api_try(f"{span}?per_page=100&page={page}", token)
        if batch is None:
            sys.exit(f"Cannot compare {base} with {head} in {repo}: check that both exist")
        commits += batch["commits"]
        if not batch["commits"] or len(commits) >= batch["total_commits"]:
            break
        page += 1
    pulls = paged(f"/repos/{repo}/pulls?state=closed&sort=updated&direction=desc", token) if commits else []
    return {"repo": repo, "base": base, "head": head, "commits": commits, "pulls": pulls}


def mainline(commits):
    """Follow first parents back from the newest commit, which skips commits inside merged branches."""
    by_sha = {c["sha"]: c for c in commits}
    line, commit = [], commits[-1] if commits else None
    while commit:
        line.append(commit)
        parents = commit.get("parents") or []
        commit = by_sha.get(parents[0]["sha"]) if parents else None
    return line[::-1]


def _login(item):
    return (item.get("author") or {}).get("login") or item["commit"]["author"]["name"]


def build_notes(data):
    merged = {p["merge_commit_sha"]: p for p in data["pulls"] if p.get("merged_at")}
    entries = []
    for c in mainline(data["commits"]):
        pull = merged.get(c["sha"])
        if pull:
            entries.append({"title": pull["title"].strip(), "pull": pull["number"],
                            "author": (pull.get("user") or {}).get("login") or "ghost",
                            "url": pull["html_url"]})
        else:
            entries.append({"title": c["commit"]["message"].split("\n", 1)[0].strip(), "pull": None,
                            "sha": c["sha"][:7], "author": _login(c), "url": c["html_url"]})
    groups = {name: [] for name in ORDER}
    for e in entries:
        groups[group_of(e["title"])].append(e)
    return {
        "repo": data["repo"],
        "from": data["base"],
        "to": data["head"],
        "commits": len(data["commits"]),
        "pull_requests": sum(e["pull"] is not None for e in entries),
        "groups": {name: items for name, items in groups.items() if items},
        "contributors": sorted({e["author"] for e in entries} | {_login(c) for c in data["commits"]}, key=str.lower),
        "compare_url": f"https://github.com/{data['repo']}/compare/"
                       f"{quote(data['base'], safe='/')}...{quote(data['head'], safe='/')}",
    }


def _ref(e):
    return f"#{e['pull']}" if e["pull"] else e["sha"]


def render_text(n):
    out = [f"{n['repo']} | {n['from']} to {n['to']}",
           f"Commits {n['commits']} | Merged pull requests {n['pull_requests']}"]
    if not n["groups"]:
        return "\n".join(out + ["", "No changes in this range."])
    for name, items in n["groups"].items():
        out += ["", name] + [f"  {e['title']} ({_ref(e)}, {e['author']})" for e in items]
    return "\n".join(out + ["", "Contributors: " + ", ".join(n["contributors"])])


def render_markdown(n):
    if not n["groups"]:
        return f"No changes between {n['from']} and {n['to']}.\n"
    parts = [f"### {name}\n\n" + "\n".join(f"- {e['title']} ([{_ref(e)}]({e['url']}))" for e in items)
             for name, items in n["groups"].items()]
    return "\n\n".join(parts) + f"\n\n**Full changelog**: {n['compare_url']}\n"


def main():
    p = argparse.ArgumentParser(description="Draft release notes from merged pull requests and commits.")
    p.add_argument("repo", help="owner/name, e.g. octocat/Hello-World")
    p.add_argument("--from", dest="base", metavar="REF", help="start tag, branch or commit (default: latest release)")
    p.add_argument("--to", dest="head", metavar="REF", help="end tag, branch or commit (default: default branch)")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--markdown", action="store_true", help="print Markdown ready for a GitHub Release")
    out.add_argument("--json", action="store_true", help="print the result as JSON")
    args = p.parse_args()
    if args.repo.count("/") != 1 or args.repo.strip("/") != args.repo:
        p.error("repo must be in the form owner/name")

    notes = build_notes(collect(args.repo, args.base, args.head, os.environ.get("GITHUB_TOKEN")))
    if args.json:
        print(json.dumps(notes, indent=2))
    elif args.markdown:
        print(render_markdown(notes))
    else:
        print(render_text(notes))


if __name__ == "__main__":
    main()
