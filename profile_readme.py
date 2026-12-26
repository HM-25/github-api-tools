#!/usr/bin/env python3
"""profile_readme: keep a section of a profile README up to date with recent repositories.

Only the text between these two markers is replaced, the rest of the file stays
as it is:

    <!-- repos:start -->
    <!-- repos:end -->

Usage:
    python profile_readme.py octocat                      # print the section
    python profile_readme.py octocat --write README.md    # update the file
    python profile_readme.py octocat --check README.md    # exit 1 if it is out of date
"""

import argparse
import json
import os
import sys

from user_stats import collect

START, END = "<!-- repos:start -->", "<!-- repos:end -->"


def build_section(profile, repos, top=5, exclude=()):
    """The most recently pushed original repositories, without forks, archived or excluded ones."""
    skip = {name.lower() for name in exclude} | {profile["login"].lower()}  # the profile repo itself
    own = [r for r in repos if not r.get("fork") and not r.get("archived") and r["name"].lower() not in skip]
    own.sort(key=lambda r: r.get("pushed_at") or "", reverse=True)
    return [{
        "repo": r["name"],
        "url": r["html_url"],
        "description": (r.get("description") or "").strip(),
        "language": r.get("language"),
        "stars": r["stargazers_count"],
        "pushed": (r.get("pushed_at") or "")[:10],
    } for r in own[:top]]


def render_text(items):
    if not items:
        return "No repositories to list."
    width = max(len(i["repo"]) for i in items)
    return "\n".join(f"{i['repo']:<{width}}  {i['pushed']}  {i['language'] or 'n/a'}" for i in items)


def render_markdown(items):
    if not items:
        return "No public repositories yet."
    rows = [f"| [{i['repo']}]({i['url']}) | {i['description'].replace('|', chr(92) + '|')} | "
            f"{i['language'] or ''} | {i['pushed']} |" for i in items]
    return "\n".join(["| Repository | About | Language | Last push |", "|---|---|---|---|"] + rows)


def replace_section(text, section):
    """Swap the text between the markers. Raises ValueError unless there is exactly one pair."""
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        raise ValueError(f"expected one {START} followed by one {END}")
    before, rest = text.split(START)
    return f"{before}{START}\n{section}\n{END}{rest.split(END)[1]}"


def main():
    p = argparse.ArgumentParser(description="Keep a section of a profile README up to date with recent repositories.")
    p.add_argument("user", help="GitHub username, e.g. octocat")
    p.add_argument("--top", type=int, default=5, help="how many repositories to list (default 5)")
    p.add_argument("--exclude", action="append", default=[], metavar="REPO", help="leave out a repository (repeatable)")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--write", metavar="FILE", help="replace the section between the markers in FILE")
    out.add_argument("--check", metavar="FILE", help="exit with status 1 if FILE is out of date, without changing it")
    out.add_argument("--markdown", action="store_true", help="print the Markdown section")
    out.add_argument("--json", action="store_true", help="print the repositories as JSON")
    args = p.parse_args()
    if "/" in args.user:
        p.error("user must be a username, not owner/repo")
    if not 1 <= args.top <= 50:
        p.error("--top must be 1..50")

    items = build_section(*collect(args.user, os.environ.get("GITHUB_TOKEN")), top=args.top, exclude=args.exclude)
    path = args.write or args.check
    if not path:
        print(json.dumps(items, indent=2) if args.json
              else render_markdown(items) if args.markdown else render_text(items))
        return
    try:
        with open(path, encoding="utf-8", newline="") as f:
            old = f.read()
        new = replace_section(old, render_markdown(items))
    except (OSError, ValueError) as e:
        sys.exit(f"Cannot update {path}: {e}")
    if new == old:
        print(f"{path} is up to date")
    elif args.check:
        sys.exit(f"{path} is out of date")
    else:
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(new)
        print(f"{path} updated")


if __name__ == "__main__":
    main()
