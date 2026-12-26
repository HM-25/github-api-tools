#!/usr/bin/env python3
"""release_watch: list new releases of the repositories you follow since the last check.

The first check of a repository only records its latest release. Every later
check lists what was published since then. Releases whose title or notes mention
a security fix are marked.

Usage:
    python release_watch.py glpi-project/glpi pluginsGLPI/fields
    python release_watch.py --file repos.txt
    python release_watch.py --file repos.txt --since 2026-11-01   # ignore the saved state
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime

from repo_health import api_try

STATE_FILE = ".release_watch.json"
SECURITY = re.compile(r"\b(security|vulnerabilit(?:y|ies)|CVE-\d{4}-\d+|GHSA(?:-\w{4}){3})\b", re.IGNORECASE)
REPO = re.compile(r"[\w.-]+/[\w.-]+")


def parse_repo_list(text):
    """One owner/repo per line. Blank lines and anything after # are ignored."""
    lines = (line.split("#", 1)[0].strip() for line in text.splitlines())
    return [line for line in lines if line]


def unique(repos):
    """Drop repeated repositories, ignoring case, and keep the order."""
    seen = {}
    for repo in repos:
        seen.setdefault(repo.lower(), repo)
    return list(seen.values())


def load_state(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        state = json.load(f)
    if not isinstance(state, dict):
        raise ValueError("expected a JSON object")
    if not all(isinstance(date, str) for date in state.values()):
        raise ValueError("expected a date for every repository")
    return state


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def collect(repos, token):
    """The 100 most recent releases per repository, or None if it cannot be found."""
    return {repo: api_try(f"/repos/{repo}/releases?per_page=100", token) for repo in repos}


def build_report(data, state, since=None, prereleases=False):
    """Compare releases with the saved state (or a fixed date) and list the new ones."""
    report = []
    for repo, releases in data.items():
        if releases is None:
            report.append({"repo": repo, "status": "not found", "latest": None, "new": []})
            continue
        published = [r for r in releases if r.get("published_at") and not r.get("draft")
                     and (prereleases or not r.get("prerelease"))]
        published.sort(key=lambda r: r["published_at"], reverse=True)
        items = [{
            "tag": r["tag_name"],
            "name": r.get("name") or r["tag_name"],
            "published_at": r["published_at"],
            "prerelease": bool(r.get("prerelease")),
            "security": bool(SECURITY.search(f"{r.get('name') or ''}\n{r.get('body') or ''}")),
            "url": r["html_url"],
        } for r in published]
        seen = since if since is not None else state.get(repo.lower())
        # ISO 8601 timestamps in UTC sort the same way as the dates they stand for.
        new = [r for r in items if r["published_at"] > seen] if seen is not None else []
        status = "first check" if seen is None else "new" if new else "up to date"
        report.append({"repo": repo, "status": status, "latest": items[0] if items else None, "new": new})
    return report


def next_state(state, report):
    """The state to save: the newest known release per repository. Nothing already saved is lost."""
    state = dict(state)
    for r in report:
        if r["status"] == "not found":
            continue
        key = r["repo"].lower()
        # "" sorts before every date, so the first release of a repository without any counts as new.
        state[key] = max(state.get(key, ""), r["latest"]["published_at"] if r["latest"] else "")
    return state


def _tags(release):
    tags = [t for t in ("security", "prerelease") if release[t]]
    return f" [{', '.join(tags)}]" if tags else ""


def _status(r):
    if r["status"] == "not found":
        return "not found (wrong name, or private without a token)"
    latest = f"latest {r['latest']['tag']} ({r['latest']['published_at'][:10]})" if r["latest"] else "no releases"
    return f"{r['status']}, {latest}"


def render_text(report):
    out = []
    for r in report:
        if not r["new"]:
            continue
        out.append(f"{r['repo']}: {len(r['new'])} new")
        for rel in r["new"]:
            out += [f"  {rel['published_at'][:10]}  {rel['tag']}{_tags(rel)}", f"              {rel['url']}"]
        out.append("")
    out += [f"{r['repo']}: {_status(r)}" for r in report if not r["new"]]
    total = sum(len(r["new"]) for r in report)
    if out and out[-1]:
        out.append("")
    out.append(f"New releases: {total} | Repositories checked: {len(report)}")
    return "\n".join(out)


def render_markdown(report):
    md = "# New releases\n\n"
    rows = [f"| {r['repo']} | [{rel['tag']}]({rel['url']}) | {rel['published_at'][:10]} | "
            f"{'**yes**' if rel['security'] else 'no'} |" for r in report for rel in r["new"]]
    if rows:
        md += "| Repository | Release | Date | Mentions security |\n|---|---|---|---|\n" + "\n".join(rows) + "\n"
    else:
        md += "No new releases.\n"
    rest = [f"- {r['repo']}: {_status(r)}" for r in report if not r["new"]]
    if rest:
        md += "\n## Nothing new\n\n" + "\n".join(rest) + "\n"
    return md


def main():
    p = argparse.ArgumentParser(description="List new releases of the repositories you follow since the last check.")
    p.add_argument("repos", nargs="*", metavar="owner/repo", help="repositories to check")
    p.add_argument("--file", help="text file with one owner/repo per line, # starts a comment")
    p.add_argument("--state", default=STATE_FILE, help=f"where the last check is saved (default {STATE_FILE})")
    p.add_argument("--since", metavar="YYYY-MM-DD",
                   help="list releases published on or after this date; the saved state is not used or changed")
    p.add_argument("--no-save", action="store_true", help="compare with the saved state without updating it")
    p.add_argument("--prereleases", action="store_true", help="include prereleases (skipped by default)")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--markdown", action="store_true", help="print a Markdown table")
    out.add_argument("--json", action="store_true", help="print the results as JSON")
    args = p.parse_args()

    repos = list(args.repos)
    if args.file:
        try:
            with open(args.file, encoding="utf-8-sig") as f:  # Windows editors may add a BOM
                repos += parse_repo_list(f.read())
        except (OSError, ValueError) as e:
            p.error(f"cannot read {args.file} as UTF-8 text: {e}")
    repos = unique(repos)
    if not repos:
        p.error("give at least one owner/repo, or --file")
    for repo in repos:
        if not REPO.fullmatch(repo):
            p.error(f"not in the form owner/repo: {repo}")
    since = None
    if args.since:
        try:
            since = datetime.strptime(args.since, "%Y-%m-%d").strftime("%Y-%m-%d")
        except ValueError:
            p.error("--since must be a date like 2026-11-01")

    state = {}
    if since is None:
        try:
            state = load_state(args.state)
        except (OSError, ValueError) as e:
            sys.exit(f"Cannot read the saved state in {args.state}: {e}")

    report = build_report(collect(repos, os.environ.get("GITHUB_TOKEN")), state, since, args.prereleases)
    if args.json:
        print(json.dumps(report, indent=2))
    elif args.markdown:
        print(render_markdown(report))
    else:
        print(render_text(report))

    # Saved last, so a failed run never hides a release.
    if since is None and not args.no_save:
        try:
            save_state(args.state, next_state(state, report))
        except OSError as e:
            sys.exit(f"Cannot save the state in {args.state}: {e}")


if __name__ == "__main__":
    main()
