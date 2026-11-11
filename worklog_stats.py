#!/usr/bin/env python3
"""worklog-stats: summarise a daily work log repository through the GitHub REST API.

Reads the commit history and the monthly log files of a repository laid out as
logs/<year>/<year>-<month>.md (one "## <weekday> <day> <month> <year>" heading per
logged day) and prints days logged per month, total log commits and streaks.

Usage:
    export GITHUB_TOKEN=<fine-grained token with read access to the repo>
    python worklog_stats.py HM-25/work-log
    python worklog_stats.py HM-25/work-log --markdown > STATS.md
"""

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import date, timedelta

API = "https://api.github.com"
LOG_COMMIT = re.compile(r"^Log (\d{4}-\d{2}-\d{2})\b")
DAY_HEADING = re.compile(r"^## \w{3} (\d{1,2}) (\w{3}) (\d{4})", re.MULTILINE)
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def api_get(path, token):
    req = urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "worklog-stats",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    try:
        with urllib.request.urlopen(req) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        sys.exit(f"GitHub API error {e.code} on {path}: {e.reason}")


def log_commit_dates(repo, token):
    """Dates from commit messages like 'Log 2026-10-05: ...'."""
    dates, page = set(), 1
    while True:
        batch = api_get(f"/repos/{repo}/commits?per_page=100&page={page}", token)
        for c in batch:
            m = LOG_COMMIT.match(c["commit"]["message"])
            if m:
                dates.add(date.fromisoformat(m.group(1)))
        if len(batch) < 100:
            return dates
        page += 1


def logged_days(repo, token):
    """Dates of every '## <weekday> <d> <Mon> <yyyy>' heading in logs/*/*.md."""
    days = set()
    for year_dir in api_get(f"/repos/{repo}/contents/logs", token):
        if year_dir["type"] != "dir":
            continue
        for f in api_get(f"/repos/{repo}/contents/{year_dir['path']}", token):
            if not f["name"].endswith(".md"):
                continue
            blob = api_get(f"/repos/{repo}/contents/{f['path']}", token)
            text = base64.b64decode(blob["content"]).decode("utf-8")
            days |= parse_days(text)
    return days


def parse_days(text):
    return {date(int(y), MONTHS[mon], int(d))
            for d, mon, y in DAY_HEADING.findall(text) if mon in MONTHS}


def workday_streaks(days):
    """Longest and current streak of consecutive workdays (Mon to Fri) with a log."""
    if not days:
        return 0, 0
    longest = run = 0
    prev = None
    for d in sorted(days):
        if prev and next_workday(prev) == d:
            run += 1
        else:
            run = 1
        longest = max(longest, run)
        prev = d
    current = run if next_workday(prev) >= date.today() else 0
    return longest, current


def next_workday(d):
    d += timedelta(days=1)
    while d.weekday() >= 5:
        d += timedelta(days=1)
    return d


def build_stats(days, commit_dates):
    per_month = Counter(d.strftime("%Y-%m") for d in days)
    longest, current = workday_streaks(days)
    return {
        "days_logged": len(days),
        "log_commits": len(commit_dates),
        "first_day": min(days).isoformat() if days else None,
        "last_day": max(days).isoformat() if days else None,
        "longest_streak": longest,
        "current_streak": current,
        "per_month": dict(sorted(per_month.items())),
        "per_weekday": dict(Counter(d.strftime("%a") for d in sorted(days, key=lambda x: x.weekday()))),
    }


def render_text(repo, s):
    lines = [f"Work log stats for {repo}", ""]
    lines += [f"Days logged:     {s['days_logged']}",
              f"Log commits:     {s['log_commits']}",
              f"First / last:    {s['first_day']} | {s['last_day']}",
              f"Longest streak:  {s['longest_streak']} workdays",
              f"Current streak:  {s['current_streak']} workdays", "", "Per month:"]
    top = max(s["per_month"].values(), default=1)
    for month, n in s["per_month"].items():
        lines.append(f"  {month}  {'#' * round(20 * n / top):<20} {n}")
    return "\n".join(lines)


def render_markdown(repo, s):
    rows = "\n".join(f"| {m} | {n} |" for m, n in s["per_month"].items())
    return (f"# Work log stats\n\n`{repo}` | {s['first_day']} to {s['last_day']}\n\n"
            f"| Metric | Value |\n|---|---|\n"
            f"| Days logged | {s['days_logged']} |\n| Log commits | {s['log_commits']} |\n"
            f"| Longest streak | {s['longest_streak']} workdays |\n"
            f"| Current streak | {s['current_streak']} workdays |\n\n"
            f"| Month | Days |\n|---|---|\n{rows}\n")


def main():
    p = argparse.ArgumentParser(description="Summarise a daily work log repository via the GitHub API.")
    p.add_argument("repo", help="owner/name, e.g. HM-25/work-log")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--markdown", action="store_true", help="print a Markdown summary")
    out.add_argument("--json", action="store_true", help="print raw stats as JSON")
    args = p.parse_args()

    token = os.environ.get("GITHUB_TOKEN")
    stats = build_stats(logged_days(args.repo, token), log_commit_dates(args.repo, token))
    if args.json:
        print(json.dumps(stats, indent=2))
    elif args.markdown:
        print(render_markdown(args.repo, stats))
    else:
        print(render_text(args.repo, stats))


if __name__ == "__main__":
    main()
