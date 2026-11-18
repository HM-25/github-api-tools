#!/usr/bin/env python3
"""user_stats: summarise a GitHub user's public repositories through the GitHub REST API.

Prints the profile basics, how many repositories are original work and how many
are forks, total stars and forks, the most used languages, the most starred
repositories and the most recently pushed ones.

Usage:
    python user_stats.py octocat
    python user_stats.py octocat --top 10 --markdown > PROFILE.md
    python user_stats.py octocat --json
"""

import argparse
import json
import os
from collections import Counter

from repo_stats import api_get, paged


def collect(user, token):
    profile = api_get(f"/users/{user}", token)
    repos = paged(f"/users/{user}/repos?type=owner&sort=pushed", token)
    return profile, repos


def build_stats(profile, repos, top=5):
    own = [r for r in repos if not r.get("fork")]
    languages = Counter(r["language"] for r in own if r.get("language"))
    starred = [r for r in own if r["stargazers_count"] > 0]
    by_stars = sorted(starred, key=lambda r: (-r["stargazers_count"], r["name"].lower()))
    by_push = sorted(repos, key=lambda r: r.get("pushed_at") or "", reverse=True)
    return {
        "user": profile["login"],
        "name": profile.get("name"),
        "bio": profile.get("bio"),
        "followers": profile.get("followers", 0),
        "following": profile.get("following", 0),
        "member_since": (profile.get("created_at") or "")[:10],
        "public_repos": len(repos),
        "original_repos": len(own),
        "forks_of_others": len(repos) - len(own),
        "stars_received": sum(r["stargazers_count"] for r in own),
        "forks_received": sum(r["forks_count"] for r in own),
        "languages": languages.most_common(top),
        "most_starred": [{"repo": r["name"], "stars": r["stargazers_count"]} for r in by_stars[:top]],
        "recently_pushed": [{"repo": r["name"], "pushed": (r.get("pushed_at") or "")[:10]} for r in by_push[:top]],
    }


def render_text(s):
    title = s["user"] + (f" ({s['name']})" if s["name"] else "")
    out = [title]
    if s["bio"]:
        out.append(s["bio"])
    out += ["",
            f"Followers {s['followers']} | Following {s['following']} | Member since {s['member_since']}",
            f"Public repos {s['public_repos']} ({s['original_repos']} original, {s['forks_of_others']} forked)"
            f" | Stars received {s['stars_received']} | Forks received {s['forks_received']}"]
    if s["languages"]:
        out += ["", "Languages: " + ", ".join(f"{lang} ({n})" for lang, n in s["languages"])]
    if s["most_starred"]:
        out += ["", "Most starred: " + ", ".join(f"{r['repo']} ({r['stars']})" for r in s["most_starred"])]
    if s["recently_pushed"]:
        out += ["", "Recently pushed: " + ", ".join(f"{r['repo']} ({r['pushed']})" for r in s["recently_pushed"])]
    return "\n".join(out)


def render_markdown(s):
    langs = ", ".join(f"{lang} ({n})" for lang, n in s["languages"]) or "n/a"
    md = (f"# {s['user']}\n\n{s['bio'] or ''}\n\n"
          f"| Metric | Value |\n|---|---|\n"
          f"| Followers | {s['followers']} |\n| Member since | {s['member_since']} |\n"
          f"| Public repos | {s['public_repos']} ({s['original_repos']} original, {s['forks_of_others']} forked) |\n"
          f"| Stars received | {s['stars_received']} |\n| Forks received | {s['forks_received']} |\n"
          f"| Languages | {langs} |\n")
    if s["most_starred"]:
        md += "\n## Most starred\n\n" + "\n".join(f"- {r['repo']} ({r['stars']})" for r in s["most_starred"]) + "\n"
    if s["recently_pushed"]:
        md += "\n## Recently pushed\n\n" + "\n".join(f"- {r['repo']} ({r['pushed']})" for r in s["recently_pushed"]) + "\n"
    return md


def main():
    p = argparse.ArgumentParser(description="Summarise a GitHub user's public repositories via the GitHub REST API.")
    p.add_argument("user", help="GitHub username, e.g. octocat")
    p.add_argument("--top", type=int, default=5, help="how many repos and languages to list (default 5)")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--markdown", action="store_true", help="print a Markdown summary")
    out.add_argument("--json", action="store_true", help="print raw stats as JSON")
    args = p.parse_args()
    if "/" in args.user:
        p.error("user must be a username, not owner/repo (use repo_stats.py for repositories)")
    if not 1 <= args.top <= 50:
        p.error("--top must be 1..50")

    stats = build_stats(*collect(args.user, os.environ.get("GITHUB_TOKEN")), top=args.top)
    if args.json:
        print(json.dumps(stats, indent=2))
    elif args.markdown:
        print(render_markdown(stats))
    else:
        print(render_text(stats))


if __name__ == "__main__":
    main()
