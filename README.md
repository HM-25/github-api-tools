# github-api-tools

[![tests](https://github.com/HM-25/github-api-tools/actions/workflows/tests.yml/badge.svg)](https://github.com/HM-25/github-api-tools/actions/workflows/tests.yml)

Small command-line tools built on the GitHub REST API. Python standard library only, no dependencies.

| Tool | What it does |
|---|---|
| [`repo_stats.py`](#repo_statspy) | Summarises one repository: basics, languages, commit activity, contributors, releases |
| [`user_stats.py`](#user_statspy) | Summarises a user's public repositories: originals vs forks, stars, languages, activity |
| [`repo_health.py`](#repo_healthpy) | Checks one repository, or every repository of a user or organization, for README, licence, security policy, CI and more |

## repo_stats.py

Summarises any GitHub repository:

- stars, forks, open issues, licence, default branch, created and last push dates
- language mix in percent
- commits per month for the last N months
- top contributors in that window
- latest releases

Output as plain text (default), Markdown (`--markdown`) or JSON (`--json`).

```bash
python repo_stats.py owner/repo
python repo_stats.py owner/repo --months 6 --markdown > STATS.md
python repo_stats.py owner/repo --json
```

Example:

```
HM-25/walk-radio | Personal audio walk guide built locally: OpenStreetMap + Wikipedia + Gemma 3 (Ollama) + Piper TTS. No GPU, no cloud.

Stars 0 | Forks 0 | Open issues 0 | Licence MIT
Default branch main | Created 2026-10-08 | Last push 2026-11-09

Languages: Python 100.0%

Commits in the last 3 months: 15
  2026-10  #################### 8
  2026-11  ##################   7

Top contributors: HM-25 (15)
```

Empty repositories (no commits yet) are reported with 0 commits instead of an error.

### API endpoints used

- `GET /repos/{owner}/{repo}`
- `GET /repos/{owner}/{repo}/languages`
- `GET /repos/{owner}/{repo}/commits`
- `GET /repos/{owner}/{repo}/releases`

## user_stats.py

Summarises a user's public repositories:

- followers, following and account age
- public repositories, split into original work and forks
- stars and forks received on original repositories
- most used languages (primary language per original repository)
- most starred and most recently pushed repositories

Output as plain text (default), Markdown (`--markdown`) or JSON (`--json`). `--top N` sets how many repositories and languages are listed (default 5).

```bash
python user_stats.py octocat
python user_stats.py octocat --top 10 --markdown > PROFILE.md
python user_stats.py octocat --json
```

Example:

```
HM-25 (Mirza)
ITSM Consultant & Developer at Omnicom, s.r.o. | GLPI, Xurrent & ITSM tooling for enterprise and government clients.

Followers 0 | Following 0 | Member since 2023-06-21
Public repos 7 (4 original, 3 forked) | Stars received 2 | Forks received 2

Languages: Python (1), Visual Basic 6.0 (1)

Most starred: OSSTMM-3 (2)

Recently pushed: walk-radio (2026-11-09), glpi_bugz (2026-11-09), OMNICOM-Digital.github.io (2026-11-04)
```

### API endpoints used

- `GET /users/{username}`
- `GET /users/{username}/repos`

## repo_health.py

Checks a repository, or every repository of a user or organization, for the basics and shows what is missing:

| Check | Passes when |
|---|---|
| README | a README exists in the root, `.github/` or `docs/` |
| LICENSE | GitHub detects a licence, or a LICENSE / COPYING file exists |
| SECURITY.md | a security policy exists in the root, `.github/` or `docs/` |
| CONTRIBUTING | contribution guidelines exist in the root, `.github/` or `docs/` |
| .gitignore | a `.gitignore` exists in the root |
| CI workflows | `.github/workflows/` exists |
| Description | the repository has a description |
| Recent release | the latest GitHub Release is at most `--release-days` old (default 365) |
| Recent activity | the last push is at most `--stale-days` old (default 365) |

Each repository gets a score (the share of checks passed), listed worst first, with a summary of what is missing most often. Forks and archived repositories are skipped unless you pass `--include-forks` or `--include-archived`.

```bash
python repo_health.py owner/repo --details
python repo_health.py some-org
python repo_health.py some-org --markdown > HEALTH.md
python repo_health.py some-org --json
python repo_health.py some-org --fail-under 80   # exit 1 if any repository scores below 80
```

`--fail-under` makes it usable as a CI step, for example a scheduled workflow that fails when a repository loses its security policy.

Example:

```
HM-25/walk-radio   56%  missing: SECURITY.md, CONTRIBUTING, CI workflows, Recent release
    OK  README
    OK  LICENSE
    --  SECURITY.md
    --  CONTRIBUTING
    OK  .gitignore
    --  CI workflows
    OK  Description
    --  Recent release
    OK  Recent activity

1 repository, average score 56%
Most often missing: SECURITY.md (1), CONTRIBUTING (1), CI workflows (1), Recent release (1)
```

### API endpoints used

- `GET /repos/{owner}/{repo}` (single repository)
- `GET /users/{username}`, then `GET /users/{username}/repos` or `GET /orgs/{org}/repos`
- `GET /repos/{owner}/{repo}/contents` and `.../contents/{folder}` for `.github` and `docs`
- `GET /repos/{owner}/{repo}/releases/latest`

It needs 2 to 4 requests per repository, so a token is recommended for organizations with more than about 15 repositories.

## Authentication

Public repositories work without a token, within GitHub's anonymous limit of 60 requests per hour. For private repositories or a higher limit, create a fine-grained personal access token (**Settings > Developer settings > Personal access tokens**) with read-only access and pass it in the environment:

```bash
export GITHUB_TOKEN=<token>
```

Never put the token in the code.

## Tests

The tests run offline: the GitHub API is replaced by fixtures, so no token or network is needed.

```bash
python -m unittest discover -s tests -v
```

They also run on every push and pull request through GitHub Actions (Python 3.10, 3.12 and 3.14).

## Requirements

Python 3.10+

## License

MIT
