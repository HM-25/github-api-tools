# github-api-tools

[![tests](https://github.com/HM-25/github-api-tools/actions/workflows/tests.yml/badge.svg)](https://github.com/HM-25/github-api-tools/actions/workflows/tests.yml)

Small command-line tools built on the GitHub REST API. Python standard library only, no dependencies.

| Tool | What it does |
|---|---|
| [`repo_stats.py`](#repo_statspy) | Summarises one repository: basics, languages, commit activity, contributors, releases |
| [`user_stats.py`](#user_statspy) | Summarises a user's public repositories: originals vs forks, stars, languages, activity |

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
