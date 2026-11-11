# github-api-tools

Small command-line tools built on the GitHub REST API. Python standard library only, no dependencies.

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

### API endpoints used

- `GET /repos/{owner}/{repo}`
- `GET /repos/{owner}/{repo}/languages`
- `GET /repos/{owner}/{repo}/commits`
- `GET /repos/{owner}/{repo}/releases`

## Authentication

Public repositories work without a token, within GitHub's anonymous limit of 60 requests per hour. For private repositories or a higher limit, create a fine-grained personal access token (**Settings > Developer settings > Personal access tokens**) with read-only access and pass it in the environment:

```bash
export GITHUB_TOKEN=<token>
```

Never put the token in the code.

## Requirements

Python 3.9+

## License

MIT
