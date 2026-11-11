# worklog-stats

Small command-line tool that summarises a daily work log repository through the GitHub REST API.

It reads the commit history and the monthly log files of a repository and prints:

- days logged in total and per month
- number of log commits
- first and last logged day
- longest and current streak of consecutive workdays (Mon to Fri)

Output as plain text (default), Markdown (`--markdown`) or JSON (`--json`).

## Requirements

- Python 3.9+
- No third-party packages (standard library only)
- A GitHub token with read access to the log repository (needed for private repos)

## Usage

```bash
export GITHUB_TOKEN=<fine-grained token, Contents: read-only>
python worklog_stats.py <owner>/<repo>
python worklog_stats.py <owner>/<repo> --markdown > STATS.md
python worklog_stats.py <owner>/<repo> --json
```

Example output:

```
Work log stats for owner/work-log

Days logged:     5
Log commits:     5
First / last:    2026-10-02 | 2026-10-20
Longest streak:  3 workdays
Current streak:  0 workdays

Per month:
  2026-10  #################### 5
```

## Expected repository layout

```
logs/
└── <year>/
    └── <year>-<month>.md
```

Each logged day is a level-2 heading such as `## Mon 5 Oct 2026`. Log commits are recognised by messages that start with `Log YYYY-MM-DD`.

## Token

Create a fine-grained personal access token at **Settings > Developer settings > Personal access tokens**, limited to the log repository with **Contents: Read-only**. Keep it in an environment variable, never in the code.

## API endpoints used

- `GET /repos/{owner}/{repo}/commits`
- `GET /repos/{owner}/{repo}/contents/{path}`

## License

MIT
