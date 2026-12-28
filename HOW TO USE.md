# How to use

A short guide for Windows, no programming needed. The tools only read from GitHub, they never change anything there.

## 1. Get the tools (once per PC)

Open **PowerShell** from the Start menu, not as administrator, and check that Python is installed:

```powershell
python --version
```

You need Python 3.10 or newer. If you get an error, or the Microsoft Store opens, install it, then close PowerShell and open it again:

```powershell
winget install Python.Python.3.13
```

Download and unpack the tools:

```powershell
cd $HOME
Invoke-WebRequest https://github.com/HM-25/github-api-tools/archive/refs/tags/1.1.0.zip -OutFile tools.zip
Expand-Archive tools.zip -DestinationPath . -Force
```

They are now in the folder `github-api-tools-1.1.0` in your user folder. You only do this again on another PC or for a new version. For a new version, replace `1.1.0` with its number from the [releases page](https://github.com/HM-25/github-api-tools/releases).

## 2. Run a tool (every time)

Open PowerShell and go to the folder first:

```powershell
cd $HOME\github-api-tools-1.1.0
```

Then run the tool you need. Replace `some-org`, `some-user` and `owner/repo` with real names from GitHub.

| I want to | Command |
|---|---|
| check all repositories of an organization or user | `python repo_health.py some-org` |
| see every check for one repository | `python repo_health.py owner/repo --details` |
| see numbers about one repository | `python repo_stats.py owner/repo` |
| see numbers about a user | `python user_stats.py some-user` |
| list new releases since a date | `python release_watch.py owner/repo --since 2026-10-01` |
| draft release notes between two versions | `python release_notes.py owner/repo --from 1.0.0 --to 1.1.0` |
| list a user's recent repositories | `python profile_readme.py some-user` |

Add `--help` to any tool to see all its options, for example `python repo_health.py --help`.

## 3. Read the health check

```
some-org/website   44%  missing: SECURITY.md, CONTRIBUTING, .gitignore, CI workflows, Recent release
some-org/app       78%  missing: CONTRIBUTING, CI workflows

2 repositories, average score 61%
Most often missing: CONTRIBUTING (2), CI workflows (2), SECURITY.md (1), .gitignore (1), Recent release (1)
```

- The repository with the lowest score is at the top.
- The score is the share of 9 checks that passed. The [README](README.md#repo_healthpy) lists them.
- It checks that the basics exist. It does not check the quality or security of the code.

## If something goes wrong

| Message | What to do |
|---|---|
| `Cannot find path ... github-api-tools-1.1.0` | The tools are not on this PC yet, do step 1 |
| `can't open file ... No such file or directory` | You are in the wrong folder, run the `cd` line from step 2 |
| `GitHub API rate limit reached` | Without a token GitHub allows 60 requests per hour. Wait until the time shown, or use a token |
| `Not Found` | Check the spelling. Private repositories need a token |

To use a token, create a read-only one (see [Authentication](README.md#authentication)) and set it before you run a tool. It is forgotten when you close PowerShell:

```powershell
$env:GITHUB_TOKEN = "<token>"
```
