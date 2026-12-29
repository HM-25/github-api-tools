# glpi-plugin-audit

[![tests](https://github.com/HM-25/glpi-plugin-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/HM-25/glpi-plugin-audit/actions/workflows/tests.yml)

**Is your GLPI plugin ready for GLPI 11 and 12?** This tool reads the plugin, lists every line that uses something GLPI has removed, and says what to use instead. It also checks security, code quality, Git history and the GitHub repository itself.

```bash
python repo_audit.py owner/plugin --html report.html   # from GitHub
python repo_audit.py --path ../myplugin                # a folder on this computer
```

```
octocat/myplugin: C (79 of 100), security A (98 of 100)
1 error, 5 warnings, 9 info, 78 passed
GLPI 11: no problems found | GLPI 12: 2 problems

ERRORS: fix these first
  GLPI: breaks with a version the plugin claims to support  [glpi-broken]
      front/item.php:5: DBmysql::insertOrDie() is gone in GLPI 12, use DBmysql::insert()
      front/item.php:3: Html::displayRightError() is gone in GLPI 12
```

Or install it as a command that works in every folder, with [pipx](https://pipx.pypa.io):

```bash
pipx install https://github.com/HM-25/glpi-plugin-audit/archive/refs/heads/main.zip
glpi-plugin-audit --path .
```

- **382 removed and 57 deprecated** functions, classes and constants, taken from [GLPI's own changelog](https://github.com/glpi-project/glpi/blob/12.0/bugfixes/CHANGELOG.md), plus hooks, files, Twig filters and libraries
- Knows which versions `setup.php` allows: a problem there is an error, a problem in a newer version is a warning
- **Security review:** follows the input to every `add()`, `update()`, `delete()` and `find()` and asks if the rights, the entity and the item were checked first. See [what it looks for](#security-review-of-a-glpi-plugin)
- Skips code that only runs on older versions, for example behind `version_compare(GLPI_VERSION, ...)` or `method_exists()`
- Python standard library only, no other packages. It only reads, and never runs the plugin

It reads the code as text and does not start GLPI, so "no problems found" is a good sign, not a guarantee. Test the plugin on the new version before you release it. The GLPI 12 list follows the `12.0/bugfixes` branch of December 2026.

New to Python or GitHub tokens? [HOW TO USE](HOW%20TO%20USE.md) has every step for Windows. All rules and options are under [`repo_audit.py`](#repo_auditpy). They work for other projects too, the GLPI rules only apply to GLPI plugins.

## All tools

| Tool | What it does |
|---|---|
| [`repo_stats.py`](#repo_statspy) | Summarises one repository: basics, languages, commit activity, contributors, releases |
| [`user_stats.py`](#user_statspy) | Summarises a user's public repositories: originals vs forks, stars, languages, activity |
| [`repo_health.py`](#repo_healthpy) | Checks one repository, or every repository of a user or organization, for README, licence, security policy, CI and more |
| [`repo_audit.py`](#repo_auditpy) | Full audit of a repository: GitHub rules, workflow security, secrets, Git history, code standards and structure, vulnerable packages, GLPI and WordPress plugins. Grade A to F and a report for the browser |
| [`release_watch.py`](#release_watchpy) | Lists new releases of the repositories you follow since the last check, and marks security fixes |
| [`release_notes.py`](#release_notespy) | Drafts release notes from the pull requests and commits between two versions |
| [`profile_readme.py`](#profile_readmepy) | Keeps a section of a profile README up to date with recent repositories |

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
| README | a README exists in the root, `.github/` or `docs/`, or in `profile/` for a repository named `.github` |
| LICENSE | GitHub detects a licence, or a LICENSE / COPYING file exists |
| SECURITY.md | a security policy exists in the root, `.github/` or `docs/`, or is shared by the account |
| CONTRIBUTING | contribution guidelines exist in the root, `.github/` or `docs/`, or are shared by the account |
| .gitignore | a `.gitignore` exists in the root |
| CI workflows | `.github/workflows/` exists |
| Description | the repository has a description |
| Recent release | the latest GitHub Release is at most `--release-days` old (default 365) |
| Recent activity | the last push is at most `--stale-days` old (default 365) |

An account can share SECURITY.md and CONTRIBUTING with all its repositories by putting them in a public repository named `.github`. GitHub shows them wherever a repository has no file of its own, so they count here too. `--details` marks them, for example `SECURITY.md (from some-org/.github)`.

Each repository gets a score (the share of checks passed), listed worst first, with a summary of what is missing most often. Forks and archived repositories are skipped unless you pass `--include-forks` or `--include-archived`.

```bash
python repo_health.py owner/repo --details
python repo_health.py some-org
python repo_health.py some-org --markdown > HEALTH.md
python repo_health.py some-org --json
python repo_health.py some-org --fail-under 80   # exit 1 if any repository scores below 80
```

`--fail-under` makes it usable as a CI step, for example a scheduled workflow that fails when a repository loses its security policy. This repository checks itself that way every Monday, see [`health.yml`](.github/workflows/health.yml).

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
- `GET /repos/{owner}/.github` and its contents, once per account, for shared files
- `GET /repos/{owner}/{repo}/releases/latest`

It needs 2 to 4 requests per repository, plus up to 4 per account for shared files, so a token is recommended for organizations with more than about 15 repositories.

## repo_audit.py

`repo_health.py` asks whether the basics exist. This one opens every file and goes as far as it can, with 208 rules:

| Area | Examples |
|---|---|
| GitHub community | README content, licence, security policy, templates, broken links in the documentation |
| Repository and history | branch protection, failing workflows, releases, commit messages, forgotten pull requests |
| GitHub Actions | script injection, `pull_request_target`, permissions, unpinned actions, printed secrets |
| Secrets and dangerous files | keys and tokens, passwords in the code, `.env` files, database dumps, hidden Unicode |
| Files | large and temporary files, merge conflicts, invalid JSON, names that fail on Windows, encoding, line endings |
| Code standards | PHP, JavaScript, TypeScript, shell, Docker, HTML: injection, `eval`, debug code, long files and lines, tests, linter |
| Python | shell and SQL injection, unsafe loading, swallowed errors, complexity, unused imports, naming |
| Dependencies | known vulnerabilities from GitHub's advisory database, missing lock files, open versions, unsafe sources |
| Code structure | complex and long functions, deep nesting, copied code, code in comments, swallowed errors |
| Input and protection | PHP input followed through variables into SQL, HTML, files, shell and redirects, certificates that are not checked, weak random numbers, debug mode |
| Git history | keys and credential files that were deleted, but are still in earlier commits (with `--deep`) |
| GLPI plugin | ready for GLPI 11 and 12, deprecated calls, leftovers, required functions, supported versions, rights check on every page, same version everywhere, classes in `src/`, HTML from Twig templates, every text can be translated |
| Human readable | leftovers of AI chats, credits for AI tools, comments that repeat the code, names that say nothing, nested `?:`, long conditions, emoji and pasted characters |
| GLPI plugin security | writes without a check, private notes, other entities, links that change data, addresses and classes from the input, plain text passwords |
| WordPress plugin | nonces, rights checks, prepared database calls, same version everywhere |

```bash
python repo_audit.py owner/repo
python repo_audit.py owner/repo --html report.html   # also write a report to open in a browser
python repo_audit.py owner/repo --deep               # also search every earlier commit (needs Git)
python repo_audit.py owner/repo --security           # only the rules about security
python repo_audit.py some-user --solo                # every repository, without the rules for teams
python repo_audit.py --path ../my-project            # a folder on this computer, without GitHub
python repo_audit.py --list-rules
```

`--json > before.json` and later `--compare before.json` show what was fixed and what is new.

With a token of your own account, `python repo_audit.py your-name` includes your private repositories. If the rate limit stops it, the finished repositories are still shown.

All steps on Windows, from installing Python to reading the report: [HOW TO USE](HOW%20TO%20USE.md).

`--all` shows every finding, `--fail-on error` makes it usable in a workflow, and `--markdown` and `--json` work as in the other tools.

Example:

```
octocat/app: B (86 of 100), security A (94 of 100)
0 errors, 6 warnings, 9 info, 81 passed

WARNINGS
  The default branch is not protected  [branch-protection]
      main is not protected
      Fix: Settings > Rules or Branches: require a pull request and passing checks before merging.
```

### Security review of a GLPI plugin

GLPI checks that someone is logged in. The rest is the job of the plugin: `add()`, `update()`, `delete()` and `find()` check no rights at all. These rules look for the mistakes that follow from it:

| Question | What is reported |
|---|---|
| May the user do this? | a write with input and no check before it, a check in only one branch, `can()` without using the answer, a check in a comment, `config` READ taken for an administrator |
| With this item? | only one side of a link is checked, a check with an empty id |
| In this entity? | lists without `getEntitiesRestrictCriteria()`, an entity from the input |
| What do they see? | private followups and tasks, names and values that are not escaped, values inside `<script>` |
| What can start it? | links that change data, pages without a session, a missing value that gives more rights |
| What leaves the server? | an address from the input, tokens in error messages, passwords saved as plain text |

A check counts only if it is on every way to the write: earlier, and not in another branch. Helpers of the plugin and the places that call a function are followed too.

```bash
python repo_audit.py --path ../myplugin --security --review-list review.md
```

`--review-list` writes a checklist with every page, write, read, `|raw` and outgoing request, and the line of the check that protects it. The audit can see that a check is missing, but not that it is the wrong one, so go through this list before you submit a plugin. No finding does not mean that a reviewer will find nothing.

### In a workflow, with results in the Security tab

Add this as `.github/workflows/audit.yml` to your plugin:

```yaml
name: audit
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
  security-events: write   # for the Security tab
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v5
      - uses: HM-25/glpi-plugin-audit@1.4.0
        with:
          security-tab: true
          fail-on: error
```

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | The folder to check |
| `security` | `false` | Check only security |
| `security-tab` | `false` | Send findings to **Security > Code scanning**, where each one points to its line. Free for public repositories, private ones need GitHub Code Security |
| `fail-on` | empty | Fail the job on `error`, `warning` or `info` |

The report is on the summary page of the run. Findings without a file, such as a missing README, are only there. The action checks the files in the workflow, not the settings on GitHub. With another tool, `--sarif FILE` writes the same findings as a file.

### Score and own rules

**Score:** the share of the rules that apply and pass, where an error weighs 10, a warning 3 and an info 1. A is 90 and up, B 80, C 70, D 60. Whatever the score: more than 10 warnings give a B at best, more than 20 or an open error a C, and three errors a D. The numbers count rules, not lines. The 93 rules about security also get a grade of their own.

**Own rules:** put a `.repo-audit.json` in the repository, or pass a file with `--rules`:

```json
{
  "disable": ["code-of-conduct"],
  "exclude": ["legacy/*"],
  "limits": {"line_length": 160}
}
```

To accept a single line, write `repo-audit: ignore[rule-id]` in a comment on it.

**What it cannot do:** it never runs the code, and most rules look for patterns. A finding is a reason to look, not proof, and an A does not mean that the code is free of bugs. Python is read as syntax, the other languages as text. Input is followed inside one function, not from one file to another. A found secret is never printed, only its place. Files over 1 MB are listed but not read.

It needs about 10 requests per repository, so without a token about 5 repositories per hour. Branch protection and security features are only complete with a token of an administrator.

### API endpoints used

- `GET /repos/{owner}/{repo}` and its `branches`, `rules/branches`, `tarball`, `git/trees`, `commits`, `actions/runs`, `releases`, `pulls`, `issues`
- `GET /repos/{owner}/.github` and its contents, once per account
- `GET /advisories`, for projects with a lock file or fixed versions
- `GET /user` and `GET /user/repos`, only with a token and an account name

## release_watch.py

Lists what was released in the repositories you follow since the last check. The first check of a repository only records its latest release, every later check lists what is new. Releases whose title or notes mention a security fix, a CVE or a GitHub advisory are marked `[security]`. That is a text match, so read the notes before relying on it.

```bash
python release_watch.py glpi-project/glpi pluginsGLPI/fields
python release_watch.py --file repos.txt
python release_watch.py --file repos.txt --since 2026-11-01 --markdown
```

`repos.txt` has one `owner/repo` per line, and `#` starts a comment.

- The last check is saved in `.release_watch.json` in the current folder, `--state FILE` changes that
- `--no-save` compares without updating the saved state
- `--since DATE` lists everything from that date on and leaves the saved state alone
- `--prereleases` includes prereleases, which are skipped by default

Example:

```
octocat/app: 2 new
  2026-12-05  1.0.9 [security]
              https://github.com/octocat/app/releases/tag/1.0.9
  2026-12-01  1.1.0
              https://github.com/octocat/app/releases/tag/1.1.0

octocat/library: up to date, latest 3.2.0 (2026-08-14)

New releases: 2 | Repositories checked: 2
```

Only GitHub Releases are seen, not plain tags. At most the 100 latest releases per repository are compared.

### API endpoints used

- `GET /repos/{owner}/{repo}/releases`

## release_notes.py

Drafts release notes for everything between two versions. Without `--from` it starts at the latest release, without `--to` it ends at the default branch.

- merged pull requests are listed once, without the commits inside them
- commits pushed directly to the branch are listed on their own
- entries are grouped into Security, Added, Changed, Fixed and Removed by the first word of the title

```bash
python release_notes.py owner/repo
python release_notes.py owner/repo --from 1.0.0 --to 1.1.0
python release_notes.py owner/repo --markdown > NOTES.md   # ready to paste into a GitHub Release
```

Example:

```
HM-25/glpi-plugin-audit | b31d1a7 to main
Commits 4 | Merged pull requests 1

Added
  Add repo_health.py: repository and organization health checks (#1, HM-25)

Changed
  README: document user_stats.py, tests and CI (8c1d6fd, HM-25)

Contributors: HM-25
```

For a pull request merged with "Rebase and merge", only its last commit is linked to it, the others are listed as direct commits. Pull requests are looked up among the 1000 most recently updated ones.

### API endpoints used

- `GET /repos/{owner}/{repo}`
- `GET /repos/{owner}/{repo}/releases/latest`
- `GET /repos/{owner}/{repo}/compare/{base}...{head}`
- `GET /repos/{owner}/{repo}/pulls`

## profile_readme.py

Keeps a table of your most recently pushed repositories in your profile README. Forks, archived repositories and the profile repository itself are left out. Put these two markers where the table should go, everything outside them stays as it is:

```
<!-- repos:start -->
<!-- repos:end -->
```

```bash
python profile_readme.py octocat                      # print the list
python profile_readme.py octocat --write README.md    # update the file
python profile_readme.py octocat --check README.md    # exit 1 if it is out of date
python profile_readme.py octocat --top 3 --exclude old-project --markdown
```

It only changes the local file. Committing it is up to you.

Example section:

| Repository | About | Language | Last push |
|---|---|---|---|
| [hello-world](https://github.com/octocat/hello-world) | My first repository | Python | 2026-12-01 |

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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for reporting a security problem.

## License

MIT
