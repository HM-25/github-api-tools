# How to use, step by step

For Windows. The audit only reads, it never changes anything on GitHub and never runs the code it checks.

## Once per PC

**1. Open PowerShell** from the Start menu, not as administrator.

**2. Check Python.** It must be 3.10 or newer:

```powershell
python --version
```

If it is missing, install it, then close PowerShell and open it again:

```powershell
winget install Python.Python.3.13
```

**3. Check Git.** Only needed to search old commits (`--deep`):

```powershell
git --version
```

If it is missing: `winget install Git.Git`, then open PowerShell again.

**4. Download the tool:**

```powershell
cd $HOME
Invoke-WebRequest https://github.com/HM-25/glpi-plugin-audit/archive/refs/heads/main.zip -OutFile audit.zip
Expand-Archive audit.zip -DestinationPath . -Force
```

It is now in the folder `glpi-plugin-audit-main`. Run these three lines again to get a newer version.

**5. Make a token.** Needed for private repositories, and for more than about 5 repositories per hour.

1. On GitHub: your picture > **Settings** > **Developer settings** > **Personal access tokens** > **Fine-grained tokens** > **Generate new token**
2. Expiration: 30 days or less
3. Repository access: **All repositories**, or only the ones you want to check
4. Permissions, all **Read-only**: Contents, Metadata, Actions, Issues, Pull requests
5. **Generate token**, copy it and keep it in a password manager. Never put it in a file or a chat

## Every time

**1. Go to the folder:**

```powershell
cd $HOME\glpi-plugin-audit-main
```

**2. Set the token** (skip this for public repositories). It is forgotten when you close PowerShell:

```powershell
$env:GITHUB_TOKEN = "paste the token here"
```

**3. Run the audit.** Pick one line, with the real name instead of `owner/repo`:

| I want to check | Command |
|---|---|
| one repository | `python repo_audit.py owner/repo --html report.html` |
| one repository, also all old commits | `python repo_audit.py owner/repo --deep --html report.html` |
| only security | `python repo_audit.py owner/repo --security --deep --html report.html` |
| all repositories of an account | `python repo_audit.py account-name --solo --html report.html` |
| a GLPI plugin, with a checklist to review by hand | `python repo_audit.py --path C:\projects\plugin --security --review-list review.md` |
| a folder on this PC, without GitHub | `python repo_audit.py --path C:\projects\app --html report.html` |

`--solo` leaves out the rules that only make sense for a team.

**4. Open the report:**

```powershell
start report.html
```

## Read the report

- **Two grades, A to F:** one for everything, one for security only. With an open error the best grade is a C.
- **GLPI plugins** also get a line like `GLPI 11: no problems found | GLPI 12: 3 problems`. The lines to change are under "GLPI: breaks with a version the plugin claims to support" or "GLPI: not ready for newer versions".
- **Errors** first, then **warnings**. **Info** is nice to have.
- Click a problem to see the file, the line and how to fix it.
- A finding is a reason to look, not proof. An A does not mean that the code has no bugs or security holes.

## See what got better

```powershell
python repo_audit.py owner/repo --json > before.json
```

Fix something, then:

```powershell
python repo_audit.py owner/repo --compare before.json
```

## If something goes wrong

| Message | What to do |
|---|---|
| `can't open file` or `Cannot find path` | Wrong folder, or not downloaded yet: step 1 under Every time, or step 4 under Once per PC |
| `rate limit reached` | Wait until the time shown, or use a token |
| `rejected the token` | It has expired or was not copied completely, make a new one |
| `Not Found` or `Cannot read the files` | Check the name. For a private repository the token needs access to it |
| `The history could not be read` | Git is not installed. The rest of the report is still complete |
