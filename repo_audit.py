#!/usr/bin/env python3
"""repo_audit: check a repository against GitHub's rules and general code standards.

Looks at the community files, settings and history on GitHub, the security of
the workflows, secrets, the files, the code, and known vulnerabilities in the
packages. It reads the files, but never runs them and never changes anything.

Usage:
    python repo_audit.py owner/repo
    python repo_audit.py owner/repo --html report.html
    python repo_audit.py owner/repo --deep             # also every earlier commit
    python repo_audit.py owner/repo --security         # only the rules about security
    python repo_audit.py some-user --solo              # every repository, without the rules for teams
    python repo_audit.py --path C:\\projects\\app       # a folder, without GitHub
    python repo_audit.py --list-rules
"""

import argparse
import html
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import tempfile
import traceback
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import quote

import audit  # noqa: F401, registers the rules
from audit import history
from audit.core import CONFIG, LIMITS, NOT_FOR_PROFILES, RULES, SECURITY, SEVERITIES, TEAM, WARNINGS, WEIGHTS, File, Repo
from audit.dependencies import packages
from audit.glpi import readiness
from audit.glpi_security import worksheet
from audit.problems import PROBLEMS
from repo_health import list_repos
from repo_stats import API, explain, fetch, paged

READ_LIMIT = 1_000_000  # larger files are listed, but not read
SHOWN = 5


class KeepTokenHome(urllib.request.HTTPRedirectHandler):
    """The archive is on another server. The token is only for the API, so it is not sent along."""

    def redirect_request(self, *args):
        request = super().redirect_request(*args)
        if request:
            request.remove_header("Authorization")
        return request


def ask(path, token):
    """Like api_get, but None for what is missing or not allowed, so the audit goes on without it."""
    try:
        return fetch(path, token)
    except urllib.error.HTTPError as e:
        limited = e.headers.get("X-RateLimit-Remaining") == "0" or e.headers.get("Retry-After")
        if e.code in (403, 404, 409, 410) and not limited:
            return None
        sys.exit(explain(path, e, token))


def download(repo, ref, token):
    """Read the files of a repository from its archive, without writing them to disk."""
    path = f"/repos/{repo}/tarball/{quote(ref, safe='')}"
    request = urllib.request.Request(API + path, headers={"User-Agent": "glpi-plugin-audit"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    files = {}
    try:
        with urllib.request.build_opener(KeepTokenHome).open(request, timeout=60) as response, \
                tarfile.open(fileobj=response, mode="r|gz") as archive:
            for member in archive:
                name = member.name.partition("/")[2]
                if member.issym():
                    files[name] = File(name, 0, None, member.linkname)
                elif member.isfile():
                    data = archive.extractfile(member).read() if member.size <= READ_LIMIT else None
                    files[name] = File(name, member.size, data)
    except urllib.error.HTTPError as e:
        sys.exit(explain(path, e, token))
    except (OSError, tarfile.TarError) as e:
        sys.exit(f"Cannot download the files of {repo}: {e}")
    return files


def find_advisories(repo, token):
    """Ask GitHub's advisory database about every package version the repository names."""
    found, seen = [], set()
    for ecosystem, versions in packages(repo).items():
        names = {}
        for (package, version), path in versions.items():
            names.setdefault(package, []).append((version, path))
        wanted = [f"{package}@{version}" for package, version in versions]
        for start in range(0, len(wanted), 50):
            query = quote(",".join(wanted[start:start + 50]), safe="@,")
            for item in ask(f"/advisories?ecosystem={ecosystem}&per_page=100&affects={query}", token) or []:
                for hit in item.get("vulnerabilities") or []:
                    package = hit["package"]["name"].lower()
                    if hit["package"]["ecosystem"] != ecosystem or (item["ghsa_id"], package) in seen or package not in names:
                        continue
                    seen.add((item["ghsa_id"], package))
                    fixed = {h.get("first_patched_version") for h in item["vulnerabilities"]
                             if h["package"]["name"].lower() == package}
                    found.append({"id": item["ghsa_id"], "package": package, "severity": item.get("severity") or "unknown",
                                  "version": " or ".join(sorted({v for v, _ in names[package]})), "path": names[package][0][1],
                                  "fixed": " or ".join(sorted(f for f in fixed if f))})
    return found


def shared_files(owner, token, cache):
    """Names of the community files the account shares through its public .github repository."""
    if owner not in cache:
        cache[owner] = set()
        info = ask(f"/repos/{owner}/.github", token)
        if info and not info.get("private"):
            for folder in ("", "/.github", "/docs"):
                listing = ask(f"/repos/{owner}/.github/contents{folder}", token)
                cache[owner] |= {i["name"].lower().split(".")[0] for i in listing or [] if isinstance(i, dict)}
    return cache[owner]


def repositories(target, token, forks, archived):
    """The repositories to check. For your own account and token that includes the private ones."""
    me = ask("/user", token) if token and "/" not in target else None
    if me and me.get("login", "").lower() == target.lower():
        return [r for r in paged("/user/repos?affiliation=owner", token)
                if (forks or not r.get("fork")) and (archived or not r.get("archived"))]
    return list_repos(target, token, forks, archived)


def read_history(folder, limits, clone=None, token=None):
    """What --deep finds in the earlier commits, or None if that is not possible."""
    try:
        if clone:
            history.clone(clone, folder, token)
        return history.scan(folder, limits["file_megabytes"])
    except (OSError, subprocess.SubprocessError) as e:
        print(f"The history could not be read: {e}", file=sys.stderr)
        return None


def collect(info, token, config=None, cache=None, deep=False):
    """Fetch everything the rules need: about 10 API calls per repository."""
    name, ref = info["full_name"], info["default_branch"]
    base, owner = f"/repos/{name}", name.split("/")[0]
    branch = ask(f"{base}/branches/{quote(ref, safe='')}", token)
    if not branch and info.get("size"):  # better no result than one that calls every file missing
        sys.exit(f"Cannot read the files of {name}, the token may not have access to them")
    facts = {"info": info, "branch": branch}
    files = {}
    if branch:  # an empty repository has none
        files = download(name, ref, token)
        tree = ask(f"{base}/git/trees/{branch['commit']['sha']}?recursive=1", token) or {}
        for item in tree.get("tree", []):  # .gitattributes can leave files out of the archive
            if item["type"] == "blob" and item["path"] not in files:
                files[item["path"]] = File(item["path"], item.get("size", 0))
        facts["commits"] = ask(f"{base}/commits?per_page=100", token)
        facts["rulesets"] = ask(f"{base}/rules/branches/{quote(ref, safe='')}", token)
    facts["runs"] = (ask(f"{base}/actions/runs?per_page=50&branch={quote(ref, safe='')}", token) or {}).get("workflow_runs")
    facts["releases"] = ask(f"{base}/releases?per_page=30", token)
    facts["pulls"] = ask(f"{base}/pulls?state=open&per_page=100", token)
    facts["issues"] = ask(f"{base}/issues?state=open&per_page=100&sort=updated&direction=asc", token)
    facts["shared"] = shared_files(owner, token, {} if cache is None else cache) if not name.endswith("/.github") else set()
    repo = Repo(name, files.values(), facts, config)
    repo.facts["advisories"] = find_advisories(repo, token)
    if deep and branch:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            repo.facts["history"] = read_history(folder, repo.limits, name, token)
    return repo


def read_folder(folder, config=None, deep=False):
    """The same for a folder on this computer. In a Git folder only the files Git knows are read."""
    root = Path(folder).resolve()
    try:
        listed = subprocess.run(["git", "-C", str(root), *history.SAFE, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                capture_output=True, check=True).stdout.decode("utf-8", "replace").split("\0")
        paths = [root / p for p in listed if p]
    except (OSError, subprocess.CalledProcessError):
        paths = [p for p in root.rglob("*") if ".git" not in p.relative_to(root).parts]
    files = []
    for path in paths:
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            files.append(File(name, 0, None, os.readlink(path)))
        elif path.is_file():
            size = path.stat().st_size
            files.append(File(name, size, path.read_bytes() if size <= READ_LIMIT else None))
    repo = Repo(root.name, files, {}, config)
    if deep:
        repo.facts["history"] = read_history(str(root), repo.limits)
    return repo


def run_rules(repo, security=False):
    """Apply every rule, or only those about security. Score: the weighted share of the rules that apply and pass."""
    results = []
    for rule in RULES:
        if security and rule.id not in SECURITY:
            continue
        entry = {"id": rule.id, "group": rule.group, "severity": rule.severity, "title": rule.title,
                 "problem": PROBLEMS[rule.id], "fix": rule.fix}
        if rule.id in repo.disabled:
            results.append({**entry, "status": "disabled", "findings": []})
            continue
        if repo.is_profile and rule.id in NOT_FOR_PROFILES:
            results.append({**entry, "status": "skipped", "findings": []})
            continue
        try:
            found = rule.check(repo)
        except Exception:  # one broken rule must not hide the results of the others
            traceback.print_exc()
            results.append({**entry, "status": "crashed", "findings": []})
            continue
        found = None if found is None else [f for f in found if not repo.ignored(f, rule.id)]
        status = "skipped" if found is None else "failed" if found else "passed"
        results.append({**entry, "status": status, "findings": [
            {"path": f.path, "line": f.line, "text": f.text} for f in found or []]})
    score = rate(results)
    return {"repo": repo.name, "url": (repo.fact("info") or {}).get("html_url"),
            "branch": (repo.fact("info") or {}).get("default_branch"), "files": len(repo.files),
            "score": score, "grade": grade(score), "security": rate([r for r in results if r["id"] in SECURITY]), "results": results,
            "glpi": readiness(repo),
            "groups": {g: share([r for r in results if r["group"] == g]) for g in dict.fromkeys(r["group"] for r in results)}}


def rate(results):
    """The score of some results. An open error or many warnings keep the grade down, however many rules pass."""
    score = share(results)
    if score is None:
        return None
    open_rules = Counter(r["severity"] for r in results if r["status"] == "failed")
    if open_rules["error"] >= 3:
        return min(score, 69)
    if open_rules["error"] or open_rules["warning"] > WARNINGS["B"]:
        return min(score, 79)
    return min(score, 89) if open_rules["warning"] > WARNINGS["A"] else score


def verdict(report):
    """Both grades in one line. The same one is not shown twice when only security was checked."""
    text = f"{report['grade']} ({report['score']} of 100)"
    if all(r["id"] in SECURITY for r in report["results"]):
        return f"security {text}"
    return f"{text}, security {grade(report['security'])} ({report['security']} of 100)"


def share(results):
    """Passed weight in percent, or None if no rule applies."""
    counted = [(WEIGHTS[r["severity"]], r["status"] == "passed") for r in results if r["status"] in ("passed", "failed")]
    return int(100 * sum(w for w, ok in counted if ok) / sum(w for w, _ in counted)) if counted else None


def grade(score):
    return "n/a" if score is None else next((g for limit, g in ((90, "A"), (80, "B"), (70, "C"), (60, "D")) if score >= limit), "F")


def failed(report, severity=None):
    return [r for s in SEVERITIES for r in report["results"]
            if r["status"] == "failed" and r["severity"] == s and severity in (None, s)]


def counts(report):
    numbers = [f"{len(failed(report, s))} {s}{'' if s == 'info' or len(failed(report, s)) == 1 else 's'}" for s in SEVERITIES]
    passed = sum(r["status"] == "passed" for r in report["results"])
    return ", ".join(numbers) + f", {passed} passed"


def glpi_line(report):
    """'GLPI 11: no problems found | GLPI 12: 3 problems', or None if it is no GLPI plugin."""
    if not report["glpi"]:
        return None
    parts = []
    for v in report["glpi"]["versions"]:
        count = v["problems"]
        parts.append(f"GLPI {v['version']}: " + (f"{count} problem{'s' if count > 1 else ''}" if count else "no problems found")
                     + ("" if v["allowed"] else " (setup.php does not allow it yet)"))
    return " | ".join(parts)


def compare(report, previous):
    """Count what was fixed and what is new since an earlier --json report."""
    def findings(r):
        return Counter((x["id"], x["problem"], f["path"], re.sub(r"\d+", "#", f["text"])) for x in failed(r) for f in x["findings"])
    before = next((r for r in previous if r["repo"].lower() == report["repo"].lower()), None)
    if before:
        known = {r["id"] for r in report["results"]}  # with --security, compare only those rules
        old, new = Counter({k: n for k, n in findings(before).items() if k[0] in known}), findings(report)
        same = len(before["results"]) == len(report["results"])
        report["since"] = {"score": before["score"] if same else before.get("security"), "fixed": sum((old - new).values()), "new": sum((new - old).values()),
                           "problems": sorted({problem for _, problem, _, _ in new - old})}


def progress(report):
    """One line about the change since the earlier report, or None."""
    since = report.get("since")
    if not since:
        return None
    return f"Since last time: {since['score']} to {report['score']}, {since['fixed']} fixed, {since['new']} new" + (
        f" ({', '.join(since['problems'][:5])})" if since["problems"] else "")


def place(finding):
    where = f"{finding['path']}:{finding['line']}" if finding["line"] else finding["path"]
    return ": ".join(part for part in (where, finding["text"]) if part)


def link(report, finding):
    if not report["url"] or not finding["path"]:
        return None
    line = f"#L{finding['line']}" if finding["line"] else ""
    return f"{report['url']}/blob/{quote(report['branch'])}/{quote(finding['path'])}{line}"


def render_text(report, shown=SHOWN, passed=False):
    out = [f"{report['repo']}: {verdict(report)}", counts(report), *filter(None, [glpi_line(report), progress(report)]), ""]
    width = max(len(g) for g in report["groups"])
    for group, score in report["groups"].items():
        bar = "" if score is None else "#" * round(score / 5)
        out.append(f"  {group:<{width}}  {'n/a' if score is None else f'{score}%':>4}  {bar}")
    for severity, heading in zip(SEVERITIES, ("ERRORS: fix these first", "WARNINGS", "INFO: nice to have")):
        rules = failed(report, severity)
        if rules:
            out += ["", heading]
        for r in rules:
            out.append(f"  {r['problem']}  [{r['id']}]")
            limit = len(r["findings"]) if shown is None else shown
            out += [f"      {place(f)}" for f in r["findings"][:limit]]
            if len(r["findings"]) > limit:
                out.append(f"      and {len(r['findings']) - limit} more")
            out.append(f"      Fix: {r['fix']}")
    for status, heading in (("passed", "PASSED"), ("disabled", "SWITCHED OFF"), ("crashed", "NOT CHECKED, the rule crashed")):
        rules = [r for r in report["results"] if r["status"] == status]
        if rules and (passed or status != "passed"):
            out += ["", heading] + [f"  {r['title']}  [{r['id']}]" for r in rules]
    return "\n".join(out)


def cell(text):
    return text.replace("|", "\\|")


def render_markdown(report, shown=SHOWN):
    out = [f"# Audit of {report['repo']}: {verdict(report)}", "", counts(report), "", *[t for line in (glpi_line(report), progress(report)) if line for t in (line, "")],
           "| Area | Score |", "|---|---|"]
    out += [f"| {g} | {'n/a' if s is None else f'{s}%'} |" for g, s in report["groups"].items()]
    for severity, heading in zip(SEVERITIES, ("Errors", "Warnings", "Info")):
        rules = failed(report, severity)
        if rules:
            out += ["", f"## {heading}", "", "| Rule | Where | Fix |", "|---|---|---|"]
        for r in rules:
            limit = len(r["findings"]) if shown is None else shown
            where = [f"[{cell(place(f))}]({link(report, f)})" if link(report, f) else cell(place(f)) for f in r["findings"][:limit]]
            if len(r["findings"]) > limit:
                where.append(f"and {len(r['findings']) - limit} more")
            out.append(f"| {cell(r['problem'])} | {'<br>'.join(where)} | {cell(r['fix'])} |")
    return "\n".join(out) + "\n"


STYLE = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1f2328;--soft:#59636e;--line:#d1d9e0;--card:#f6f8fa;--error:#cf222e;--warning:#9a6700;--info:#0969da;--ok:#1a7f37}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--soft:#9198a1;--line:#3d444d;--card:#151b23;--error:#f85149;--warning:#d29922;--info:#58a6ff;--ok:#3fb950}}
body{margin:0 auto;max-width:960px;padding:32px 20px;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
h1{margin:0 0 8px;font-size:26px;line-height:1.3}h2{margin:40px 0 12px;font-size:19px}p{margin:6px 0}a{color:var(--info)}.soft{color:var(--soft)}
table+section.repo,section.repo+section.repo{margin-top:48px;padding-top:48px;border-top:2px solid var(--line)}
.top{display:flex;gap:24px;align-items:center}.grade{font-size:52px;font-weight:700;line-height:1;min-width:64px;text-align:center}
.groups{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:20px 32px;margin-top:32px}
.bar{height:6px;border-radius:3px;background:var(--line);overflow:hidden}.bar i{display:block;height:100%;background:var(--ok)}
.groups div>span{display:flex;justify-content:space-between;gap:12px;margin-bottom:6px;font-size:14px}
details{border:1px solid var(--line);border-radius:6px;margin:8px 0;background:var(--card)}summary{padding:10px 14px;cursor:pointer}
summary b{font-weight:600}summary span{margin-left:8px;color:var(--soft);font-size:14px}details>div{padding:4px 16px 16px}
ul{margin:12px 0 0;padding-left:20px}li{font:13px/1.7 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.error{border-left:4px solid var(--error)}.warning{border-left:4px solid var(--warning)}.info{border-left:4px solid var(--info)}
table{border-collapse:collapse;width:100%;margin-top:20px}td,th{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left}td:first-child{overflow-wrap:anywhere}tr:last-child td{border-bottom:0}
.stopped{margin:0 0 32px;padding:14px 16px;border:1px solid var(--line);border-left:4px solid var(--warning);border-radius:6px;background:var(--card)}footer{margin-top:48px;font-size:14px}
.tip{position:relative;cursor:help}.tip small{position:absolute;z-index:1;top:100%;left:0;box-sizing:border-box;width:260px;padding:10px 12px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);box-shadow:0 6px 18px #0005;font:400 13px/1.5 system-ui,sans-serif;visibility:hidden;pointer-events:none}
.tip:hover small,.tip:focus small{visibility:visible}.groups .tip small{width:100%;margin-top:6px}tr .tip:nth-child(n+4) small{left:auto;right:0}
@media(max-width:640px){td,th{padding:8px 5px;font-size:13px}.top{gap:12px}.grade{font-size:40px;min-width:48px}}
"""


VERSION = "1.4.0"
COLUMNS = {
    "Grade": "A from 90 points, B from 80, C from 70, D from 60, F below. More than 10 warnings: B at best. More than 20, or an error: C at best. Three errors: D at best.",
    "Score": "Share of the rules that passed, from 0 to 100. An error counts 10 times and a warning 3 times as much as an info.",
    "Security": "The same grade, but only for the rules about security.",
    "Errors": "Serious problems, for example a security hole or something that does not work. Fix these first.",
    "Warnings": "Should be fixed, or have a good reason to stay.",
    "Info": "Nice to have. Small things that make the project better.",
}
GROUPS = {
    "Code standards": "Tests, a linter, long files and lines, forgotten debug code and risky functions.",
    "Dependencies": "Packages of others: known vulnerabilities, fixed versions and a safe source.",
    "Files": "Settings files such as .gitignore, and files that do not belong in the repository.",
    "GitHub community": "README, licence, security policy, contributing guide and the page of the repository.",
    "Repository and history": "Branch protection, security features, releases, commits and open pull requests on GitHub.",
    "GLPI plugin": "Supported GLPI versions, ready for GLPI 11 and 12, and how GLPI wants a plugin to be built.",
    "WordPress plugin": "Protected forms, rights, safe database calls and version numbers.",
    "Code structure": "Functions that are too long or complex, copied code and hidden errors.",
    "GLPI plugin security": "May this user do this, with this item, in this entity? Also secrets, links and output.",
    "Secrets and dangerous files": "Passwords, keys and tokens in the files, database dumps and programs.",
    "Git history": "Secrets in commit messages. With --deep also secrets and large files in all earlier commits.",
    "Human readable": "Clear names, short conditions, useful comments and no leftovers of AI tools.",
    "Input and protection": "Input that reaches the database, the page, files or commands, and protection that is switched off.",
    "Python": "Common mistakes and security problems in Python code.",
    "GitHub Actions": "Automatic checks: do they exist, and are the workflows safe?",
}


def tip(text):
    return f'<small role="tooltip">{html.escape(text)}</small>'


def group_tip(report, group):
    """What the group checks, and how many of its rules passed."""
    results = [r["status"] for r in report["results"] if r["group"] == group and r["status"] in ("passed", "failed")]
    counted = f"{results.count('passed')} of {len(results)} rules passed." if results else "n/a: nothing to check here."
    return tip(f"{GROUPS.get(group, '')} {counted}".strip())


def render_html(reports, stopped=""):
    """One page that works without a network: no scripts, fonts or images from elsewhere."""
    esc = html.escape
    out = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">', '<meta name="viewport" content="width=device-width">',
           "<title>Repository audit</title>", f"<style>{STYLE}</style></head><body>"]
    made = f'<p class="soft">Made on {time.strftime("%d %B %Y at %H:%M")} with glpi-plugin-audit {VERSION}</p>'
    if stopped:
        out.append(f'<p class="stopped"><b>{"This report is not complete" if reports else "The scan was stopped, there is no new report"}</b><br>{esc(stopped)}</p>')
    if len(reports) > 1:
        out.append("<h1>Repository audit</h1><table><tr><th>Repository" + "".join(f'<th class="tip" tabindex="0">{c}{tip(text)}' for c, text in COLUMNS.items()) + "</tr>")
        for i, r in enumerate(reports):
            values = [r["grade"], r["score"], grade(r["security"]), *(len(failed(r, s)) for s in SEVERITIES)]
            cells = "".join(f'<td class="tip">{v}{tip(text)}' for v, text in zip(values, COLUMNS.values()))
            out.append(f'<tr><td><a href="#r{i}">{esc(r["repo"])}</a>{cells}</tr>')
        out.append("</table>")
    for i, r in enumerate(reports):
        more = "".join(f"<p>{line}</p>" for line in (glpi_line(r) and f"<b>{esc(glpi_line(r))}</b>", progress(r) and esc(progress(r))) if line)
        name = f'<a href="{esc(r["url"])}">{esc(r["repo"])}</a>' if r["url"] else esc(r["repo"])
        out.append(f'<section class="repo" id="r{i}"><div class="top"><div class="grade">{r["grade"]}</div><div><h1>{name}</h1>'
                   f'<p>{esc(verdict(r))}</p><p class="soft">{counts(r)}</p>{more}</div></div><div class="groups">')
        for group, score in r["groups"].items():
            text = "n/a" if score is None else f"{score}%"
            out.append(f'<div class="tip" tabindex="0"><span>{esc(group)}<b>{text}</b></span><div class="bar"><i style="width:{score or 0}%"></i></div>{group_tip(r, group)}</div>')
        out.append("</div>")
        for severity, heading in zip(SEVERITIES, ("Errors: fix these first", "Warnings", "Info: nice to have")):
            rules = failed(r, severity)
            if rules:
                out.append(f"<h2>{heading}</h2>")
            for rule in rules:
                items = []
                for f in rule["findings"]:
                    target = link(r, f)
                    items.append(f'<li><a href="{esc(target)}">{esc(place(f))}</a>' if target else f"<li>{esc(place(f))}")
                opened = " open" if severity == "error" else ""
                out.append(f'<details class="{severity}"{opened}><summary><b>{esc(rule["problem"])}</b> <span>{len(items)} | {rule["id"]}</span></summary>'
                           f'<div><p>{esc(rule["fix"])}</p><ul>{"".join(items)}</ul></div></details>')
        for status, heading in (("passed", "Passed"), ("skipped", "Does not apply"), ("disabled", "Switched off"), ("crashed", "Not checked, the rule crashed")):
            rules = [x for x in r["results"] if x["status"] == status]
            if rules:
                titles = "".join(f"<li>{esc(x['title'])}" for x in rules)
                out.append(f"<h2>{heading} ({len(rules)})</h2><details><summary>Show the rules</summary><div><ul>{titles}</ul></div></details>")
        out.append("</section>")
    return "\n".join(out) + f"\n<footer>{made}</footer>\n</body></html>\n"


def render_overview(reports):
    width = max(len(r["repo"]) for r in reports)
    return "\n".join([f"{r['repo']:<{width}}  {r['grade']:<3}  {'' if r['score'] is None else r['score']:>3}  security {grade(r['security']):<3}  {counts(r)}" for r in reports])


def render_sarif(report):
    """The findings that have a file, in the format GitHub reads for its Security tab."""
    levels = {"error": ("error", "8.0"), "warning": ("warning", "5.0"), "info": ("note", "2.0")}
    rules, results = [], []
    for r in failed(report):
        level, score = levels[r["severity"]]
        found = [f for f in r["findings"] if f["path"]]
        if not found:
            continue
        rules.append({"id": r["id"], "shortDescription": {"text": r["problem"]}, "fullDescription": {"text": r["problem"]},
                      "help": {"text": r["fix"]}, "defaultConfiguration": {"level": level},
                      "properties": {"tags": ["security"], "security-severity": score} if r["id"] in SECURITY else {"tags": [r["group"]]}})
        for f in found:
            place = {"artifactLocation": {"uri": quote(f["path"])}, "region": {"startLine": f["line"] or 1}}
            text = f"{r['problem']}: {f['text']}" if f["text"] else r["problem"]
            results.append({"ruleId": r["id"], "level": level, "message": {"text": f"{text}\n{r['fix']}"}, "locations": [{"physicalLocation": place}]})
    driver = {"name": "repo_audit", "informationUri": "https://github.com/HM-25/glpi-plugin-audit", "rules": rules}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}


def write(path, text):
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError as e:
        sys.exit(f"Cannot write {path}: {e}")
    print(f"\nReport written to {path}", file=sys.stderr)


def give_up(path, reason):
    """Stop without a result. The page says why, so that nobody takes an older report for the new one."""
    if path:
        write(path, render_html([], str(reason)))
    sys.exit(str(reason))


def load_rules(path):
    """Own rules: {"disable": [rule ids], "exclude": [file patterns], "limits": {name: number}}."""
    with open(path, encoding="utf-8-sig") as f:
        config = json.load(f)
    if not isinstance(config, dict):
        raise ValueError("expected a JSON object")
    unknown = [f"no such setting: {k}" for k in config.keys() - {"disable", "exclude", "limits"}]
    unknown += [f"no such rule: {i}" for i in config.get("disable", []) if i not in {r.id for r in RULES}]
    unknown += [f"no such limit: {k}" for k in config.get("limits", {}) if k not in LIMITS]
    if unknown:
        raise ValueError("; ".join(unknown))
    return config


def main():
    p = argparse.ArgumentParser(description="Check a repository against GitHub's rules and general code standards.")
    p.add_argument("target", nargs="?", help="owner/repo, or a user or organization for all of its repositories")
    p.add_argument("--path", metavar="FOLDER", help="check a folder on this computer instead, without GitHub")
    p.add_argument("--rules", metavar="FILE", help=f"JSON file with own rules, used instead of {CONFIG} in the repository")
    p.add_argument("--list-rules", action="store_true", help="list every rule and stop")
    p.add_argument("--deep", action="store_true", help="also search every earlier commit for secrets (needs Git, downloads the history)")
    p.add_argument("--security", action="store_true", help="check only security")
    p.add_argument("--solo", action="store_true", help="leave out the rules that only make sense for a team")
    p.add_argument("--compare", metavar="FILE", help="show what changed since an earlier report made with --json")
    p.add_argument("--all", action="store_true", help="show every finding and the rules that passed")
    p.add_argument("--html", metavar="FILE", help="also write a report to open in a browser")
    p.add_argument("--sarif", metavar="FILE", help="also write the findings for GitHub's Security tab (one repository or folder)")
    p.add_argument("--review-list", metavar="FILE", help="also write a checklist for a security review by hand (GLPI plugins)")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit with status 1 if a rule of this severity or worse fails")
    p.add_argument("--include-forks", action="store_true", help="also check forks (skipped by default)")
    p.add_argument("--include-archived", action="store_true", help="also check archived repositories")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--markdown", action="store_true", help="print Markdown")
    out.add_argument("--json", action="store_true", help="print the results as JSON")
    args = p.parse_args()

    if args.list_rules:
        for group in dict.fromkeys(r.group for r in RULES):
            print(f"{group}\n" + "\n".join(f"  {r.severity:<8} {r.id:<26} {r.title}" for r in RULES if r.group == group) + "\n")
        print(f"{len(RULES)} rules")
        return
    if bool(args.target) == bool(args.path):
        p.error("give a repository, a user or an organization, or --path with a folder")
    if args.target and not re.fullmatch(r"[\w.-]+(/[\w.-]+)?", args.target):
        p.error("target must be owner/repo or a user or organization name")
    if args.sarif and args.target and "/" not in args.target:
        p.error("--sarif needs one repository or folder")
    if args.review_list and args.target and "/" not in args.target:
        p.error("--review-list needs one repository or folder")
    if args.path and not Path(args.path).is_dir():
        p.error(f"no such folder: {args.path}")
    try:
        config = load_rules(args.rules) if args.rules else None
    except (OSError, ValueError, TypeError, AttributeError) as e:
        p.error(f"cannot use {args.rules}: {e}")
    try:
        previous = json.loads(Path(args.compare).read_bytes()) if args.compare else []
        if not all(isinstance(r, dict) and {"repo", "score", "results"} <= r.keys() for r in previous):
            raise ValueError("not a report of repo_audit --json")
    except (OSError, ValueError, TypeError) as e:
        p.error(f"cannot compare with {args.compare}: {e}")

    stopped = ""

    def audit_one(repo):
        if args.solo:
            repo.disabled |= TEAM
        report = run_rules(repo, args.security)
        if args.review_list:
            write(args.review_list, worksheet(repo) or "This is no GLPI plugin.\n")
        compare(report, previous)
        return report

    if args.path:
        reports = [audit_one(read_folder(args.path, config, args.deep))]
    else:
        token, cache, reports = os.environ.get("GITHUB_TOKEN"), {}, []
        try:
            infos = repositories(args.target, token, args.include_forks, args.include_archived)
        except SystemExit as e:
            give_up(args.html, e)
        for number, info in enumerate(infos, 1):
            print(f"Checking {info['full_name']} ({number} of {len(infos)})", file=sys.stderr)
            try:
                reports.append(audit_one(collect(info, token, config, cache, args.deep)))
            except SystemExit as e:  # for example the rate limit: show what is finished
                if not reports:
                    give_up(args.html, e)
                stopped = f"{e}. Stopped after {len(reports)} of {len(infos)} repositories, the rest is not in this report."
                print(stopped, file=sys.stderr)
                break
        reports.sort(key=lambda r: (r["score"] is None, r["score"], r["repo"].lower()))
    if not reports:
        print("No repositories to check.")
        return

    shown = None if args.all else SHOWN
    if args.json:
        print(json.dumps(reports, indent=2))
    elif args.markdown:
        print("\n".join(render_markdown(r, shown) for r in reports))
    else:
        if len(reports) > 1:
            print(render_overview(reports) + "\n")
        print(("\n\n" + "=" * 70 + "\n\n").join(render_text(r, shown, args.all) for r in reports))
    if args.html:
        write(args.html, render_html(reports, stopped))
    if args.sarif:
        write(args.sarif, json.dumps(render_sarif(reports[0]), indent=2))
    if args.fail_on and any(failed(r, s) for r in reports for s in SEVERITIES[:SEVERITIES.index(args.fail_on) + 1]):
        sys.exit(1)


if __name__ == "__main__":
    main()
