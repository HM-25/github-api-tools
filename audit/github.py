"""GitHub rules: community files, repository settings, releases and history."""

import re
from datetime import datetime, timezone
from posixpath import dirname, join, normpath
from urllib.parse import unquote

from .core import Finding, rule

COMMUNITY, SETTINGS = "GitHub community", "Repository and history"
LINK = re.compile(r"(!?)\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'][^)]*)?\)")
VAGUE = re.compile(r"(update[ds]?|fix(ed|es)?|wip|change[ds]?|test|tmp|temp|stuff|misc|commit|\.+|asdf\w*|minor)[.! ]*", re.I)


def missing(repo, *names, shared=False):
    if repo.find(*names) or (shared and any(repo.fact("shared") and n in repo.fact("shared") for n in names)):
        return []
    return [Finding("missing")]


def age(iso):
    return (datetime.now(timezone.utc) - datetime.fromisoformat(iso.replace("Z", "+00:00"))).days


@rule("readme", COMMUNITY, "error", "README", "Add a README.md that says what the project is and how to use it.")
def readme(repo):
    if repo.is_profile and "profile/readme.md" in repo.lower:
        return []
    return missing(repo, "readme")


@rule("readme-content", COMMUNITY, "warning", "README explains the project",
      "Give the README a title, a description and a section on installing or using the project.")
def readme_content(repo):
    path = repo.find("readme")
    text = repo.text(path) if path else None
    if text is None:
        return None
    found = []
    if len(text.strip()) < 300:
        found.append(Finding("very short", path))
    if not re.search(r"^#{1,6} |^=+$|<h\d", text, re.M):
        found.append(Finding("no headings", path))
    if not re.search(r"install|usage|how to|getting started|quick ?start|requirements|setup|\x60\x60\x60", text, re.I):
        found.append(Finding("nothing about installing or using it", path))
    return found


@rule("doc-links", COMMUNITY, "warning", "Links in the documentation work",
      "Correct the path, or remove the link to the file that is gone.")
def doc_links(repo):
    docs = repo.texts("md")
    if not docs:
        return None
    folders = {dirname(p) for p in repo.files} | {""}
    for folder in list(folders):
        while folder:
            folder = dirname(folder)
            folders.add(folder)
    found = []
    for path in docs:
        fenced = False
        for number, line in enumerate(repo.text(path).split("\n"), 1):
            if line.lstrip().startswith(("\x60\x60\x60", "~~~")):
                fenced = not fenced
            if fenced:
                continue
            for _, _, target in LINK.findall(re.sub(r"\x60[^\x60]*\x60", "", line)):
                target = unquote(target.split("#")[0].split("?")[0])
                if not target or re.match(r"[a-z][a-z0-9+.-]*:|//", target, re.I) or "{" in target:
                    continue
                full = normpath(target.lstrip("/") if target.startswith("/") else join(dirname(path), target))
                if full.startswith("..") or full == ".":
                    continue  # links like ../../issues lead to pages of the repository on GitHub
                if full not in repo.files and full not in folders:
                    found.append(Finding(f"no such file: {target}", path, number))
    return found


def anchors(text):
    """The addresses GitHub gives to the headings of a page."""
    found, fenced = set(), False
    for line in text.split("\n"):
        if line.lstrip().startswith(("\x60\x60\x60", "~~~")):
            fenced = not fenced
        heading = None if fenced else re.match(r" {0,3}#{1,6}\s+(.*?)\s*#*$", line)
        if heading:
            title = re.sub(r"!?\[([^\]]*)\]\([^)]*\)|<[^>]+>", r"\1", heading.group(1))
            slug, count = re.sub(r"[^\w\- ]", "", title.lower()).strip().replace(" ", "-"), 1
            while (slug if count == 1 else f"{slug}-{count - 1}") in found:
                count += 1
            found.add(slug if count == 1 else f"{slug}-{count - 1}")
    return found | {a.lower() for a in re.findall(r"(?:id|name)=[\"']([^\"']+)", text)}


@rule("doc-anchors", COMMUNITY, "info", "Links to headings work", "Correct the part after #, it is the heading in small letters with - for spaces.")
def doc_anchors(repo):
    docs = {p: anchors(repo.text(p)) for p in repo.texts("md")}
    found = []
    for path in docs:
        for number, line in enumerate(repo.text(path).split("\n"), 1):
            for _, _, target in LINK.findall(re.sub(r"\x60[^\x60]*\x60", "", line)):
                page, _, anchor = target.partition("#")
                full = normpath(join(dirname(path), unquote(page))) if page else path
                if anchor and ":" not in page and full in docs and unquote(anchor).lower() not in docs[full] \
                        and not re.match(r"L\d|user-content-|:~:|issuecomment", anchor):
                    found.append(Finding(f"no heading #{anchor}", path, number))
    return found if docs else None


@rule("image-alt", COMMUNITY, "info", "Images have a text description",
      "Describe each image between the square brackets, for people who cannot see it.")
def image_alt(repo):
    images = [(p, n, alt) for p in repo.texts("md") for n, line in enumerate(repo.text(p).split("\n"), 1)
              for bang, alt, _ in LINK.findall(line) if bang]
    return [Finding("", p, n) for p, n, alt in images if not alt.strip()] if images else None


@rule("license", COMMUNITY, "error", "LICENSE", "Add a LICENSE file. Without one, nobody may legally use the code.")
def license_file(repo):
    return missing(repo, "license", "licence", "copying")


@rule("license-known", COMMUNITY, "info", "GitHub recognises the licence",
      "Use the unchanged text of a standard licence, so that GitHub can show its name.")
def license_known(repo):
    info = repo.fact("info")
    if not info or not repo.find("license", "licence", "copying"):
        return None
    known = (info.get("license") or {}).get("spdx_id")
    return [] if known and known != "NOASSERTION" else [Finding("not recognised")]


@rule("security-policy", COMMUNITY, "warning", "SECURITY.md", "Add a SECURITY.md that says how to report a vulnerability.")
def security_policy(repo):
    return missing(repo, "security", shared=True)


@rule("contributing", COMMUNITY, "warning", "CONTRIBUTING", "Add a CONTRIBUTING.md that says how to propose a change.")
def contributing(repo):
    return missing(repo, "contributing", shared=True)


@rule("code-of-conduct", COMMUNITY, "info", "Code of conduct", "Add a CODE_OF_CONDUCT.md. GitHub offers ready texts.")
def code_of_conduct(repo):
    return missing(repo, "code_of_conduct", shared=True)


@rule("issue-template", COMMUNITY, "info", "Issue template", "Add a form or template in .github/ISSUE_TEMPLATE/.")
def issue_template(repo):
    if any("/issue_template/" in "/" + p for p in repo.lower):
        return []
    return missing(repo, "issue_template", shared=True)


@rule("pull-request-template", COMMUNITY, "info", "Pull request template", "Add .github/PULL_REQUEST_TEMPLATE.md.")
def pull_request_template(repo):
    if any("/pull_request_template/" in "/" + p for p in repo.lower):
        return []
    return missing(repo, "pull_request_template", shared=True)


@rule("codeowners", COMMUNITY, "info", "CODEOWNERS", "Add .github/CODEOWNERS, so the right person is asked for a review.")
def codeowners(repo):
    return missing(repo, "codeowners")


@rule("changelog", COMMUNITY, "info", "Changelog or release notes", "Keep a CHANGELOG.md, or write notes for every release.")
def changelog(repo):
    if repo.fact("releases"):
        return []
    return missing(repo, "changelog", "changes", "history", "news")


@rule("description", COMMUNITY, "warning", "Repository description", "Fill in the About text on the repository page.")
def description(repo):
    info = repo.fact("info")
    return None if info is None else [] if (info.get("description") or "").strip() else [Finding("empty")]


@rule("topics", COMMUNITY, "info", "Topics", "Add topics in the About box, so that people can find the repository.")
def topics(repo):
    info = repo.fact("info")
    return None if info is None else [] if info.get("topics") else [Finding("none")]


@rule("branch-protection", SETTINGS, "warning", "Default branch is protected",
      "Settings > Rules or Branches: require a pull request and passing checks before merging.")
def branch_protection(repo):
    branch = repo.fact("branch")
    return None if branch is None else [] if branch.get("protected") or repo.fact("rulesets") else [Finding(f"{branch['name']} is not protected")]


@rule("security-features", SETTINGS, "warning", "GitHub security features are on",
      "Turn them on in Settings > Advanced Security. They are free for public repositories.")
def security_features(repo):
    features = (repo.fact("info") or {}).get("security_and_analysis")
    if not features:  # only shown to administrators
        return None
    wanted = ("secret_scanning", "secret_scanning_push_protection", "dependabot_security_updates")
    return [Finding(f"{name.replace('_', ' ')} is off") for name in wanted
            if name in features and features[name].get("status") != "enabled"]


@rule("ci-passing", SETTINGS, "error", "Workflows pass on the default branch", "Open the Actions tab and fix the failing run.")
def ci_passing(repo):
    runs = repo.fact("runs")
    if not runs:
        return None
    latest = {}
    for run in runs:  # newest first
        if run["status"] == "completed" and run["conclusion"] not in ("cancelled", "skipped"):
            latest.setdefault(run["name"], run["conclusion"])
    bad = ("failure", "timed_out", "startup_failure", "action_required")
    return [Finding(f"{name}: {result}") for name, result in latest.items() if result in bad]


@rule("active", SETTINGS, "warning", "Recent activity", "Update the repository, or archive it if it is finished.")
def active(repo):
    pushed = (repo.fact("info") or {}).get("pushed_at")
    if not pushed:
        return None
    return [Finding(f"last push {pushed[:10]}")] if age(pushed) > repo.limits["stale_days"] else []


@rule("release", SETTINGS, "warning", "Recent release", "Publish a GitHub Release, so users know which version to take.")
def release(repo):
    releases = repo.fact("releases")
    if releases is None:
        return None
    dates = [r["published_at"] for r in releases if r.get("published_at")]
    if not dates:
        return [Finding("no releases")]
    return [Finding(f"latest is from {max(dates)[:10]}")] if age(max(dates)) > repo.limits["stale_days"] else []


@rule("release-format", SETTINGS, "info", "Releases have a version number and notes",
      "Use tags like 1.4.0 (semver.org) and say what changed.")
def release_format(repo):
    releases = repo.fact("releases")
    if not releases:
        return None
    found = []
    for r in releases:
        if not re.fullmatch(r"[vV]?\d+\.\d+\.\d+([-+][\w.+-]+)?", r["tag_name"]):
            found.append(Finding(f"{r['tag_name']}: not a semantic version"))
        if not (r.get("body") or "").strip():
            found.append(Finding(f"{r['tag_name']}: no notes"))
    return found


@rule("commit-messages", SETTINGS, "warning", "Commit messages are clear",
      "Say what the commit changes, in one line of at most 72 characters.")
def commit_messages(repo):
    commits = repo.fact("commits")
    if not commits:
        return None
    found, limit = [], repo.limits["commit_subject"]
    for c in commits:
        subject = c["commit"]["message"].split("\n")[0].strip()
        if len(c.get("parents") or []) > 1:
            continue
        if VAGUE.fullmatch(subject) or not subject:
            found.append(Finding(f"{c['sha'][:7]}: says nothing about the change"))
        elif len(subject) > limit:
            found.append(Finding(f"{c['sha'][:7]}: {len(subject)} characters"))
    return found


@rule("signed-commits", SETTINGS, "info", "Commits are signed",
      "Sign commits with an SSH or GPG key, so GitHub shows them as Verified.")
def signed_commits(repo):
    commits = repo.fact("commits")
    if not commits:
        return None
    unsigned = sum(not (c["commit"].get("verification") or {}).get("verified") for c in commits)
    return [Finding(f"{unsigned} of the last {len(commits)} are not")] if unsigned else []


@rule("commit-email", SETTINGS, "info", "Commits hide private email addresses",
      "Settings > Emails: keep my email addresses private.")
def commit_email(repo):
    commits, info = repo.fact("commits"), repo.fact("info")
    if not commits or not info or info.get("private"):
        return None
    visible = sum(not (c["commit"]["author"].get("email") or "").endswith("noreply.github.com") for c in commits)
    return [Finding(f"{visible} of the last {len(commits)} show an address")] if visible else []


@rule("stale-pulls", SETTINGS, "info", "No forgotten pull requests", "Merge or close them.")
def stale_pulls(repo):
    pulls = repo.fact("pulls")
    if pulls is None:
        return None
    return [Finding(f"#{p['number']} open for {age(p['created_at'])} days") for p in pulls
            if age(p["created_at"]) > repo.limits["open_pull_days"]]


@rule("stale-issues", SETTINGS, "info", "No forgotten issues", "Answer or close them.")
def stale_issues(repo):
    issues = repo.fact("issues")
    if issues is None:
        return None
    return [Finding(f"#{i['number']} untouched for {age(i['updated_at'])} days") for i in issues
            if "pull_request" not in i and age(i["updated_at"]) > repo.limits["open_issue_days"]]
