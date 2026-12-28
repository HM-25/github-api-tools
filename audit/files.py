"""Rules for the files themselves: what belongs in Git, and in which form."""

import json
import re
from posixpath import dirname, join, normpath

from .core import CODE, FOREIGN, Finding, extension, rule

GROUP = "Files"
JUNK = re.compile(r"(?i)(^|/)(\.ds_store|thumbs\.db|desktop\.ini|npm-debug\.log|\.idea/|__pycache__/|\.pytest_cache/|\.sass-cache/|node_modules/)"
                  r"|(\.swp|\.swo|\.orig|\.rej|~|\.tmp|\.log)$")
RESERVED = re.compile(r"(?i)(^|/)(con|prn|aux|nul|com\d|lpt\d)(\.[^/]*)?(/|$)|[<>:\"|?*\\]|[ .](/|$)")
STYLED = CODE | {"yml", "yaml", "json", "html", "twig", "xml", "toml", "ini"}


def styled(repo):
    return [p for p in repo.texts() if extension(p) in STYLED]


@rule("gitignore", GROUP, "warning", ".gitignore", "Add a .gitignore. GitHub has one for every language: github.com/github/gitignore.")
def gitignore(repo):
    return [] if ".gitignore" in repo.files else [Finding("missing")]


@rule("gitattributes", GROUP, "info", ".gitattributes", "Add one with '* text=auto', so line endings are the same on every system.")
def gitattributes(repo):
    return [] if ".gitattributes" in repo.files else [Finding("missing")]


@rule("editorconfig", GROUP, "info", ".editorconfig", "Add one, so every editor uses the same indentation (editorconfig.org).")
def editorconfig(repo):
    return [] if ".editorconfig" in repo.files else [Finding("missing")]


@rule("junk", GROUP, "warning", "No temporary or system files", "Delete them and add them to .gitignore.")
def junk(repo):
    tops = {}
    for path in repo.files:
        match = JUNK.search(path)
        if match and not repo.excluded(path):
            tops.setdefault(path[:match.end()] if match.group().endswith("/") else path, None)
    return [Finding("", p) for p in tops]


@rule("large-files", GROUP, "warning", "No large files", "Use Git LFS or a GitHub Release. Every clone downloads the whole history.")
def large_files(repo):
    limit = repo.limits["file_megabytes"]
    return [Finding(f"{f.size / 1048576:.1f} MB", f.path) for f in repo.files.values()
            if f.size > limit * 1048576 and not repo.excluded(f.path)]


@rule("archives", GROUP, "info", "No archives", "Commit the files inside, or attach the archive to a GitHub Release.")
def archives(repo):
    return [Finding("", p) for p in repo.files if not repo.excluded(p)
            and extension(p) in ("zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "iso")]


@rule("merge-conflicts", GROUP, "error", "No leftover merge conflicts", "Decide which side is right and remove the markers.")
def merge_conflicts(repo):
    return [Finding("", p, n) for p in repo.texts() if re.search(r"^>{7}( |$)", repo.text(p), re.M)
            for n, line in enumerate(repo.text(p).split("\n"), 1) if re.match(r"<{7}( |$)", line)]


@rule("windows-names", GROUP, "warning", "File names work on Windows", "Rename them, on Windows the repository cannot be checked out.")
def windows_names(repo):
    found = [Finding("not allowed", p) for p in repo.files if RESERVED.search(p)]
    seen = {}
    for path in repo.files:
        other = seen.setdefault(path.lower(), path)
        if other != path:
            found.append(Finding(f"differs from {other} only in case", path))
    return found


@rule("broken-links", GROUP, "warning", "Symbolic links have a target", "Correct the link or remove it.")
def broken_links(repo):
    links = [f for f in repo.files.values() if f.link]
    folders = {p.rsplit("/", i)[0] for p in repo.files for i in range(1, p.count("/") + 1)}
    return [Finding(f"points to {f.link}", f.path) for f in links
            if normpath(join(dirname(f.path), f.link)) not in repo.files.keys() | folders] if links else None


@rule("json", GROUP, "error", "JSON files are valid", "Correct the syntax at this line.")
def valid_json(repo):
    paths = [p for p in repo.texts("json") if not re.search(r"(^|/)([tj]sconfig[^/]*|\.eslintrc|devcontainer)\.json$|\.vscode/", p)]
    found = []
    for path in paths:
        try:
            json.loads(repo.text(path))
        except json.JSONDecodeError as e:
            found.append(Finding(e.msg, path, e.lineno))
        except RecursionError:
            found.append(Finding("nested too deeply", path))
    return found if paths else None


@rule("encoding", GROUP, "info", "Text files are UTF-8", "Save the file as UTF-8.")
def encoding(repo):
    return [Finding("", p) for p, f in repo.files.items() if extension(p) in STYLED | {"md", "txt"} and f.data
            and not FOREIGN.search(p) and not repo.excluded(p) and repo.text(p) is None]


@rule("line-endings", GROUP, "info", "One kind of line ending per file", "Convert the file to LF. A .gitattributes file keeps it that way.")
def line_endings(repo):
    found = []
    for path in styled(repo):
        data = repo.files[path].data
        windows, every = data.count(b"\r\n"), data.count(b"\n")
        if 0 < windows < every:
            found.append(Finding(f"{windows} of {every} lines end in CRLF", path))
    return found


@rule("final-newline", GROUP, "info", "Files end with a new line", "Add a line break at the end. Most editors can do it when saving.")
def final_newline(repo):
    return [Finding("", p) for p in styled(repo) if repo.text(p) and not repo.text(p).endswith("\n")]


@rule("trailing-spaces", GROUP, "info", "No spaces at the end of lines", "Remove them. Most editors can do it when saving.")
def trailing_spaces(repo):
    return [Finding("", p, n) for p in styled(repo) for n, line in enumerate(repo.text(p).split("\n"), 1) if re.search(r"[ \t]$", line)]


@rule("mixed-indentation", GROUP, "info", "Tabs or spaces, not both", "Pick one for each file.")
def mixed_indentation(repo):
    found = []
    for path in styled(repo):
        text = repo.text(path)
        tabs, spaces = len(re.findall(r"^\t+\S", text, re.M)), len(re.findall(r"^(?: {2}| {4})+[^\s*]", text, re.M))
        if min(tabs, spaces) > 2:
            found.append(Finding(f"{tabs} lines with tabs, {spaces} with spaces", path))
    return found


@rule("empty-files", GROUP, "info", "No empty files", "Delete them, or say in the file what it is for.")
def empty_files(repo):
    return [Finding("", f.path) for f in repo.files.values() if f.size == 0 and not f.link and not repo.excluded(f.path)
            and not re.search(r"(^|/)(__init__\.py|\.?(git)?keep|\.nojekyll|py\.typed|index\.html)$", f.path)]
