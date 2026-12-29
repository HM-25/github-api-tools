"""Rules that look at the shape of the code: functions, nesting, copies and leftovers."""

import re
from dataclasses import dataclass

from .core import CODE, Finding, extension, rule

GROUP = "Code structure"
BY_KEYWORD = re.compile(r"\bfunction\b\s*&?\s*([\w$]*)\s*\(")
BY_MODIFIER = re.compile(r"^[ \t]*(?:(?:public|private|protected|internal|static|final|async|override|virtual|synchronized)\s+)+"
                         r"[\w<>\[\],.? ]*?\b(\w+)\s*\(", re.M)
GO = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*(?:\[[^\]]*\])?\(", re.M)
HEADS = {"php": BY_KEYWORD, "js": BY_KEYWORD, "mjs": BY_KEYWORD, "cjs": BY_KEYWORD, "jsx": BY_KEYWORD, "ts": BY_KEYWORD, "tsx": BY_KEYWORD,
         "java": BY_MODIFIER, "cs": BY_MODIFIER, "go": GO}
BRANCH = re.compile(r"\b(?:if|elseif|for|foreach|while|case|catch)\b|&&|\|\||\?(?![?>:.\-)])(?<!\?\?)")
COPY_LINES = 12


@dataclass
class Function:
    path: str
    name: str
    line: int
    lines: int
    arguments: int
    start: int
    end: int
    complexity: int = 1
    depth: int = 0


def closing(text, start):
    """The position after the bracket that closes the one at start, or None."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    opening, closer, depth = text[start], pairs[text[start]], 0
    for match in re.compile("[" + re.escape(opening + closer) + "]").finditer(text, start):
        depth += 1 if match.group() == opening else -1
        if depth == 0:
            return match.end()
    return None


def functions(repo):
    """Every function with a body in the languages that use braces."""
    if "functions" not in repo._cache:
        repo._cache["functions"] = [f for p in repo.texts(*HEADS, tests=False) for f in in_file(p, repo.masked(p))]
    return repo._cache["functions"]


def in_file(path, text):
    found = []
    for head in HEADS[extension(path)].finditer(text):
        after = closing(text, head.end() - 1)
        body = re.compile(r"[^{;]*").match(text, after).end() if after else len(text)
        end = closing(text, body) if text[body:body + 1] == "{" else None
        if not end:
            continue
        inner = re.sub(r"\([^()]*\)|\[[^\[\]]*\]", "", text[head.end():after - 1])
        count = len([a for a in inner.split(",") if a.strip()])
        line = text.count("\n", 0, head.start(1)) + 1
        found.append(Function(path, head.group(1) or "(unnamed)", line, text.count("\n", body, end) + 1, count, body, end))
    for f in found:
        own = text[f.start:f.end]
        for g in found:  # a function inside a function is judged on its own
            if f.start < g.start and g.end < f.end:
                own = own.replace(text[g.start:g.end], "", 1)
        f.complexity = 1 + len(BRANCH.findall(own))
        depth = 0
        for bracket in re.findall(r"[{}]", own):
            depth += 1 if bracket == "{" else -1
            f.depth = max(f.depth, depth - 1)
    return found


@rule("complex-functions", GROUP, "warning", "Functions are not too complex", "Split the function. Each branch needs its own test.")
def complex_functions(repo):
    limit = repo.limits["complexity"]
    return [Finding(f"{f.name}: {f.complexity} paths", f.path, f.line) for f in functions(repo)
            if f.complexity > limit] if functions(repo) else None


@rule("long-functions", GROUP, "warning", "Functions are not too long", "Split the function by step.")
def long_functions(repo):
    limit = repo.limits["function_lines"]
    return [Finding(f"{f.name}: {f.lines} lines", f.path, f.line) for f in functions(repo)
            if f.lines > limit and f.name != "(unnamed)"] if functions(repo) else None


@rule("many-arguments", GROUP, "info", "Functions do not take too many arguments", "Pass one object or array with names.")
def many_arguments(repo):
    limit = repo.limits["function_arguments"]
    return [Finding(f"{f.name}: {f.arguments}", f.path, f.line) for f in functions(repo)
            if f.arguments > limit] if functions(repo) else None


@rule("deep-nesting", GROUP, "warning", "Code is not nested too deeply", "Return early, or move the inner part to its own function.")
def deep_nesting(repo):
    found = [f for f in functions(repo) if extension(f.path) in ("php", "java", "cs", "go")]
    return [Finding(f"{f.name}: {f.depth} levels", f.path, f.line) for f in found if f.depth > repo.limits["nesting"]] if found else None


@rule("copied-code", GROUP, "warning", "Code is not copied", "Move the common part to one function and call it from both places.")
def copied_code(repo):
    paths = [p for p in repo.code(tests=False) if extension(p) not in ("css", "scss", "less", "sql")]
    if not paths:
        return None
    seen, found = {}, []
    for path in paths:
        lines = [(n, " ".join(t.split())) for n, t in enumerate(repo.masked(path, False).split("\n"), 1)]
        lines = [(n, t) for n, t in lines if len(t) > 3 and not re.match(r"(use|import|from|require|include|namespace|using|package)\b", t)]
        skip = 0
        for i in range(len(lines) - COPY_LINES + 1):
            block = tuple(t for _, t in lines[i:i + COPY_LINES])
            if sum(map(len, block)) < 240:
                continue
            first = seen.setdefault(hash(block), (path, lines[i][0], i))
            if first[:2] == (path, lines[i][0]) or i < skip or (first[0] == path and i - first[2] < COPY_LINES):
                continue
            found.append(Finding(f"same {COPY_LINES} or more lines as {first[0]}:{first[1]}", path, lines[i][0]))
            skip = i + 4 * COPY_LINES
    return found


@rule("dead-comments", GROUP, "warning", "No code in comments", "Delete it. Git still has it if you need it back.")
def dead_comments(repo):
    paths = [p for p in repo.code(tests=False) if extension(p) in CODE - {"css", "scss", "less", "go"}]  # Go shows examples in comments
    code = re.compile(r"^\s*(//|#)\s*(.*[;{}]|(if|for|while|return|def|import|echo)\b.*[:;(].*|[A-Za-z_$][\w$.>\[\]'\"-]*\s*=\s*[^=].*|[\w$.>:-]+\(.*\))\s*$")
    found = []
    for path in paths:
        run = 0
        for number, line in enumerate(repo.text(path).split("\n") + [""], 1):
            if code.match(line):
                run += 1
                continue
            if run >= 3:
                found.append(Finding(f"{run} lines", path, number - run))
            run = 0
    return found if paths else None


@rule("empty-catch", GROUP, "warning", "Errors are not swallowed", "Handle or log the error, or say in a comment why it may be ignored.")
def empty_catch(repo):
    paths = repo.texts("php", "js", "mjs", "cjs", "jsx", "ts", "tsx", "java", "cs", tests=False)
    found = []
    for path in paths:
        for match in re.finditer(r"\bcatch\b\s*(\([^)]*\)\s*)?\{(\s*)\}", repo.masked(path)):
            if not repo.text(path)[match.start(2):match.end(2)].strip():  # a comment is a reason
                found.append(Finding("", path, repo.text(path).count("\n", 0, match.start()) + 1))
    return found if paths else None
