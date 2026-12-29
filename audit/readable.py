"""Can a person read this code easily? Also finds what a chat with an AI tool leaves behind.

Nobody can prove from the text who wrote it. These rules look for traces and habits that make code harder to read,
and those are worth fixing whoever wrote them.
"""

import re

from .core import HASH_COMMENTS, HASH_TOKENS, PHP_TOKENS, SLASH_TOKENS, Finding, extension, rule
from .structure import functions

GROUP = "Human readable"
TOOLS = r"(?:ChatGPT|GPT-?\d[\w.]*|OpenAI|Claude(?: Code)?|Anthropic|(?:GitHub )?Copilot|Gemini|Cursor|Codex|Codeium|Windsurf|an? (?:AI|LLM)\b|AI\b)"
CREDIT = re.compile(r"(?i)\b(?:generated|written|created|made|coded|built|refactored|assisted|powered)\s+(?:by|with|using|via)\s+(?:\[)?" + TOOLS
                    + r"|co-authored-by:.{0,80}\b(?:claude|copilot|chatgpt|openai|anthropic|cursor|gemini|codex)\b|\bAI[- ]generated\b")
CHAT = re.compile(r"(?i)\bas an AI\b|\bhere(?:'s| is) (?:the|an?|your) (?:updated|complete|full|corrected|improved|modified|refactored) (?:code|version|file|function|implementation)"
                  r"|\b(?:rest|remainder) of (?:the|your) (?:code|file|function|class|implementation)\b.{0,60}\b(?:same|unchanged|here|remains?|stays?)\b"
                  r"|\.\.\.\s*(?:existing|other|remaining|previous|rest of)\b.{0,60}\b(?:code|methods?|functions?|logic|implementation)\b"
                  r"|\b(?:I've|I have) (?:updated|added|fixed|changed|refactored|implemented|removed)\b|^\W*(?:certainly|sure|absolutely|of course)!"
                  r"|\blet me know if\b|\bin a real(?:-world)? (?:application|implementation|scenario|app)\b|\breplace (?:this )?with your (?:own|actual)\b"
                  r"|\byour (?:code|logic|implementation) (?:goes )?here\b|\bknowledge cutoff\b")
FILLER = re.compile(r"(?i)\b(robust|seamless(?:ly)?|comprehensive|leverag(?:e|es|ing)|cutting-edge|state-of-the-art|delve|effortless(?:ly)?|elevate|streamlin(?:e|ed|es)"
                    r"|game-chang(?:er|ing)|best-in-class|world-class|blazing(?:ly)?[- ]fast|empower(?:s|ing)?|holistic|meticulous(?:ly)?|revolutioni[sz]\w+)\b")
LONGEST = 1000  # characters of a line that are read, minified files have endless ones
EMOJI = re.compile("[\U0001F300-\U0001FAFF\u2705\u274c\u2728\u26a0\u2b50\u26a1\u2714\u2716]")
VAGUE = r"(?:data|temp|tmp|result|res|value|val|item|obj|object|arr|array|list|var|variable|thing|stuff|test)\d+|foo|foobar|stuff|thing|myvar|asdf|blah"
VAGUE_CALL = r"(?:do|handle|process|manage|run|perform)(?:It|Stuff|Things?|Data|Everything|All|Logic|Work)|myFunction|helper\d*|function\d+|newFunction|test\d+"
SMALL = {"the", "a", "an", "to", "of", "and", "or", "for", "in", "on", "if", "is", "it", "this", "that", "with", "from", "by", "as", "we", "be", "new", "all", "each", "into", "its", "are"}


def comments(repo, path):
    """[(line, text, is it alone on its line)] for every comment, without // or #."""
    if ("comments", path) not in repo._cache:
        ext, text = extension(path), repo.text(path)
        tokens = PHP_TOKENS if ext == "php" else HASH_TOKENS if ext in HASH_COMMENTS else SLASH_TOKENS
        repo._cache["comments", path] = [
            (text.count("\n", 0, m.start()) + 1, re.sub(r"^\s*(?://+|#+|/\*+|\*+/?)|\*+/\s*$", "", m.group(), flags=re.M).strip(), not text[text.rfind("\n", 0, m.start()) + 1:m.start()].strip())
            for m in tokens.finditer(text) if m.group("comment")]
    return repo._cache["comments", path]


def in_comments(repo, pattern, paths):
    for path in paths:
        for first, text, _ in comments(repo, path):
            for number, line in enumerate(text.split("\n"), first):
                match = pattern.search(line[:LONGEST])
                if match:
                    yield Finding(shorten(match.group()), path, number)


def in_documents(repo, pattern):
    for path in repo.texts("md", "txt", "rst"):
        for number, line in enumerate(repo.text(path).split("\n"), 1):
            match = pattern.search(line[:LONGEST])
            if match and not re.match(r"\s*[-*] \[.\]", line):  # a checklist speaks for the reader
                yield Finding(shorten(match.group()), path, number)


def shorten(text):
    text = " ".join(text.split())
    return text if len(text) <= 60 else text[:57] + "..."


def words(text):
    """The words of a name or a sentence: getUserName and get_user_name are get, user, name."""
    found = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", text)
    return {re.sub(r"(?<=\w{3})(?:ies|es|s|ing|ed)$", "", w.lower()) for w in found}


@rule("ai-chat", GROUP, "error", "No leftovers of a chat with an AI tool", "Delete the text, and check that the code around it is complete. Such lines often stand where code is missing.")
def ai_chat(repo):
    return [*in_comments(repo, CHAT, repo.code()), *in_documents(repo, CHAT)]


@rule("ai-credit", GROUP, "warning", "No credits for AI tools", "Delete the line. The person who commits the code is responsible for it.")
def ai_credit(repo):
    messages = [Finding(f"{(c.get('sha') or '')[:7]}: {shorten(m.group())}") for c in repo.fact("commits") or [] if isinstance(c, dict)
                for m in [CREDIT.search((c.get("commit") or {}).get("message") or "")] if m]
    return [*in_comments(repo, CREDIT, repo.code()), *in_documents(repo, CREDIT), *messages]


@rule("ai-files", GROUP, "info", "No settings of AI tools in the repository", "Keep it on your computer and add it to .gitignore, unless the whole team uses it.")
def ai_files(repo):
    name = re.compile(r"(?i)(^|/)(CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|\.aider[^/]*|\.(claude|cursor|windsurf|continue)/.*)$")
    return [Finding("", path) for path in repo.files if name.search(path)]


@rule("comment-repeats", GROUP, "warning", "Comments say more than the code", "Delete it, or write why the code does this. What it does is already in the next line.")
def comment_repeats(repo):
    paths, found = repo.code(tests=False), []
    for path in paths:
        lines = repo.text(path).split("\n")
        for line, text, alone in comments(repo, path):
            said = words(text) - SMALL
            if not alone or "\n" in text or not 2 <= len(said) <= 6 or line >= len(lines) or not lines[line].strip() or re.search(r"[@:=;(){}]|https?|\bphpcs|eslint|noqa", text):
                continue
            if said <= words(lines[line]) and re.search(r"[=(]|\breturn\b", lines[line]):
                found.append(Finding(shorten(text), path, line))
    return found if paths else None


@rule("empty-docblock", GROUP, "info", "Descriptions of functions explain something", "Say what a caller has to know, or delete it. The name and the types are already in the code.")
def empty_docblock(repo):
    paths, found = repo.texts("php", "js", "ts", "java", tests=False), []
    for path in paths:
        text = repo.text(path)
        for match in re.finditer(r"/\*\*((?:(?!\*/).){0,4000})\*/\s*(?:(?:public|private|protected|static|final|abstract|export|async|default)\s+)*function\s+&?(\w+)", text, re.S):
            said = [t for t in (re.sub(r"^\s*\*?\s*", "", t).strip() for t in match.group(1).split("\n")) if t]
            told = words(" ".join(t for t in said if not t.startswith("@"))) - SMALL
            extra = any(re.match(r"@(param|return)\s+\S+(\s+\$\w+)?\s+\w+", t) or re.match(r"@(?!param|return)", t) or "inheritdoc" in t.lower() for t in said)
            if told and not extra and told <= words(match.group(2)) | {"function", "method", "return", "value"}:
                found.append(Finding(match.group(2), path, text.count("\n", 0, match.start()) + 1))
    return found if paths else None


@rule("comment-amount", GROUP, "warning", "The code is not buried in comments", "Keep the comments that give a reason and delete the rest. Clear names say more.")
def comment_amount(repo):
    paths, found = [p for p in repo.code(tests=False) if extension(p) not in ("css", "scss", "less", "sql")], []
    for path in paths:
        code = sum(1 for line in repo.masked(path, False).split("\n") if line.strip())
        # Descriptions of functions and the licence at the top do not count.
        short = [c for c in comments(repo, path) if c[2] and "\n" not in c[1] and c[0] > 5]
        if code >= 40 and len(short) > code * repo.limits["comment_percent"] / 100:
            found.append(Finding(f"{len(short)} lines of comments for {code} lines of code", path))
    return found if paths else None


@rule("comment-decoration", GROUP, "info", "Comments are plain sentences", "Remove the lines, boxes and step numbers. A function with a good name separates parts better.")
def comment_decoration(repo):
    paths = repo.code(tests=False)
    pattern = re.compile(r"^\W*(?:[=\-*#~_\u2500\u2550]{4,}.*\w.*|\w.*[=\-*#~_\u2500\u2550]{6,}|(?:step|phase|section)\s*\d+\b.*|\d+[.)]\s+[A-Z].*)$", re.I)
    return [Finding(shorten(t), p, n) for p in paths for n, t, alone in comments(repo, p) if alone and n > 25 and "\n" not in t and pattern.match(t)] if paths else None


@rule("emoji", GROUP, "warning", "No emoji in the code", "Use a word. Emoji look different on every computer, and logs and terminals often cannot show them.")
def emoji(repo):
    paths = repo.code(tests=False)
    return [Finding("", p, n) for p in paths for n, line in enumerate(repo.text(p).split("\n"), 1) if len(line) < 2000 and EMOJI.search(line)] if paths else None


@rule("typed-characters", GROUP, "warning", "Only characters from the keyboard in code and comments", "Type a normal quote, hyphen or space. These come from pasted text and some of them break code.")
def typed_characters(repo):
    paths, found = repo.code(tests=False), []
    for path in paths:
        code = repo.masked(path).split("\n")
        found += [Finding("space that looks normal", path, n) for n, line in enumerate(code, 1) if re.search("[\u00a0\u200b\u202f\ufeff]", line)]
        found += in_comments(repo, re.compile("[\u2013\u2014\u2018\u2019\u201c\u201d\u2026\u2192]"), [path])
    return found if paths else None


@rule("vague-names", GROUP, "warning", "Names say what is inside", "Name it after what it holds or does: $openTickets, not $data2.")
def vague_names(repo):
    paths = repo.texts("php", "js", "mjs", "jsx", "ts", "tsx", "py", tests=False)
    pattern = re.compile(r"(?<![\w>:.$'\"])(?:\$|(?:let|const|var)\s+|(?<=^)\s*)((?i:" + VAGUE + r"))\s*=(?![=>])|\b(?:function|def)\s+&?(" + VAGUE_CALL + r")\s*\(")
    found = {}
    for path in paths:
        for number, line in enumerate(repo.masked(path).split("\n"), 1):
            for match in pattern.finditer(line) if len(line) < 2000 else ():
                found.setdefault((path, match.group(1) or match.group(2)), number)
    return [Finding(name, path, number) for (path, name), number in found.items()] if paths else None


@rule("nested-choice", GROUP, "warning", "No ?: inside another ?:", "Use if, or match in PHP. Nobody reads two of them in one line without mistakes.")
def nested_choice(repo):
    paths = repo.texts("php", "js", "mjs", "jsx", "ts", "tsx", tests=False)
    return [Finding("", p, n) for p in paths for n in nested(repo.masked(p))] if paths else None


def nested(code):
    """Lines where a choice starts while another one is still open."""
    depth, opened, lines = 0, [], []
    for match in re.finditer(r"[()\[\]{},;]|(?<=[\w)\]\s])\s\?\s", code):
        sign = match.group().strip()
        if sign == "?":
            if opened:
                lines.append(code.count("\n", 0, match.end() - 1) + 1)
            opened.append(depth)
        elif sign in "([{":
            depth += 1
        else:
            depth -= sign in ")]}"
            while opened and (opened[-1] > depth or sign in ",;" and opened[-1] == depth):
                opened.pop()
    return sorted(set(lines))


@rule("long-conditions", GROUP, "warning", "Conditions are short", "Give parts of it a name: $isOwner = ...; or move it to a function.")
def long_conditions(repo):
    paths, found = repo.texts("php", "js", "mjs", "jsx", "ts", "tsx", "java", "cs", tests=False), []
    for path in paths:
        code = repo.masked(path)
        for match in re.finditer(r"\b(?:if|while)\s*(\((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*\))", code):
            parts = len(re.findall(r"&&|\|\|", match.group(1))) + 1
            if parts > repo.limits["condition_parts"]:
                found.append(Finding(f"{parts} parts", path, code.count("\n", 0, match.start()) + 1))
    return found if paths else None


@rule("unexplained-functions", GROUP, "info", "Long functions explain themselves", "Write one sentence above it: what it does and why it is needed.")
def unexplained_functions(repo):
    found = []
    for f in functions(repo):
        if f.lines < 40 or f.name == "(unnamed)" or extension(f.path) not in ("php", "js", "ts", "java"):
            continue
        if not any(f.line - 12 <= line <= f.line + f.lines for line, _, _ in comments(repo, f.path)):
            found.append(Finding(f"{f.name}: {f.lines} lines", f.path, f.line))
    return found if functions(repo) else None


@rule("filler-words", GROUP, "info", "Texts are plain", "Say what it does instead. Words such as robust or seamless tell the reader nothing.")
def filler_words(repo):
    found = []
    for path in repo.texts("md", "txt", "rst"):
        hits = [(n, m.group().lower()) for n, line in enumerate(repo.text(path).split("\n"), 1) for m in FILLER.finditer(line)]
        if len({w for _, w in hits}) >= 3:
            found.append(Finding(", ".join(sorted({w for _, w in hits})[:5]), path, hits[0][0]))
    return found
