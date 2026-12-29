"""Rules for Python. They read the syntax tree, so comments and strings never confuse them."""

import ast
import re
import warnings

from .core import Finding, rule

GROUP = "Python"
BRANCHES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.comprehension, ast.Assert)
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def parse(repo, path):
    """The syntax tree, or the SyntaxError."""
    key = ("tree", path)
    if key not in repo._cache:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                repo._cache[key] = ast.parse(repo.text(path))
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            repo._cache[key] = e
    return repo._cache[key]


def nodes(repo, kinds, tests=True):
    for path in repo.texts("py", tests=tests):
        tree = parse(repo, path)
        if isinstance(tree, ast.AST):
            for node in ast.walk(tree):
                if isinstance(node, kinds):
                    yield path, node


def dotted(node):
    """'os.path.join' for the matching syntax, '' for anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def python_rule(rule_id, severity, title, fix, kinds, tests=True):
    """A rule that asks a question about each node of some kinds. The answer is a text (bad) or None."""
    def register(judge):
        def check(repo):
            if not repo.texts("py", tests=tests):
                return None
            return [Finding(text, path, node.lineno) for path, node in nodes(repo, kinds, tests)
                    if (text := judge(node)) is not None]
        rule(rule_id, GROUP, severity, title, fix)(check)
        return judge
    return register


@rule("py-syntax", GROUP, "error", "Python files can be read", "Correct the syntax error.")
def syntax(repo):
    paths = repo.texts("py")
    bad = [(p, parse(repo, p)) for p in paths if not isinstance(parse(repo, p), ast.AST)]
    return [Finding(getattr(e, "msg", None) or str(e), p, getattr(e, "lineno", None) or 0) for p, e in bad] if paths else None


@python_rule("py-eval", "error", "No eval or exec", "Use ast.literal_eval() for data, and functions for code.", ast.Call, tests=False)
def uses_eval(call):
    return dotted(call.func) if dotted(call.func) in ("eval", "exec") else None


@python_rule("py-shell", "error", "Commands do not go through a shell",
             "Pass a list to subprocess.run() and leave out shell=True.", ast.Call, tests=False)
def uses_shell(call):
    fixed = call.args and isinstance(call.args[0], ast.Constant)
    shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords)
    name = dotted(call.func)
    return name if not fixed and (shell or name in ("os.system", "os.popen")) else None


@python_rule("py-unsafe-load", "error", "Unknown data is loaded safely", "Use json, or yaml.safe_load().", ast.Call, tests=False)
def unsafe_load(call):
    name = dotted(call.func)
    if name == "yaml.load":
        loaders = [dotted(a) for a in call.args[1:]] + [dotted(k.value) for k in call.keywords if k.arg == "Loader"]
        return None if any("Safe" in loader for loader in loaders) else name
    return name if name in ("pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "shelve.open") else None


@python_rule("py-tls", "error", "Certificates are checked", "Remove verify=False, install the missing certificate instead.", ast.Call, tests=False)
def no_tls(call):
    off = any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False for k in call.keywords)
    return "verify=False" if off else dotted(call.func) if dotted(call.func) == "ssl._create_unverified_context" else None


@python_rule("py-sql", "error", "No values glued into SQL", "Pass the values as parameters: execute(sql, (value,)).", ast.Call, tests=False)
def glued_sql(call):
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in ("execute", "executemany", "executescript") or not call.args:
        return None
    sql = call.args[0]
    glued = (isinstance(sql, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in sql.values)
             or isinstance(sql, ast.BinOp) and isinstance(sql.op, (ast.Add, ast.Mod)) and not
             (isinstance(sql.left, ast.Constant) and isinstance(sql.right, ast.Constant))
             or isinstance(sql, ast.Call) and isinstance(sql.func, ast.Attribute) and sql.func.attr == "format")
    return "" if glued else None


@python_rule("py-timeout", "warning", "Web requests have a time limit", "Add timeout=30, otherwise the program can hang forever.", ast.Call, tests=False)
def no_timeout(call):
    name = dotted(call.func)
    web = re.fullmatch(r"requests\.(get|post|put|patch|delete|head|request)|(urllib\.request\.)?urlopen", name)
    return name if web and not any(k.arg in ("timeout", None) for k in call.keywords) else None


@python_rule("py-bare-except", "warning", "Errors are not swallowed", "Name the exception you expect, and handle or log it.", ast.ExceptHandler, tests=False)
def swallows(handler):
    if handler.type is None:
        return "except without a type"
    silent = all(isinstance(n, ast.Pass) for n in handler.body)
    return "ignores every error" if silent and dotted(handler.type) in ("Exception", "BaseException") else None


@python_rule("py-mutable-default", "warning", "No lists or dicts as default values",
             "Use None and create it inside the function. The default is shared by all calls.", FUNCTIONS)
def mutable_default(function):
    defaults = [*function.args.defaults, *filter(None, function.args.kw_defaults)]
    bad = any(isinstance(d, (ast.List, ast.Dict, ast.Set)) or isinstance(d, ast.Call) and dotted(d.func) in ("list", "dict", "set") for d in defaults)
    return function.name if bad else None


@python_rule("py-star-import", "warning", "No import *", "Import the names you use.", ast.ImportFrom)
def star_import(node):
    return node.module or "." if any(a.name == "*" for a in node.names) else None


@python_rule("py-temp-file", "warning", "Temporary files are created safely", "Use tempfile.NamedTemporaryFile() or mkstemp().", ast.Call)
def temp_file(call):
    return "tempfile.mktemp" if dotted(call.func) == "tempfile.mktemp" else None


@rule("py-complexity", GROUP, "warning", "Functions are not too complex", "Split the function. Each branch needs its own test.")
def complexity(repo):
    if not repo.texts("py", tests=False):
        return None
    found = []
    for path, function in nodes(repo, FUNCTIONS, False):
        score = 1 + sum(isinstance(n, BRANCHES) + (len(n.values) - 1 if isinstance(n, ast.BoolOp) else 0) for n in ast.walk(function))
        if score > repo.limits["complexity"]:
            found.append(Finding(f"{function.name}: {score} paths", path, function.lineno))
    return found


@rule("py-function-length", GROUP, "warning", "Functions are not too long", "Split the function by step.")
def function_length(repo):
    limit = repo.limits["function_lines"]
    return [Finding(f"{n.name}: {n.end_lineno - n.lineno + 1} lines", p, n.lineno) for p, n in nodes(repo, FUNCTIONS, False)
            if n.end_lineno - n.lineno + 1 > limit] if repo.texts("py", tests=False) else None


@rule("py-arguments", GROUP, "info", "Functions do not take too many arguments", "Group them in a dataclass.")
def arguments(repo):
    limit = repo.limits["function_arguments"]
    return [Finding(f"{n.name}: {count}", p, n.lineno) for p, n in nodes(repo, FUNCTIONS, False)
            if (count := len(n.args.posonlyargs + n.args.args + n.args.kwonlyargs)) > limit] if repo.texts("py", tests=False) else None


@python_rule("py-none", "info", "None is compared with is", "Write 'is None' or 'is not None'.", ast.Compare)
def compares_none(node):
    pairs = zip(node.ops, node.comparators)
    return "" if any(isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(c, ast.Constant) and c.value is None for op, c in pairs) else None


@python_rule("py-encoding", "info", "Text files are opened with an encoding", "Add encoding=\"utf-8\", Windows uses another one by default.", ast.Call, tests=False)
def open_encoding(call):
    if dotted(call.func) != "open":
        return None
    mode = next((k.value for k in call.keywords if k.arg == "mode"), call.args[1] if len(call.args) > 1 else None)
    binary = mode is not None and (not isinstance(mode, ast.Constant) or "b" in str(mode.value))
    return None if binary or any(k.arg in ("encoding", None) for k in call.keywords) else ""


@python_rule("py-weak-hash", "warning", "No md5 or sha1", "Use sha256, or say usedforsecurity=False.", ast.Call, tests=False)
def weak_hash(call):
    weak = dotted(call.func) in ("hashlib.md5", "hashlib.sha1")
    return dotted(call.func) if weak and not any(k.arg == "usedforsecurity" for k in call.keywords) else None


@rule("py-unused-imports", GROUP, "warning", "No unused imports", "Remove them.")
def unused_imports(repo):
    paths = [p for p in repo.texts("py") if not p.endswith("__init__.py")]
    passed_on = {((n.module or "").rsplit(".", 1)[-1], a.name) for _, n in nodes(repo, ast.ImportFrom) for a in n.names}
    found = []
    for path in paths:
        tree = parse(repo, path)
        if not isinstance(tree, ast.AST):
            continue
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        used |= {w for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) for w in re.findall(r"\w+", n.value)}
        lines = repo.text(path).split("\n")
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and getattr(node, "module", "") != "__future__" and "noqa" not in lines[node.lineno - 1]:
                names = [(a.asname or a.name).split(".")[0] for a in node.names if a.name != "*"]
                found += [Finding(name, path, node.lineno) for name in names
                          if name not in used and (path.rsplit("/", 1)[-1][:-3], name) not in passed_on]
    return found if paths else None


@rule("py-docstrings", GROUP, "info", "Files say what they are for", "Start the file with a docstring of one or two lines.")
def docstrings(repo):
    trees = [(p, parse(repo, p)) for p in repo.texts("py", tests=False)]
    trees = [(p, t) for p, t in trees if isinstance(t, ast.AST) and t.body]
    return [Finding("", p) for p, t in trees if not ast.get_docstring(t)] if trees else None


@rule("py-names", GROUP, "warning", "Names follow PEP 8", "Use snake_case for functions and CapWords for classes.")
def names(repo):
    if not repo.texts("py", tests=False):
        return None
    return [Finding(n.name, p, n.lineno) for p, n in nodes(repo, (*FUNCTIONS, ast.ClassDef), False)
            if not (re.fullmatch(r"_*[A-Z][A-Za-z0-9]*", n.name) if isinstance(n, ast.ClassDef)
                    else re.fullmatch(r"_*[a-z0-9_]*|(visit|do|test|depart)_\w+|setUp\w*|tearDown\w*", n.name))]


@python_rule("py-random", "error", "Secrets are not made with a simple random function", "Use the secrets module.", ast.Assign, tests=False)
def weak_random(node):
    secret = any(re.search(r"(?i)token|passw|secret|salt|nonce|otp|api_?key", dotted(t)) for t in node.targets)
    calls = [dotted(n.func) for n in ast.walk(node.value) if isinstance(n, ast.Call)] if secret else []
    return next((c for c in calls if re.fullmatch(r"random\.(random|randint|choices?|randrange|sample|getrandbits)", c)), None)


@python_rule("py-extract", "warning", "Archives are unpacked safely", "Add filter=\"data\", an archive can otherwise write outside the folder.", ast.Call, tests=False)
def unsafe_extract(call):
    tar = isinstance(call.func, ast.Attribute) and call.func.attr == "extractall" and re.search(r"(?i)tar", dotted(call.func.value))
    return dotted(call.func) if tar and not any(k.arg == "filter" for k in call.keywords) else None


@python_rule("py-assert", "info", "Checks cannot be switched off", "Use if and raise, python -O leaves out every assert.", ast.Assert, tests=False)
def uses_assert(node):
    return ""


@rule("py-unreachable", GROUP, "warning", "All code can run", "Delete it, or correct the line before it.")
def unreachable(repo):
    if not repo.texts("py"):
        return None
    ends = (ast.Return, ast.Raise, ast.Break, ast.Continue)
    return [Finding("", p, after.lineno) for p, node in nodes(repo, ast.AST) for name in ("body", "orelse", "finalbody")
            if isinstance(getattr(node, name, None), list) for before, after in zip(getattr(node, name), getattr(node, name)[1:]) if isinstance(before, ends)]


@rule("py-unused-functions", GROUP, "info", "Every function is used", "Delete it, or test it if others use it.")
def unused_functions(repo):
    paths = repo.texts("py")
    if not paths or any(p in repo.lower for p in ("setup.py", "setup.cfg")):  # a library is used by others
        return None
    words = {}
    for path in paths + repo.texts("toml", "html", "yml", "yaml", "cfg", "ini", "sh"):
        for word in re.findall(r"\w+", repo.text(path)):
            words[word] = words.get(word, 0) + 1
    return [Finding(n.name, p, n.lineno) for p, n in nodes(repo, FUNCTIONS, False)
            if words[n.name] == 1 and not n.decorator_list and not n.name.startswith("__") and not re.match(r"(visit|do|test|depart|handle|on)_", n.name)]


@python_rule("py-loop-closure", "warning", "Functions in a loop keep their own value", "Write lambda x=x: ..., otherwise all of them see the last value.",
             (ast.For, ast.AsyncFor), tests=False)
def loop_closure(loop):
    names = {n.id for n in ast.walk(loop.target) if isinstance(n, ast.Name)}
    for call in (n for body in loop.body for n in ast.walk(body) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)):
        for value in call.args:
            if call.func.attr in ("append", "connect", "bind", "add_callback") and isinstance(value, ast.Lambda):
                used = {n.id for n in ast.walk(value.body) if isinstance(n, ast.Name)} - {a.arg for a in value.args.args}
                if used & names:
                    return ", ".join(sorted(used & names))
    return None
