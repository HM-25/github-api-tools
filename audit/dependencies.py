"""Rules for the packages a project uses."""

import json
import re

from .core import Finding, rule

GROUP = "Dependencies"
ECOSYSTEMS = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "composer.lock": "composer", "go.mod": "go",
              "gemfile.lock": "rubygems", "cargo.lock": "rust", "poetry.lock": "pip", "uv.lock": "pip"}


def parse(name, text):
    """(package, version) pairs from the text of a lock file."""
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        data = json.loads(text)
        for key, item in data.get("packages", {}).items():
            if "node_modules/" in key and item.get("version") and not item.get("link"):
                yield item.get("name") or key.rsplit("node_modules/", 1)[1], item["version"]
        if "packages" not in data:
            todo = [data.get("dependencies", {})]
            while todo:
                for package, item in todo.pop().items():
                    yield package, item.get("version", "")
                    todo.append(item.get("dependencies", {}))
    elif name == "composer.lock":
        data = json.loads(text)
        for item in data.get("packages", []) + data.get("packages-dev", []):
            yield item["name"], item["version"].lstrip("v")
    elif name == "yarn.lock":
        yield from re.findall(r'^"?((?:@[^/@\s"]+/)?[^@\s"]+)@[^\n]*:\n\s+version:?\s+"?([^"\s]+)', text, re.M)
    elif name == "go.mod":
        yield from re.findall(r"^\s*(?:require\s+)?([\w.-]+\.[\w-]+/\S+)\s+v(\S+)", text, re.M)
    elif name == "gemfile.lock":
        yield from re.findall(r"^ {4}(\S+) \(([^)\s]+)\)$", text, re.M)
    elif name in ("cargo.lock", "poetry.lock", "uv.lock"):
        yield from re.findall(r'^\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', text, re.M)
    else:
        yield from re.findall(r"^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)", text, re.M)


def packages(repo):
    """{ecosystem: {(package, version): path}} for every fixed version the repository names."""
    found = {}
    for path in repo.texts(foreign=True):
        name = path.rsplit("/", 1)[-1].lower()
        ecosystem = "pip" if re.fullmatch(r"requirements[\w.-]*\.txt", name) else ECOSYSTEMS.get(name)
        if not ecosystem or "node_modules/" in path or "vendor/" in path:
            continue
        try:
            pairs = list(parse(name, repo.text(path)))
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        for package, version in pairs:
            if re.fullmatch(r"\d[\w.+!-]*", version):
                found.setdefault(ecosystem, {}).setdefault((package.lower(), version), path)
    return found


def vulnerable(repo, severities):
    advisories = repo.fact("advisories")
    if advisories is None:
        return None
    found = []
    for a in advisories:
        if a["severity"] in severities:
            fixed = f", fixed in {a['fixed']}" if a["fixed"] else ""
            found.append(Finding(f"{a['package']} {a['version']}: {a['severity']}, {a['id']}{fixed}", a["path"]))
    return found


@rule("vulnerable-packages", GROUP, "error", "No packages with serious known vulnerabilities", "Update the package to the fixed version.")
def vulnerable_packages(repo):
    return vulnerable(repo, ("critical", "high"))


@rule("vulnerable-packages-minor", GROUP, "warning", "No packages with smaller known vulnerabilities", "Update the package to the fixed version.")
def vulnerable_packages_minor(repo):
    return vulnerable(repo, ("medium", "low", "unknown"))


@rule("lock-file", GROUP, "warning", "Versions are locked", "Commit the lock file, so everyone installs the same versions.")
def lock_file(repo):
    locks = {"package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock"),
             "composer.json": ("composer.lock",), "cargo.toml": ("cargo.lock",), "gemfile": ("gemfile.lock",)}
    found, seen = [], False
    for manifest, names in locks.items():
        path = repo.lower.get(manifest)
        if not path:
            continue
        if path.endswith(".json"):
            try:
                data = json.loads(repo.text(path) or "")
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            library = data.get("type") == "library" or not data.get("private") and (data.get("main") or data.get("exports"))
            if path == "package.json" and library or path == "composer.json" and data.get("type", "library") == "library":
                continue  # a library leaves the exact versions to the project that uses it
            needs = [k for key in ("dependencies", "devDependencies", "require", "require-dev") for k in data.get(key) or {}]
            if not [k for k in needs if k != "php" and not k.startswith("ext-")]:
                continue
        seen = True
        if not any(name in repo.lower for name in names):
            found.append(Finding(f"no {names[0]}", path))
    return found if seen else None


@rule("loose-versions", GROUP, "warning", "Versions are not left open", "Name a version, for example ==2.1.0 or ^2.1.")
def loose_versions(repo):
    found, seen = [], False
    for path in repo.texts("txt", "json"):
        name = path.rsplit("/", 1)[-1].lower()
        if re.fullmatch(r"requirements[\w.-]*\.txt", name):
            seen = True
            found += [Finding(line.strip(), path, n) for n, line in enumerate(repo.text(path).split("\n"), 1)
                      if re.fullmatch(r"\s*[A-Za-z0-9][\w.-]*(\[[^\]]*\])?\s*(#.*)?", line)]
        elif name in ("package.json", "composer.json"):
            seen = True
            found += [Finding("", path, n) for n, line in enumerate(repo.text(path).split("\n"), 1)
                      if re.search(r'^\s*"(?!version"|php"|ext-|type")[\w@./-]+"\s*:\s*"(\*|latest|x|dev-(master|main))"', line)]
    return found if seen else None


@rule("install-scripts", GROUP, "warning", "npm runs no code during installation", "Move it to a normal script. Attackers use these hooks, many people block them.")
def install_scripts(repo):
    path = repo.lower.get("package.json")
    text = repo.text(path) if path else None
    if text is None:
        return None
    return [Finding(m.group(1), path, n) for n, line in enumerate(text.split("\n"), 1)
            if (m := re.search(r'^\s*"(preinstall|install|postinstall)"\s*:', line))]


@rule("unsafe-sources", GROUP, "warning", "Packages come from a safe place", "Use https and a fixed commit or version, or the official package.")
def unsafe_sources(repo):
    paths = [p for p in repo.texts("txt", "json", "toml", "cfg") if re.search(r"(^|/)(requirements[\w.-]*\.txt|package\.json|composer\.json|pyproject\.toml|setup\.cfg)$", p, re.I)]
    pattern = r"git\+http://|git://|--(extra-)?index-url\s+http://|--trusted-host|\"secure-http\"\s*:\s*false|git\+(https|ssh)://[^\s\"'@]+(\.git)?[\"'\s]*$"
    return [Finding("", p, n) for p in paths for n, line in enumerate(repo.text(p).split("\n"), 1) if re.search(pattern, line)] if paths else None
