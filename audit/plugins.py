"""Rules for GLPI and WordPress plugins. They only apply when the repository is one.

The GLPI rules follow GLPI's own source and changelog, up to version 12.0.
"""

import re

from .core import Finding, rule

GLPI, WORDPRESS = "GLPI plugin", "WordPress plugin"


def glpi(repo):
    """The key of the plugin, for example 'fields', or None."""
    match = re.search(r"function\s+plugin_version_(\w+)\s*\(", repo.text("setup.php") or "") if "setup.php" in repo.files else None
    return match.group(1) if match else None


def constant(text, value):
    """The text behind a PHP value: a string, or a constant that is defined in the same file."""
    value = value.strip()
    if value[:1] in "\"'":
        return value.strip("\"'")
    match = re.search(r"(?:define\s*\(\s*[\"']" + re.escape(value) + r"[\"']\s*,|const\s+" + re.escape(value) + r"\s*=)\s*[\"']([^\"']+)", text)
    return match.group(1) if match else None


def value(repo, key):
    text = repo.masked("setup.php", False)
    match = re.search(r"[\"']" + key + r"[\"']\s*=>\s*([\w]+|[\"'][^\"']*[\"'])", text)
    return constant(text, match.group(1)) if match else None


def oldest(repo):
    """The oldest GLPI version the plugin supports, as numbers."""
    text = repo.masked("setup.php", False)
    block = re.search(r"[\"']glpi[\"']\s*=>\s*(\[|array\()(.*?)[\])]", text, re.S)
    found = re.search(r"[\"']min[\"']\s*=>\s*(\w+|[\"'][^\"']*[\"'])", block.group(2)) if block else None
    version = constant(text, found.group(1)) if found else value(repo, "minGlpiVersion")
    return tuple(int(n) for n in re.findall(r"\d+", version)[:3]) if version else None


@rule("glpi-functions", GLPI, "error", "GLPI finds the functions it needs", "Add the function. GLPI calls it by this exact name.")
def glpi_functions(repo):
    key = glpi(repo)
    if not key:
        return None
    text = repo.text("setup.php") + (repo.text("hook.php") or "" if "hook.php" in repo.files else "")
    return [Finding(f"{name}() is missing") for name in (f"plugin_init_{key}", f"plugin_{key}_install", f"plugin_{key}_uninstall")
            if not re.search(r"function\s+" + name + r"\s*\(", text)]


@rule("glpi-requirements", GLPI, "warning", "Supported GLPI versions are set", "Give 'requirements' => ['glpi' => ['min' => ..., 'max' => ...]].")
def glpi_requirements(repo):
    if not glpi(repo):
        return None
    text = repo.masked("setup.php", False)
    if not oldest(repo):
        return [Finding("no minimum version", "setup.php")]
    return [] if re.search(r"[\"']max[\"']\s*=>|maxGlpiVersion", text) else [Finding("no maximum version", "setup.php")]


@rule("glpi-version", GLPI, "warning", "The version is the same everywhere", "Use the version of setup.php in the changelog and the plugin XML too.")
def glpi_version(repo):
    key = glpi(repo)
    version = value(repo, "version") if key else None
    if not version or re.search(r"[a-z]", version, re.I):  # a development version is not published yet
        return None
    places = [p for p in (repo.find("changelog"), repo.lower.get("plugin.xml"), repo.lower.get(f"{key}.xml")) if p and repo.text(p)]
    return [Finding(f"does not name {version}", p) for p in places if not re.search(r"(?<![\d.])" + re.escape(version) + r"(?![\d.]*\d)", repo.text(p))]


@rule("glpi-rights", GLPI, "warning", "Every page checks the rights of the user",
      "Start with Session::checkRight() or ->check(). Without it, every logged-in user can open the page.")
def glpi_rights(repo):
    if not glpi(repo):
        return None
    pages = [p for p in repo.texts("php") if re.match(r"(front|ajax|report)/", p)]
    checks = r"Session::(check|have)\w+|->(check|can)\w*\s*\(|AccessDenied|/front/\w+\.common|displayRightError|\w*Auth\w*(::|\()|authenticate"
    return [Finding("", p) for p in pages if not re.search(checks, repo.masked(p, False))]


@rule("glpi-csrf", GLPI, "error", "Forms are protected (GLPI 10)", "Add $PLUGIN_HOOKS['csrf_compliant']['name'] = true, GLPI 10 refuses the plugin without it.")
def glpi_csrf(repo):
    version = oldest(repo) if glpi(repo) else None
    if not version or version >= (11,):
        return None
    return [] if re.search(r"csrf_compliant", repo.text("setup.php"), re.I) else [Finding("missing", "setup.php")]


@rule("glpi-queries", GLPI, "error", "No database calls that GLPI removed", "Use $DB->request(), insert(), update() and delete(), or doQuery() during installation.")
def glpi_queries(repo):
    version = oldest(repo) if glpi(repo) else None
    if not version or version < (11,):
        return None
    return list(repo.grep(r"\$(DB|DBread|db)->(query|queryOrDie|doQueryOrDie)\s*\(", repo.texts("php")))


@rule("glpi-outdated", GLPI, "info", "Nothing left over from older GLPI versions", "Delete the line, supported versions of GLPI no longer use it.")
def glpi_outdated(repo):
    version = oldest(repo) if glpi(repo) else None
    if not version:
        return None
    paths, found = repo.texts("php"), []
    if version >= (11,):
        found += repo.grep(r"(?i)csrf_compliant|addslashes_deep|stripslashes_deep", paths, strings=True)
    if version >= (12,):
        found += repo.grep(r"inc/includes\.php", paths, strings=True)
    return found


def wordpress(repo):
    """The main file of the plugin, or None."""
    return next((p for p in repo.texts("php") if "/" not in p and re.search(r"^[\s*#/]*Plugin Name:\s*\S", repo.text(p)[:8000], re.M)), None)


@rule("wp-nonce", WORDPRESS, "warning", "Forms are protected with a nonce", "Call check_admin_referer() or check_ajax_referer() before you use $_POST.")
def wp_nonce(repo):
    if not wordpress(repo):
        return None
    return [Finding("", p) for p in repo.texts("php", tests=False) if re.search(r"\$_POST\b", repo.masked(p))
            and not re.search(r"check_admin_referer|check_ajax_referer|wp_verify_nonce", repo.masked(p))]


@rule("wp-capability", WORDPRESS, "warning", "Ajax actions check the rights of the user", "Call current_user_can(), every logged-in user can start the action.")
def wp_capability(repo):
    if not wordpress(repo):
        return None
    if any("current_user_can" in repo.masked(p) for p in repo.texts("php", tests=False)):
        return []
    return list(repo.grep(r"add_action\(\s*[\"']wp_ajax_(?!nopriv)", repo.texts("php", tests=False), strings=True))


@rule("wp-sql", WORDPRESS, "error", "Database calls are prepared", "Use $wpdb->prepare() with %s and %d.")
def wp_sql(repo):
    if not wordpress(repo):
        return None
    return list(repo.grep(r"\$wpdb->(query|get_\w+)\s*\(\s*\"[^\"]*(?<!\{)\$(?!wpdb|\w*table)", repo.texts("php", tests=False), strings=True, unless=r"prepare\("))


@rule("wp-version", WORDPRESS, "warning", "The version is the same everywhere", "Use the version of the plugin header as Stable tag in readme.txt.")
def wp_version(repo):
    main, readme = wordpress(repo), repo.lower.get("readme.txt")
    if not main or not readme or not repo.text(readme):
        return None
    version = re.search(r"^[\s*#/]*Version:\s*(\S+)", repo.text(main), re.M)
    stable = re.search(r"^Stable tag:\s*(\S+)", repo.text(readme), re.M | re.I)
    if not version or not stable or stable.group(1).lower() == "trunk":
        return None
    return [] if version.group(1) == stable.group(1) else [Finding(f"{stable.group(1)} here, {version.group(1)} in {main}", readme)]


@rule("wp-direct-access", WORDPRESS, "info", "Files cannot be opened directly", "Start with: if (!defined('ABSPATH')) exit;")
def wp_direct_access(repo):
    if not wordpress(repo):
        return None
    return [Finding("", p) for p in repo.texts("php", tests=False)
            if not re.search(r"ABSPATH|WPINC|WP_UNINSTALL_PLUGIN|function_exists|^\s*(final |abstract )?(class|interface|trait|namespace)\b", repo.text(p), re.M)]
