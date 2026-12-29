"""Security rules for GLPI plugins: is the user allowed to do this, with this item, in this entity?

GLPI checks that someone is logged in, and nothing more. add(), update(), delete() and find() check no rights,
so every path from the input to one of them needs a check of its own. PHP is read as text here. The rules
look inside one function or page, and at the places that call it.
"""

import json
import re
from dataclasses import dataclass

from .core import Finding, rule
from .plugins import glpi, oldest
from .structure import closing

GROUP = "GLPI plugin security"
INPUT = r"\$_(?:POST|GET|REQUEST)\b"
HANDED_IN = re.compile(r"(?:\barray\s+|\bRequest\s+|^|,)\s*(\$(?:args|arguments|params|parameters|request|payload|body))\b")
GATE = re.compile(r"Session::(?:check|have)(?!LoginUser|CSRF|Translations)\w+\s*\(|->can(?:[A-Z]\w*)?\s*\(|->check(?:Global|Entity)?\s*\(|[\w\\]+::can[A-Z]\w*\s*\(|\bAccessDenied\w*")
# GLPI calls these itself, after its own check or without a user.
CALLBACK = re.compile(r"(?i)^(plugin_|cron|prepareInput|post_|pre_|processMassive|install|uninstall|update_?\d|upgrade|migrate|hook|getTab|displayTab|__)")
WRITE = re.compile(r"(\$\w+|\(\s*new\s+[\w\\]+\s*(?:\([^()]*\))?\s*\))\s*->\s*(add|update|delete|restore|deleteByCriteria|insert|updateOrInsert)\s*(\()")
# The user changes something of their own: saved with their id, or compared with it before.
OWN = re.compile(r"[\"']users_id[\"']\s*=>\s*(?:\(int\)\s*)?(?:Session::getLoginUserID\(|\$_SESSION\[[\"']glpiID)")
SAME_USER = re.compile(r"[!=]==?\s*(?:\(int\)\s*)?(?:Session::getLoginUserID\(|\$_SESSION\[\s*[\"']glpiID)|(?:Session::getLoginUserID\([^)]*\)|\$_SESSION\[\s*[\"']glpiID[\"']\s*\])\s*[!=]==?")
NOT_ITEMS = re.compile(r"(?i)(^|\\)(Date\w*|Migration|\w*Collection|\w*Iterator|ArrayObject|\w*Client|\w*Response|\w*Event|\w*Cache|\w*Notice\w*)$")
PRIVATE = r"ITILFollowup|TicketFollowup|TicketTask|ChangeTask|ProblemTask"
IN_ENTITY = (r"User|Group|KnowbaseItem|KnowbaseItemCategory|Ticket|Problem|Change|Project|Computer|Monitor|NetworkEquipment|Printer|Phone|Software|Document"
             r"|Contract|Supplier|Contact|Budget|ITILCategory|Location")


@dataclass
class Scope:
    """A function, or the part of a page outside of functions."""
    path: str
    name: str
    first: int
    code: str  # without comments and strings
    text: str  # without comments
    parameters: str = ""

    def line(self, position):
        return self.first + self.code.count("\n", 0, position)

    def inside(self, position):
        """The open braces at this position."""
        stack = []
        for match in re.compile(r"[{}]").finditer(self.code, 0, position):
            if match.group() == "{":
                stack.append(None if re.search(r"\btry\s*$", self.code[max(0, match.start() - 20):match.start()]) else match.start())
            elif stack:
                stack.pop()
        return [brace for brace in stack if brace is not None]  # try always runs, it is no branch


def scopes(repo):
    if "scopes" not in repo._cache:
        repo._cache["scopes"] = [s for p in repo.texts("php", tests=False) if not p.startswith(("tools/", "RoboFile")) for s in split(p, repo.masked(p), repo.masked(p, False))]
    return repo._cache["scopes"]


def split(path, code, text):
    found, page_code, page_text = [], code, text
    last = 0
    for head in re.finditer(r"\bfunction\s+&?\s*(\w+)\s*\(", code):
        if head.start() < last:
            continue  # inside another function
        after = closing(code, head.end() - 1)
        start = code.find("{", after) if after else -1
        if start < 0 or ";" in code[after:start]:
            continue
        last = closing(code, start) or len(code)
        found.append(Scope(path, head.group(1), code.count("\n", 0, start) + 1, code[start:last], text[start:last], code[head.end():after - 1]))
        blank = re.sub(r"[^\n]", " ", code[head.start():last])
        page_code = page_code[:head.start()] + blank + page_code[last:]
        page_text = page_text[:head.start()] + blank + page_text[last:]
    if re.match(r"(front|ajax|report)/", path):
        found.append(Scope(path, "", 1, page_code, page_text))
    return found


def sources(scope):
    """A pattern for the variables that hold input, or None."""
    names = {re.escape(m) for m in HANDED_IN.findall(scope.parameters)}
    if not names and not re.search(INPUT, scope.code):
        return None
    names.add(INPUT)
    for _ in range(3):
        known = "|".join(sorted(names)) if names else INPUT
        for match in re.finditer(r"(\$\w+)(?:\[[^\]]*\])*\s*\.?=(?![=>])([^;]*);", scope.code):
            if match.group(1) not in ("$_POST", "$_GET", "$_REQUEST", "$_SESSION") and re.search(f"(?:{known})(?!\\w)", match.group(2)) \
                    and not re.search(r"->(add|find|request|getFromDB\w*|insert)\s*\(|\b(isset|empty)\s*\([^()]*\)\s*$|\bcount\(", match.group(2)):
                names.add(re.escape(match.group(1)))
    return re.compile("(?:" + "|".join(sorted(names)) + r")(?!\w)")


def classes(scope):
    """{variable: class} for everything the function creates with new."""
    return {m.group(1): m.group(2).rsplit("\\", 1)[-1] for m in re.finditer(r"(\$\w+)\s*=\s*new\s+([\w\\]+)", scope.code)}


def gates(repo, scope):
    """Positions of every check, own helpers with a check inside included."""
    helpers = checking(repo)
    found = [m.start() for m in GATE.finditer(scope.code)] + [m.start() for m in SAME_USER.finditer(scope.text)]
    return found + [m.start() for m in re.finditer(r"(?:self::|static::|parent::|\$this->|[\w\\]+::|\$\w+->)(\w+)\s*\(", scope.code) if m.group(1) in helpers and m.group(1) != scope.name]


def checking(repo):
    """Names of the plugin's own functions that check rights. Functions that also write are left out."""
    if "checking" not in repo._cache:
        names = {s.name for s in scopes(repo) if s.name and GATE.search(s.code) and not WRITE.search(s.code)}
        for _ in range(3):  # a helper can call another helper
            names |= {s.name for s in scopes(repo) if s.name and not WRITE.search(s.code) and names & set(re.findall(r"(?:::|->)(check\w*|can[A-Z]\w*|assert\w*|\w*[aA]llowed\w*|have\w*)\s*\(", s.code))}
        repo._cache["checking"] = names - {"add", "update", "delete", "get", "find", "getMenuContent", "getTabNameForItem"}
    return repo._cache["checking"]


def gate_before(repo, scope, position):
    """The check that every path to this position passes, or None. A check in another branch does not count."""
    around = scope.inside(position)
    for gate in sorted(gates(repo, scope)):
        if gate < position:
            own = scope.inside(gate)
            if own == around[:len(own)]:
                return gate
    return None


def callers(repo, name):
    if "calls" not in repo._cache:
        calls = {}
        for s in scopes(repo):
            for m in re.finditer(r"(?:::|->)(\w+)\s*\(", s.code):
                calls.setdefault(m.group(1), []).append((s, m.start()))
        repo._cache["calls"] = calls
    return repo._cache["calls"].get(name, [])


def allowed(repo, scope, position, deep=2):
    """Is there a check before this position, here or at every place that calls this function?"""
    if gate_before(repo, scope, position) is not None:
        return True
    places = [c for c in callers(repo, scope.name) if c[0] is not scope] if scope.name and deep else []
    return bool(places) and all(CALLBACK.match(s.name) or allowed(repo, s, p, deep - 1) for s, p in places)


def writes(repo):
    """(scope, position, class, arguments, input pattern) for every write that uses input."""
    if "writes" in repo._cache:
        return repo._cache["writes"]
    found = []
    for scope in scopes(repo):
        if not WRITE.search(scope.code) or CALLBACK.match(scope.name):
            continue
        source, made = sources(scope), classes(scope)
        if not source or "$params" in scope.parameters and not re.search(INPUT, scope.code) and callers(repo, scope.name):
            continue  # $params of a function that the plugin calls itself is no input yet
        for match in WRITE.finditer(scope.code):
            target, action = match.group(1), match.group(2)
            kind = "$DB" if target in ("$DB", "$db") else made.get(target) or (re.search(r"new\s+([\w\\]+)", target) or [None, None])[1]
            if not kind or action in ("insert", "updateOrInsert") and kind != "$DB" or action in ("add", "restore", "deleteByCriteria") and kind == "$DB" or NOT_ITEMS.search(kind):
                continue
            end = closing(scope.code, match.start(3)) or len(scope.code)
            if source.search(scope.code[match.start(3):end]) and not OWN.search(scope.text[match.start(3):end]):
                found.append((scope, match.start(), kind, match.start(3), end, source, action))
    repo._cache["writes"] = found
    return found


def where(scope, position, text=""):
    name = f"{scope.name}()" if scope.name else ""
    return Finding(": ".join(t for t in (name, text) if t), scope.path, scope.line(position))


@rule("glpi-write-check", GROUP, "error", "Every write checks the rights first",
      "Call ->check($id, UPDATE), or ->check(-1, CREATE, $input) for something new, before the write and in the same branch. GLPI itself checks nothing there.")
def write_check(repo):
    if not glpi(repo):
        return None
    return [where(s, p, f"{kind}->{action}() with input, no check before it") for s, p, kind, _, _, _, action in writes(repo) if not allowed(repo, s, p)]


@rule("glpi-second-item", GROUP, "warning", "Both sides of a link are checked",
      "Check the other item too, for example ->can($documents_id, READ). A link can give access: a document linked to your ticket is readable for you.")
def second_item(repo):
    if not glpi(repo):
        return None
    found = []
    for scope, position, kind, start, end, source, action in writes(repo):
        if action != "add" or not re.match(r"[A-Z]\w*_[A-Z]\w*$", kind) or gate_before(repo, scope, position) is None:
            continue
        for value in re.findall(r"=>\s*(?:\(int\)\s*)?(\$\w+)(?:\s*[,\]\)])", scope.code[start:end]):
            key = re.search(r"[\"'](\w*_id\w*)[\"']\s*=>\s*(?:\(int\)\s*)?" + re.escape(value) + r"\b", scope.text[start:end])
            if key and source.search(value) and not re.search(r"(?:can\w*|check|getFromDB|haveAccess\w+|assert\w*|\w*[aA]llowed\w*|\w*[rR]eadable\w*)\s*\(\s*(?:\(int\)\s*)?" + re.escape(value) + r"\b", scope.code[:position]):
                found.append(where(scope, position, f"{key.group(1)} of {kind} is not checked"))
    return found


@rule("glpi-private-notes", GROUP, "error", "Private followups and tasks stay private",
      "Use $ticket->getTimelineItems(), or add is_private = 0 unless the user has the right SEEPRIVATE. The right to read a ticket is not enough.")
def private_notes(repo):
    if not glpi(repo):
        return None
    found = []
    for scope in scopes(repo):
        if CALLBACK.match(scope.name) or re.search(r"is_private|SEEPRIVATE|getTimelineItems|canViewItem", scope.text):
            continue
        made = "|".join(re.escape(v) for v, c in classes(scope).items() if re.fullmatch(PRIVATE, c))
        pattern = r"new\s+\\?(?:" + PRIVATE + r")\s*(?:\(\s*\))?\s*\)\s*->find\s*\(" + (rf"|(?:{made})->find\s*\(" if made else "")
        found += [where(scope, m.start(), "reads private ones too") for m in re.finditer(pattern, scope.code)]
    return found


@rule("glpi-entity-list", GROUP, "warning", "Lists stay inside the entities of the user",
      "Add getEntitiesRestrictCriteria() to the conditions. find() returns the items of all entities.")
def entity_list(repo):
    if not glpi(repo):
        return None
    found = []
    for scope in scopes(repo):
        if CALLBACK.match(scope.name) or not sources(scope) or re.search(r"EntitiesRestrict|haveAccessToEntity|entities_id[\"'\]]*\s*=>(?!\s*(\(int\)\s*)?\$row)|glpiactiveentit|getActiveEntit|->can\w*\(", scope.text):
            continue
        made = "|".join(re.escape(v) for v, c in classes(scope).items() if re.fullmatch(IN_ENTITY, c))
        pattern = r"new\s+\\?(?:" + IN_ENTITY + r")\s*(?:\(\s*\))?\s*\)\s*->find\s*\(" + (rf"|(?:{made})->find\s*\(" if made else "")
        for match in re.finditer(pattern, scope.code):
            found.append(where(scope, match.start(), "find() without entities"))
    return found


@rule("glpi-entity-input", GROUP, "warning", "An entity from the input is checked",
      "Call Session::haveAccessToEntity() first, or ->check(-1, CREATE, $input) with the entity in $input.")
def entity_input(repo):
    if not glpi(repo):
        return None
    found = []
    for scope in scopes(repo):
        handed = "|".join([INPUT, *map(re.escape, HANDED_IN.findall(scope.parameters))])
        if CALLBACK.match(scope.name) or re.search(r"haveAccessToEntity|->check\s*\(|->can\s*\(|checkEntity", scope.code):
            continue
        for match in re.finditer(r"[\"']entities_id[\"']\s*(?:=>|\]\s*=(?!=))\s*(?:\(int\)\s*)?\(?(?:" + handed + r")\[", scope.text):
            line = scope.text[scope.text.rfind("\n", 0, match.start()) + 1:match.end()]
            if WRITE.search(scope.code) and not re.search(r"getFromDB|find\(|request\(", line):
                found.append(where(scope, match.start()))
    return found


@rule("glpi-lost-answer", GROUP, "error", "The answer of can() is used",
      "Use ->check(), it stops the page. ->can() only answers yes or no, so the code goes on in both cases.")
def lost_answer(repo):
    if not glpi(repo):
        return None
    return list(repo.grep(r"^\s*(?:\$\w+(?:->\w+)*|[\w\\]+)(?:->|::)can(?:[A-Z]\w*)?\s*\([^;]*\)\s*;\s*$", repo.texts("php", tests=False)))


@rule("glpi-switched-off-check", GROUP, "warning", "No check of rights is switched off in a comment",
      "Put it back, or delete the line. Someone who reads it quickly thinks that the page is protected.")
def switched_off(repo):
    if not glpi(repo):
        return None
    pattern = re.compile(r"(?i)^\s*(//|#(?!\[))\s*(?!\s*(e\.g|eg|see|note|todo|example)\b).*(Session::(check|have)\w+\s*\(|->(can(?:[A-Z]\w*)?|check)\s*\(|EntitiesRestrict\w*\s*\(|htmlescape\s*\().*[;{]\s*(//.*)?$"
                         r"|return\s+true\s*;\s*//.*\w+\s*\(.*\)")
    return [Finding("", p, n) for p in repo.texts("php", tests=False) for n, line in enumerate(repo.text(p).split("\n"), 1) if len(line) < 400 and pattern.search(line)]


@rule("glpi-open-default", GROUP, "warning", "A missing value never gives more rights",
      "Refuse when there is no session, class or value. Ask for each path: what happens if this is empty?")
def open_default(repo):
    if not glpi(repo):
        return None
    paths = repo.texts("php", tests=False)
    return [*repo.grep(r"getCurrentInterface\(\)\s*(\?:|\?\?)(?!\s*(null|false|[\"']{2}|[\"']helpdesk))", paths, strings=True),
            *repo.grep(r"class_exists\([^)]*\)\s*&&\s*!\s*[\w\\$>:-]*(can|check|have|is[A-Z])\w*\(", paths)]


@rule("glpi-config-read", GROUP, "warning", "Reading the configuration is not taken for an administrator",
      "Ask for UPDATE, or use a right of the plugin. The standard Read-Only profile has config READ too.")
def config_read(repo):
    if not glpi(repo):
        return None
    return list(repo.grep(r"Session::(check|have)Right\(\s*[\"']config[\"']\s*,\s*(READ|\"r\"|'r')\s*\)", repo.texts("php", tests=False), strings=True))


@rule("glpi-empty-id", GROUP, "warning", "A check does not run with an empty id",
      "Refuse a missing id first. With 0, GLPI only checks if the user may create items, not this item.")
def empty_id(repo):
    if not glpi(repo):
        return None
    return list(repo.grep(r"->(check|can)\(\s*(\(int\)\s*)?\(?\s*\$(_POST|_GET|_REQUEST|args|params)\[[^\]]*\]\s*(\?\?|\?:)\s*(0|-1|null|[\"']{2})\)?\s*,\s*(READ|UPDATE|DELETE|PURGE)",
                          repo.texts("php", tests=False), strings=True))


@rule("glpi-write-on-get", GROUP, "warning", "Links do not change anything",
      "Use a form with POST. GLPI protects no GET request, so a link or picture on another website can start it.")
def write_on_get(repo):
    if not glpi(repo):
        return None
    found = []
    for scope in scopes(repo):
        if scope.name:
            continue
        for match in WRITE.finditer(scope.code):
            end = closing(scope.code, match.start(3)) or len(scope.code)
            if not re.search(r"\$_GET\b", scope.code[match.start(3):end]) and not opened_by_get(scope, match.start()):
                continue
            if classes(scope).get(match.group(1)) or match.group(1) in ("$DB", "$item"):
                found.append(where(scope, match.start(), f"{match.group(2)}() from a link"))
    return found


def opened_by_get(scope, position):
    """Is this inside if (isset($_GET[...])), without $_POST in the condition?"""
    for brace in scope.inside(position):
        start = max(scope.code.rfind(c, 0, brace) for c in ";{}") + 1
        head = scope.code[start:brace]
        if re.search(r"\bif\s*\(", head) and "$_GET" in head and "$_POST" not in head:
            return True
    return False


@rule("glpi-class-from-input", GROUP, "error", "Input does not choose the class",
      "Compare it with a list of the classes you expect: in_array($itemtype, [...], true).")
def class_from_input(repo):
    if not glpi(repo):
        return None
    found = []
    for scope in scopes(repo):
        for match in re.finditer(r"\bnew\s+(\$\w+)(\[[^\]]*\])?|(?<![\w>:$])(\$\w+)::\w+\s*\(", scope.code):
            name = match.group(1) or match.group(3)
            direct = re.match(INPUT, name) or re.search(re.escape(name) + r"\s*=\s*(?:\(string\)\s*)?(?:" + INPUT + r")\[[^;]*;", scope.code[:match.start()])
            if direct and not re.search(r"(?:in_array|is_a|is_subclass_of|getItemForItemtype|getClassForItemtype|\w*[aA]llowed\w*|array_key_exists|isset)\s*\(\s*(?:" + re.escape(name) + r"\b|\$_)", scope.code[:match.start()]) \
                    and not re.search(r"\b(switch|match)\s*\(\s*" + re.escape(name), scope.code):
                found.append(where(scope, match.start()))
    return found


@rule("glpi-fetch-address", GROUP, "error", "Input does not choose the address the server opens",
      "Allow known hosts only, or refuse internal addresses, also after a redirect. Otherwise the server reads internal pages for the user.")
def fetch_address(repo):
    if not glpi(repo):
        return None
    found = []
    safe = r"FILTER_VALIDATE_IP|gethostby|dns_get_record|isUrlSafe|CURLOPT_RESOLVE|(?i:allow(ed)?_?hosts?)"
    helpers = [s.name for s in scopes(repo) if s.name and re.search(safe, s.code)]
    if helpers:
        safe += r"|(?:::|->)(?:" + "|".join(helpers) + r")\s*\("
    for scope in scopes(repo):
        source = sources(scope)
        if not source or re.search(safe, scope.code):
            continue
        for match in re.finditer(r"\b(?:curl_init|file_get_contents|fopen|get_headers|copy)\s*(\()|Toolbox::(?:getURLContent|callCurl)\s*(\()|CURLOPT_URL\s*(?:=>|,)()", scope.code):
            opening = match.start(1) if match.group(1) else match.start(2) if match.group(2) else None
            value = scope.code[opening:closing(scope.code, opening) or None].split(",")[0] if opening else re.split(r"[,;)]", scope.code[match.end():])[0]
            named = re.search(r"\$\w*(?:url|uri|link|address|endpoint)\w*|\$(?:_\w+|args|params)\[[\"'](?:\w*(?:url|uri|link))[\"']", scope.text[match.start():match.start() + 200], re.I)
            if source.search(value) and named:
                found.append(where(scope, match.start(), "opens an address from the input"))
    return found


@rule("glpi-late-stateless", GROUP, "error", "Pages without a session are registered in time",
      "Register the path in plugin_<name>_boot(). In plugin_init_<name>() it is too late: the session of the visitor is active, but the CSRF protection is off.")
def late_stateless(repo):
    key = glpi(repo)
    if not key:
        return None
    return [where(s, m.start()) for s in scopes(repo) if s.name == f"plugin_init_{key}" for m in re.finditer(r"registerPluginStatelessPath", s.code)]


@rule("glpi-script-values", GROUP, "warning", "Values inside <script> are encoded for JavaScript",
      "Use json_encode() in PHP and |json_encode|raw in Twig, or (int). htmlspecialchars() does not protect inside <script>.")
def script_values(repo):
    if not glpi(repo):
        return None
    found = []
    for path in repo.texts("twig", "php", tests=False):
        text = repo.text(path)
        bad = r"\{\{(?![^}]*(json_encode|\|\s*(length|round|abs|number_format)|\be\(\s*[\"']js))[^}]*\|\s*raw\b[^}]*\}\}" if path.endswith("twig") else r"<\?(?:=|php\s+echo)\s*(?:html(?:specialchars|entities|escape))\s*\("
        flags = r"|json_encode\([^)]*JSON_UNESCAPED_SLASHES(?![^)]*HEX_TAG)[^)]*\)\s*\|\s*raw" if path.endswith("twig") else ""
        for block in re.finditer(r"<script\b[^>]*>(.*?)</script>", text, re.S | re.I):
            found += [Finding("", path, text.count("\n", 0, block.start(1) + m.start()) + 1) for m in re.finditer(bad + flags, block.group(1))
                      if not re.search(r"\b(__|_n|_x|call)\s*\(|path\(|include|macro", m.group())]
    return found


@rule("glpi-raw-names", GROUP, "warning", "Names of items are escaped",
      "Wrap it in htmlescape() (GLPI 11) or htmlspecialchars(). GLPI returns the name as it was typed, so it can hold a script.")
def raw_names(repo):
    version = oldest(repo) if glpi(repo) else None
    if not version or version < (11,):  # GLPI 10 still encodes what it saves
        return None
    return list(repo.grep(r"\becho\b.*(->(getFriendlyName|getNameID|getName|getHeaderName)\(\s*\)|Dropdown::getDropdownName\()", repo.texts("php", tests=False),
                          unless=r"(?i)html(escape|specialchars|entities)|json_encode|(->getLink\()"))


@rule("glpi-link-address", GROUP, "info", "Saved addresses are web addresses",
      "Check it with Toolbox::isValidWebUrl() when it is saved. Escaping does not stop a javascript: address.")
def link_address(repo):
    if not glpi(repo):
        return None
    if any(re.search(r"isValidWebUrl|FILTER_VALIDATE_URL|https\?|javascript:", repo.masked(p, False)) for p in repo.texts("php", tests=False)):
        return []
    return list(repo.grep(r"\bhref\s*=\s*[\"']\{\{\s*[\w.\[\]'\"]*fields[\w.\[\]'\"]*(url|link|website|address)\w*[\]'\"]*\s*(\|\s*e\b[^}]*)?\}\}", repo.texts("twig"), strings=True))


@rule("glpi-saved-secrets", GROUP, "error", "Passwords and tokens are encrypted before they are saved",
      "Use (new GLPIKey())->encrypt() before saving and decrypt() after reading, and register the field in the hook 'secured_fields' or 'secured_configs'.")
def saved_secrets(repo):
    if not glpi(repo):
        return None
    paths = repo.texts("php", "sql", tests=False)
    if any(re.search(r"GLPIKey|sodiumEncrypt|SECURED_(FIELDS|CONFIGS)|secured_(fields|configs)|password_hash", repo.masked(p, False) if p.endswith("php") else "") for p in paths):
        return []
    found = []
    for path in paths:
        for match in re.finditer(r"(?i)`(\w*(?:passw(?:or)?d|passwd|secret|api_?key|(?:access|api|auth|bot|app|client|user|refresh)_?token|webhook\w*url|privatekey|private_key))`\s+(?:var)?(?:char|text|longtext)", repo.text(path)):
            if not re.search(r"(?i)hash|_id$|is_|expir", match.group(1)):
                found.append(Finding(f"{match.group(1)} is saved as plain text", path, repo.text(path).count("\n", 0, match.start()) + 1))
    return found


@rule("glpi-secrets-in-errors", GROUP, "warning", "Error messages do not show addresses with a token",
      "Write a text of your own to the log. The message of an HTTP error contains the full address, and for a webhook that is the password.")
def secrets_in_errors(repo):
    if not glpi(repo):
        return None
    found = []
    for path in repo.texts("php", tests=False):
        code = repo.masked(path)
        if re.search(r"GuzzleHttp|getGuzzleClient|HttpClient|RequestException", code) and re.search(r"(?i)webhook|bot_?token|api_?token|access_?token|client_?secret", repo.masked(path, False)):
            found += repo.grep(r"(trigger_error|error_log|logError|logWarning|logInFile|addMessageAfterRedirect|\becho\b).*->getMessage\(\)", [path])
    return found


@rule("glpi-form-token", GROUP, "warning", "Forms send the token (GLPI 11)", "Add the hidden field _glpi_csrf_token with csrf_token(), GLPI 11 refuses the form without it. GLPI 12 does not need it.")
def form_token(repo):
    version = oldest(repo) if glpi(repo) else None
    if not version or version >= (11, 0, 90):  # 11.0.99 is how plugins write "12 and its betas"
        return None
    scripts = any(re.search(r"X-Glpi-Csrf-Token|getAjaxCsrfToken", repo.text(p)) for p in repo.texts("js", "twig", "php", tests=False))
    if scripts:
        return []
    return [f for p in repo.texts("twig") if not re.search(r"csrf_token|closeForm|close_form|csrfField|\{%\s*extends\s*[\"']generic_show_form", repo.text(p))
            for f in repo.grep(r"(?i)<form\b[^>]*method\s*=\s*[\"']post", [p], strings=True)]


@rule("glpi-uninstall", GROUP, "warning", "Uninstalling removes the rights of the plugin",
      "Delete them in plugin_<name>_uninstall(): ProfileRight::deleteProfileRights([...]).")
def uninstall(repo):
    if not glpi(repo):
        return None
    text = {p: repo.masked(p, False) for p in repo.texts("php", tests=False)}
    added = [(p, m) for p, t in text.items() for m in re.finditer(r"ProfileRight::addProfileRights\s*\(|->addRight\s*\(|[\"']glpi_profilerights[\"']\s*,\s*\[", t)]
    if not added:
        return None
    if any(re.search(r"deleteProfileRights|(?i:delete)\w*\s*\(\s*[\"']glpi_profilerights|DELETE FROM\s+`?glpi_profilerights|new\s+\\?ProfileRight\b[\s\S]*deleteByCriteria|ProfileRight\(\)\)?->delete", t) for t in text.values()):
        return []
    path, match = added[0]
    return [Finding("adds rights, and nothing removes them", path, text[path].count("\n", 0, match.start()) + 1)]


@rule("glpi-install-scripts", GROUP, "warning", "Composer runs nothing by itself", "Remove it. A plugin does not need code that starts during the installation.")
def install_scripts(repo):
    if not glpi(repo) or "composer.json" not in repo.files or not repo.text("composer.json"):
        return None
    try:
        scripts = json.loads(repo.text("composer.json")).get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    lines = repo.text("composer.json").split("\n")
    return [Finding(name, "composer.json", next((n for n, line in enumerate(lines, 1) if f'"{name}"' in line), 0))
            for name in scripts if re.match(r"(pre|post)-(install|update|autoload-dump|package-\w+)(-cmd)?$", name)]


def worksheet(repo):
    """What a reviewer has to look at, one line each: a person still has to decide if the check is the right one."""
    key = glpi(repo)
    if not key:
        return None
    out = [f"# Review list for {key}", "",
           "The audit finds missing checks. It cannot see if a check is the right one. Go through every line and tick it when you are sure.", "",
           "Ask each time: who can call this, which item and entity do they reach, and what do they get that they could not do in GLPI itself?", ""]

    def section(title, question, rows):
        rows = list(dict.fromkeys(rows))
        out.extend([f"## {title} ({len(rows)})", "", question, "", *(rows or ["Nothing found."]), ""])

    def row(scope, position, text):
        name = f" `{scope.name}()`" if scope.name else ""
        return f"- [ ] `{scope.path}:{scope.line(position)}`{name}: {text}"

    pages = [s for s in scopes(repo) if not s.name]
    section("Pages", "Is it the right one for everything the page does, in every branch?",
            [f"- [ ] `{s.path}`: " + (f"first check in line {s.line(min(gates(repo, s)))}" if gates(repo, s) else "**no check found**") for s in pages])
    rows = []
    for s, p, kind, _, _, _, action in writes(repo):
        gate = gate_before(repo, s, p)
        seen = f"check in line {s.line(gate)}" if gate is not None else "checked where it is called" if allowed(repo, s, p) else "**no check found**"
        rows.append(row(s, p, f"{kind}->{action}(), {seen}"))
    section("Writes with input", "Does the check cover this item, its entity and every other id in the input?", rows)
    reads = r"->\s*find\s*\(|\$DB->request\s*\("
    section("Reads with input", "Can the user see all of these rows? Think of entities, private notes and deleted items.",
            [row(s, m.start(), "find()" if "find" in m.group() else "request()") for s in scopes(repo) if not CALLBACK.match(s.name) and sources(s) for m in re.finditer(reads, s.code)])
    section("Unescaped output in Twig", "Where does the value come from, and is it HTML, an attribute or JavaScript here?",
            [f"- [ ] `{f.path}:{f.line}`" for f in repo.grep(r"\|\s*raw\b", repo.texts("twig"), strings=True)])
    section("Requests to other servers", "Who chooses the address? Are certificates checked, and can a token end up in the log?",
            [f"- [ ] `{f.path}:{f.line}`" for f in repo.grep(r"\bcurl_init|GuzzleHttp\\Client\(|getGuzzleClient|Toolbox::(getURLContent|callCurl)|new\s+HttpClient|new\s+Client\(", repo.texts("php", tests=False))])
    section("Pages without a session", "How does the page check who is calling?",
            [f"- [ ] `{f.path}:{f.line}`" for f in repo.grep(r"registerPluginStatelessPath|addPluginStrategyForLegacyScripts", repo.texts("php", tests=False))])
    out += ["## Only a person can answer", "",
            "- [ ] Can two harmless functions be combined into something harmful, for example link a document and then download it?",
            "- [ ] Do the README and the comments promise a protection that the code does not have?",
            "- [ ] Are the default rights after the installation as small as possible, and are risky functions off?",
            "- [ ] Does it work the same with a Self-Service user, a user without a profile and a user in another entity?", ""]
    return "\n".join(out)
