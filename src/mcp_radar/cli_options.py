"""Declared CLI options and environment switches of npm entry modules.

Options are read from declarations, never from help output: Commander/cac-style
``.option("--flag <value>", ...)``, yargs ``.option("name", {...})`` and
``.options({...})``, ``node:util`` ``parseArgs({ options: {...} })`` and direct argv
comparisons such as ``argv.includes("--flag")``. Help text is package-controlled, so it
only feeds classification and is never copied into a report.

A declared option shows that a server *can* be started a certain way. The notes below
say so; none claims that a deployment uses the option, and the option's effect is not
traced. Reports therefore keep them as ``declaredSwitches``, apart from the traced
``installationConditions``.
"""

import re

from .js_analysis import _IDENT, _literal, _parts

_FLAG_SPEC = re.compile(
    r"(?:-[A-Za-z](?:, ?| ))?(--[A-Za-z][A-Za-z0-9-]{0,63})(?:[ =]([<\[])[^<>\[\]]{1,40}[>\]])?"
)
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_SAFE_VALUE = re.compile(r"[\w./@:+-]{1,80}")
_YARGS_KEYS = {
    "type", "describe", "description", "desc", "default", "choices",
    "demandOption", "demand", "alias", "boolean", "string", "number",
}
_MAX_OPTIONS = 128

# Vocabulary over kebab-cased option names. A match only classifies a declaration;
# conditions keep stating that the effect is not traced.
_READ_ONLY = re.compile(r"(?:^|-)read-?only(?:$|-)|^readonly$|^no-?writes?$|^safe-?mode$")
_RELAX = re.compile(
    r"(?:^|-)(?:unsafe|dangerous(?:ly)?|insecure|no-?sandbox|no-?verify|trust-?all|bypass)(?:$|-)"
    r"|^(?:allow|enable)-(?:http|insecure|unsafe|dangerous|private-?(?:ips?|network)|all|any|root"
    r"|shell|exec|eval|destructive|writes?|delete)(?:$|-)"
    r"|^(?:disable|skip|no)-(?:auth\w*|security|sandbox|ssl|tls|verif\w*|cors|csrf|host-?check\w*"
    r"|robots\w*|permissions?|confirm\w*)$"
    r"|^ignore-robots\w*$"
)
_EXPOSE = re.compile(r"^(?:host|hostname|bind|bind-?(?:address|host)|listen|listen-?(?:address|host)|address)$")
_CREDENTIAL = re.compile(
    r"(?:^|-)(?:api-?key|token|access-?token|auth-?token|secret|password|passwd"
    r"|credentials?|client-?secret|access-?key|bearer)$"
)
_SCOPE = re.compile(
    r"^(?:allowed|allow)-(?:dirs?|directories|paths?|roots?|tools|domains|hosts|commands|origins|urls)$"
    r"|^(?:roots?|workspace|root-?dir|base-?dir|toolsets?|tools|enabled-?tools|disabled-?tools"
    r"|include-?tools|exclude-?tools|features|allowlist|denylist|blocklist)$"
)
_DESC_READ_ONLY = re.compile(r"\bread[- ]?only\b")
_DESC_RELAX = re.compile(
    r"\b(?:dangerous|unsafe|insecure|bypass|disables? (?:auth\w*|security|the sandbox|verification))\b"
)
_DESC_EXPOSE = re.compile(r"\b(?:0\.0\.0\.0|bind(?:s|ing)? (?:the |to )|listen(?:s)? on|all interfaces)\b")


def _text(token):
    """A quoted string, or a backtick template without substitution."""
    text = token.text
    if len(text) >= 2 and text[0] == text[-1] == "`" and "${" not in text and "\\" not in text:
        return text[1:-1]
    return _literal(token)


def _kebab(name):
    name = re.sub(r"(?<=[a-z0-9])([A-Z])", r"-\1", name.lstrip("-"))
    return name.replace("_", "-").lower()


def _scalar(tokens, start, stop):
    """A short literal default: string, number or boolean. Unsafe strings stay hidden."""
    if stop - start == 1:
        text = tokens[start].text
        value = _text(tokens[start])
        if value is not None:
            return value if _SAFE_VALUE.fullmatch(value) else None
        if text in ("true", "false") or re.fullmatch(r"\d{1,6}", text):
            return text
    if stop - start == 2 and tokens[start].text == "!" and tokens[start + 1].text in ("0", "1"):
        return "true" if tokens[start + 1].text == "0" else "false"
    return None


def _strings(tokens, pairs, bracket):
    """String literals of a flat array literal, or None."""
    if tokens[bracket].text != "[" or bracket not in pairs:
        return None
    values = []
    for start, stop in _parts(tokens, pairs, bracket):
        value = _text(tokens[start]) if stop == start + 1 else None
        if value is None or not _SAFE_VALUE.fullmatch(value):
            return None
        values.append(value)
    return values or None


def _entries(tokens, pairs, brace):
    """(key, key_index, value_start, value_stop) for plain properties of an object literal."""
    if tokens[brace].text != "{" or brace not in pairs:
        return
    for start, stop in _parts(tokens, pairs, brace):
        key = _text(tokens[start]) or (tokens[start].text if _IDENT.fullmatch(tokens[start].text) else None)
        if key is None:
            continue
        if stop > start + 2 and tokens[start + 1].text == ":":
            yield key, start, start + 2, stop
        elif stop == start + 1:
            yield key, start, start, stop


def _option(flag, index, parser, **fields):
    return {
        "flag": flag,
        "index": index,
        "parser": parser,
        "value": fields.get("value"),
        "required": bool(fields.get("required")),
        "choices": fields.get("choices"),
        "default": fields.get("default"),
        "hints": fields.get("hints", set()),
    }


def _hints(description):
    hints = set()
    if description:
        text = description.lower()
        if _DESC_READ_ONLY.search(text):
            hints.add("read_only")
        if _DESC_RELAX.search(text):
            hints.add("relax")
        if _DESC_EXPOSE.search(text):
            hints.add("expose")
    return hints


def _yargs_config(tokens, pairs, brace, name, index):
    fields = {}
    keys = set()
    for key, _, start, stop in _entries(tokens, pairs, brace):
        keys.add(key)
        if key in ("describe", "description", "desc") and stop == start + 1:
            fields["hints"] = _hints(_text(tokens[start]))
        elif key == "type" and stop == start + 1:
            kind = _text(tokens[start])
            fields["value"] = None if kind is None else kind != "boolean"
        elif key in ("boolean",) and tokens[start].text == "true":
            fields["value"] = False
        elif key in ("demandOption", "demand", "required") and tokens[start].text == "true":
            fields["required"] = True
        elif key == "choices":
            fields["choices"] = _strings(tokens, pairs, start)
        elif key == "default":
            fields["default"] = _scalar(tokens, start, stop)
    if not keys & _YARGS_KEYS or not _NAME.fullmatch(name):
        return None
    return _option("--" + name.lstrip("-"), index, "yargs", **fields)


def _object_named(module, ident, resolve):
    """(module, `{` index) of a `const ident = {` declared once here, else via ``resolve``."""
    tokens = module.tokens
    found = [
        i + 3
        for i in range(len(tokens) - 3)
        if tokens[i].text in ("const", "let", "var")
        and tokens[i + 1].text == ident
        and tokens[i + 2].text == "="
        and tokens[i + 3].text == "{"
    ]
    if len(found) == 1:
        return module, found[0]
    if not found and resolve is not None:
        return resolve(ident)
    return None


def declared_options(module, resolve=None):
    """Options declared in one module, each with the token index of its declaration.

    ``resolve(name)`` may return ``(module, brace_index)`` for an options object declared
    in another reachable module. Each option records the module that declares it.
    """
    tokens, pairs = module.tokens, module.pairs
    n = len(tokens)
    found = []
    mentions_argv = any(t.text in ("argv", "parseArgs") for t in tokens)
    for i in range(1, n - 2):
        if len(found) >= _MAX_OPTIONS:
            break
        word = tokens[i].text
        # Commander, cac and similar: .option("-p, --port <port>", "help", default)
        if (
            word in ("option", "requiredOption", "Option")
            and tokens[i + 1].text == "("
            and (tokens[i - 1].text == "." or (word == "Option" and tokens[i - 1].text == "new"))
        ):
            args = list(_parts(tokens, pairs, i + 1)) if i + 1 in pairs else []
            if not args:
                continue
            spec = _text(tokens[args[0][0]]) if args[0][1] == args[0][0] + 1 else None
            if spec is not None and (match := _FLAG_SPEC.fullmatch(spec)):
                description = (
                    _text(tokens[args[1][0]]) if len(args) > 1 and args[1][1] == args[1][0] + 1 else None
                )
                default = _scalar(tokens, *args[2]) if len(args) > 2 else None
                found.append(
                    _option(
                        match[1],
                        args[0][0],
                        "commander",
                        value=match[2] is not None,
                        required=word == "requiredOption",
                        default=default,
                        hints=_hints(description),
                    )
                )
                continue
            # yargs: .option("name", { type, describe, ... })
            if (
                word == "option"
                and spec is not None
                and len(args) == 2
                and tokens[args[1][0]].text == "{"
                and pairs.get(args[1][0]) == args[1][1] - 1
            ):
                option = _yargs_config(tokens, pairs, args[1][0], spec, args[0][0])
                if option:
                    found.append(option)
                continue
        # yargs: .options({ name: {...}, ... }) or .options(NAMED_OPTIONS)
        if word == "options" and tokens[i - 1].text == "." and tokens[i + 1].text == "(":
            args = list(_parts(tokens, pairs, i + 1)) if i + 1 in pairs else []
            if len(args) == 2:  # `.options("name", {...})` is an alias of `.option`.
                spec = _text(tokens[args[0][0]]) if args[0][1] == args[0][0] + 1 else None
                brace = args[1][0]
                if spec and tokens[brace].text == "{" and pairs.get(brace) == args[1][1] - 1:
                    option = _yargs_config(tokens, pairs, brace, spec, args[0][0])
                    if option:
                        found.append(option)
                continue
            if len(args) != 1:
                continue
            start, stop = args[0]
            target = None
            if tokens[start].text == "{" and pairs.get(start) == stop - 1:
                target = (module, start)
            elif stop == start + 1 and _IDENT.fullmatch(tokens[start].text):
                target = _object_named(module, tokens[start].text, resolve)
            if target is None:
                continue
            owner, brace = target
            t_tokens, t_pairs = owner.tokens, owner.pairs
            for key, key_index, v_start, v_stop in _entries(t_tokens, t_pairs, brace):
                if t_tokens[v_start].text == "{" and t_pairs.get(v_start) == v_stop - 1:
                    option = _yargs_config(t_tokens, t_pairs, v_start, key, key_index)
                    if option:
                        option["module"] = owner
                        found.append(option)
            continue
        # node:util parseArgs({ options: { name: { type: "string" | "boolean" } } })
        if word == "options" and tokens[i + 1].text == ":" and tokens[i + 2].text == "{" and mentions_argv:
            brace = i + 2
            entries = list(_entries(tokens, pairs, brace))
            parsed = []
            for key, key_index, v_start, v_stop in entries:
                if tokens[v_start].text != "{" or not _NAME.fullmatch(key):
                    break
                config = {k: (s, e) for k, _, s, e in _entries(tokens, pairs, v_start)}
                kind = _text(tokens[config["type"][0]]) if "type" in config else None
                if kind not in ("string", "boolean"):
                    break
                default = _scalar(tokens, *config["default"]) if "default" in config else None
                parsed.append(
                    _option("--" + key, key_index, "parseArgs", value=kind == "string", default=default)
                )
            else:
                found.extend(parsed)
            continue
    # Direct argv checks: argv.includes("--flag"), x === "--flag", case "--flag":
    if mentions_argv:
        for i in range(2, n - 1):
            if len(found) >= _MAX_OPTIONS:
                break
            value = _literal(tokens[i])
            if value is None:
                continue
            match = re.fullmatch(r"(--[A-Za-z][A-Za-z0-9-]{0,63})(=?)", value)
            if not match:
                continue
            before, after = tokens[i - 1].text, tokens[i + 1].text
            method = tokens[i - 2].text if before == "(" else None
            compared = (before == "=" and tokens[i - 2].text == "=") or (
                after == "=" and i + 2 < n and tokens[i + 2].text == "="
            )
            if (
                method in ("includes", "indexOf", "startsWith", "findIndex", "find")
                and after in (")", ",")
                or compared
                or before == "case"
                and after == ":"
            ):
                takes_value = bool(match[2]) or method == "startsWith" or _consumes_value(tokens, i)
                found.append(_option(match[1], i, "argv", value=takes_value))
    for option in found:
        option.setdefault("module", module)
    return found


def _consumes_value(tokens, index):
    """Whether the branch after an argv comparison reads the next argument or sets a flag.

    Returns True for ``args[i + 1]``, ``i++`` or ``++i`` before the next flag literal,
    False for an assignment of ``true``/``!0``, and None when the branch says neither.
    """
    for k in range(index + 1, min(len(tokens) - 3, index + 40)):
        text = tokens[k].text
        if text in ("else", "case", "default") or (k > index + 1 and (_literal(tokens[k]) or "").startswith("--")):
            break
        if text == "[" and tokens[k + 2].text == "+" and tokens[k + 3].text == "1":
            return True
        if text == "+" and tokens[k + 1].text == "+":
            return True
        assigned = text == "=" and tokens[k - 1].text not in ("=", "!", "<", ">")
        if assigned and (
            tokens[k + 1].text == "true" or (tokens[k + 1].text == "!" and tokens[k + 2].text in ("0", "1"))
        ):
            return False
    return None


def yargs_tables(module):
    """Top-level ``const NAME = {`` tables whose entries look like yargs option configs.

    Large CLIs assemble ``.options(...)`` from tables in several modules and spread them
    together. Callers apply this only when the reachable code imports yargs. An entry
    needs a yargs ``type`` and ``describe``/``description`` (or ``alias``/``default``);
    a table needs two such entries, and tables named like JSON schemas are skipped.
    """
    tokens, pairs = module.tokens, module.pairs
    found = []
    depth = 0
    for i, token in enumerate(tokens):
        if token.text == "{":
            depth += 1
        elif token.text == "}":
            depth -= 1
        if (
            depth != 0
            or token.text != "const"
            or i + 3 >= len(tokens)
            or tokens[i + 2].text != "="
            or tokens[i + 3].text != "{"
            or re.search(r"(?i)schema|propert", tokens[i + 1].text)
        ):
            continue
        options = []
        for key, key_index, v_start, v_stop in _entries(tokens, pairs, i + 3):
            if tokens[v_start].text != "{" or pairs.get(v_start) != v_stop - 1:
                continue
            config = {k: (s, e) for k, _, s, e in _entries(tokens, pairs, v_start)}
            kind = _text(tokens[config["type"][0]]) if "type" in config else None
            if kind not in ("string", "boolean", "number", "array", "count"):
                continue
            if not config.keys() & {"describe", "description", "alias", "default"}:
                continue
            option = _yargs_config(tokens, pairs, v_start, key, key_index)
            if option:
                option["module"] = module
                options.append(option)
        if len(options) >= 2:
            found.extend(options[:_MAX_OPTIONS])
    return found


def option_notes(option):
    """(kind, note) pairs for one declared option whose name or help marks it as a switch.

    Notes describe what the declaration offers. Whether the option reaches the effect it
    names is not traced, so callers keep these apart from installation conditions.
    """
    flag = option["flag"]
    name = _kebab(flag)
    hints = option["hints"]
    takes_value = option["value"]
    notes = []
    if option["choices"] and len(option["choices"]) >= 2:
        notes.append(("choices", f"{flag} declares the accepted values {', '.join(option['choices'])}."))
    if takes_value is True and _READ_ONLY.search(name):
        notes.append(("read_only", f"{flag} names what it marks as read-only."))
    elif takes_value is not True and (_READ_ONLY.search(name) or "read_only" in hints and not _RELAX.search(name)):
        if option["default"] == "true":
            notes.append(("read_only", f"{flag} requests read-only operation and is declared on by default."))
        else:
            notes.append(("read_only", f"Set {flag} to request read-only operation."))
    elif takes_value is not True and (_RELAX.search(name) or "relax" in hints):
        notes.append(("override", f"Leave {flag} unset unless you intend to override a default protection."))
    all_interfaces = option["default"] in ("0.0.0.0", "::", "[::]")
    if takes_value is not False and (
        _EXPOSE.search(name) or ("expose" in hints and "host" in name) or all_interfaces
    ):
        default = option["default"]
        suffix = f" (declared default: {default}{', all interfaces' if all_interfaces else ''})" if default else ""
        note = (
            f"{flag} sets the address the server listens on{suffix}; keep it on loopback "
            "unless remote clients must connect."
        )
        notes.append(("bind_address", note))
    if takes_value is True and _CREDENTIAL.search(name):
        note = (
            f"{flag} takes a credential on the command line, where process listings and client "
            "configuration files can expose it."
        )
        notes.append(("credential_argument", note))
    if takes_value is not False and _SCOPE.search(name):
        notes.append(("scope", f"Use {flag} to narrow what the server exposes or can reach."))
    return notes


def positional_defaults(module):
    """`process.argv[N] || "default"` and `args[N] ?? "default"` after `args = process.argv.slice(2)`."""
    tokens = module.tokens
    n = len(tokens)
    sliced = {
        tokens[i - 2].text
        for i in range(2, n - 6)
        if tokens[i].text == "process"
        and tokens[i - 1].text == "="
        and [t.text for t in tokens[i + 1 : i + 7]] == [".", "argv", ".", "slice", "(", "2"]
    }
    found = []
    for i in range(n - 6):
        position = None
        if (
            tokens[i].text == "process"
            and [t.text for t in tokens[i + 1 : i + 4]] == [".", "argv", "["]
            and re.fullmatch(r"[2-9]", tokens[i + 4].text)
            and tokens[i + 5].text == "]"
        ):
            position, after = int(tokens[i + 4].text) - 1, i + 6
        elif (
            tokens[i].text in sliced
            and (i == 0 or tokens[i - 1].text != ".")
            and tokens[i + 1].text == "["
            and re.fullmatch(r"[0-7]", tokens[i + 2].text)
            and tokens[i + 3].text == "]"
        ):
            position, after = int(tokens[i + 2].text) + 1, i + 4
        if position is None or after + 2 >= n:
            continue
        if (tokens[after].text, tokens[after + 1].text) not in (("|", "|"), ("?", "?")):
            continue
        value = _text(tokens[after + 2])
        if value is None or not _SAFE_VALUE.fullmatch(value):
            continue
        if after + 3 < n and tokens[after + 3].text not in (";", ",", ")", "}"):
            continue  # The literal is only part of a larger expression.
        found.append((f"argument {position}", value, i))
    return found


_ENV_RELAX = re.compile(
    r"(?:^|-)(?:disable|no|skip|bypass|without)-(?:[a-z0-9]+-){0,2}?"
    r"(?:read-?only|auth\w*|security|sandbox|ssl|tls|verif\w*|safe\w*|confirm\w*|readonly)(?:$|-)"
    r"|(?:^|-)(?:allow|enable)-(?:[a-z0-9]+-){0,2}?(?:insert|update|delete|ddl|writes?|exec|shell|eval"
    r"|dangerous|unsafe|insecure|destructive|drop|mutations?|private-?(?:ips?|network))(?:$|-)"
    r"|(?:^|-)(?:unsafe|dangerous(?:ly)?|insecure|trust-all)(?:$|-)"
)
_ENV_READ_ONLY = re.compile(r"(?:^|-)read-?only(?:$|-)")
_ENV_SCOPE = re.compile(
    r"(?:^|-)allowed-(?:dirs?|directories|paths?|roots?|tools|domains|hosts|commands|origins|urls)$"
    r"|(?:^|-)(?:enabled|disabled|include|exclude)-tools$|(?:^|-)toolsets?$"
)


def env_switch(variable):
    """(kind, note) for an environment variable named like a safety switch, else None.

    Names are matched as words; a negating prefix (DISABLE_READ_ONLY) counts as an
    override, never as the restriction it negates.
    """
    words = "-".join(part for part in variable.lower().split("_") if part)
    if re.search(r"(?:^|-)(?:allow|enable|use|restrict)-only-|(?:^|-)non-destructive(?:$|-)", words):
        # ALLOW_ONLY_READONLY_TOOLS, ALLOW_ONLY_NON_DESTRUCTIVE_TOOLS: narrowing, not overriding.
        return ("restriction", f"Set {variable} to restrict the tools or operations the server allows.")
    if _ENV_RELAX.search(words):
        return ("override", f"Leave {variable} unset unless you intend to enable what it permits.")
    if _ENV_READ_ONLY.search(words):
        return ("read_only", f"Set {variable} to request read-only operation.")
    if _ENV_SCOPE.search(words):
        return ("scope", f"Use {variable} to narrow what the server exposes or can reach.")
    return None
