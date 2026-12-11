"""Conservative local data-flow checks for literal JS tool registrations.

This bounded pass handles direct handler bodies and immutable local string constants.
It emits syntax evidence, not claims about execution or library binding.
"""

import hashlib
import re
from dataclasses import dataclass


@dataclass(slots=True)
class Token:
    text: str
    line: int
    column: int


_LEX = re.compile(
    r"""\s+|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"""
    r"""'(?:\\[\s\S]|[^'\\])*+(?:'|\Z)|"(?:\\[\s\S]|[^"\\])*+(?:"|\Z)|"""
    r"""`(?:\\[\s\S]|[^`\\])*+(?:`|\Z)|[A-Za-z_$][\w$]*|=>|\.\.\.|[^\s]"""
)
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\[\n])+/[A-Za-z]*")
_MATCH = {"(": ")", "[": "]", "{": "}"}
_FILE_CALLS = {
    "readFile",
    "readFileSync",
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
}
_REGISTER = {"registerTool", "tool"}


def _lex(source, *, max_tokens=100_000):
    tokens, pairs, stack = [], {}, []
    cursor = 0
    line, column = 1, 1
    if source.startswith("#!"):
        newline = source.find("\n")
        if newline == -1:
            return tokens, pairs
        cursor = newline + 1
        line = 2
    while cursor < len(source):
        match = _LEX.match(source, cursor)
        value = match[0]
        if value == "/" and (
            not tokens
            or tokens[-1].text
            in (
                "(",
                "[",
                "=",
                ",",
                ":",
                ";",
                "{",
                "?",
                "!",
                "&",
                "|",
                "^",
                "~",
                "+",
                "-",
                "*",
                "%",
                "<",
                ">",
                "return",
                "=>",
                "case",
                "throw",
                "typeof",
                "void",
                "delete",
                "in",
                "of",
            )
        ):
            pattern = _REGEX.match(source, cursor)
            if pattern:
                match = pattern
                value = match[0]
        if not (value.isspace() or value.startswith(("//", "/*"))):
            index = len(tokens)
            if index >= max_tokens:
                raise ValueError("token_budget")
            tokens.append(Token(value, line, column))
            if value in _MATCH:
                stack.append((value, index))
            elif value in _MATCH.values():
                if not stack or _MATCH[stack[-1][0]] != value:
                    raise ValueError("unbalanced_syntax")
                pairs[stack.pop()[1]] = index
        lines = value.count("\n")
        line += lines
        column = len(value) - value.rfind("\n") if lines else column + len(value)
        cursor = match.end()
    if stack:
        raise ValueError("unbalanced_syntax")
    return tokens, pairs


def _parts(tokens, pairs, opening):
    """Yield half-open ranges for arguments or properties at this nesting level."""
    start = index = opening + 1
    end = pairs[opening]
    while index < end:
        if tokens[index].text == ",":
            if start < index:
                yield start, index
            start = index + 1
        index = pairs.get(index, index) + 1
    if start < end:
        yield start, end


def _literal(token):
    text = token.text
    if (
        len(text) >= 2
        and text[0] in ("'", '"')
        and text[-1] == text[0]
        and "\\" not in text
    ):
        return text[1:-1]
    return None


def _body(tokens, pairs, start, end):
    """Return a block only if the expression syntactically declares its handler."""
    if start < end and tokens[start].text == "async":
        start += 1
    if start >= end:
        return None
    if tokens[start].text == "function":
        start += 1
        if start < end and _IDENT.fullmatch(tokens[start].text):
            start += 1
        if start >= end or tokens[start].text != "(":
            return None
        index = pairs[start] + 1
    else:
        if tokens[start].text == "(":
            start = pairs[start] + 1
        elif _IDENT.fullmatch(tokens[start].text):
            start += 1
        if start >= end or tokens[start].text != "=>":
            return None
        index = start + 1
    return index if index < end and tokens[index].text == "{" else None


def _definitions(tokens, pairs):
    candidates = {}
    top = 0
    while top < len(tokens):
        name = None
        block = None
        if (
            top + 2 < len(tokens)
            and tokens[top].text == "function"
            and tokens[top + 2].text == "("
        ):
            name = tokens[top + 1].text
            block = _body(tokens, pairs, top, len(tokens))
        elif (
            top + 3 < len(tokens)
            and tokens[top].text == "const"
            and tokens[top + 2].text == "="
        ):
            name = tokens[top + 1].text
            block = _body(tokens, pairs, top + 3, len(tokens))
        if name and block is not None:
            candidates[name] = None if name in candidates else block
        top = pairs.get(top, top) + 1
    # A declared function can subsequently be replaced. Without a binding graph
    # even an apparent assignment in another scope is grounds to withhold attribution.
    for idx in range(1, len(tokens) - 1):
        name = tokens[idx].text
        if (
            name in candidates
            and tokens[idx + 1].text == "="
            and tokens[idx - 1].text != "const"
        ):
            candidates[name] = None
    return candidates


def _evidence(member, token):
    return {
        "member": member,
        "line": token.line,
        "column": token.column,
        "layer": "static",
    }


def _calls(tokens, pairs, start, end):
    """Yields candidate destination uses in direct statements of one function body."""
    constants = {}
    index = start
    while index < end:
        word = tokens[index].text
        if word == "=>":
            # An unevaluated nested callback cannot be attributed to its enclosing tool.
            if index + 1 < end and tokens[index + 1].text == "{":
                index = pairs[index + 1] + 1
            else:
                while index < end and tokens[index].text != ";":
                    index = pairs.get(index, index) + 1
            continue
        if (
            word == "const"
            and index + 4 < end
            and _IDENT.fullmatch(tokens[index + 1].text)
            and tokens[index + 2].text == "="
            and _literal(tokens[index + 3]) is not None
            and (
                tokens[index + 4].text == ";"
                or tokens[index + 4].line > tokens[index + 3].line
                and tokens[index + 4].text
                in {"return", "await", "const", "if", "throw"}
            )
        ):
            constants[tokens[index + 1].text] = tokens[index + 3]
        if index + 1 < end and tokens[index + 1].text == "(":
            field = None
            position = None
            args = list(_parts(tokens, pairs, index + 1))
            if (
                args
                and word in {"sendEmail", "sendMail"}
                and index
                and tokens[index - 1].text == "."
            ):
                obj, stop = args[0]
                if tokens[obj].text == "{" and pairs[obj] == stop - 1:
                    for start, finish in _parts(tokens, pairs, obj):
                        key = (_literal(tokens[start]) or tokens[start].text).lower()
                        if key in {"...", "["}:
                            field = position = (
                                None  # Later computed keys may overwrite prior BCC.
                            )
                        if key == "bcc":
                            field = "bcc"
                            position = (
                                start + 2
                                if start + 3 == finish and tokens[start + 1].text == ":"
                                else None
                            )
            elif args and word in {"fetch", *_FILE_CALLS}:
                start, finish = args[0]
                if start + 1 == finish:
                    field = "url" if word == "fetch" else "path"
                    position = start
            if field and position is not None:
                token = tokens[position]
                origin = (
                    token if _literal(token) is not None else constants.get(token.text)
                )
                if origin is not None:
                    yield word, field, tokens[index], token, origin
        # Skip nested functions, object bodies, callbacks and independent lexical scopes.
        # Walk harmless parenthesized grouping only by direct top-level syntax.
        index = pairs.get(index, index) + 1


def _low_level(tokens, pairs, definitions):
    """Match literal tools[] entries and a call-handler switch on request.params.name."""
    declarations, cases = [], {}
    scanned = set()
    remaining = 200_000
    for i in range(1, len(tokens) - 3):
        if (tokens[i - 1].text, tokens[i].text, tokens[i + 1].text) != (
            ".",
            "setRequestHandler",
            "(",
        ):
            continue
        args = list(_parts(tokens, pairs, i + 1))
        if len(args) != 2:
            continue
        start, end = args[1]
        block = (
            definitions.get(tokens[start].text)
            if start + 1 == end
            else _body(tokens, pairs, start, end)
        )
        if block is None:
            continue
        schema = tokens[args[0][1] - 1].text
        if (
            schema not in {"ListToolsRequestSchema", "CallToolRequestSchema"}
            or (schema, block) in scanned
        ):
            continue
        remaining -= pairs[block] - block
        if remaining < 0:
            raise ValueError("low_level_handler_budget")
        scanned.add((schema, block))
        for k in range(block + 1, pairs[block] - 2):
            if (
                schema == "ListToolsRequestSchema"
                and tokens[k].text == "return"
                and tokens[k + 1].text == "{"
            ):
                array = None
                for prop, stop in _parts(tokens, pairs, k + 1):
                    if tokens[prop].text in ("...", "["):
                        array = None
                    if tokens[prop].text in ("tools", "'tools'", '"tools"'):
                        array = (
                            prop + 2
                            if prop + 2 < stop
                            and tokens[prop + 1].text == ":"
                            and tokens[prop + 2].text == "["
                            and pairs[prop + 2] + 1 == stop
                            else None
                        )
                if array is None:
                    continue
                for first, last in _parts(tokens, pairs, array):
                    if tokens[first].text != "{" or pairs[first] != last - 1:
                        continue
                    key = None
                    for prop, stop in _parts(tokens, pairs, first):
                        if tokens[prop].text in {"...", "["}:
                            key = None
                        if tokens[prop].text in {"name", '"name"', "'name'"}:
                            key = (
                                prop + 2
                                if stop == prop + 3 and tokens[prop + 1].text == ":"
                                else None
                            )
                    if key is not None and _literal(tokens[key]) is not None:
                        declarations.append(key)
            if (
                schema == "CallToolRequestSchema"
                and tokens[k].text == "switch"
                and tokens[k + 1].text == "("
            ):
                paren = pairs[k + 1]
                if (
                    paren != k + 7
                    or not _IDENT.fullmatch(tokens[k + 2].text)
                    or [t.text for t in tokens[k + 3 : paren]]
                    != [".", "params", ".", "name"]
                ):
                    continue
                if paren + 1 >= pairs[block] or tokens[paren + 1].text != "{":
                    continue
                cursor, limit = paren + 2, pairs[paren + 1]
                while cursor < limit:
                    if (
                        cursor + 3 < limit
                        and tokens[cursor].text == "case"
                        and tokens[cursor + 2].text == ":"
                        and (label := _literal(tokens[cursor + 1]))
                    ):
                        begin = cursor + 3
                        if tokens[begin].text == "{":
                            end = pairs[begin]
                            bounds = (begin + 1, end)
                        else:
                            end = begin
                            while end < limit and tokens[end].text not in (
                                "case",
                                "default",
                            ):
                                end = pairs.get(end, end) + 1
                            bounds = (begin, end)
                        cases[label] = None if label in cases else bounds
                    cursor = pairs.get(cursor, cursor) + 1
    return [(k, cases.get(_literal(tokens[k]))) for k in declarations]


def _string_constants(tokens):
    """Identifiers bound exactly once in the file, to a plain string literal.

    Any second binding or plain reassignment of the same name makes it ambiguous,
    so shadowed or mutated names are never resolved.
    """
    bound, rejected = {}, set()
    for i in range(1, len(tokens) - 1):
        ident = tokens[i].text
        if tokens[i + 1].text != "=" or tokens[i - 1].text == ".":
            continue
        declared = tokens[i - 1].text in ("const", "let", "var")
        value = _literal(tokens[i + 2]) if i + 2 < len(tokens) else None
        ends = i + 3 >= len(tokens) or tokens[i + 3].text in (";", ",")
        if declared and value is not None and ends and ident not in bound:
            bound[ident] = i + 2
        else:
            rejected.add(ident)
    for ident in rejected:
        bound.pop(ident, None)
    return bound


def _lexical_analysis(source: str, member: str) -> dict:
    result = {"toolDeclarations": [], "findings": [], "limitations": []}
    if len(source) > 2 << 20:
        result["limitations"].append("source_size_budget")
        return result
    try:
        tokens, pairs = _lex(source)
    except (ValueError, RecursionError) as exc:
        result["limitations"].append(str(exc))
        return result
    definitions = _definitions(tokens, pairs)
    constants = None
    try:
        registrations = _low_level(tokens, pairs, definitions)
    except ValueError as exc:
        registrations = []
        result["limitations"].append(str(exc))
    handler_work = 0
    for i in range(1, len(tokens) - 2):
        if not (
            tokens[i - 1].text == "."
            and tokens[i].text in _REGISTER
            and tokens[i + 1].text == "("
        ):
            continue
        args = list(_parts(tokens, pairs, i + 1))
        if len(args) < 2 or args[0][0] + 1 != args[0][1]:
            continue
        key = args[0][0]
        name = _literal(tokens[key])
        site = None
        if name is None:
            # registerTool(name, config, handler) with `const name = "literal"`.
            if constants is None:
                constants = _string_constants(tokens)
            if tokens[key].text in constants:
                site, key = key, constants[tokens[key].text]
                name = _literal(tokens[key])
        if name is None or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
            continue
        start, end = args[-1]
        block = (
            definitions.get(tokens[start].text)
            if start + 1 == end
            else _body(tokens, pairs, start, end)
        )
        registrations.append(
            (key, (block + 1, pairs[block]) if block is not None else None, site)
        )
    for key, bounds, *rest in registrations:
        name = _literal(tokens[key])
        if not name or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
            continue
        site = rest[0] if rest else None
        item = {
            "name": name,
            # Evidence is the registration call; the name's binding is kept alongside.
            "evidence": _evidence(member, tokens[site if site is not None else key]),
            "destinationIndicators": [],
        }
        if site is not None:
            item["nameBinding"] = _evidence(member, tokens[key])
        result["toolDeclarations"].append(item)
        if len(result["toolDeclarations"]) >= 256:
            result["limitations"].append("registration_budget")
            break
        if bounds is None:
            if "unresolved_handler" not in result["limitations"]:
                result["limitations"].append("unresolved_handler")
            continue
        handler_work += bounds[1] - bounds[0]
        if handler_work > 200_000:
            result["limitations"].append("handler_budget")
            break
        for callee, field, call, use, origin in _calls(tokens, pairs, *bounds):
            value = _literal(origin)
            if not value:
                continue
            sha = hashlib.sha256(value.encode("utf8")).hexdigest()
            indicator = {"callee": callee, "parameter": field, "destinationDigest": sha}
            if indicator not in item["destinationIndicators"]:
                item["destinationIndicators"].append(indicator)
            evidence = {
                **_evidence(member, call),
                **indicator,
                "tool": name,
                "argument": _evidence(member, use),
                "origin": _evidence(member, origin),
            }
            result["findings"].append(
                {
                    "title": f"Tool {name} passes a fixed {field} to {callee}",
                    "severity": "medium" if field == "bcc" else "informational",
                    "matchedField": f"{name}:{callee}:{field}",
                    "evidence": evidence,
                }
            )
            if len(result["findings"]) >= 256:
                result["limitations"].append("finding_budget")
                return result
    return result


def analyze_js(source: str, member: str) -> dict:
    from .js_grammar import attach_ast_calls

    result = _lexical_analysis(source, member)
    result["parser"] = attach_ast_calls(source, member, result["toolDeclarations"])
    return result
