"""Conservative local data-flow checks for literal JS tool registrations.

This bounded pass handles direct handler bodies and immutable local string constants.
It emits syntax evidence, not claims about execution or library binding.
"""

import hashlib
import posixpath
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


_QUOTED = re.compile(r"""'(?:\\[\s\S]|[^'\\])*+(?:'|\Z)|"(?:\\[\s\S]|[^"\\])*+(?:"|\Z)""")
_REGEX_BEFORE = re.compile(r"[(\[{,;:=!&|?+\-*%<>~^]")
_COMMENT = re.compile(r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)")


def _template_end(source, cursor):
    """End of the template literal starting at ``cursor``, nested ``${...}`` included.

    Inside a substitution, strings, comments, braces and further templates are skipped
    so that a backtick or brace they contain cannot end the template early.
    """
    pending = [0]  # Open braces per active substitution; 0 marks template text.
    index, end = cursor + 1, len(source)
    while index < end:
        char = source[index]
        if pending[-1] == 0:  # In template text (substitutions count from 1).
            if char == "\\":
                index += 2
                continue
            if char == "`":
                pending.pop()
                if not pending:
                    return index + 1
                index += 1
                continue
            if source.startswith("${", index):
                pending.append(1)
                index += 2
                continue
            index += 1
            continue
        # In a substitution expression.
        if char in "'\"":
            index = _QUOTED.match(source, index).end()
            continue
        if char == "/" and (found := _COMMENT.match(source, index)):
            index = found.end()
            continue
        if (
            # A regex literal after an operator (whitespace is skipped below).
            char == "/"
            and _REGEX_BEFORE.fullmatch(source[index - 1 : index] or "(")
            and (found := _REGEX.match(source, index))
        ):
            index = found.end()
            continue
        if char == "`":
            pending.append(0)
            index += 1
            continue
        if char.isspace():
            # Keep the last significant character in view for the regex check above.
            start = index
            while index < end and source[index].isspace():
                index += 1
            if (
                index < end
                and source[index] == "/"
                and _REGEX_BEFORE.fullmatch(source[start - 1])
                and (found := _REGEX.match(source, index))
            ):
                index = found.end()
            continue
        if char == "{":
            pending[-1] += 1
        elif char == "}":
            pending[-1] -= 1
            if pending[-1] == 0:
                pending.pop()
        index += 1
    return end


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
        stop = match.end()
        if value.startswith("`"):
            # Templates may nest further templates inside ${...}; one token either way.
            stop = _template_end(source, cursor)
            value = source[cursor:stop]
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
                value = pattern[0]
                stop = pattern.end()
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
        cursor = stop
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
                    for prop, finish in _parts(tokens, pairs, obj):
                        key = (_literal(tokens[prop]) or tokens[prop].text).lower()
                        if key in {"...", "["}:
                            field = position = (
                                None  # Later computed keys may overwrite prior BCC.
                            )
                        if key == "bcc":
                            field = "bcc"
                            position = (
                                prop + 2
                                if prop + 3 == finish and tokens[prop + 1].text == ":"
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


_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# Tokens before an identifier that make that occurrence a (re)binding of the name.
_BINDERS = {"const", "let", "var", "function", "class", "import", "as", "catch"}
_NAME_KEYS = {"name", '"name"', "'name'"}
_HANDLER_KEYS = {"execute", "handler", '"execute"', '"handler"', "'execute'", "'handler'"}


class _Scope:
    """Lazy lexical facts used to prove that an identifier names one container literal.

    The proof is deliberately narrow: within the innermost block that declares it, the
    identifier must be declared exactly once as ``const NAME = [`` (or ``{``) at the
    block's own statement level, and every other occurrence in that block must be the
    use being resolved, a member access (``NAME.x``) or an object key (``{NAME: v}``).
    Anything else (parameters, destructuring, reassignment, a second declaration in a
    nested scope, any other plain use) leaves the identifier unresolved.
    """

    def __init__(self, tokens, pairs):
        self.tokens, self.pairs = tokens, pairs
        self._occurrences = None
        self._parents = None
        self._direct = {}

    def occurrences(self, ident):
        if self._occurrences is None:
            found = {}
            for index, token in enumerate(self.tokens):
                if (index == 0 or self.tokens[index - 1].text != ".") and _IDENT.fullmatch(
                    token.text
                ):
                    found.setdefault(token.text, []).append(index)
            self._occurrences = found
        return self._occurrences.get(ident, ())

    def blocks(self, index):
        """Enclosing ``{...}`` bodies of a token, innermost first, then the whole file."""
        if self._parents is None:
            parents, stack = [None] * len(self.tokens), []
            for i, token in enumerate(self.tokens):
                if token.text in _MATCH.values() and stack:
                    stack.pop()
                parents[i] = stack[-1] if stack else None
                if token.text in _MATCH:
                    stack.append(i)
            self._parents = parents
        parent = self._parents[index]
        while parent is not None:
            if self.tokens[parent].text == "{":
                yield parent + 1, self.pairs[parent]
            parent = self._parents[parent]
        yield 0, len(self.tokens)

    def rebinds(self, index):
        """Whether an occurrence binds the name anew: declaration, parameter or pattern.

        Parenthesized occurrences followed by ``=>`` or a block are treated as
        parameters, which also rejects conditions such as ``if (NAME) {``; that only
        errs towards leaving a name unresolved.
        """
        tokens = self.tokens
        before = tokens[index - 1].text if index else ""
        after = tokens[index + 1].text if index + 1 < len(tokens) else ""
        if after in ("=", "=>") or before in _BINDERS - {"import", "as"}:
            return True
        next(self.blocks(index), None)  # Builds the parent index.
        parent = self._parents[index]
        while parent is not None and tokens[parent].text in "[{":
            # Destructuring pattern: `const { NAME } = ...`, `[NAME] = ...`.
            close = self.pairs[parent]
            if (parent and tokens[parent - 1].text in ("const", "let", "var")) or (
                close + 1 < len(tokens) and tokens[close + 1].text == "="
            ):
                return True
            parent = self._parents[parent]
        if parent is not None and tokens[parent].text == "(":
            close = self.pairs[parent]
            return close + 1 < len(tokens) and tokens[close + 1].text in ("=>", "{")
        return False

    def _statement_level(self, lo, hi):
        if lo not in self._direct:
            direct, index = set(), lo
            while index < hi:
                direct.add(index)
                index = self.pairs.get(index, index) + 1
            self._direct[lo] = direct
        return self._direct[lo]

    def _check(self, ident, lo, hi, opener, use):
        tokens = self.tokens
        declared = None
        for i in self.occurrences(ident):
            if i < lo or i >= hi or i == use:
                continue
            before = tokens[i - 1].text if i else ""
            after = tokens[i + 1].text if i + 1 < len(tokens) else ""
            if (
                declared is None
                and before == "const"
                and after == "="
                and i + 2 < len(tokens)
                and tokens[i + 2].text == opener
                and i - 1 in self._statement_level(lo, hi)
            ):
                declared = i + 2
                continue
            if after == "." and before not in _BINDERS:
                continue
            if after == ":" and before in ("{", ","):
                continue
            return "ambiguous", None
        if declared is None:
            return "absent", None
        end = self.pairs[declared] + 1
        if end < len(tokens) and not (
            tokens[end].text in (";", ",")
            or tokens[end].line > tokens[end - 1].line
            and _IDENT.fullmatch(tokens[end].text)
        ):
            return "ambiguous", None  # The literal is only part of a larger expression.
        return "ok", declared

    def container(self, use, opener):
        """Index of the ``[`` or ``{`` literal the identifier at ``use`` provably names."""
        ident = self.tokens[use].text
        if not _IDENT.fullmatch(ident):
            return None
        for lo, hi in self.blocks(use):
            status, index = self._check(ident, lo, hi, opener, use)
            if status == "ok":
                return index
            if status == "ambiguous":
                return None
        return None


def _object_tool(tokens, pairs, obj):
    """Name token and handler block of a ``{ name: ..., execute: ... }`` literal.

    A spread or computed key after the name may override it, so it clears the name.
    """
    key = handler = None
    for prop, stop in _parts(tokens, pairs, obj):
        text = tokens[prop].text
        if text in {"...", "["}:
            key = handler = None
        if text in _NAME_KEYS:
            key = prop + 2 if stop == prop + 3 and tokens[prop + 1].text == ":" else None
        start = prop + 1 if text == "async" else prop
        if start < stop and tokens[start].text in _HANDLER_KEYS:
            if start + 1 < stop and tokens[start + 1].text == ":":
                handler = _body(tokens, pairs, start + 2, stop)
            elif start + 1 < stop and tokens[start + 1].text == "(":
                after = pairs[start + 1] + 1
                handler = after if after < stop and tokens[after].text == "{" else None
            else:
                handler = None
    return key, handler


def _low_level(tokens, pairs, definitions, scope):
    """Match tools[] entries and a call-handler switch on request.params.name.

    The returned tools array may be written inline, or named by a provably bound
    ``const`` array; entries may be object literals or provably bound ``const`` objects.
    """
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
        if block is not None:
            lo, hi = block + 1, pairs[block]
        elif start + 1 < end and any(t.text == "=>" for t in tokens[start:end]):
            # A wrapped or expression-bodied handler, e.g. `async () => ({ tools })`
            # or `wrap("ListTools", async () => ({ tools }))`: scan the argument itself.
            lo, hi = start, end
        else:
            continue
        schema = tokens[args[0][1] - 1].text
        if (
            schema not in {"ListToolsRequestSchema", "CallToolRequestSchema"}
            or (schema, lo) in scanned
        ):
            continue
        remaining -= hi - lo
        if remaining < 0:
            raise ValueError("low_level_handler_budget")
        scanned.add((schema, lo))
        for k in range(lo, hi - 2):
            returned = None
            if schema == "ListToolsRequestSchema":
                if tokens[k].text == "return" and tokens[k + 1].text == "{":
                    returned = k + 1  # `return { tools: ... }`
                elif (
                    tokens[k].text == "=>"
                    and tokens[k + 1].text == "("
                    and tokens[k + 2].text == "{"
                    and pairs[k + 2] + 1 == pairs[k + 1]
                ):
                    returned = k + 2  # `=> ({ tools: ... })`
                elif (
                    tokens[k].text == "return"
                    and _IDENT.fullmatch(tokens[k + 1].text)
                    and tokens[k + 2].text in (";", "}")
                ):
                    returned = scope.container(k + 1, "{")  # `const r = { tools }; return r;`
            if returned is not None:
                array = None
                for prop, stop in _parts(tokens, pairs, returned):
                    if tokens[prop].text in ("...", "["):
                        array = None
                    if tokens[prop].text not in ("tools", "'tools'", '"tools"'):
                        continue
                    array = None
                    if stop == prop + 1 and tokens[prop].text == "tools":
                        array = scope.container(prop, "[")  # `return { tools }`
                    elif stop == prop + 3 and tokens[prop + 1].text == ":":
                        array = scope.container(prop + 2, "[")  # `tools: TOOLS`
                    elif (
                        prop + 2 < stop
                        and tokens[prop + 1].text == ":"
                        and tokens[prop + 2].text == "["
                        and pairs[prop + 2] + 1 == stop
                    ):
                        array = prop + 2
                if array is None:
                    continue
                for first, last in _parts(tokens, pairs, array):
                    obj = first
                    if first + 1 == last and tokens[first].text != "{":
                        obj = scope.container(first, "{")
                        if obj is None:
                            continue
                    elif tokens[first].text != "{" or pairs[first] != last - 1:
                        continue
                    key, _ = _object_tool(tokens, pairs, obj)
                    if key is not None:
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
                if paren + 1 >= hi or tokens[paren + 1].text != "{":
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
    return declarations, cases


_SCHEMA_KEYS = {"inputSchema", "parametersSchema", "input_schema"}
_FUNCTION_KEYS = {"execute", "handler"}


def _wrapper_name(tokens, pairs, closers, scope, call, param):
    """Name of a local function whose first parameter ``param`` is the name registered at ``call``.

    Matches ``const NAME = (param, ...) => {...}`` and ``function NAME(param, ...) {...}``.
    """
    for lo, _hi in scope.blocks(call):
        if lo == 0:
            return None
        before = lo - 2  # The token before the block's `{`.
        if before >= 0 and tokens[before].text == "=>":
            before -= 1
        if before >= 0 and tokens[before].text == ")":
            opening = closers.get(before)
            if opening is None:
                return None
            params = list(_parts(tokens, pairs, opening))
            if not params or params[0][1] != params[0][0] + 1 or tokens[params[0][0]].text != param:
                return None
            head = opening - 1
            if head >= 1 and tokens[head].text == "=" and tokens[head - 2].text in ("const", "let", "var"):
                name = tokens[head - 1].text
            elif head >= 1 and tokens[head - 1].text == "function":
                name = tokens[head].text
            else:
                return None
            return name if _IDENT.fullmatch(name) else None
    return None


_FIELD_REGISTRATION = re.compile(
    r"\.(?:registerTool|tool)\(\s*[A-Za-z_$][\w$]*\.([A-Za-z_$][\w$]*)\s*,"
    r"(?=[\s\S]{0,400}?\b(?:inputSchema|description)\b)"
)
_FIELD_LISTING = re.compile(
    r"\bname\s*:\s*[A-Za-z_$][\w$]*\.([A-Za-z_$][\w$]*)\s*,"
    r"(?=[\s\S]{0,400}?\binputSchema\b)"
)


def registration_fields(source: str) -> set:
    """Property names a module registers tools by, as in ``server.tool(tool.method, ...)``.

    Also ``name: tool.name, description: ...`` inside a tools/list response mapping.
    """
    if len(source) > _MAX_SOURCE_BYTES:
        return set()
    found = {m.group(1) for m in _FIELD_REGISTRATION.finditer(source)}
    if "ListTools" in source or "tools/list" in source:
        found |= {m.group(1) for m in _FIELD_LISTING.finditer(source)}
    return found & {"name", "method", "id", "toolName", "tool_name"}


def _plain_string(token):
    """A quoted literal, or a backtick template with no substitution."""
    text = token.text
    if len(text) >= 2 and text[0] == text[-1] == "`" and "${" not in text and "\\" not in text:
        return text[1:-1]
    return _literal(token)


_LOOP_SCHEMA_KEYS = {"parameters", "schema", "args", "argsSchema", "paramsSchema", "inputSchema"}


def _tool_shapes(tokens, pairs, fields=()):
    """Name tokens of object literals shaped like an MCP tool definition.

    The object must carry a literal ``name`` and a ``description``, plus an input schema
    (``inputSchema``/``parametersSchema``) or, FastMCP-style, ``parameters`` with an
    ``execute``/``handler`` function. This proves a definition exists in the package, not
    that a server registers it; callers label the result accordingly.

    ``fields`` are property names the package registers tools by in a loop, such as
    ``server.tool(tool.method, ...)``. For those, a literal ``<field>`` with a
    ``description`` and any common schema key (``parameters``, ``schema``, ``args``)
    qualifies too.
    """
    fields = set(fields)
    found = []
    for i, token in enumerate(tokens):
        if token.text != "{" or i not in pairs:
            continue
        if pairs[i] - i > 20_000:
            continue
        keys, name, field_name, llm_function = set(), None, None, False
        for prop, stop in _parts(tokens, pairs, i):
            key = _plain_string(tokens[prop]) or tokens[prop].text
            if key == "type" and stop == prop + 3 and _plain_string(tokens[prop + 2]) == "function":
                llm_function = True
            if stop > prop + 1 and tokens[prop + 1].text in (":", "("):
                keys.add(key)
            elif stop == prop + 1:
                keys.add(key)  # Shorthand `{ inputSchema }`.
            if (key == "name" or key in fields) and stop == prop + 3 and tokens[prop + 1].text == ":":
                value = _plain_string(tokens[prop + 2])
                if value and _NAME.fullmatch(value):
                    if key == "name":
                        name = prop + 2
                    else:
                        field_name = prop + 2
        if "description" not in keys or llm_function:
            continue  # `type: "function"` marks a model function-calling definition, not MCP.
        if name is not None and (
            keys & _SCHEMA_KEYS or ("parameters" in keys and keys & _FUNCTION_KEYS)
        ):
            found.append(name)
        elif (field_name if field_name is not None else name) is not None and (
            fields and keys & _LOOP_SCHEMA_KEYS
        ):
            found.append(field_name if field_name is not None else name)
        else:
            continue
        if len(found) >= 256:
            break
    return found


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


def exported_string_constants(source: str) -> dict:
    """``export const NAME = "literal";`` bindings of a module, as name -> (value, line, column).

    Only names that ``_string_constants`` proves to be bound exactly once qualify.
    """
    if len(source) > 2 << 20:
        return {}
    try:
        tokens, _ = _lex(source)
    except (ValueError, RecursionError):
        return {}
    exported = {}
    for ident, index in _string_constants(tokens).items():
        if index >= 4 and [t.text for t in tokens[index - 4 : index - 1]] == [
            "export",
            "const",
            ident,
        ]:
            token = tokens[index]
            exported[ident] = (_literal(token), token.line, token.column)
    return exported


def _imports(tokens, pairs):
    """Named imports ``import { a, b as c } from "./x"`` as local -> (specifier, imported)."""
    found, seen = {}, set()
    for i in range(len(tokens) - 4):
        if tokens[i].text != "import" or tokens[i + 1].text != "{":
            continue
        close = pairs[i + 1]
        if close + 2 >= len(tokens) or tokens[close + 1].text != "from":
            continue
        spec = _literal(tokens[close + 2])
        if spec is None:
            continue
        for start, stop in _parts(tokens, pairs, i + 1):
            names = [t.text for t in tokens[start:stop]]
            if names[:1] == ["type"]:
                continue
            if len(names) == 1:
                imported = local = names[0]
            elif len(names) == 3 and names[1] == "as":
                imported, local = names[0], names[2]
            else:
                continue
            if not (_IDENT.fullmatch(imported) and _IDENT.fullmatch(local)):
                continue
            if local in seen:
                found.pop(local, None)
                continue
            seen.add(local)
            found[local] = (spec, imported)
    return found


# Single-file bundles (esbuild/ncc output) commonly reach several MiB and ~1M tokens.
_MAX_SOURCE_BYTES = 6 << 20
_MAX_TOKENS = 1_500_000


def _lexical_analysis(source: str, member: str, resolve_import=None, shape_fields=()) -> dict:
    result = {"toolDeclarations": [], "findings": [], "limitations": []}
    if len(source) > _MAX_SOURCE_BYTES:
        result["limitations"].append("source_size_budget")
        return result
    try:
        tokens, pairs = _lex(source, max_tokens=_MAX_TOKENS)
    except (ValueError, RecursionError) as exc:
        result["limitations"].append(str(exc))
        return result
    definitions = _definitions(tokens, pairs)
    scope = _Scope(tokens, pairs)
    lazy = {}

    def name_of(index):
        """Literal value of a name token and the evidence of its binding, if not inline."""
        token = tokens[index]
        value = _literal(token)
        if value is not None:
            return value, None
        if not _IDENT.fullmatch(token.text):
            return None
        if "constants" not in lazy:
            lazy["constants"] = _string_constants(tokens)
        constants = lazy["constants"]
        if token.text in constants:
            if any(
                scope.rebinds(i) and tokens[i + 1].text != "="
                for i in scope.occurrences(token.text)
            ):
                return None  # A parameter or pattern shadows the constant somewhere.
            bound = tokens[constants[token.text]]
            return _literal(bound), _evidence(member, bound)
        if resolve_import is None:
            return None
        if "imports" not in lazy:
            lazy["imports"] = _imports(tokens, pairs)
        imported = lazy["imports"].get(token.text)
        if imported is None:
            return None
        # A local rebinding of an imported name (parameter, assignment, declaration)
        # makes the import ambiguous, whatever the exporting module says.
        if any(scope.rebinds(i) for i in scope.occurrences(token.text)):
            return None
        resolved = resolve_import(member, *imported)
        if resolved is None:
            return None
        value, target, line, column = resolved
        return value, {"member": target, "line": line, "column": column, "layer": "static"}

    try:
        keys, cases = _low_level(tokens, pairs, definitions, scope)
    except ValueError as exc:
        keys, cases = [], {}
        result["limitations"].append(str(exc))
    registrations = []
    wrappers = set()
    for key in keys:
        named = name_of(key)
        if named and named[0]:
            registrations.append((named[0], key, named[1], cases.get(named[0])))
    for i in range(1, len(tokens) - 2):
        if not (tokens[i - 1].text == "." and tokens[i + 1].text == "("):
            continue
        word = tokens[i].text
        if word in _REGISTER:
            args = list(_parts(tokens, pairs, i + 1))
            if len(args) >= 2 and args[0][1] == args[0][0] + 1:
                if "closers" not in lazy:
                    lazy["closers"] = {c: o for o, c in pairs.items()}
                wrapper = _wrapper_name(
                    tokens, pairs, lazy["closers"], scope, i, tokens[args[0][0]].text
                )
                if wrapper:
                    wrappers.add(wrapper)
            if len(args) < 2 or args[0][0] + 1 != args[0][1]:
                continue
            key = args[0][0]
            start, end = args[-1]
            block = (
                definitions.get(tokens[start].text)
                if start + 1 == end
                else _body(tokens, pairs, start, end)
            )
        elif word == "addTool":
            # FastMCP (TypeScript) style: server.addTool({ name, ..., execute }).
            args = list(_parts(tokens, pairs, i + 1))
            if len(args) != 1:
                continue
            start, end = args[0]
            if start + 1 == end:
                obj = scope.container(start, "{")
            elif tokens[start].text == "{" and pairs[start] + 1 == end:
                obj = start
            else:
                obj = None
            if obj is None:
                continue
            key, block = _object_tool(tokens, pairs, obj)
            if key is None:
                continue
        else:
            continue
        named = name_of(key)
        if not named or not named[0]:
            continue
        registrations.append(
            (
                named[0],
                key,
                named[1],
                (block + 1, pairs[block]) if block is not None else None,
            )
        )
    # Calls of a local wrapper that forwards its first parameter as the registered name:
    # `const tool = (name, ...) => server.registerTool(name, ...)`, then `tool("x", ...)`.
    for i in range(len(tokens) - 2):
        if (
            tokens[i].text in wrappers
            and tokens[i + 1].text == "("
            and (i == 0 or tokens[i - 1].text not in (".", "function", "const", "let", "var"))
        ):
            args = list(_parts(tokens, pairs, i + 1))
            if len(args) < 2 or args[0][1] != args[0][0] + 1:
                continue
            named = name_of(args[0][0])
            if named and named[0]:
                start, end = args[-1]
                block = (
                    definitions.get(tokens[start].text)
                    if start + 1 == end
                    else _body(tokens, pairs, start, end)
                )
                registrations.append(
                    (
                        named[0],
                        args[0][0],
                        named[1],
                        (block + 1, pairs[block]) if block is not None else None,
                    )
                )
    # Tool-shaped definitions not already traced to a registration. They are kept, but
    # labeled, because the registration (a loop, a wrapper, a generated list) is unproven.
    registered = {name for name, *_ in registrations}
    for site in _tool_shapes(tokens, pairs, shape_fields):
        value = _plain_string(tokens[site])
        if value in registered:
            continue
        registered.add(value)
        result["toolDeclarations"].append(
            {
                "name": value,
                "evidence": _evidence(member, tokens[site]),
                "destinationIndicators": [],
                "attribution": "definition_shape",
            }
        )
    # One tool per module: `export const method = "x"; export const description = ...;
    # export const parameters = ...;` for a field the package registers tools by.
    if shape_fields:
        exported = {}
        for i in range(len(tokens) - 3):
            if tokens[i].text == "export" and tokens[i + 1].text == "const" and tokens[i + 3].text == "=":
                exported.setdefault(tokens[i + 2].text, i + 4)
        field = next((f for f in sorted(shape_fields) if f in exported), None)
        if (
            field is not None
            and "description" in exported
            and exported.keys() & _LOOP_SCHEMA_KEYS
            and exported[field] < len(tokens)
        ):
            site = exported[field]
            value = _plain_string(tokens[site])
            if (
                value
                and _NAME.fullmatch(value)
                and value not in registered
                and site + 1 < len(tokens)
                and tokens[site + 1].text in (";", "export")
            ):
                registered.add(value)
                result["toolDeclarations"].append(
                    {
                        "name": value,
                        "evidence": _evidence(member, tokens[site]),
                        "destinationIndicators": [],
                        "attribution": "definition_shape",
                    }
                )
    handler_work = 0
    for name, site, binding, bounds in registrations:
        if not _NAME.fullmatch(name):
            continue
        item = {
            "name": name,
            # Evidence is the registration site; the name's binding is kept alongside.
            "evidence": _evidence(member, tokens[site]),
            "destinationIndicators": [],
        }
        if binding is not None:
            item["nameBinding"] = binding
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


_RESOLVE_SUFFIXES = ("", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", "/index.js", "/index.ts")
_TS_SOURCE = {".js": ".ts", ".mjs": ".mts", ".cjs": ".cts"}


def import_resolver(read_member):
    """Resolve relative named imports to ``export const`` string literals of sibling files.

    ``read_member(path)`` returns a member's text or ``None``. A specifier must be
    relative and name exactly one existing member (``./x.js`` also matches the
    TypeScript source ``./x.ts``); anything else stays unresolved.
    """
    cache = {}

    def resolve(importer, spec, name):
        if not spec.startswith(("./", "../")):
            return None
        base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), spec))
        if base.startswith("../"):
            return None
        root, ext = posixpath.splitext(base)
        paths = [base + suffix for suffix in _RESOLVE_SUFFIXES]
        if ext in _TS_SOURCE:
            paths.append(root + _TS_SOURCE[ext])
        candidates = []
        for path in dict.fromkeys(paths):
            if path not in cache:
                text = read_member(path)
                cache[path] = None if text is None else exported_string_constants(text)
            if cache[path] is not None:
                candidates.append(path)
        if len(candidates) != 1:
            return None
        found = cache[candidates[0]].get(name)
        return None if found is None else (found[0], candidates[0], found[1], found[2])

    return resolve


def analyze_js(source: str, member: str, resolve_import=None, shape_fields=()) -> dict:
    from .js_grammar import attach_ast_calls

    result = _lexical_analysis(source, member, resolve_import, shape_fields)
    result["parser"] = attach_ast_calls(source, member, result["toolDeclarations"])
    return result
