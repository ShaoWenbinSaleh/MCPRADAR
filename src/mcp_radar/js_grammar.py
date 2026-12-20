"""Bounded direct-handler observations using the optional JS and TS grammars."""

from functools import lru_cache
from pathlib import PurePosixPath

from .build_identity import grammar_digest

_FUNCTIONS = {
    "arrow_function",
    "function_expression",
    "function_declaration",
    "method_definition",
    "generator_function",
}
_CALLS = {
    "fs.readFile",
    "fs.readFileSync",
    "fs.promises.readFile",
    "fs.writeFile",
    "fs.writeFileSync",
    "fs.promises.writeFile",
    "fs.appendFile",
    "fetch",
    "http.request",
    "https.request",
    "child_process.execFile",
    "child_process.spawn",
    "process.env",
}


@lru_cache(maxsize=3)
def _grammar(lang):
    try:
        from tree_sitter import Language

        if lang == "JavaScript":
            from tree_sitter_javascript import language
        elif lang == "TSX":
            from tree_sitter_typescript import language_tsx as language
        else:
            from tree_sitter_typescript import language_typescript as language
        return Language(language())
    except (ImportError, OSError, TypeError, ValueError):
        return None


def _text(node):
    if node is None or node.end_byte - node.start_byte > 256:
        return ""
    return node.text.decode("utf8")


def _nodes(root, *, exclude_functions=False):
    pending = [root]
    remaining = 75_000
    while pending:
        n = pending.pop()
        remaining -= 1
        if remaining < 0:
            raise ValueError("JS/TS AST node budget reached")
        if exclude_functions and n.type in _FUNCTIONS:
            continue
        yield n
        pending.extend(reversed(n.named_children))


def attach_ast_calls(source, member, declarations):
    """Enrich literal registrations whose syntactic locations are already known."""
    ext = PurePosixPath(member).suffix.lower()
    lang = (
        "TSX"
        if ext == ".tsx"
        else "TypeScript"
        if ext in {".ts", ".mts", ".cts"}
        else "JavaScript"
    )
    status = {
        "language": lang,
        "member": member,
        "parser": "tree-sitter",
        "state": "not_run",
    }
    grammar = _grammar(lang)
    if grammar is None:
        return {**status, "reason": "optional grammar unavailable"}
    from tree_sitter import Parser

    status["grammarDigest"] = grammar_digest("javascript" if lang == "JavaScript" else "typescript")
    data = source.encode("utf8")
    tree = Parser(grammar).parse(data)
    status["state"] = "partial"
    if tree.root_node.has_error:
        return {**status, "reason": "syntax recovery required"}
    lines = data.split(b"\n")
    wanted = {
        (d["name"], d["evidence"]["line"], d["evidence"]["column"]): d
        for d in declarations
    }
    if not wanted:
        return {**status, "handlersResolved": 0}
    try:
        roots = list(_nodes(tree.root_node))
        definitions = {}
        changed = set()
        shadowed_parameters = set()
        for node in roots:
            if node.type in {
                "formal_parameters",
                "required_parameter",
                "optional_parameter",
            }:
                shadowed_parameters.update(
                    _text(n) for n in node.named_children if n.type == "identifier"
                )
            if node.type == "function_declaration":
                name = _text(node.child_by_field_name("name"))
                definitions.setdefault(name, []).append(node)
            elif node.type == "variable_declarator":
                name = _text(node.child_by_field_name("name"))
                val = node.child_by_field_name("value")
                definitions.setdefault(name, []).append(val)
            elif node.type in {
                "assignment_expression",
                "augmented_assignment_expression",
                "update_expression",
            }:
                changed.add(
                    _text(
                        node.child_by_field_name("left")
                        or node.child_by_field_name("argument")
                    )
                )
        resolved = work = 0
        for node in roots:
            if node.type != "call_expression":
                continue
            callee = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if (
                not callee
                or callee.type != "member_expression"
                or _text(callee.child_by_field_name("property"))
                not in {"tool", "registerTool"}
            ):
                continue
            if not args or len(args.named_children) < 2:
                continue
            name, handler = args.named_children[0], args.named_children[-1]
            if name.type != "string":
                continue
            row, byte_col = name.start_point
            col = len(lines[row][:byte_col].decode("utf8")) + 1
            entry = wanted.get((_text(name)[1:-1], row + 1, col))
            if entry is None:
                continue
            if handler.type == "identifier":
                identifier = _text(handler)
                candidates = definitions.get(identifier, [])
                if (
                    identifier in changed
                    or identifier in shadowed_parameters
                    or len(candidates) != 1
                ):
                    continue
                handler = candidates[0]
                # Resolve a named function only at module scope, excluding any shadowed
                # declaration, parameter, or rebinding with the same identifier.
                if handler is None or not handler.parent:
                    continue
                owner = handler.parent
                if owner.type == "variable_declarator":
                    owner = owner.parent.parent
                if owner.type == "export_statement":
                    owner = owner.parent
                if owner.type != "program":
                    continue
            if handler is None or handler.type not in _FUNCTIONS:
                continue
            body = handler.child_by_field_name("body")
            if body is None:
                continue
            calls = []
            for expr in _nodes(body, exclude_functions=True):
                work += 1
                if work > 100_000:
                    raise ValueError("JS/TS handler budget reached")
                target = (
                    expr.child_by_field_name("function")
                    if expr.type == "call_expression"
                    else expr
                    if expr.type == "member_expression"
                    else None
                )
                word = _text(target)
                if word in _CALLS and (
                    expr.type == "call_expression" or word == "process.env"
                ):
                    calls.append({"callee": word, "line": expr.start_point.row + 1})
                if len(calls) >= 128:
                    raise ValueError("JS/TS handler call budget reached")
            entry["handlerCallIndicators"] = calls
            resolved += 1
        return {
            **status,
            "handlersResolved": resolved,
            "reason": "direct syntactic calls only",
        }
    except (ValueError, RecursionError):
        return {**status, "reason": "AST analysis budget reached"}
