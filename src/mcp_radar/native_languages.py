"""Static MCP registration and direct capability-call evidence for optional grammars."""

import importlib
import re
from .build_identity import grammar_digest
from functools import lru_cache

LANGUAGES = {".go": ("Go", "go"), ".rs": ("Rust", "rust"), ".swift": ("Swift", "swift")}
_CALLS = {
    "Go": {
        "os.ReadFile",
        "os.WriteFile",
        "os.Open",
        "os.Create",
        "os.Getenv",
        "os.LookupEnv",
        "exec.Command",
        "exec.CommandContext",
        "http.Get",
        "http.Post",
        "http.NewRequest",
    },
    "Rust": {
        "std::fs::read",
        "std::fs::read_to_string",
        "std::fs::write",
        "fs::read",
        "fs::write",
        "std::env::var",
        "env::var",
        "std::process::Command::new",
        "reqwest::get",
    },
    "Swift": {
        "FileManager.default.contentsOfDirectory",
        "FileManager.default.contents",
        "FileManager.default.createFile",
        "FileManager.default.removeItem",
        "URLSession.shared.data",
        "URLSession.shared.dataTask",
        "Process",
        "ProcessInfo.processInfo",
    },
}
_SCOPES = {
    "function_item",
    "function_declaration",
    "lambda_literal",
    "func_literal",
    "closure_expression",
    "method_declaration",
}
_LIMIT = 50000


@lru_cache(maxsize=3)
def _grammar(name):
    try:
        from tree_sitter import Language

        module = importlib.import_module("tree_sitter_" + name)
        return Language(module.language())
    except (ImportError, OSError, ValueError, TypeError):
        return None


def _text(node):
    if node is None or node.end_byte - node.start_byte > 512:
        return ""
    return node.text.decode("utf8")


def _label(node):
    if node is None or node.type not in {
        "interpreted_string_literal",
        "raw_string_literal",
        "string_literal",
        "line_string_literal",
    }:
        return None
    text = _text(node)
    if len(text) > 2 and text[0] == text[-1] and text[0] in {'"', "`"}:
        label = text[1:-1]
        if len(label) <= 128 and not any(ord(c) < 32 or c == "\\" for c in label):
            return label
    return None


def _nodes(root, budget, *, skip_scopes=False):
    """Walk via cursor to bound memory even when a node has many children."""
    cursor = root.walk()
    while True:
        n = cursor.node
        budget[0] -= 1
        if budget[0] < 0:
            raise ValueError("AST traversal budget reached")
        yield n
        if (
            not (skip_scopes and n.type in _SCOPES and n != root)
            and cursor.goto_first_child()
        ):
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return


def _callee(n, language):
    fn = n.child_by_field_name("function") if language != "Swift" else n.named_child(0)
    if fn is None or fn.type not in {
        "selector_expression",
        "scoped_identifier",
        "identifier",
        "navigation_expression",
        "simple_identifier",
    }:
        return ""
    return _text(fn)


def _direct_calls(root, language, budget):
    result = []
    if root is not None:
        for n in _nodes(root, budget, skip_scopes=True):
            if (
                n.type == "call_expression"
                and (callee := _callee(n, language)) in _CALLS[language]
            ):
                result.append({"callee": callee, "line": n.start_point.row + 1})
                if len(result) >= 100:
                    break
    return result


def _evidence(member, n):
    return {
        "layer": "static",
        "member": member,
        "line": n.start_point.row + 1,
        "column": n.start_point.column + 1,
        "parser": "tree-sitter",
    }


def _go_tool_args(call):
    args = call.child_by_field_name("arguments")
    return (
        [] if args is None else [n for n in args.named_children if n.type != "comment"]
    )


def _go_name(n):
    if n.type == "call_expression" and _callee(n, "Go") == "mcp.NewTool":
        args = _go_tool_args(n)
        return _label(args[0]) if args else None
    if n.type == "unary_expression" and n.child(0).type == "&":
        n = n.child_by_field_name("operand")
    if (
        n is None
        or n.type != "composite_literal"
        or _text(n.child_by_field_name("type")) != "mcp.Tool"
    ):
        return None
    body = n.child_by_field_name("body")
    if body:
        for field in body.named_children:
            if _text(field.child_by_field_name("key")) == "Name":
                value = field.child_by_field_name("value")
                return _label(value.named_child(0) if value else None)
    return None


def _go(nodes, member, budget):
    functions = {}
    for n in nodes:
        if n.type == "function_declaration":
            key = _text(n.child_by_field_name("name"))
            functions[key] = n if key not in functions else None
    tools = {}
    for n in nodes:
        if n.type != "call_expression":
            continue
        called = _callee(n, "Go")
        if called == "mcp.NewTool":
            if name := _go_name(n):
                tools.setdefault(
                    n.start_byte, {"name": name, "evidence": _evidence(member, n)}
                )
        if called.rsplit(".", 1)[-1] != "AddTool":
            continue
        args = _go_tool_args(n)
        if len(args) == 3 and called == "mcp.AddTool":
            _, declaration, handler = args
        elif len(args) == 2 and re.fullmatch(r"[A-Za-z_]\w*\.AddTool", called):
            declaration, handler = args
        else:
            continue
        name = _go_name(declaration)
        if not name:
            continue
        item = tools.setdefault(
            declaration.start_byte,
            {"name": name, "evidence": _evidence(member, declaration)},
        )
        handler = (
            functions.get(_text(handler)) if handler.type == "identifier" else handler
        )
        if handler and handler.type in {"function_declaration", "func_literal"}:
            item["handlerCallIndicators"] = _direct_calls(
                handler.child_by_field_name("body"), "Go", budget
            )
    return list(tools.values())


def _rust(nodes, member, budget):
    tools = []
    for n in nodes:
        if n.type != "function_item":
            continue
        prev = n.prev_named_sibling
        while prev is not None and prev.type in {
            "attribute_item",
            "line_comment",
            "block_comment",
        }:
            budget[0] -= 1
            if budget[0] < 0:
                raise ValueError("attribute budget reached")
            attribute = prev.named_child(0)
            if (
                prev.type == "attribute_item"
                and attribute
                and _text(attribute.named_child(0)) in {"tool", "rmcp::tool"}
            ):
                name = _text(n.child_by_field_name("name"))
                args = attribute.child_by_field_name("arguments")
                if args:
                    children = [
                        c
                        for c in args.children
                        if c.type not in {"block_comment", "line_comment"}
                    ]
                    for i, token in enumerate(children):
                        if token.type == "identifier" and _text(token) == "name":
                            name = (
                                _label(children[i + 2])
                                if i + 2 < len(children) and children[i + 1].type == "="
                                else None
                            )
                            break
                if name:
                    tools.append(
                        {
                            "name": name,
                            "evidence": _evidence(member, prev),
                            "handlerCallIndicators": _direct_calls(
                                n.child_by_field_name("body"), "Rust", budget
                            ),
                        }
                    )
                break
            prev = prev.prev_named_sibling
    return tools


def _child(n, kind):
    if n:
        return next((c for c in n.named_children if c.type == kind), None)
    return None


def _swift_arguments(n):
    arguments = _child(_child(n, "call_suffix"), "value_arguments")
    return (
        [a for a in arguments.named_children if a.type == "value_argument"]
        if arguments
        else []
    )


def _swift_tool(n):
    if n.type != "call_expression" or _callee(n, "Swift") not in {"Tool", "MCP.Tool"}:
        return None
    for arg in _swift_arguments(n):
        if _text(arg.child_by_field_name("name")) == "name":
            return _label(arg.child_by_field_name("value"))
    return None


def _swift(nodes, member, budget):
    tools = {}
    declarations = {}
    handlers = {}
    for n in nodes:
        if n.type != "call_expression":
            continue
        if name := _swift_tool(n):
            tools[n.start_byte] = {"name": name, "evidence": _evidence(member, n)}
        method = re.fullmatch(r"([A-Za-z_]\w*)\.withMethodHandler", _callee(n, "Swift"))
        if not method:
            continue
        args = _swift_arguments(n)
        lam = _child(_child(n, "call_suffix"), "lambda_literal")
        statements = _child(lam, "statements")
        if len(args) != 1 or not statements:
            continue
        kind = _text(args[0].child_by_field_name("value"))
        scope = n.parent
        while scope is not None and scope.type not in _SCOPES:
            scope = scope.parent
        scope_key = (scope.start_byte if scope else None, method[1])
        if kind == "ListTools.self":
            for stmt in statements.named_children:
                returned = stmt.child_by_field_name("result")
                if (
                    stmt.type != "control_transfer_statement"
                    or not returned
                    or returned.type != "call_expression"
                ):
                    continue
                for arg in _swift_arguments(returned):
                    val = arg.child_by_field_name("value")
                    if (
                        _text(arg.child_by_field_name("name")) == "tools"
                        and val
                        and val.type == "array_literal"
                    ):
                        for expr in val.named_children:
                            if name := _swift_tool(expr):
                                declarations[(scope_key, name, expr.start_byte)] = expr
        if kind == "CallTool.self":
            params = _child(
                _child(lam, "lambda_function_type"), "lambda_function_type_parameters"
            )
            if not params or params.named_child_count != 1:
                continue
            name = _text(params.named_child(0).child_by_field_name("name"))
            for switch in statements.named_children:
                if (
                    switch.type != "switch_statement"
                    or _text(switch.child_by_field_name("expr")) != name + ".name"
                ):
                    continue
                for case in switch.named_children:
                    pattern = _child(case, "switch_pattern")
                    if not pattern or case.named_child_count != 2:
                        continue
                    literal = _child(_child(pattern, "pattern"), "line_string_literal")
                    if not (label := _label(literal)) or _text(pattern) != _text(
                        literal
                    ):
                        continue
                    key = (scope_key, label)
                    handlers[key] = (
                        _child(case, "statements") if key not in handlers else None
                    )
    for (scope_key, label, start), expr in declarations.items():
        handler = handlers.get((scope_key, label))
        if handler and start in tools:
            tools[start]["handlerCallIndicators"] = _direct_calls(
                handler, "Swift", budget
            )
    return list(tools.values())


def analyze_language(ext, body, member):
    """Return exact API-pattern evidence only. Dynamic bindings remain partial."""
    language, package = LANGUAGES[ext]
    grammar = _grammar(package)
    evidence = {
        "member": member,
        "language": language,
        "parser": "tree-sitter",
        "state": "not_run",
        "reason": "optional grammar unavailable",
    }
    if grammar is None:
        return [], [], evidence
    from tree_sitter import Parser

    evidence["grammarDigest"] = grammar_digest(package)
    if len(body) > 384 * 1024:
        return (
            [],
            [],
            {**evidence, "state": "partial", "reason": "AST byte budget reached"},
        )
    try:
        tree = Parser(grammar).parse(body)
        if tree is None or tree.root_node.has_error:
            return (
                [],
                [],
                {**evidence, "state": "partial", "reason": "syntax recovery required"},
            )
        budget = [_LIMIT]
        nodes = [n for n in _nodes(tree.root_node, budget) if n.is_named]
        tools = {"Go": _go, "Rust": _rust, "Swift": _swift}[language](
            nodes, member, budget
        )
        findings = []
        for n in nodes:
            if (
                n.type == "call_expression"
                and (called := _callee(n, language)) in _CALLS[language]
            ):
                findings.append(
                    {
                        "title": "Source references " + called,
                        "severity": "informational",
                        "evidence": _evidence(member, n),
                    }
                )
                if len(findings) >= 500:
                    break
        return (
            tools[:500],
            findings,
            {
                **evidence,
                "state": "partial",
                "reason": "literal registrations and known direct call patterns",
            },
        )
    except (ValueError, RecursionError, OverflowError):
        return (
            [],
            [],
            {
                **evidence,
                "state": "partial",
                "reason": "grammar or traversal budget unavailable",
            },
        )
