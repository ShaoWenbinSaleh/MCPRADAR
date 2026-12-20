"""Bounded, read-only inspection of local source, packages, images and executables."""

import ast
import base64
import bisect
import configparser
import csv
import gzip
import hashlib
import io
import json
import lzma
import mmap
import os
import re
import stat
import struct
import tarfile
import tomllib
import zipfile
import zlib
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

from .install_conditions import _py_imports, _py_qualified
from .js_analysis import analyze_js, import_resolver
from .mach_signature import verify_code_pages
from .native_languages import LANGUAGES, analyze_language
from .native_metadata import inspect_native
from .npm import _JS_FILES, _indicators
from .oci_stream import (
    OCILayout,
    check_zip_directory,
    open_regular,
    read_source_snapshot,
    selected_member,
)
from .packed_sources import packed_js
from .validation import require_json_type

LIMIT = 128 << 20
FILES = 5000
# Effective (post-whiteout) file count of one OCI image; see oci_stream.
OCI_FILES = 100_000
TEXT_LIMIT = 2 << 20
ENTRY_MANIFESTS = {
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "Package.swift",
}
LOCKFILES = {
    "uv.lock",
    "Cargo.lock",
    "pnpm-lock.yaml",
    "package-lock.json",
    "go.sum",
    "poetry.lock",
    "Package.resolved",
    "yarn.lock",
}
_KIND = {
    "git": "source",
    "source": "source",
    "pypi": "pypi",
    "wheel": "pypi",
    "sdist": "pypi",
    "oci": "oci",
    "asar": "extension",
    "mcpb": "extension",
    "dxt": "extension",
    "vsix": "extension",
    "extension": "extension",
    "binary": "binary",
    "native": "binary",
}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _path(name):
    path = PurePosixPath(name)
    if (
        not name
        or len(name) > 4096
        or path.is_absolute()
        or ".." in path.parts
        or "\\" in name
        or any(ord(c) < 32 for c in name)
    ):
        raise ValueError("unsafe member path")
    return str(path)


def _bytes(path, limit):
    # Recheck the opened descriptor rather than trusting an earlier stat.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("nonregular file or read budget exceeded")
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError("read budget exceeded")
        return data


def _tree(root):
    members = {}
    remaining = 512 << 20
    retained = 0
    skipped = []

    def failed(exc):
        raise exc

    for base, dirs, files in os.walk(root, onerror=failed):
        dirs[:] = sorted(
            d for d in dirs if d not in {".git", ".venv", "node_modules", "__pycache__"}
        )
        for filename in sorted(files):
            path = Path(base, filename)
            relative = _path(path.relative_to(root).as_posix())
            if len(members) + len(skipped) >= FILES:
                raise ValueError("member limit reached")
            if path.is_symlink() or filename == ".env" or filename.startswith(".env."):
                skipped.append(relative)
                continue
            with open_regular(path) as f:
                size = os.fstat(f.fileno()).st_size
                if size > remaining:
                    raise ValueError("archive member bytes exceed budget")
                entry = selected_member(relative, f, size, retained)
            retained += len(entry.content) if entry.content else 0
            remaining -= size
            members[relative] = entry
    return members, skipped


def _archive(data, *, total=LIMIT, allow_links=False):
    """Never materialize an archive path; OCI link names are opaque metadata."""
    members = {}
    if data[:2] == b"PK":
        check_zip_directory(data, FILES)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
            if len(infos) > FILES:
                raise ValueError("too many zip members")
            for info in infos:
                name = _path(info.filename)
                if info.is_dir():
                    continue
                if name in members or stat.S_ISLNK(info.external_attr >> 16):
                    raise ValueError("duplicate, link or oversize zip member")
                if info.file_size > total:
                    raise ValueError("archive member bytes exceed budget")
                with z.open(info) as f:
                    content = f.read(info.file_size + 1)
                if len(content) != info.file_size:
                    raise ValueError("invalid zip size")
                members[name] = content
                total -= len(content)
    else:
        if data[:2] == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                data = g.read(total + 1)
        if len(data) > total:
            raise ValueError("expanded tar budget exceeded")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for i, item in enumerate(archive):
                name = _path(item.name)
                if i >= FILES or name in members:
                    raise ValueError("duplicate or too many tar members")
                if item.isdir():
                    continue
                if allow_links and (item.issym() or item.islnk()):
                    members[name] = None
                    continue
                if (
                    item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or item.sparse is not None
                    or item.size < 0
                    or item.offset_data + item.size > len(data)
                ):
                    raise ValueError("unsupported or truncated tar member")
                members[name] = data[item.offset_data : item.offset_data + item.size]
    return members


def _json(data):
    if len(data) > TEXT_LIMIT:
        raise ValueError("metadata exceeds budget")
    return require_json_type(json.loads(data), dict, "expected object metadata")


def _evidence(member, **location):
    return {"member": member, "layer": "static", **location}


def _finding(report, title, evidence, severity="informational"):
    if len(report["findings"]) < 500:
        report["findings"].append(
            {"title": title, "severity": severity, "evidence": evidence}
        )


_PY_SIGNALS = {
    "open",
    "os.getenv",
    "os.environ.get",
    "subprocess.run",
    "subprocess.Popen",
    "requests.get",
    "requests.post",
    "urllib.request.urlopen",
    "httpx.get",
    "httpx.post",
    "pathlib.Path.read_text",
    "pathlib.Path.write_text",
}


def _py_name(expr):
    parts = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name):
        parts.append(expr.id)
        return ".".join(reversed(parts))
    return ""


def _handler_calls(function):
    """Only inspect direct handler bodies; nested definitions and lambdas have separate scopes."""
    pending = list(function.body)
    locations = []
    while pending:
        node = pending.pop()
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            continue
        if isinstance(node, ast.Call):
            target = _py_name(node.func)
            if target in _PY_SIGNALS:
                loc = {"callee": target, "line": node.lineno}
                if target == "open":
                    mode = next(
                        (k.value for k in node.keywords if k.arg == "mode"),
                        node.args[1] if len(node.args) > 1 else None,
                    )
                    if mode is None:
                        loc["operation"] = "filesystem_read"
                    elif isinstance(mode, ast.Constant) and isinstance(mode.value, str):
                        if any(flag in mode.value for flag in "wax+"):
                            loc["operation"] = "filesystem_write"
                        elif "r" in mode.value:
                            loc["operation"] = "filesystem_read"
                locations.append(loc)
        pending.extend(ast.iter_child_nodes(node))
        if len(locations) >= 100:
            break
    return sorted(locations, key=lambda item: item["line"])


_CREDENTIAL_ARGUMENT = re.compile(r"(?:[a-z][a-z0-9]*_)*(?:api_key|access_token|auth_token|client_secret|password)")


def _credential_argument_name(name):
    # Split acronym boundaries first so serviceAPIKey becomes service_api_key.
    words = re.sub(r"([A-Z])([A-Z][a-z])", r"\1_\2", name)
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", words)
    return bool(_CREDENTIAL_ARGUMENT.fullmatch(words.lower()))


def _literal_dict_fields(node):
    if not isinstance(node, ast.Dict) or not all(
        isinstance(key, ast.Constant) and isinstance(key.value, str) for key in node.keys
    ):
        return {}
    return {key.value: value for key, value in zip(node.keys, node.values)}


def _module_tool_schemas(tree, declarations):
    """Resolve literal module dictionaries referenced only by listed Tool declarations."""
    reads = {kw.value for items in declarations.values() for _, call in items
             for kw in call.keywords if kw.arg == "inputSchema" and isinstance(kw.value, ast.Name)}
    if not reads:
        return {}
    names = {node.id for node in reads}
    schemas = {}
    allowed = set(reads)
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
        elif isinstance(stmt, ast.AnnAssign):
            target = stmt.target
        else:
            continue
        if not isinstance(target, ast.Name) or target.id not in names or not isinstance(stmt.value, ast.Dict):
            continue
        if target.id in schemas:
            continue  # The second store invalidates this binding below.
        if all(isinstance(n, (ast.Dict, ast.List, ast.Tuple, ast.Constant, ast.Load)) for n in ast.walk(stmt.value)):
            schemas[target.id] = stmt.value
            allowed.add(target)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node not in allowed:
            schemas.pop(node.id, None)
        elif isinstance(node, ast.alias):
            if node.name == "*":
                return {}
            schemas.pop(node.asname or node.name.split(".")[0], None)
        elif isinstance(node, ast.arg):
            schemas.pop(node.arg, None)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler,
                               ast.MatchAs, ast.MatchStar)):
            schemas.pop(node.name, None)
        elif isinstance(node, ast.MatchMapping):
            schemas.pop(node.rest, None)
    return schemas


def _py_schema_credential_parameters(call, schemas):
    schema = next((kw.value for kw in call.keywords if kw.arg == "inputSchema"), None)
    if isinstance(schema, ast.Name):
        schema = schemas.get(schema.id)
    fields = _literal_dict_fields(schema)
    names = sorted(name for name in _literal_dict_fields(fields.get("properties")) if _credential_argument_name(name))
    required = fields.get("required")
    known = required is None or (
        isinstance(required, (ast.List, ast.Tuple))
        and all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in required.elts)
    )
    mandatory = {item.value for item in required.elts} if known and required is not None else set()
    simple = fields.keys() <= {"type", "properties", "required", "additionalProperties", "description", "title", "$schema"}
    parameters = []
    for name in names:
        requirement = "unconfirmed"
        if known and name in mandatory:
            requirement = "required"
        elif known and simple:
            requirement = "optional"
        parameters.append({"name": name, "argumentRequirement": requirement})
    return parameters


def _argument_requirement(default, annotation, imports):
    if (default is None and isinstance(annotation, ast.Subscript)
            and _py_qualified(annotation.value, imports) in {"typing.Annotated", "typing_extensions.Annotated"}):
        if not isinstance(annotation.slice, ast.Tuple):
            return "unconfirmed"
        for metadata in annotation.slice.elts[1:]:
            if isinstance(metadata, ast.Constant):
                continue
            if (default is not None or not isinstance(metadata, ast.Call)
                    or _py_qualified(metadata.func, imports) != "pydantic.Field"):
                return "unconfirmed"
            default = metadata
    if default is None:
        return "required"
    if isinstance(default, ast.Call) and _py_qualified(default.func, imports) == "pydantic.Field":
        options = {kw.arg: kw.value for kw in default.keywords}
        if (len(default.args) > 1 or options.keys() - {"default", "description", "title"}
                or (default.args and "default" in options)):
            return "unconfirmed"
        value = default.args[0] if default.args else options.get("default")
        if value is None or (isinstance(value, ast.Constant) and value.value is Ellipsis):
            return "required"
        default = value
    if isinstance(default, ast.Constant) and default.value is not Ellipsis:
        return "optional"
    return "unconfirmed"


def _py_handler_details(function, imports):
    details = {"handlerCallIndicators": _handler_calls(function)}
    args = function.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults
    parameters = []
    for arg, default in zip(positional + args.kwonlyargs, defaults + args.kw_defaults):
        if not _credential_argument_name(arg.arg):
            continue
        requirement = _argument_requirement(default, arg.annotation, imports)
        parameters.append({"name": arg.arg, "argumentRequirement": requirement})
    if parameters:
        details["credentialLikeParameters"] = parameters
    return details


def _py_class_constants(tree):
    """String class attributes of module-level classes, e.g. ``class Tools(str, Enum)``.

    Names assigned more than once in a class are dropped as ambiguous.
    """
    constants = {}
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        values, seen = {}, set()
        for stmt in cls.body:
            if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)):
                continue
            attr = stmt.targets[0].id
            if attr in seen:
                values.pop(attr, None)
                continue
            seen.add(attr)
            if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                values[attr] = stmt.value.value
        constants[cls.name] = values
    return constants


def _py_class_constant(node, constants):
    """Resolve ``Cls.ATTR`` or ``Cls.ATTR.value`` against module-level class constants."""
    if isinstance(node, ast.Attribute) and node.attr == "value":
        node = node.value
    if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id in constants):
        return constants[node.value.id].get(node.attr)
    return None


def _py_binding_counts(tree):
    """How many times each name is bound anywhere in a module, in any scope or form."""
    counts = {}

    def bind(name):
        if name:
            counts[name] = counts.get(name, 0) + 1

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            bind(node.id)
        elif isinstance(node, ast.alias):
            bind(node.asname or node.name.split(".")[0])
        elif isinstance(node, ast.arg):
            bind(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                               ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            bind(node.name)
        elif isinstance(node, ast.MatchMapping):
            bind(node.rest)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                bind(name)
    return counts


def _py_tool_objects(tree, counts=None):
    """Module-level ``NAME = Tool(name="literal", ...)`` bindings, as NAME -> (label, call).

    NAME must be bound exactly once in the whole module, so the value cannot change.
    """
    counts = _py_binding_counts(tree) if counts is None else counts
    found = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target = stmt.target
        else:
            continue
        value = stmt.value
        if (
            not isinstance(target, ast.Name)
            or counts.get(target.id) != 1
            or not isinstance(value, ast.Call)
            or _py_name(value.func).split(".")[-1] != "Tool"
        ):
            continue
        label = next((k.value for k in value.keywords if k.arg == "name"), None)
        if isinstance(label, ast.Constant) and isinstance(label.value, str):
            found[target.id] = (label.value, value)
    return found


def _py_relative_imports(tree, counts=None):
    """Module-level ``from .mod import a as b``: b -> (level, module, a), b bound once."""
    counts = _py_binding_counts(tree) if counts is None else counts
    found = {}
    for stmt in tree.body:
        if not isinstance(stmt, ast.ImportFrom) or not stmt.level or not stmt.module:
            continue
        for alias in stmt.names:
            local = alias.asname or alias.name
            if alias.name != "*" and counts.get(local) == 1:
                found[local] = (stmt.level, stmt.module, alias.name)
    return found


def _py_resolve_tool_refs(pending, modules):
    """Resolve list_tools entries that name Tool objects defined in sibling modules.

    ``modules`` maps a member path to its parsed tree. Only relative imports that name
    exactly one inspected module are followed, at most four hops deep.
    """
    facts = {}

    def module_facts(path):
        if path not in facts:
            tree = modules[path]
            counts = _py_binding_counts(tree)
            facts[path] = (_py_tool_objects(tree, counts), _py_relative_imports(tree, counts))
        return facts[path]

    def resolve(path, name, depth):
        objects, imports = module_facts(path)
        if name in objects:
            return path, *objects[name]
        if name not in imports or depth >= 4:
            return None
        level, module, original = imports[name]
        base = PurePosixPath(path).parent
        for _ in range(level - 1):
            base = base.parent
        stem = base.joinpath(*module.split("."))
        found = [p for p in (f"{stem}.py", f"{stem}/__init__.py") if p in modules]
        return resolve(found[0], original, depth + 1) if len(found) == 1 else None

    declarations = []
    for ref in pending:
        if ref["local"] not in modules:
            continue
        resolved = resolve(ref["local"], ref["name"], 0)
        if resolved is None:
            continue
        path, label, call = resolved
        item = {
            "name": label,
            "evidence": _evidence(ref["member"], line=ref["line"]),
            "nameBinding": _evidence(ref["prefix"] + path, line=call.lineno),
        }
        schemas = _module_tool_schemas(modules[path], {None: [(label, call)]})
        parameters = _py_schema_credential_parameters(call, schemas)
        if parameters:
            item["credentialLikeParameters"] = parameters
        if label in ref["handlers"]:
            item["handlerCallIndicators"] = ref["handlers"][label]
        declarations.append(item)
    return declarations


def _py_server_calls(tree, member, imports, class_constants):
    """Non-decorator ``server.tool(fn, name="x")`` / ``server.add_tool(fn, name="x")`` calls.

    The receiver must provably be a FastMCP server: ``self`` inside a class that
    subclasses ``FastMCP``, or a name bound once in the module to ``FastMCP(...)``.
    """
    counts = None
    servers = set()
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Call)
            and _py_name(stmt.value.func).split(".")[-1] == "FastMCP"
        ):
            if counts is None:
                counts = _py_binding_counts(tree)
            if counts.get(stmt.targets[0].id) == 1:
                servers.add(stmt.targets[0].id)
    scopes = [(tree, servers)]
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and any(
            _py_name(base).split(".")[-1] == "FastMCP" for base in node.bases
        ):
            scopes.append((node, {"self"}))
    decorators = {
        id(d) for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        for d in node.decorator_list
    }
    declarations = []
    for scope, receivers in scopes:
        if not receivers:
            continue
        for node in ast.walk(scope):
            func = node.func if isinstance(node, ast.Call) else None
            if (
                not isinstance(func, ast.Attribute)
                or func.attr not in {"tool", "add_tool"}
                or not isinstance(func.value, ast.Name)
                or func.value.id not in receivers
                or not node.args
                or id(node) in decorators
            ):
                continue
            label = next((k.value for k in node.keywords if k.arg == "name"), None)
            if isinstance(label, ast.Constant) and isinstance(label.value, str):
                name = label.value
            elif not (name := _py_class_constant(label, class_constants)):
                continue
            declarations.append({"name": name, "evidence": _evidence(member, line=node.lineno)})
    return declarations


def _py_explicit_tools(tree, member, imports, pending=None):
    """Module-level explicit registration and low-level @list_tools/@call_tool pairs.

    Low-level SDK servers commonly define the handlers inside a module-level
    ``async def serve(...)`` that creates the ``Server``, so one nesting level is read.
    """
    function_types = (ast.AsyncFunctionDef, ast.FunctionDef)
    top_level = [n for n in tree.body if isinstance(n, function_types)]
    module_functions = {n.name: n for n in top_level}
    functions = top_level + [
        child
        for parent in top_level
        for child in parent.body
        if isinstance(child, function_types)
    ]
    declarations = []
    lists, calls = {}, {}
    refs, tool_objects = [], None
    class_constants = _py_class_constants(tree)
    for node in functions:
        for decorator in node.decorator_list:
            expr = decorator.func if isinstance(decorator, ast.Call) else decorator
            if not isinstance(expr, ast.Attribute) or not isinstance(
                expr.value, ast.Name
            ):
                continue
            server = expr.value.id
            if expr.attr == "list_tools":
                declared = lists.setdefault(server, [])
                for statement in node.body:
                    if isinstance(statement, ast.Return) and isinstance(
                        statement.value, (ast.List, ast.Tuple)
                    ):
                        for item in statement.value.elts:
                            if isinstance(item, ast.Name):
                                # A Tool object bound elsewhere; never rebound locally.
                                local = {
                                    n.id for n in ast.walk(node)
                                    if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)
                                } | {a.arg for a in ast.walk(node.args) if isinstance(a, ast.arg)}
                                if item.id in local:
                                    continue
                                if tool_objects is None:
                                    tool_objects = _py_tool_objects(tree)
                                if item.id in tool_objects:
                                    declared.append(tool_objects[item.id])
                                else:
                                    refs.append((server, item))
                                continue
                            if (
                                not isinstance(item, ast.Call)
                                or _py_name(item.func).split(".")[-1] != "Tool"
                            ):
                                continue
                            label = next(
                                (k.value for k in item.keywords if k.arg == "name"),
                                None,
                            )
                            if isinstance(label, ast.Constant) and isinstance(
                                label.value, str
                            ):
                                declared.append((label.value, item))
                            elif (resolved := _py_class_constant(label, class_constants)):
                                declared.append((resolved, item))
            if expr.attr == "call_tool" and node.args.args:
                handlers = calls.setdefault(server, {})
                discriminator = node.args.args[0].arg
                queue = list(node.body)
                while queue:
                    statement = queue.pop()
                    if isinstance(statement, ast.Try):
                        queue.extend(statement.body)  # Dispatch wrapped in error handling.
                        continue
                    if not isinstance(statement, ast.If):
                        continue
                    cond = statement.test
                    if (
                        isinstance(cond, ast.Compare)
                        and isinstance(cond.left, ast.Name)
                        and cond.left.id == discriminator
                        and len(cond.ops) == 1
                        and isinstance(cond.ops[0], ast.Eq)
                        and isinstance(cond.comparators[0], ast.Constant)
                        and isinstance(cond.comparators[0].value, str)
                    ):
                        label = cond.comparators[0].value
                        handlers[label] = (
                            [] if label in handlers else _handler_calls(statement)
                        )
                    queue.extend(statement.orelse)
    schemas = _module_tool_schemas(tree, lists)
    for server, declared in lists.items():
        for label, call in declared:
            item = {"name": label, "evidence": _evidence(member, line=call.lineno)}
            parameters = _py_schema_credential_parameters(call, schemas)
            if parameters:
                item["credentialLikeParameters"] = parameters
            if label in calls.get(server, {}):
                item["handlerCallIndicators"] = calls[server][label]
            declarations.append(item)
    for stmt in tree.body:
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            continue
        call = stmt.value
        if _py_name(call.func).split(".")[-1] != "add_tool":
            continue
        target = (
            call.args[0]
            if call.args
            else next((k.value for k in call.keywords if k.arg == "fn"), None)
        )
        if not isinstance(target, ast.Name) or target.id not in module_functions:
            continue
        name = next((k.value for k in call.keywords if k.arg == "name"), None)
        if name is not None and not (
            isinstance(name, ast.Constant) and isinstance(name.value, str)
        ):
            continue
        declarations.append(
            {
                "name": name.value if name is not None else target.id,
                "evidence": _evidence(member, line=call.lineno),
                **_py_handler_details(module_functions[target.id], imports),
            }
        )
    if pending is not None:
        counts = _py_binding_counts(tree) if refs else {}
        for server, item in refs:
            if counts.get(item.id) == 1:  # Only the import binds it.
                pending.append(
                    {"name": item.id, "line": item.lineno, "handlers": calls.get(server, {})}
                )
    known = {(d["name"], d["evidence"].get("line")) for d in declarations}
    for item in _py_server_calls(tree, member, imports, class_constants):
        if (item["name"], item["evidence"]["line"]) not in known:
            declarations.append(item)
    return declarations


def _source_entries(report, members):
    entries = []
    for name, value in sorted(members.items()):
        path = PurePosixPath(name)
        if (
            path.name not in {"package.json", "pyproject.toml"}
            or value is None
            or len(value) > TEXT_LIMIT
        ):
            continue
        try:
            if path.name == "package.json":
                spec = _json(value)
                bins = spec.get("bin", {})
                if isinstance(bins, str) and isinstance(spec.get("name"), str):
                    bins = {spec["name"].rsplit("/", 1)[-1]: bins}
                if not isinstance(bins, dict):
                    continue
                for label, entry in bins.items():
                    if not isinstance(entry, str) or not isinstance(label, str):
                        continue
                    member = (path.parent / _path(entry)).as_posix()
                    pointer = (
                        "/bin"
                        if isinstance(spec["bin"], str)
                        else "/bin/" + label.replace("~", "~0").replace("/", "~1")
                    )
                    entries.append(
                        {
                            "label": label,
                            "member": member,
                            "present": member in members,
                            "evidence": _evidence(name, pointer=pointer),
                        }
                    )
            else:
                spec = tomllib.loads(value.decode("utf8"))
                scripts = spec.get("project", {}).get("scripts", {})
                for label, entry in scripts.items():
                    if not isinstance(entry, str) or not isinstance(label, str):
                        continue
                    module = entry.partition(":")[0]
                    if not all(part.isidentifier() for part in module.split(".")):
                        continue
                    choices = [
                        (
                            path.parent / root / (module.replace(".", "/") + tail)
                        ).as_posix()
                        for root in ("", "src")
                        for tail in (".py", "/__init__.py")
                    ]
                    found = [p for p in choices if p in members]
                    entries.append(
                        {
                            "label": label,
                            "module": module,
                            "member": found[0] if len(found) == 1 else None,
                            "evidence": _evidence(
                                name, field="project.scripts." + label
                            ),
                        }
                    )
        except (ValueError, TypeError, AttributeError, UnicodeError):
            report["coverage"]["source_entrypoints"] = "partial"
        if len(entries) >= 500:
            report["coverage"]["source_entrypoints"] = "partial"
            break
    report["details"]["entrypoints"] = entries[:500]


def _source(report, members, prefix=""):
    details = report["details"]
    details.setdefault("toolDeclarations", [])
    languages = set(details.get("languages", []))
    metadata = details.setdefault("buildFiles", [])
    omitted = details.setdefault("uninspectedMembers", [])
    py_trees = []
    py_modules, py_refs = {}, []
    remaining = 12 << 20

    def read_member(name):
        # Import paths are derived from prefixed member names; nested archives keep
        # their own prefix, so a path outside it is never another archive's member.
        if not name.startswith(prefix):
            return None
        body = members.get(name[len(prefix):])
        if body is None or len(body) > TEXT_LIMIT:
            return None
        try:
            return body.decode("utf8")
        except UnicodeError:
            return None

    resolve_import = import_resolver(read_member)
    for local, body in sorted(members.items()):
        name = prefix + local
        filename = PurePosixPath(local)
        if (
            filename.name in ENTRY_MANIFESTS | LOCKFILES
            or filename.name == ".gitmodules"
        ):
            metadata.append(name)
        ext = filename.suffix.lower()
        if ext not in {
            ".py",
            ".ts",
            ".mts",
            ".cts",
            ".tsx",
            ".js",
            ".mjs",
            ".cjs",
            ".jsx",
            *LANGUAGES,
        }:
            continue
        if body is None or len(body) > min(remaining, TEXT_LIMIT):
            omitted.append(name)
            continue
        remaining -= len(body)
        test_path = bool(
            set(filename.parts[:-1]) & {"test", "tests", "__tests__"}
            or filename.name.startswith("test_")
            or re.search(r"(?:_test|[.]test|[.]spec)[.][^.]+$", filename.name)
        )
        tools = details.setdefault("testToolDeclarations", []) if test_path else details["toolDeclarations"]
        first_finding = len(report["findings"])
        try:
            code = body.decode("utf8")
            if ext == ".py":
                languages.add("Python")
                tree = ast.parse(code)
                if not test_path:
                    py_trees.append((name, tree))
                imports = _py_imports(tree)
                class_constants = _py_class_constants(tree)
                refs = []
                tools.extend(
                    _py_explicit_tools(tree, name, imports, refs)[: max(0, 500 - len(tools))]
                )
                if not test_path:
                    py_modules[local] = tree
                    py_refs.extend(
                        {**ref, "local": local, "member": name, "prefix": prefix} for ref in refs
                    )
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for decorator in node.decorator_list:
                            func = (
                                decorator.func
                                if isinstance(decorator, ast.Call)
                                else decorator
                            )
                            if _py_name(func).split(".")[-1] != "tool":
                                continue
                            tool = node.name
                            if isinstance(decorator, ast.Call):
                                arg = next(
                                    (
                                        k.value
                                        for k in decorator.keywords
                                        if k.arg == "name"
                                    ),
                                    decorator.args[0] if decorator.args else None,
                                )
                                if arg is not None:
                                    if isinstance(arg, ast.Constant) and isinstance(
                                        arg.value, str
                                    ):
                                        tool = arg.value
                                    elif resolved := _py_class_constant(
                                        arg, class_constants
                                    ):
                                        tool = resolved
                                    else:
                                        omitted.append(name)
                                        continue
                            if len(tools) < 500:
                                tools.append(
                                    {
                                        "name": tool,
                                        "evidence": _evidence(name, line=node.lineno),
                                        **_py_handler_details(node, imports),
                                    }
                                )
                    if isinstance(node, ast.Call):
                        called = _py_name(node.func)
                        if called in _PY_SIGNALS:
                            _finding(
                                report,
                                "Source references " + called,
                                _evidence(name, line=node.lineno),
                            )
            elif ext in LANGUAGES:
                languages.add(LANGUAGES[ext][0])
                declarations, findings, status = analyze_language(ext, body, name)
                details.setdefault("languageParsers", []).append(status)
                tools.extend(declarations[: max(0, 500 - len(tools))])
                report["findings"].extend(
                    findings[: max(0, 500 - len(report["findings"]))]
                )
            else:
                languages.add("JS/TS")
                analysis = analyze_js(code, name, resolve_import)
                details.setdefault("languageParsers", []).append(analysis["parser"])
                declarations = analysis["toolDeclarations"]
                tools.extend(declarations[: max(0, 500 - len(tools))])
                report["findings"].extend(
                    analysis["findings"][: max(0, 500 - len(report["findings"]))]
                )
                known = {(t["name"], t["evidence"]["line"]) for t in declarations}
                if analysis["limitations"]:
                    details.setdefault("jsLimitations", {})[name] = analysis[
                        "limitations"
                    ]
                for kind, signal, number in _indicators(code):
                    loc = _evidence(name, line=number)
                    if (
                        kind == "tool"
                        and (signal, number) not in known
                        and len(tools) < 500
                    ):
                        tools.append({"name": signal, "evidence": loc})
                    elif kind != "tool":
                        _finding(report, "Source indicator: " + signal, loc)
        except (SyntaxError, UnicodeError, RecursionError, ValueError):
            omitted.append(name)
        if test_path:
            for finding in report["findings"][first_finding:]:
                finding["sourceContext"] = "test"
    if py_refs:
        tools = details["toolDeclarations"]
        tools.extend(_py_resolve_tool_refs(py_refs, py_modules)[: max(0, 500 - len(tools))])
    if details.get("testToolDeclarations"):
        details["toolScopeBasis"] = "Test paths and filenames are separated; other declarations are production candidates, with runtime reachability unknown."
    if not prefix and report["source"].get("kind") in {"pypi", "source"}:
        from .install_conditions import collect as collect_js_conditions
        from .install_conditions import collect_python_conditions

        if py_trees:
            collect_python_conditions(report, py_trees)
        entries = details.get("entrypoints")
        if (
            report["source"].get("kind") == "source"
            and isinstance(entries, list)
            and any(
                isinstance(e, dict)
                and e.get("present")
                and isinstance(e.get("member"), str)
                and PurePosixPath(e["member"]).suffix.lower() in _JS_FILES
                for e in entries
            )
        ):
            js_members = {
                PurePosixPath(k): memoryview(v)
                for k, v in members.items()
                if v is not None and PurePosixPath(k).suffix.lower() in _JS_FILES
            }
            collect_js_conditions(report, js_members)
    details["languages"] = sorted(languages)
    report["coverage"]["static_source"] = "partial"
    details["sourceCoverageReason"] = (
        "Local syntax/lexical checks only; no general reachability or effective permission proof."
    )


def _distribution_identity(report, payload, family):
    if len(payload) > TEXT_LIMIT:
        raise ValueError("oversize distribution metadata")
    msg = BytesParser().parsebytes(payload, headersonly=True)
    if any(len(msg.get_all(field, [])) != 1 for field in ("Name", "Version")):
        raise ValueError("missing or ambiguous package identity")
    name, version = msg["Name"], msg["Version"]
    if (not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name)
            or not isinstance(version, str) or not version.strip()):
        raise ValueError("invalid package identity")
    report["source"].update(name=name, version=version, format=family)
    return msg


def _wheel(report, members):
    info = [name for name in members if name.endswith(".dist-info/METADATA")]
    if len(info) != 1:
        raise ValueError("wheel must have exactly one METADATA")
    name = info[0]
    root = name.rsplit("/", 1)[0]
    msg = _distribution_identity(report, members[name], "wheel")
    report["details"]["dependencies"] = [
        m[0]
        for dep in msg.get_all("Requires-Dist", [])
        if (m := re.match(r"[A-Za-z0-9_.-]+", dep))
    ]
    entry = root + "/entry_points.txt"
    if entry in members:
        if len(members[entry]) > TEXT_LIMIT:
            raise ValueError("oversize Python entry point metadata")
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        parser.read_string(members[entry].decode())
        report["details"]["entrypoints"] = (
            dict(parser["console_scripts"])
            if parser.has_section("console_scripts")
            else {}
        )
    # Once verification starts, distinguish a rejected RECORD from a check
    # that never ran because an earlier metadata step failed.
    report["coverage"]["record_integrity"] = "failed"
    record = root + "/RECORD"
    if record not in members or len(members[record]) > TEXT_LIMIT:
        raise ValueError("missing or oversize wheel RECORD")
    seen = set()
    for row in csv.reader(io.StringIO(members[record].decode())):
        if len(row) != 3 or row[0] in seen or row[0] not in members:
            raise ValueError("invalid wheel RECORD member")
        path, algo_digest, size = row
        seen.add(path)
        if path == record and not algo_digest and not size:
            continue
        algo, sep, digest = algo_digest.partition("=")
        if not sep or algo not in {"sha256", "sha384", "sha512"}:
            raise ValueError("missing or unsupported RECORD digest")
        actual = (
            base64.urlsafe_b64encode(hashlib.new(algo, members[path]).digest())
            .decode()
            .rstrip("=")
        )
        if actual != digest or size and size != str(len(members[path])):
            raise ValueError("wheel RECORD digest or size mismatch")
    excluded = {record + ".jws", record + ".p7s"}
    if set(members) - seen - excluded:
        raise ValueError("wheel contains unrecorded files")
    report["coverage"]["record_integrity"] = "complete"


def _sdist(report, members):
    candidates = [n for n in members if PurePosixPath(n).name == "PKG-INFO"]
    if not candidates:
        raise ValueError("missing sdist PKG-INFO")
    depth = min(n.count("/") for n in candidates)
    roots = [n for n in candidates if n.count("/") == depth]
    if len(roots) != 1:
        raise ValueError("ambiguous sdist PKG-INFO")
    name = roots[0]
    _distribution_identity(report, members[name], "sdist")
    root = PurePosixPath(name).parent
    pyproject = (root / "pyproject.toml").as_posix()
    if pyproject in members:
        if len(members[pyproject]) > TEXT_LIMIT:
            raise ValueError("oversize pyproject metadata")
        build = tomllib.loads(members[pyproject].decode()).get("build-system", {})
        report["details"]["buildBackend"] = build.get("build-backend")
        if build.get("backend-path"):
            _finding(
                report,
                "Source distribution declares an in-tree build backend",
                _evidence(pyproject, field="build-system.backend-path"),
                "medium",
            )
    if (root / "setup.py").as_posix() in members:
        _finding(
            report,
            "Source distribution includes a build script",
            _evidence((root / "setup.py").as_posix()),
        )


def _inspect_member_records(report, records, prefix=""):
    bodies = {name: entry.content for name, entry in records.items()}
    if not prefix:
        _source_entries(report, bodies)
    _source(report, bodies, prefix)
    _components(report, {prefix + name: body for name, body in bodies.items()})
    for name, entry in records.items():
        native = (
            PurePosixPath(name).suffix.lower()
            in {".node", ".dll", ".dylib", ".pyd", ".so", ".exe"}
            or entry.prefix in {*_MACH, *_FAT, b"\x7fELF"}
            or entry.prefix.startswith(b"MZ")
        )
        if native and entry.digest and entry.content is None:
            report["details"]["components"].append(
                {
                    "member": prefix + name,
                    "sha256": entry.digest,
                    "size": entry.size,
                    "reason": "streamed native identity; per-component parser budget",
                }
            )
            report["coverage"]["component_analysis"] = "partial"


def _oci(report, layout):
    index = _json(layout.index())
    manifests = index["manifests"]
    if not isinstance(manifests, list) or not 1 <= len(manifests) <= 16:
        raise ValueError("invalid or oversized OCI index")
    images = report["details"]["platforms"] = []
    queue = [(item, 0) for item in manifests]
    expanded = set()
    while queue:
        descriptor, depth = queue.pop(0)
        manifest = _json(layout.metadata(descriptor))
        if descriptor["digest"] in expanded:
            continue
        expanded.add(descriptor["digest"])
        if len(expanded) > 64:
            raise ValueError("OCI index node count limit")
        if "manifests" in manifest:
            children = manifest["manifests"]
            if (
                depth >= 4
                or not isinstance(children, list)
                or not 1 <= len(children) <= 16
            ):
                raise ValueError("invalid nested OCI index")
            queue.extend((item, depth + 1) for item in children)
            continue
        config = _json(layout.metadata(manifest["config"]))
        layers = manifest["layers"]
        if not isinstance(layers, list) or len(layers) > 64:
            raise ValueError("OCI layer count exceeds 64 or is malformed")
        fs = {}
        history = []
        owners = {}
        displacement_count = 0
        for layer in layers:
            package = layout.layer(layer)
            whiteouts = [
                PurePosixPath(k)
                for k in package
                if PurePosixPath(k).name.startswith(".wh.")
            ]
            history.append(
                {
                    "digest": layer["digest"],
                    "fileCount": len(package),
                    "whiteouts": [w.as_posix() for w in whiteouts],
                }
            )
            removals = set()
            # Sorted keys keep whiteout handling near-linear for large base images.
            keys = sorted(fs) if whiteouts else []

            def subtree(directory, keys=keys):
                # "0" is the character after "/", bounding the "directory/" prefix range.
                lo = bisect.bisect_left(keys, directory + "/")
                return keys[lo : bisect.bisect_left(keys, directory + "0", lo)]

            for marker in whiteouts:
                if marker.name == ".wh..wh..opq":
                    parent = marker.parent.as_posix()
                    removals.update(keys if parent == "." else subtree(parent))
                else:
                    target = (marker.parent / marker.name[4:]).as_posix()
                    if target in fs:
                        removals.add(target)
                    removals.update(subtree(target))
            writes = {
                k: v
                for k, v in package.items()
                if not PurePosixPath(k).name.startswith(".wh.")
            }
            displaced = sorted(removals | (fs.keys() & writes.keys()))
            retained = displaced[: max(0, FILES - displacement_count)]
            history[-1]["displaced"] = [
                {
                    "member": name,
                    "previousLayer": owners[name],
                    "sha256": fs[name].digest,
                    "change": "replaced" if name in writes else "removed",
                }
                for name in retained
            ]
            displacement_count += len(retained)
            if len(retained) != len(displaced):
                report["coverage"]["layer_history"] = "partial"
            for name in removals:
                del fs[name], owners[name]
            fs.update(writes)
            owners.update(dict.fromkeys(writes, layer["digest"]))
            if len(fs) > OCI_FILES:
                raise ValueError("effective image exceeds file-count budget")
        cfg = config.get("config", {})
        error = "invalid OCI process configuration"
        entry = require_json_type(cfg.get("Entrypoint") or [], list, error)
        cmd = require_json_type(cfg.get("Cmd") or [], list, error)
        selected = (entry or cmd or [None])[0]
        if selected is not None and not isinstance(selected, str):
            raise ValueError("invalid OCI executable name")
        item = {
            "digest": descriptor["digest"],
            "os": config.get("os"),
            "arch": config.get("architecture"),
            "variant": config.get("variant")
            or descriptor.get("platform", {}).get("variant"),
            "entrypoint": selected,
            "argumentCount": max(0, len(entry + cmd) - 1),
            "user": cfg.get("User") or "(image default)",
            "envNames": sorted(
                v.split("=", 1)[0] for v in cfg.get("Env", []) if isinstance(v, str)
            ),
            "layerCount": len(layers),
            "layerHistory": history,
            "effectiveFileCount": len(fs),
        }
        if selected and selected.startswith("/"):
            key = selected.lstrip("/")
            item["entrypointState"] = (
                "absent"
                if key not in fs
                else "link_unresolved"
                if fs[key].digest is None
                else "present"
            )
        requested = descriptor.get("platform", {})
        if (
            not item["os"]
            or not item["arch"]
            or any(
                requested.get(field) and requested[field] != actual
                for field, actual in (
                    ("os", item["os"]),
                    ("architecture", item["arch"]),
                )
            )
        ):
            report["coverage"]["platform_identity"] = "partial"
            _finding(
                report,
                "Incomplete or conflicting OCI platform declaration",
                _evidence("index.json", manifestDigest=descriptor["digest"]),
                "medium",
            )
        images.append(item)
        _inspect_member_records(report, fs, descriptor["digest"] + "/")
    report["details"]["ociReadBudget"] = {
        "inputLimitBytes": 2 << 30,
        "expandedLimitBytes": 4 << 30,
        "layerLimit": 64,
        "expandedTarBytesRead": layout.expanded,
        "layersRead": layout.layers,
    }
    if not images:
        raise ValueError("OCI index contains no platform manifests")
    report["coverage"]["oci_layers"] = "complete"
    report["source"]["platforms"] = [
        {k: i[k] for k in ("os", "arch", "variant", "digest")} for i in images
    ]
    report["details"]["architectures"] = sorted(
        {
            "/".join(str(i[k] or "unknown") for k in ("os", "arch", "variant"))
            for i in images
        }
    )


_ELF_ARCH = {3: "x86", 62: "x86_64", 40: "arm", 183: "arm64", 243: "riscv"}
_MACH_ARCH = {7: "x86", 0x1000007: "x86_64", 12: "arm", 0x100000C: "arm64"}
_PE_ARCH = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "arm64"}
_MACH = {
    bytes.fromhex(k): v
    for k, v in {
        "cefaedfe": ("<", 32),
        "cffaedfe": ("<", 64),
        "feedface": (">", 32),
        "feedfacf": (">", 64),
    }.items()
}
_FAT = {
    bytes.fromhex(k): v
    for k, v in {
        "cafebabe": (">", 20),
        "bebafeca": ("<", 20),
        "cafebabf": (">", 32),
        "bfbafeca": ("<", 32),
    }.items()
}


def _elf_sections(data, bits, endian, code_regions):
    header = struct.unpack_from(
        endian + ("Q" if bits == 64 else "I"), data, 40 if bits == 64 else 32
    )[0]
    stride, count, strings = struct.unpack_from(
        endian + "HHH", data, 58 if bits == 64 else 46
    )
    if not count:
        return []
    needed = 64 if bits == 64 else 40
    if (
        count > 8192
        or stride < needed
        or strings >= count
        or header + stride * count > len(data)
    ):
        raise ValueError("invalid ELF section table")
    layout = endian + ("IIQQQQIIQQ" if bits == 64 else "IIIIIIIIII")
    rows = [struct.unpack_from(layout, data, header + i * stride) for i in range(count)]
    names_offset, length = rows[strings][4:6]
    if names_offset + length > len(data):
        raise ValueError("invalid ELF section names")
    names = []
    for index, typ, flags, _, offset, size, *_ in rows:
        if typ != 8 and offset + size > len(data):
            raise ValueError("invalid ELF section extent")
        if not strings:
            continue
        if index >= length:
            raise ValueError("invalid ELF section name index")
        start = names_offset + index
        end = data.find(b"\0", start, min(start + 512, names_offset + length))
        if end >= start:
            name = data[start:end].decode("ascii", "replace")
            names.append(name)
            if flags & 4 and typ == 1 and len(code_regions) < 128:
                code_regions.append({"name": name, "offset": offset, "size": size})
    return names


def _pe_libraries(data, offset, optsize, count):
    opt = offset + 24
    if optsize < 2:
        return []
    kind = struct.unpack_from("<H", data, opt)[0]
    table = {0x10B: 96, 0x20B: 112}.get(kind)
    if table is None or optsize < table:
        raise ValueError("invalid PE optional header")
    if struct.unpack_from("<I", data, opt + table - 4)[0] < 2:
        return []
    if optsize < table + 16:
        raise ValueError("truncated import directory")
    import_rva, import_size = struct.unpack_from("<II", data, opt + table + 8)
    if not import_rva:
        return []
    ranges = []
    for i in range(count):
        _virt_size, virt_addr, raw_size, raw_addr = struct.unpack_from(
            "<IIII", data, opt + optsize + i * 40 + 8
        )
        if raw_addr + raw_size > len(data):
            raise ValueError("invalid PE section range")
        ranges.append((virt_addr, virt_addr + raw_size, raw_addr))

    def locate(rva, size):
        for start, end, base in ranges:
            if start <= rva and rva + size <= end:
                return base + rva - start, base + end - start
        raise ValueError("unmapped PE import directory")

    libs = []
    for i in range(min(import_size // 20, 2048)):
        addr, _ = locate(import_rva + i * 20, 20)
        values = struct.unpack_from("<IIIII", data, addr)
        if not any(values):
            return libs
        start, limit = locate(values[3], 1)
        end = data.find(b"\0", start, min(start + 512, limit))
        if end == -1:
            raise ValueError("unterminated PE library name")
        libs.append(data[start:end].decode("ascii", "replace"))
    raise ValueError("unterminated PE import directory")


def _pyinstaller_toc(data):
    """Read modern CArchive entry metadata; never import, unmarshal or execute it."""
    magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
    cookie = data.rfind(magic)
    if cookie < 0:
        return None
    if cookie + 88 > len(data):
        return {"state": "partial", "reason": "truncated_or_legacy_cookie"}
    package, table, length, pyversion = struct.unpack_from(">IIII", data, cookie + 8)
    base = cookie + 88 - package
    start, end = base + table, base + table + length
    if base < 0 or start < base or end > cookie:
        return {"state": "partial", "reason": "unsupported_cookie_layout"}
    rows = []
    cursor = start
    while cursor < end:
        if cursor + 18 > end or len(rows) >= FILES:
            return {"state": "partial", "reason": "invalid_table"}
        size, offset, stored, expanded, compressed, code = struct.unpack_from(
            ">IIIIBc", data, cursor
        )
        if size < 18 or cursor + size > end or base + offset + stored > start:
            return {"state": "partial", "reason": "invalid_entry"}
        name = (
            data[cursor + 18 : cursor + min(size, 4114)]
            .split(b"\0", 1)[0]
            .decode("utf8", "replace")
        )
        rows.append(
            {
                "name": name,
                "type": code.decode("ascii", "replace"),
                "offset": base + offset,
                "storedBytes": stored,
                "unpackedBytes": expanded,
                "compressed": bool(compressed),
            }
        )
        cursor += size
    return {
        "state": "complete",
        "pythonVersionTag": pyversion,
        "scriptEntrypoints": [
            {
                "member": r["name"],
                "offset": r["offset"],
                "storedBytes": r["storedBytes"],
            }
            for r in rows
            if r["type"] == "s"
        ],
        "entries": rows,
        "coverage": "CArchive table only; bytecode and encrypted entries were not recovered.",
    }


def _native(data, *, fat=True):
    magic = data[:4]
    code_regions = []
    if magic in _FAT and fat:
        endian, stride = _FAT[magic]
        count = struct.unpack_from(endian + "I", data, 4)[0]
        if not 1 <= count <= 64 or len(data) < 8 + count * stride:
            raise ValueError("invalid Universal architecture table")
        slices = []
        spans = []
        for i in range(count):
            pos = 8 + i * stride
            cpu = struct.unpack_from(endian + "I", data, pos)[0]
            offset, size = struct.unpack_from(
                endian + ("II" if stride == 20 else "QQ"), data, pos + 8
            )
            if offset < 8 + count * stride or size < 28 or offset + size > len(data):
                raise ValueError("invalid Universal slice extent")
            if any(start < offset + size and offset < end for start, end in spans):
                raise ValueError("overlapping Universal slice extents")
            spans.append((offset, offset + size))
            part = _native(data[offset : offset + size], fat=False)
            if part["format"] != "Mach-O" or part["arch"] != _MACH_ARCH.get(
                cpu, str(cpu)
            ):
                raise ValueError("Universal slice header mismatch")
            slices.append(
                {
                    **part,
                    "offset": offset,
                    "size": size,
                    "sha256": _sha(data[offset : offset + size]),
                }
            )
        return {"format": "Mach-O Universal", "slices": slices}
    if magic == b"\x7fELF":
        if (
            len(data) < 52
            or data[4] not in (1, 2)
            or data[5] not in (1, 2)
            or data[6] != 1
        ):
            raise ValueError("invalid ELF identification")
        bits = data[4] * 32
        if bits == 64 and len(data) < 64:
            raise ValueError("truncated ELF64 header")
        endian = "<" if data[5] == 1 else ">"
        cpu = struct.unpack_from(endian + "H", data, 18)[0]
        sections = _elf_sections(data, bits, endian, code_regions)
        result = {
            "format": "ELF",
            "arch": _ELF_ARCH.get(cpu, str(cpu)),
            "bits": bits,
            "sectionNames": sections,
            "staticSymbolTablePresent": ".symtab" in sections,
        }
    elif magic in _MACH:
        endian, bits = _MACH[magic]
        header = 32 if bits == 64 else 28
        cpu, subtype, _, ncmds, cmdsize = struct.unpack_from(endian + "IIIII", data, 4)
        if ncmds > 4096 or header + cmdsize > len(data):
            raise ValueError("invalid Mach-O command region")
        libs = []
        signature_extent = None
        local_symbols = 0
        offset = header
        for _ in range(ncmds):
            cmd, size = struct.unpack_from(endian + "II", data, offset)
            if size < 8 or offset + size > header + cmdsize:
                raise ValueError("invalid Mach-O load command")
            if cmd in (1, 0x19):
                wide = cmd == 0x19
                header_size, section_size = (72, 80) if wide else (56, 68)
                if size < header_size:
                    raise ValueError("truncated Mach-O segment")
                file_offset, file_size = struct.unpack_from(
                    endian + ("QQ" if wide else "II"),
                    data,
                    offset + (40 if wide else 32),
                )
                sections = struct.unpack_from(
                    endian + "I", data, offset + header_size - 8
                )[0]
                if (
                    file_offset + file_size > len(data)
                    or sections > (size - header_size) // section_size
                ):
                    raise ValueError("truncated Mach-O segment")
                for j in range(sections):
                    sec = offset + header_size + j * section_size
                    if data[sec : sec + 16].rstrip(b"\0") != b"__text":
                        continue
                    length, start = struct.unpack_from(
                        endian + ("QI" if wide else "II"),
                        data,
                        sec + (40 if wide else 36),
                    )
                    if start + length > len(data):
                        raise ValueError("truncated Mach-O code section")
                    code_regions.append(
                        {"name": "__text", "offset": start, "size": length}
                    )
            if cmd == 2:
                if size < 24:
                    raise ValueError("truncated Mach-O symbol table")
                start, count = struct.unpack_from(endian + "II", data, offset + 8)
                stride = 16 if bits == 64 else 12
                if count > 1000000 or start + count * stride > len(data):
                    raise ValueError("truncated or oversized Mach-O symbol table")
                local_symbols += sum(
                    data[start + j * stride + 4] == 0x0E for j in range(count)
                )
            if cmd == 0x1D:
                if size != 16 or signature_extent is not None:
                    raise ValueError("invalid Mach-O signature command")
                signature_extent = struct.unpack_from(endian + "II", data, offset + 8)
            if cmd in {0xC, 0x80000018, 0x8000001F}:
                if size < 24:
                    raise ValueError("truncated Mach-O dylib command")
                name_offset = struct.unpack_from(endian + "I", data, offset + 8)[0]
                if not 12 <= name_offset < size:
                    raise ValueError("invalid Mach-O library path offset")
                libs.append(
                    data[offset + name_offset : offset + size]
                    .split(b"\0")[0][:256]
                    .decode("utf8", "replace")
                )
            offset += size
        if offset != header + cmdsize:
            raise ValueError("Mach-O load commands do not fill region")
        result = {
            "format": "Mach-O",
            "arch": _MACH_ARCH.get(cpu, str(cpu)),
            "bits": bits,
            "cpuSubtype": subtype,
            "importedLibraries": libs,
            "signatureCommandPresent": signature_extent is not None,
            "codeSignature": verify_code_pages(data, signature_extent),
            "localSectionSymbolCount": local_symbols,
        }
    elif magic[:2] == b"MZ":
        offset = struct.unpack_from("<I", data, 0x3C)[0]
        if (
            offset < 0x40
            or offset + 24 > len(data)
            or data[offset : offset + 4] != b"PE\0\0"
        ):
            raise ValueError("invalid PE header")
        cpu, count = struct.unpack_from("<HH", data, offset + 4)
        optsize = struct.unpack_from("<H", data, offset + 20)[0]
        if count > 96 or offset + 24 + optsize + count * 40 > len(data):
            raise ValueError("truncated PE sections")
        for j in range(count):
            pos = offset + 24 + optsize + j * 40
            section_size, location = struct.unpack_from("<II", data, pos + 16)
            if section_size and location + section_size > len(data):
                raise ValueError("truncated PE section data")
            if (
                struct.unpack_from("<I", data, pos + 36)[0] & 0x20
                and len(code_regions) < 128
            ):
                code_regions.append(
                    {
                        "name": data[pos : pos + 8]
                        .rstrip(b"\0")
                        .decode("ascii", "replace"),
                        "size": section_size,
                        "offset": location,
                    }
                )
        optional = offset + 24
        magic = struct.unpack_from("<H", data, optional)[0] if optsize >= 2 else None
        table = {0x10B: 96, 0x20B: 112}.get(magic)
        debug_directory = False
        if (
            table
            and optsize >= table + 7 * 8
            and struct.unpack_from("<I", data, optional + table - 4)[0] >= 7
        ):
            debug_rva, debug_size = struct.unpack_from(
                "<II", data, optional + table + 6 * 8
            )
            debug_directory = bool(debug_rva and debug_size)
        coff_offset, coff_count = struct.unpack_from("<II", data, offset + 12)
        if coff_count and coff_offset + coff_count * 18 > len(data):
            raise ValueError("truncated COFF symbol table")
        result = {
            "coffSymbolCount": coff_count,
            "debugDirectoryDeclared": debug_directory,
            "format": "PE",
            "arch": _PE_ARCH.get(cpu, str(cpu)),
            "sections": count,
            "importedLibraries": _pe_libraries(data, offset, optsize, count),
        }
    else:
        raise ValueError("unrecognized native executable format")
    result["nativeCodeRegions"] = code_regions
    markers = {
        "PyInstaller": b"MEI\x0c\x0b\x0a\x0b\x0e",
        "Nuitka": b"__nuitka",
        "Bun": b"/$bunfs/",
        "pkg": b"PAYLOAD_POSITION",
        "nexe": b"<nexe~~sentinel>",
    }
    result["packerIndicators"] = [
        {"name": k, "offset": offset}
        for k, value in markers.items()
        if (offset := data.find(value)) >= 0
    ]
    if not any(m["name"] == "Nuitka" for m in result["packerIndicators"]):
        for marker in (b"NUITKA_ONEFILE", b"Nuitka-Version:"):
            offset = data.find(marker)
            if offset >= 0:
                result["packerIndicators"].append({"name": "Nuitka", "offset": offset})
                break
    result["offlineMetadata"] = inspect_native(data, result["format"])
    archive = _pyinstaller_toc(data)
    if archive is not None:
        result["embeddedArchive"] = archive
    return result


def _components(report, members):
    records = report["details"].setdefault("components", [])
    for name, body in members.items():
        if body is None:
            continue
        if (
            PurePosixPath(name).suffix.lower()
            in {".so", ".node", ".dll", ".pyd", ".exe", ".dylib"}
            or body[:4] in {*_MACH, *_FAT, b"\x7fELF"}
            or body.startswith(b"MZ")
        ):
            item = {"member": name, "sha256": _sha(body)}
            try:
                item.update(_native(body))
                signature = item.get("offlineMetadata", {}).get("embeddedSignature", {})
                if signature.get("state") == "invalid":
                    _finding(
                        report,
                        "Embedded component Authenticode integrity check failed",
                        _evidence(name, offset=0),
                        "high",
                    )
            except (ValueError, struct.error):
                item["format"] = "unrecognized_or_invalid"
            records.append(item)


def _asar(report, data, prefix="", adjacent=None, *, budget, depth):
    if len(data) < 16:
        raise ValueError("truncated ASAR")
    outer, size, inner, text_size = struct.unpack_from("<IIII", data)
    if (
        outer != 4
        or text_size > TEXT_LIMIT
        or size < 8 + text_size
        or inner != size - 4
        or size + 8 > len(data)
    ):
        raise ValueError("invalid ASAR header")
    entries = _json(data[16 : 16 + text_size])["files"]
    pending = [("", entries)]
    members = {}
    visited = 0
    limit = budget["remaining"]
    external = []
    while pending:
        dirname, entries = pending.pop()
        require_json_type(entries, dict, "invalid ASAR index")
        for part, entry in entries.items():
            visited += 1
            if visited > FILES or part in {"", ".", ".."} or "/" in part:
                raise ValueError("invalid ASAR path or node count")
            path = _path(dirname + part)
            if "files" in entry:
                pending.append((path + "/", entry["files"]))
            elif entry.get("unpacked") or "link" in entry:
                # Unpacked bytes may only come from the already validated outer bundle.
                sibling = (adjacent or {}).get(path)
                if (
                    entry.get("unpacked")
                    and isinstance(sibling, bytes)
                    and len(sibling) == entry.get("size")
                    and len(sibling) <= limit
                ):
                    members[path] = sibling
                    limit -= len(sibling)
                else:
                    external.append(prefix + path)
            else:
                start = int(entry["offset"]) + 8 + size
                length = int(entry["size"])
                if (
                    start < 8 + size
                    or length < 0
                    or length > limit
                    or start + length > len(data)
                ):
                    raise ValueError("invalid ASAR content range")
                members[path] = data[start : start + length]
                limit -= length
    budget["remaining"] = limit
    report["details"].setdefault("externalAsarMembers", []).extend(external)
    previous = report["coverage"].get("asar_index")
    report["coverage"]["asar_index"] = (
        "partial" if external or previous == "partial" else "complete"
    )
    pkg = members.get("package.json")
    if pkg:
        entry = _json(pkg).get("main")
        if isinstance(entry, str):
            report["details"].setdefault("entrypoints", []).append(
                {"member": prefix + _path(entry), "present": _path(entry) in members}
            )
    _components(report, {prefix + k: v for k, v in members.items()})
    _source(report, members, prefix)
    _child_extensions(report, members, prefix, budget, depth)


def _configured_launches(report, server, members):
    """Resolve only literal, package-relative launch declarations with known semantics."""
    config = server.get("mcp_config")
    if config is None:
        return
    error = "invalid MCPB launch configuration"
    require_json_type(config, dict, error)
    overrides = require_json_type(config.get("platform_overrides", {}), dict, error)
    if len(overrides) > 32:
        raise ValueError("excessive platform overrides")
    records = report["details"]["launchConfigurations"] = []
    complete = True
    for platform, override in [("default", {}), *overrides.items()]:
        require_json_type(override, dict, "invalid platform override")
        cfg = {**config, **override}
        cmd, args = cfg.get("command"), cfg.get("args", [])
        candidate = None
        if server["type"] == "binary" and isinstance(cmd, str):
            candidate = cmd
        elif (
            cmd in ("node", "python", "python3")
            and isinstance(args, list)
            and args
            and isinstance(args[0], str)
            and not args[0].startswith("-")
        ):
            candidate = args[0]
        key = None
        if isinstance(candidate, str):
            candidate = candidate.removeprefix("${__dirname}/").removeprefix(
                "${__dirname}\\"
            )
            if candidate and not any(c in candidate for c in "$%:"):
                try:
                    key = _path(candidate.replace("\\", "/"))
                except ValueError:
                    pass
        info = {
            "platform": platform,
            "entryMember": key if key in members else None,
            "entryState": "present" if key in members else "unresolved",
            "envNames": sorted(cfg["env"]) if isinstance(cfg.get("env"), dict) else [],
        }
        records.append(info)
        if key is None or key not in members:
            complete = False
        elif server.get("entry_point") and key != _path(server["entry_point"]):
            _finding(
                report,
                "Platform launch entry differs from manifest entry_point",
                _evidence(
                    "manifest.json",
                    platform=platform,
                    declared=server["entry_point"],
                    configured=key,
                ),
                "medium",
            )
    report["coverage"]["launch_configuration"] = "complete" if complete else "partial"


def _nested_distributions(report, members, budget):
    records = []
    remaining = min(budget["remaining"], 16 << 20)
    for name, body in sorted(members.items()):
        if not name.lower().endswith((".whl", ".tgz", ".tar.gz")):
            continue
        if len(records) >= 16:
            report["coverage"]["nested_distributions"] = "partial"
            break
        row = {"member": name, "sha256": _sha(body), "state": "partial"}
        records.append(row)
        if len(body) > remaining or not remaining:
            row["reason"] = "nested_bytes_budget"
            continue
        try:
            inner = _archive(body, total=remaining)
            expanded = sum(len(v) for v in inner.values())
            remaining -= expanded
            budget["remaining"] -= expanded
            sub = {"source": {}, "details": {}, "coverage": {}, "findings": []}
            if name.lower().endswith(".whl"):
                _wheel(sub, inner)
            elif "package/package.json" in inner:
                spec = _json(inner["package/package.json"])
                sub["source"] = {
                    "name": spec.get("name"),
                    "version": spec.get("version"),
                    "format": "npm",
                }
                sub["details"]["lifecycleHooks"] = [
                    k
                    for k in ("preinstall", "install", "postinstall", "prepare")
                    if k in spec.get("scripts", {})
                ]
                sub["details"]["dependencies"] = sorted(spec.get("dependencies", {}))
            elif any(k.endswith("PKG-INFO") for k in inner):
                _sdist(sub, inner)
            else:
                row["reason"] = "unrecognized_distribution"
                continue
            _source(sub, inner, name + "!/")
            _components(sub, {name + "!/" + k: v for k, v in inner.items()})
            row.update(
                source=sub["source"],
                coverage=sub["coverage"],
                details=sub["details"],
                findings=sub["findings"],
            )
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            UnicodeError,
            OSError,
            tarfile.TarError,
            zipfile.BadZipFile,
            struct.error,
            csv.Error,
            configparser.Error,
        ):
            row["reason"] = "invalid_or_oversized_distribution"
            remaining = 0
    if records:
        report["details"]["nestedDistributions"] = records
        report["coverage"]["nested_distributions"] = "partial"


def _extension(report, members, budget, depth=0):
    manifests = [n for n in ("manifest.json", "extension/package.json") if n in members]
    if len(manifests) != 1:
        raise ValueError("missing or ambiguous desktop manifest")
    name = manifests[0]
    manifest = _json(members[name])
    report["source"].update(
        format="MCPB" if name == "manifest.json" else "VSIX",
        name=manifest.get("name"),
        version=manifest.get("version"),
    )
    if name == "manifest.json":
        server = manifest.get("server")
        if not isinstance(server, dict) or server.get("type") not in {
            "node",
            "python",
            "binary",
            "uv",
        }:
            raise ValueError("unsupported MCPB service manifest")
        entry = server.get("entry_point")
        pointer = "/server/entry_point"
        base = ""
        report["details"]["configNames"] = sorted(manifest.get("user_config", {}))
        report["details"]["serverType"] = server.get("type")
        _configured_launches(report, server, members)
    else:
        entry = manifest.get("main") or manifest.get("browser")
        pointer = "/main" if manifest.get("main") else "/browser"
        base = "extension/"
        contrib = manifest.get("contributes", {})
        if isinstance(contrib, dict):
            report["details"]["commands"] = [
                {
                    "command": item["command"],
                    "evidence": _evidence(
                        name, pointer=f"/contributes/commands/{i}/command"
                    ),
                }
                for i, item in enumerate(contrib.get("commands", [])[:1024])
                if isinstance(item, dict) and isinstance(item.get("command"), str)
            ]
            configuration = contrib.get("configuration", [])
            if isinstance(configuration, dict):
                configuration = [configuration]
            report["details"]["configNames"] = sorted(
                {
                    k
                    for group in configuration
                    if isinstance(group, dict)
                    for k in (group.get("properties") or {})
                    if isinstance(k, str)
                }
            )
        vsix = members.get("extension.vsixmanifest")
        if (
            vsix
            and len(vsix) <= 256 * 1024
            and b"<!DOCTYPE" not in vsix.upper()
            and b"<!ENTITY" not in vsix.upper()
        ):
            import xml.etree.ElementTree as ET

            try:
                identity = ET.fromstring(vsix).find(".//{*}Identity")
                if identity is not None and identity.get("TargetPlatform"):
                    report["details"]["targetPlatform"] = identity.get("TargetPlatform")
            except ET.ParseError:
                report["coverage"]["vsix_manifest"] = "partial"
    if not isinstance(entry, str):
        report["coverage"]["entrypoint"] = "partial"
    else:
        path = base + _path(entry)
        found = path in members
        report["details"]["entrypoints"] = [
            {
                "member": path,
                "present": found,
                "evidence": _evidence(name, pointer=pointer),
            }
        ]
        report["coverage"]["entrypoint"] = "complete" if found else "partial"
        if not found:
            _finding(
                report,
                "Declared extension entry file is absent",
                _evidence(name, pointer=pointer),
                "medium",
            )
    _source(report, members)
    if name == "manifest.json" and "tools" in manifest:
        declared = manifest["tools"]
        complete = isinstance(declared, list) and len(declared) <= 1024
        tools = report["details"]["toolDeclarations"]
        by_name = {item["name"]: item for item in tools}
        for index, item in enumerate(declared[:1024] if isinstance(declared, list) else []):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                complete = False
                continue
            evidence = {"member": name, "pointer": f"/tools/{index}/name", "layer": "declaration"}
            if item["name"] in by_name:
                by_name[item["name"]].setdefault("manifestEvidence", []).append(evidence)
            else:
                tools.append({"name": item["name"], "evidence": evidence})
        report["coverage"]["manifest_tools"] = "complete" if complete else "partial"
    _components(report, members)
    _nested_distributions(report, members, budget)
    _child_extensions(report, members, "", budget, depth)


def _child_extensions(report, members, prefix, budget, depth):
    for name, body in sorted(members.items()):
        if (
            not name.lower().endswith((".asar", ".vsix", ".mcpb", ".dxt"))
            or body is None
        ):
            continue
        location = prefix + name
        if depth >= 4 or budget["nodes"] >= 64:
            report["coverage"]["nested_depth"] = "partial"
            report["details"].setdefault("uninspectedContainers", []).append(location)
            continue
        budget["nodes"] += 1
        if name.lower().endswith(".asar"):
            folder = name + ".unpacked/"
            adjacent = {
                k[len(folder) :]: v for k, v in members.items() if k.startswith(folder)
            }
            _asar(
                report, body, location + "!/", adjacent, budget=budget, depth=depth + 1
            )
        else:
            inner = _archive(body, total=budget["remaining"])
            budget["remaining"] -= sum(len(v) for v in inner.values())
            child = {
                "source": {"kind": "extension", "sha256": _sha(body)},
                "details": {},
                "findings": [],
                "coverage": {},
            }
            _extension(child, inner, budget, depth + 1)
            report["details"].setdefault("nestedExtensions", []).append(
                {"member": location, **child}
            )
            if any(v != "complete" for v in child["coverage"].values()):
                report["coverage"]["nested_extensions"] = "partial"


def audit_artifact(kind: str, input_path) -> dict:
    """Audit a local artifact. Archive paths and untrusted binaries are never executed."""
    requested_kind = kind
    try:
        kind = _KIND[kind]
    except KeyError:
        raise ValueError("unsupported artifact kind") from None
    path = Path(input_path)
    report = {
        "source": {"kind": kind, "input": path.name},
        "findings": [],
        "coverage": {},
        "details": {},
        "scope": "Local static inspection only; permissions and runtime behavior were not observed.",
    }
    coverage = report["coverage"]
    coverage["input"] = "not_run"
    coverage["runtime"] = "not_run"
    stage = "input"
    mapped = None
    extension_budget = {"remaining": 256 << 20, "nodes": 0}
    try:
        if path.is_symlink():
            raise ValueError("symlink input is not a fixed artifact")
        if kind == "oci":
            report["details"]["inputLimitBytes"] = 2 << 30
            with OCILayout(path) as layout:
                report["source"]["sha256"] = layout.input_hash
                coverage["input"] = "complete"
                stage = "format_analysis"
                _oci(report, layout)
                coverage[stage] = "complete"
            return report
        if kind == "source":
            if path.is_dir():
                records, skipped = _tree(path)
                identity = hashlib.sha256()
                for name, entry in sorted(records.items()):
                    identity.update(
                        json.dumps([name, entry.digest], ensure_ascii=True).encode()
                        + b"\n"
                    )
                digest = identity.hexdigest()
                total = sum(entry.size for entry in records.values())
                report["details"]["skippedMembers"] = skipped
            else:
                with open_regular(path) as stream:
                    if os.fstat(stream.fileno()).st_size > 512 << 20:
                        raise ValueError("source archive exceeds 512 MiB")
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                    stream.seek(0)
                    report["source"]["sha256"] = digest
                    coverage["input"] = "complete"
                    stage = "format_analysis"
                    records, total = read_source_snapshot(stream, 512 << 20, FILES)
            report["details"]["sourceReadBudget"] = {
                "memberLimit": 5000,
                "worktreeLimitBytes": 512 << 20,
                "memberBytesRead": total,
            }
            report["source"]["sha256"] = digest
            coverage["input"] = "complete"
            stage = "format_analysis"
            _inspect_member_records(report, records)
            coverage[stage] = "complete"
            return report
        else:
            limit = (
                (512 << 20)
                if kind == "binary"
                else (256 << 20)
                if kind == "extension"
                else LIMIT
            )
            if kind == "binary" and path.stat().st_size > 32 << 20:
                with os.fdopen(
                    os.open(
                        path,
                        os.O_RDONLY
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_NONBLOCK", 0),
                    ),
                    "rb",
                ) as f:
                    info = os.fstat(f.fileno())
                    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
                        raise ValueError(
                            "binary input exceeds 512 MiB or is not regular"
                        )
                    mapped = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                    data = mapped
            else:
                data = _bytes(path, limit)
            report["source"]["sha256"] = _sha(data)
            members = {}
        coverage[stage] = "complete"
        stage = "format_analysis"
        if kind == "binary":
            native = _native(data)
            report["details"]["binary"] = native
            report["details"]["architectures"] = sorted(
                {
                    str(item.get("arch")) + ":" + str(item.get("cpuSubtype", ""))
                    for item in native.get("slices", [native])
                }
            )
            report["source"]["format"] = native["format"]
            if "arch" in native:
                report["source"]["arch"] = native["arch"]
            report["details"]["limitations"] = [
                "Structural, packer and optional offline signature evidence; publisher trust, notarization, revocation and decompilation unavailable."
            ]
            coverage["binary_capabilities"] = "partial"
            slices = native.get("slices", [native])
            for s in slices:
                if s.get("codeSignature", {}).get("pageIntegrity") == "invalid":
                    _finding(
                        report,
                        "Mach-O executable page hash mismatch",
                        _evidence(path.name, offset=s.get("offset", 0)),
                        "high",
                    )
                if (
                    s.get("offlineMetadata", {})
                    .get("embeddedSignature", {})
                    .get("state")
                    == "invalid"
                ):
                    _finding(
                        report,
                        "Embedded Authenticode integrity check failed",
                        _evidence(path.name, offset=s.get("offset", 0)),
                        "high",
                    )
            sources, records = packed_js(data)
            if records:
                report["details"]["packedSources"] = records
                coverage["packed_js"] = "partial"
                if sources:
                    _source(report, sources)
        elif kind == "extension" and (
            path.suffix.lower() == ".asar" or data[:4] == b"\x04\0\0\0"
        ):
            report["source"]["format"] = "ASAR"
            _asar(report, data, budget=extension_budget, depth=0)
        else:
            if data is not None:
                members = _archive(
                    data, total=(256 << 20) if kind == "extension" else LIMIT
                )
            if kind == "extension":
                extension_budget["remaining"] -= sum(len(v) for v in members.values())
                if path.suffix == ".asarset" and "app.asar" in members:
                    adjacent = {
                        k.removeprefix("app.asar.unpacked/"): v
                        for k, v in members.items()
                        if k.startswith("app.asar.unpacked/")
                    }
                    if len(adjacent) + 1 != len(members):
                        raise ValueError("invalid ASAR companion envelope")
                    report["source"].update(
                        format="ASAR", asarSha256=_sha(members["app.asar"])
                    )
                    _asar(
                        report,
                        members["app.asar"],
                        adjacent=adjacent,
                        budget=extension_budget,
                        depth=0,
                    )
                else:
                    _extension(report, members, extension_budget)
            else:
                wheel = any(n.endswith(".dist-info/METADATA") for n in members)
                if (
                    requested_kind == "wheel" or path.suffix.lower() == ".whl"
                ) and not wheel:
                    raise ValueError("wheel input has no wheel metadata")
                if requested_kind == "sdist" and wheel:
                    raise ValueError("sdist input has wheel layout")
                if wheel:
                    _wheel(report, members)
                else:
                    _sdist(report, members)
                _source(report, members)
                _components(report, members)
        if kind == "extension":
            report["details"]["extensionBudget"] = {
                "limitBytes": 256 << 20,
                "expandedMemberBytes": (256 << 20) - extension_budget["remaining"],
                "depthLimit": 4,
                "nestedContainers": extension_budget["nodes"],
            }
        coverage[stage] = "complete"
    except (
        OSError,
        UnicodeError,
        tarfile.TarError,
        zipfile.BadZipFile,
        struct.error,
        csv.Error,
        configparser.Error,
        zlib.error,
        lzma.LZMAError,
        KeyError,
        AttributeError,
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
        EOFError,
        RuntimeError,
    ) as exc:
        coverage[stage] = "failed"
        reason = (
            str(exc)
            if type(exc) is ValueError
            and str(exc).startswith(
                (
                    "truncated Mach-O",
                    "truncated PE",
                    "truncated COFF",
                    "invalid ELF section",
                    "invalid Universal",
                    "invalid Mach-O",
                )
            )
            else type(exc).__name__
        )
        if isinstance(exc, ValueError) and str(exc).startswith(
            (
                "OCI ",
                "binary input exceeds",
                "extension expansion budget",
                "archive byte budget",
                "archive member bytes",
                "source archive exceeds",
            )
        ):
            reason = str(exc)
        report["details"]["error"] = {"stage": stage, "reason": reason}
    finally:
        if mapped is not None:
            mapped.close()
    return report
