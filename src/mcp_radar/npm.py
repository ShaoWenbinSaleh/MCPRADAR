"""Inspect npm release bytes without installing dependencies or executing package code."""

from . import __version__

import base64
import gzip
import hashlib
import hmac
import io
import json
import re
import tarfile
import zlib
from pathlib import Path, PurePosixPath

from .js_analysis import analyze_js, import_resolver, registration_fields
from .install_conditions import collect as collect_install_conditions
from urllib.error import URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

_REGISTRY = "https://registry.npmjs.org"
_DOWNLOAD_LIMIT = 32 * 1024 * 1024
_EXPANDED_LIMIT = 128 * 1024 * 1024
_MEMBER_LIMIT = 5000
_SOURCE_LIMIT = 6 * 1024 * 1024
_NAME = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
_VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
_SPEC = re.compile(rf"(?P<name>{_NAME})(?:@(?P<version>{_VERSION}|latest))?")
_JS_FILES = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}
# Locations are hints about text in the archive. No JS evaluation or reachability inference.
_TOKENS = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"
    r"'(?:\\[\s\S]|[^'\\])*+(?:'|\Z)|"
    r'"(?:\\[\s\S]|[^"\\])*+(?:"|\Z)|'
    r"`(?:\\[\s\S]|[^`\\])*+(?:`|\Z)|"
    r"[A-Za-z_$][\w$]*|[^\s]"
)
_CALLS = {
    "fetch": "outbound_network",
    "writeFile": "filesystem_write",
    "writeFileSync": "filesystem_write",
    "readFile": "filesystem_read",
    "readFileSync": "filesystem_read",
    "spawn": "process_launch",
    "execFile": "process_launch",
    "execFileSync": "process_launch",
}
_EVENTS = ("preinstall", "install", "postinstall", "prepare")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _download(url, limit):
    address = urlsplit(url)
    if (
        address.scheme != "https"
        or address.netloc != "registry.npmjs.org"
        or address.fragment
        or address.query
    ):
        raise ValueError("Registry reference points outside the allowed registry paths")
    request = Request(url, headers={"User-Agent": f"mcp-radar/{__version__}"})
    with build_opener(_NoRedirect()).open(request, timeout=15) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Registry response exceeds the configured size limit")
    return data


def _verify_sri(data, integrity):
    entries = integrity.split() if isinstance(integrity, str) else []
    for algorithm in ("sha512", "sha384", "sha256"):
        candidates = [
            entry.partition("-")[2]
            for entry in entries
            if entry.startswith(algorithm + "-")
        ]
        if candidates:
            digest = base64.b64encode(hashlib.new(algorithm, data).digest()).decode(
                "ascii"
            )
            if any(
                hmac.compare_digest(digest.encode(), value.encode())
                for value in candidates
            ):
                return algorithm
            raise ValueError(
                "Registry integrity digest does not match downloaded bytes"
            )
    raise ValueError("Registry metadata lacks a supported integrity digest")


def _archive(data):
    # Bound all decompressed bytes, including tar metadata and padding, before tarfile
    # sees them. No path from the package is ever opened or extracted on the host.
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
        expanded = compressed.read(_EXPANDED_LIMIT + 1)
    if len(expanded) > _EXPANDED_LIMIT:
        raise ValueError("Expanded archive exceeds the configured size limit")
    members = {}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as package:
        for index, item in enumerate(package):
            if index >= _MEMBER_LIMIT:
                raise ValueError("Archive exceeds the member limit")
            path = PurePosixPath(item.name)
            if (
                path.is_absolute()
                or ".." in path.parts
                or not path.parts
                or path.parts[0] != "package"
                or "\\" in item.name
            ):
                raise ValueError("Archive member has an invalid package path")
            if item.isdir():
                continue
            if (
                item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                or item.sparse is not None
                or path in members
                or len(path.parts) < 2
                or item.size < 0
            ):
                raise ValueError(
                    "Archive contains a link, duplicate or unsupported member"
                )
            if item.offset_data + item.size > len(expanded):
                raise ValueError("Archive member extends beyond available bytes")
            members[path] = memoryview(expanded)[
                item.offset_data : item.offset_data + item.size
            ]
    return members


_TEST_DIRS = {"test", "tests", "__tests__", "__mocks__", "test_kit", "fixtures", "examples", "e2e"}


def _is_test_member(member):
    path = PurePosixPath(member)
    return bool(
        set(path.parts[:-1]) & _TEST_DIRS
        or path.name.startswith("test_")
        or re.search(r"(?:_test|[.]test|[.]spec|[.]cases)[.][^.]+$", path.name)
    )


def _merge_tool_shapes(tools):
    """Drop definition-shaped tools from test code or already traced by registration."""
    traced = {t["name"] for t in tools if t.get("attribution") != "definition_shape"}
    merged, shaped = [], set()
    for tool in tools:
        if tool.get("attribution") == "definition_shape":
            name = tool["name"]
            if name in traced or name in shaped or _is_test_member(tool["evidence"]["member"]):
                continue
            shaped.add(name)
        merged.append(tool)
    return merged


def _indicators(source):
    """Yield bounded, line-located indicators; token spellings are never raw excerpts."""
    prev, prev2, line, prev_line = "", "", 1, 1
    seen = set()
    awaiting_tool = False
    end = 0
    for match in _TOKENS.finditer(source):
        # Whitespace isn't tokenised; count it between matches.
        start = match.start()
        token_line = line + source.count("\n", end, start)
        token = match.group()
        line = token_line + token.count("\n")
        end = match.end()
        if token.startswith(("//", "/*")):
            continue
        if awaiting_tool and re.fullmatch(r"""(['"])[A-Za-z0-9_.-]{1,128}\1""", token):
            name = token[1:-1]
            if ("tool", name) not in seen:
                seen.add(("tool", name))
                yield "tool", name, token_line
        awaiting_tool = (
            token == "(" and prev in {"tool", "registerTool"} and prev2 == "."
        )
        if token == "(" and prev in _CALLS and prev not in seen:
            seen.add(prev)
            yield "call", prev, prev_line
        if token == "env" and prev == "." and prev2 == "process" and "env" not in seen:
            seen.add("env")
            yield "env", "process.env", token_line
        prev2, prev, prev_line = prev, token, token_line
        if len(seen) >= 100:
            break


_BARE_IMPORT = re.compile(
    r"""(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)["']([^"'./][^"']*)["']""",
    re.MULTILINE,
)

_RELATIVE_JS_IMPORT = re.compile(
    r"""(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*)["']\.{1,2}/[^"']*?(?<!\.json)["']"""
)
_UTILITY_PACKAGES = {
    "chalk", "colors", "commander", "debug", "dotenv", "express", "cors", "meow", "minimist",
    "pino", "winston", "yargs", "zod", "source-map-support",
}


def _delegated_packages(members, entrypoints, dependencies):
    """Declared dependencies a package defers its server to, when it traces no tool itself.

    A dependency counts when a bin entry imports it directly, or when any packaged source
    imports a dependency named as an MCP server package. The MCP SDK itself never counts.
    """
    deps = set(dependencies)
    found = []

    def package_of(specifier):
        parts = specifier.split("/")
        return "/".join(parts[:2]) if specifier.startswith("@") else parts[0]

    def add(name):
        if name in deps and not name.startswith("@modelcontextprotocol/") and name not in found:
            found.append(name)

    # A bin entry this small that imports no packaged JS of its own only hands off.
    entry_members = {
        e["member"]
        for e in entrypoints
        if e.get("present")
        and len(body := members.get(PurePosixPath(e["member"]), b"")) <= 4096
        and not _RELATIVE_JS_IMPORT.search(bytes(body).decode("utf-8", "replace"))
    }
    for path, body in members.items():
        if path.suffix.lower() not in _JS_FILES or len(body) > _SOURCE_LIMIT:
            continue
        try:
            code = bytes(body).decode("utf-8")
        except UnicodeDecodeError:
            continue
        for specifier in _BARE_IMPORT.findall(code):
            name = package_of(specifier)
            if re.search(r"(?:^|[-/@])mcp(?:$|[-/])", name) or (
                str(path) in entry_members and name not in _UTILITY_PACKAGES
            ):
                add(name)
    return found[:8]



def fetch_release(spec: str, *, with_metadata=False):
    """Resolve once and bind registry bytes to their verified release metadata."""
    match = _SPEC.fullmatch(spec)
    if not match or len(spec) > 300:
        raise ValueError("Invalid npm package specification")
    name, requested = match["name"], match["version"] or "latest"
    metadata = json.loads(
        _download(f"{_REGISTRY}/{quote(name, safe='@')}/{requested}", 4 << 20)
    )
    if not isinstance(metadata, dict):
        raise ValueError("Invalid registry metadata")
    version, dist = metadata.get("version"), metadata.get("dist")
    if (
        metadata.get("name") != name
        or not isinstance(version, str)
        or not re.fullmatch(_VERSION, version)
        or requested not in ("latest", version)
        or not isinstance(dist, dict)
        or not isinstance(dist.get("tarball"), str)
    ):
        raise ValueError("Unexpected identity or distribution in registry metadata")
    data = _download(dist["tarball"], _DOWNLOAD_LIMIT)
    return data, name, version, metadata if with_metadata else dist


def audit_npm(spec: str) -> dict:
    """Audit a fixed archive or resolve a public registry name to its concrete version."""
    local = spec.endswith((".tgz", ".tar.gz")) and (
        spec.startswith(("/", "./", "../")) or Path(spec).is_file()
    )
    match = None if local else _SPEC.fullmatch(spec)
    if not local and (not match or len(spec) > 300):
        raise ValueError(
            "Expected an npm package name, exact version or local .tgz file"
        )
    source = {"kind": "npm", "input": Path(spec).name if local else spec}
    findings = []
    coverage = dict(
        acquisition="not_run",
        archive="not_run",
        manifest="not_run",
        static_source="not_run",
        package_integrity="not_run",
        provenance="not_run",
        runtime="not_run",
    )
    details = {
        "limitations": [
            "Static lexical indicators do not establish execution or reachability.",
            "Dependencies are inventoried from the manifest; their code is not resolved.",
            "Publisher provenance and runtime behavior were not verified.",
        ]
    }
    report = dict(source=source, findings=findings, coverage=coverage, details=details)
    stage = "acquisition"
    try:
        if local:
            path = Path(spec)
            if not path.is_file():
                raise ValueError("Local archive must be a regular file")
            with path.open("rb") as stream:
                data = stream.read(_DOWNLOAD_LIMIT + 1)
            if len(data) > _DOWNLOAD_LIMIT:
                raise ValueError("Compressed archive exceeds the configured size limit")
            details["integrity"] = "local digest only"
            coverage["package_integrity"] = "not_applicable"
        else:
            data, name, version, dist = fetch_release(spec)
            source.update(name=name, version=version)
        source["sha256"] = hashlib.sha256(data).hexdigest()
        coverage[stage] = "complete"
        if not local:
            stage = "package_integrity"
            details["integrity"] = _verify_sri(data, dist.get("integrity"))
            coverage[stage] = "complete"
        stage = "archive"
        members = _archive(data)
        coverage[stage] = "complete"
        stage = "manifest"
        manifest_path = PurePosixPath("package/package.json")
        payload = members.get(manifest_path)
        if payload is None or len(payload) > _SOURCE_LIMIT:
            raise ValueError("Missing or oversized package/package.json")
        manifest = json.loads(payload.tobytes())
        if (
            not isinstance(manifest, dict)
            or not isinstance(manifest.get("name"), str)
            or not re.fullmatch(_NAME, manifest["name"])
            or not isinstance(manifest.get("version"), str)
            or not re.fullmatch(_VERSION, manifest["version"])
        ):
            raise ValueError("Invalid name or version in package/package.json")
        if not local and (manifest["name"], manifest["version"]) != (name, version):
            raise ValueError("Archive manifest identity differs from registry metadata")
        source.update(name=manifest["name"], version=manifest["version"])
        scripts = manifest.get("scripts", {})
        if not isinstance(scripts, dict):
            raise ValueError("Invalid manifest scripts")
        for event in _EVENTS:
            if event in scripts:
                findings.append(
                    dict(
                        title=f"Declared npm lifecycle script: {event}",
                        severity="informational" if event == "prepare" else "medium",
                        evidence={
                            "member": str(manifest_path),
                            "pointer": f"/scripts/{event}",
                            "phase": "prepare"
                            if event == "prepare"
                            else "installation",
                            "layer": "declaration",
                        },
                    )
                )
        deps = manifest.get("dependencies", {})
        if not isinstance(deps, dict):
            raise ValueError("Invalid manifest dependencies")
        details["dependencies"] = sorted(k for k in deps if re.fullmatch(_NAME, k))
        entries = manifest.get("bin", {})
        if isinstance(entries, str):
            entries = {manifest["name"].split("/")[-1]: entries}
        if not isinstance(entries, dict):
            raise ValueError("Invalid manifest bin")
        if "main" in manifest:
            entries = {**entries, "(main)": manifest["main"]}
        details["entrypoints"] = []
        for label, entry in entries.items():
            if not isinstance(entry, str):
                raise ValueError("Invalid manifest entry path")
            member = PurePosixPath("package") / entry
            present = member in members
            details["entrypoints"].append(
                {"label": label, "member": str(member), "present": present}
            )
            if not present:
                findings.append(
                    dict(
                        title="Declared entry file was not found verbatim",
                        severity="low",
                        evidence={"member": str(manifest_path), "layer": "declaration"},
                    )
                )
        collect_install_conditions(report, members)
        coverage[stage] = "complete"
        stage = "static_source"
        omitted = []
        tools = []
        count = 0
        remaining = 16 << 20

        def read_member(name):
            body = members.get(PurePosixPath(name))
            if body is None or len(body) > _SOURCE_LIMIT:
                return None
            try:
                return bytes(body).decode("utf-8")
            except UnicodeDecodeError:
                return None

        resolve_import = import_resolver(read_member)
        # Property names the package registers tools by in a loop (`server.tool(t.method, ...)`),
        # gathered package-wide because definitions often live in other modules.
        shape_fields = set()
        for path, body in members.items():
            if path.suffix.lower() in _JS_FILES and len(body) <= _SOURCE_LIMIT and not _is_test_member(path):
                shape_fields |= registration_fields(bytes(body).decode("utf-8", "replace"))
        for path, body in members.items():
            if path.suffix == ".node":
                omitted.append(str(path))
                continue
            if path.suffix.lower() not in _JS_FILES:
                continue
            if (
                len(body) > min(_SOURCE_LIMIT, remaining)
                or len(findings) + len(tools) >= 500
            ):
                omitted.append(str(path))
                continue
            remaining -= len(body)
            try:
                code = body.tobytes().decode("utf-8")
            except UnicodeDecodeError:
                omitted.append(str(path))
                continue
            count += 1
            parsed = analyze_js(code, str(path), resolve_import, shape_fields)
            details.setdefault("languageParsers", []).append(parsed["parser"])
            tools.extend(parsed["toolDeclarations"])
            findings.extend(parsed["findings"])
            if parsed["limitations"]:
                details.setdefault("attributionGaps", []).append(
                    {"member": str(path), "reasons": parsed["limitations"]}
                )
            recognized = {
                (t["name"], t["evidence"]["line"]) for t in parsed["toolDeclarations"]
            }
            for kind, name, line in _indicators(code):
                locator = {"member": str(path), "line": line, "layer": "static"}
                if kind == "tool":
                    if (name, line) not in recognized:
                        tools.append({"name": name, "evidence": locator})
                else:
                    capability = _CALLS.get(name, "environment_access")
                    findings.append(
                        dict(
                            title=f"Source indicator: {capability} ({name})",
                            severity="informational",
                            evidence=locator,
                        )
                    )
        tools = _merge_tool_shapes(tools)
        if not tools:
            delegated = _delegated_packages(
                members, details["entrypoints"], details["dependencies"]
            )
            if delegated:
                details["delegatedImplementation"] = delegated
        details.update(
            toolDeclarations=tools,
            uninspectedMembers=omitted,
            sourceFilesInspected=count,
            staticSourceCoverageReason="Bounded lexical scan of packaged JS/TS; dynamic registrations, "
            "callee bindings and runtime reachability are unresolved.",
        )
        # This pass does not resolve JS bindings, generated registrations or call graphs.
        coverage[stage] = "partial"
    except (
        OSError,
        EOFError,
        URLError,
        ValueError,
        tarfile.TarError,
        zlib.error,
        OverflowError,
        RecursionError,
    ) as exc:
        coverage[stage] = "failed"
        # Registry/file exceptions can contain local paths. Keep only our own fixed messages.
        details["error"] = (
            str(exc)
            if type(exc) is ValueError
            else f"{stage} failed ({type(exc).__name__})"
        )
    return report
