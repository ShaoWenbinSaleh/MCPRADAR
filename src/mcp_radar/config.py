"""Redact local client configurations before producing any persistable evidence."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import re
from urllib.parse import urlsplit

MAX_CONFIG = 4 << 20
ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
LABEL = re.compile(r"[A-Za-z0-9_.-]{1,96}\Z")
NPM_NAME = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
NPM = re.compile(rf"({NPM_NAME})(?:@(\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.+-]+)?))?\Z")
PYTHON = re.compile(
    r"([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:==(\d+(?:\.[a-zA-Z0-9]+)*(?:[abrc]+\d+)?))?\Z"
)
IMAGE = re.compile(
    r"(?:[a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[A-Za-z0-9_.-]+)?(?:@sha256:[0-9a-f]{64})?\Z"
)


def _digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _strict_json(data):
    def pairs(items):
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError("Duplicate JSON keys")
        return obj

    def invalid_number(_):
        raise ValueError("Invalid JSON number")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid_number)


def receipt_message(document, configuration):
    """Bytes an independent v2 policy issuer signs. Never persist this message."""
    if not isinstance(configuration, dict):
        raise ValueError("Receipt v2 requires the original configuration")
    return json.dumps(
        ["mcp-radar/deployment-receipt/v2", document, configuration],
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _json_file(path, limit):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Configuration exceeds the input limit")
    try:
        return _strict_json(data)
    except (ValueError, RecursionError):
        raise ValueError("Invalid configuration JSON") from None


def _safe_path(text):
    """Only absolute or home-relative paths with simple printable segments."""
    text = text.replace("\\", "/")
    text = re.sub(r"^(?:/[Uu]sers|/home|[A-Za-z]:/[Uu]sers)/[^/]+(?=/|$)", "~", text)
    if text.startswith("//"):
        return "[redacted]"
    if not (text == "~" or text.startswith(("~/", "/"))):
        return "[redacted]"
    if (
        len(text) > 384
        or ".." in text.split("/")
        or not re.fullmatch(r"[~A-Za-z0-9_ ./-]+", text)
    ):
        return "[redacted]"
    return str(PurePosixPath(text))


def _claim(server, kind, index, **values):
    server["scopeClaims"].append(
        {
            "kind": kind,
            "layer": "deployment_claim",
            "location": f"args/{index}",
            "ruleVersion": 1,
            **values,
        }
    )


def _mount(server, spec, index):
    pieces = spec.split(":")
    if len(pieces) not in (2, 3):
        return
    source, target = pieces[:2]
    if not target.startswith("/"):
        return
    mode = "rw" if len(pieces) == 2 else pieces[2]
    _claim(
        server,
        "mount",
        index,
        source=_safe_path(source),
        target=_safe_path(target),
        mode=mode if mode in ("ro", "rw") else "unknown",
    )


def _port(server, value, index):
    protocol = "tcp"
    if "/" in value:
        value, protocol = value.rsplit("/", 1)
    pieces = value.split(":")
    if len(pieces) not in (1, 2, 3) or protocol not in ("tcp", "udp", "sctp"):
        return
    if not all(
        re.fullmatch(r"[0-9]{1,5}", x) and 0 < int(x) < 65536 for x in pieces[-2:]
    ):
        return
    _claim(
        server,
        "port",
        index,
        containerPort=int(pieces[-1]),
        hostPort=int(pieces[-2]) if len(pieces) > 1 else None,
        binding=(
            "loopback"
            if len(pieces) == 3 and pieces[0].startswith("127.")
            else "unspecified"
            if len(pieces) < 3
            else "specified"
        ),
        protocol=protocol,
    )


def _docker(server, args):
    if not args or args[0] != "run":
        return
    i = 1
    platform = None
    while i < len(args):
        word = args[i]
        if word in {"--rm", "-i", "-t", "-it", "-d", "--init", "--read-only"}:
            i += 1
            continue
        if not word.startswith("-"):
            if IMAGE.fullmatch(word):
                server["sourceHint"] = {
                    "kind": "oci",
                    "name": word,
                    "fixed": "@sha256:" in word,
                }
                if platform:
                    server["sourceHint"]["platform"] = platform
            return
        option, sep, value = word.partition("=")
        if option not in {
            "-v",
            "--volume",
            "-p",
            "--publish",
            "--network",
            "--net",
            "-e",
            "--env",
            "--name",
            "--platform",
        }:
            return
        position = i
        if not sep:
            i += 1
            if i >= len(args):
                return
            value = args[i]
        if option in {"-v", "--volume"}:
            _mount(server, value, position)
        elif option in {"-p", "--publish"}:
            _port(server, value, position)
        elif option in {"--network", "--net"}:
            _claim(
                server,
                "network",
                position,
                mode=value
                if value in {"none", "host", "bridge", "default"}
                else "custom",
            )
        elif option == "--platform" and re.fullmatch(
            r"[a-z0-9]+/[a-z0-9_]+(?:/v[0-9]+)?", value
        ):
            platform = value
        elif option in {"-e", "--env"}:
            name = value.partition("=")[0]
            if ENV.fullmatch(name):
                server["environmentNames"].append(name)
        i += 1


def _filesystem_args(server, args, start):
    i = start
    while i < len(args):
        arg = args[i]
        if arg.startswith("-"):
            # Only consume known secret-bearing options; unknown grammar ends projection.
            if arg.partition("=")[0] not in ("--token", "--api-key", "--password"):
                return
            i += 1 if "=" in arg else 2
            continue
        if arg.startswith(("/", "~/", "\\")) or re.match(r"[A-Za-z]:[\\/]", arg):
            _claim(server, "directory", i, path=_safe_path(arg))
        i += 1


def _node_release_hint(server, args, launch_root):
    if not args or args[0].startswith("-") or not launch_root:
        return
    root = Path(launch_root).resolve()
    entry = (root / args[0]).resolve()
    manifest = root / "package.json"
    if (
        not entry.is_relative_to(root)
        or not entry.is_file()
        or not manifest.is_file()
        or manifest.is_symlink()
    ):
        return
    doc = _json_file(manifest, MAX_CONFIG)
    if not isinstance(doc, dict):
        return
    bins = doc.get("bin")
    paths = list(bins.values()) if isinstance(bins, dict) else [bins]
    if not any(
        isinstance(p, str)
        and not Path(p).is_absolute()
        and (root / p).resolve() == entry
        for p in paths
    ):
        return
    match = NPM.fullmatch(f"{doc.get('name')}@{doc.get('version')}")
    if match:
        server["sourceHint"] = {
            "kind": "npm",
            "name": match[1],
            "version": match[2],
            "basis": "operator_root_manifest_entry",
        }


def _launcher(server, command, args, launch_root=None):
    launcher = (
        re.split(r"[\\/]", command)[-1]
        .lower()
        .removesuffix(".exe")
        .removesuffix(".cmd")
    )
    if launcher not in {"npx", "uvx", "pipx", "docker", "node", "python", "python3"}:
        server["launcher"] = "other"
        return
    server["launcher"] = launcher
    if launcher == "docker":
        _docker(server, args)
    elif launcher == "node":
        _node_release_hint(server, args, launch_root)
    elif launcher in ("python", "python3"):
        if (
            len(args) >= 2
            and args[0] == "-m"
            and re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", args[1])
        ):
            server["moduleHint"] = args[
                1
            ]  # Distribution identity requires corroboration.
    elif launcher in ("uvx", "pipx", "npx"):
        i = 0
        if launcher == "pipx":
            if args[:1] != ["run"]:
                return
            i += 1
        if launcher == "npx":
            while i < len(args) and args[i] in ("-y", "--yes"):
                i += 1
        if i >= len(args):
            return
        if launcher == "pipx" and args[i] == "--spec":
            i += 1
            if i >= len(args):
                return
        spec = args[i]
        latest = launcher == "npx" and spec.endswith("@latest")
        if latest:
            spec = spec.removesuffix("@latest")
            if not re.fullmatch(NPM_NAME, spec):
                return
        match = (NPM if launcher == "npx" else PYTHON).fullmatch(spec)
        if not match:
            return
        name, version = match.groups()
        kind = "npm" if launcher == "npx" else "pypi"
        if kind == "pypi":
            name = re.sub(r"[-_.]+", "-", name).lower()
        server["sourceHint"] = {"kind": kind, "name": name, "version": version}
        if latest:
            server["sourceHint"].update(tag="latest", fixed=False)
        if kind == "npm" and name == "@modelcontextprotocol/server-filesystem":
            _filesystem_args(server, args, i + 1)


CLIENTS = ("claude-desktop", "cursor", "windsurf", "vscode", "claude-code", "generic")


def _receipt_binding(settings, server, name):
    """Only sign for a deployment whose complete target survives projection."""
    endpoint = server.get("endpointHint", {})
    if not endpoint.get("route") or not LABEL.fullmatch(name):
        return None
    urls = [k for k in ("url", "serverUrl") if k in settings]
    if len(urls) != 1 or any(ord(c) < 33 or ord(c) == 127 for c in settings[urls[0]]):
        return None
    allowed = {"url", "serverUrl", "type", "headers", "env", "disabled", "autoApprove"}
    if settings.keys() - allowed or any(
        settings.get(key, {}) != {} for key in ("headers", "env")
    ):
        return None
    if any(
        type(settings[k]) is not bool
        for k in ("disabled", "autoApprove")
        if k in settings
    ):
        return None
    transport = settings.get("type")
    if "type" in settings and transport not in ("http", "streamable-http", "sse"):
        return None
    return {"kind": "anonymous_endpoint_v1", "transport": transport or "unspecified"}


def audit_config(
    path: str | Path,
    *,
    receipt_path=None,
    signature_path=None,
    trusted_key_path=None,
    client=None,
    client_version=None,
    config_scope=None,
    launch_root=None,
) -> dict:
    """Inspect standard JSON mcpServers/servers maps without returning raw config."""
    document = _json_file(path, MAX_CONFIG)
    original_document = document
    if client is not None and client not in CLIENTS:
        raise ValueError("Unknown client adapter")
    if config_scope is not None and config_scope not in ("user", "project"):
        raise ValueError("Unknown configuration scope")
    if client_version is not None and not re.fullmatch(
        r"[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}", client_version
    ):
        raise ValueError("Specify a numeric client version")
    file = Path(path)
    client = client or {
        "claude_desktop_config.json": "claude-desktop",
        "mcp_config.json": "windsurf",
        ".mcp.json": "claude-code",
    }.get(file.name)
    if not client and file.name == "mcp.json":
        client = {".cursor": "cursor", ".vscode": "vscode"}.get(file.parent.name)
    if not isinstance(document, dict):
        raise ValueError("Expected a JSON object")
    key = next((k for k in ("mcpServers", "servers") if k in document), None)
    if key is None and isinstance(document.get("mcp"), dict):
        document = document["mcp"]
        key = "servers"
    if key is None or not isinstance(document.get(key), dict):
        raise ValueError("Unsupported client configuration schema")
    root_is_projected = (
        set(original_document) == {key}
        if document is original_document
        else (set(original_document) == {"mcp"} and set(document) == {key})
    )
    servers = []
    findings = []
    unknown = 0
    for index, (name, settings) in enumerate(document[key].items()):
        if not isinstance(settings, dict):
            unknown += 1
            continue
        env = settings.get("env", {})
        server = {
            "name": name if LABEL.fullmatch(name) else f"server-{index}",
            "scopeClaims": [],
            "effectiveAuthorization": "unknown",
            "confirmationClaim": "unknown",
            "environmentNames": sorted(n for n in env if ENV.fullmatch(n))
            if isinstance(env, dict)
            else [],
            "enabledClaim": not settings["disabled"]
            if type(settings.get("disabled")) is bool
            else None,
        }
        servers.append(server)
        if type(settings.get("autoApprove")) is bool:
            server["confirmationClaim"] = {
                "layer": "deployment_claim",
                "field": "autoApprove",
                "value": settings["autoApprove"],
            }
        if isinstance(settings.get("command"), str):
            server["transport"] = "stdio"
            args = settings.get("args", [])
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                unknown += 1
                continue
            _launcher(server, settings["command"], args, launch_root)
        elif isinstance(settings.get("url") or settings.get("serverUrl"), str):
            server["transport"] = "http"
            try:
                parts = urlsplit(settings.get("url") or settings["serverUrl"])
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    raise ValueError
                # Paths, userinfo and query strings may all carry tokens.
                server["endpointHint"] = {
                    "scheme": parts.scheme,
                    "hostname": parts.hostname,
                    "port": parts.port,
                }
                # Store only public conventional routes; arbitrary path segments
                # can themselves be credentials or user identifiers.
                if (
                    parts.path in ("", "/", "/mcp", "/sse")
                    and parts.username is None
                    and parts.password is None
                    and not parts.query
                    and not parts.fragment
                ):
                    server["endpointHint"]["route"] = parts.path or "/"
            except ValueError:
                unknown += 1
            headers = settings.get("headers", {})
            if isinstance(headers, dict):
                server["credentialHeaderDeclared"] = any(
                    k.lower() in {"authorization", "x-api-key", "cookie"}
                    for k in headers
                )
        else:
            unknown += 1
        server["receiptBinding"] = (
            _receipt_binding(settings, server, name) if root_is_projected else None
        )
        server["environmentNames"] = sorted(set(server["environmentNames"]))
        for claim in server["scopeClaims"]:
            if (
                claim["kind"] == "mount"
                and claim.get("source") in {"/", "~", "~/.ssh", "~/.aws"}
            ) or (claim["kind"] == "network" and claim.get("mode") == "host"):
                findings.append(
                    {
                        "title": "Review a broad client scope declaration",
                        "severity": "medium",
                        "evidence": {
                            "server": server["name"],
                            "pointer": claim["location"],
                            "layer": "deployment_claim",
                        },
                    }
                )
    projection = {
        "projectionVersion": 3,
        "client": client or "generic",
        "clientVersion": client_version,
        "configScope": config_scope
        or ("project" if file.name == ".mcp.json" else "unknown"),
        "servers": sorted(servers, key=lambda s: s["name"]),
    }
    report = {
        "source": {"kind": "config", "sha256": _digest(projection)},
        "findings": findings,
        "coverage": {
            "config_projection": "partial" if unknown else "complete",
            "effective_authorization": "not_run",
        },
        "details": {
            **projection,
            "unparsedEntries": unknown,
            "effectiveAuthorization": "unknown",
            "limitations": [
                "Configuration is a declaration; effective grants require separate verified evidence.",
                "Unknown positional arguments and unrecognised option values are omitted.",
            ],
        },
    }
    if any(x is not None for x in (receipt_path, signature_path, trusted_key_path)):
        if not all((receipt_path, signature_path, trusted_key_path)):
            raise ValueError(
                "Receipt, detached signature and trusted public key are all required"
            )
        return apply_receipt(
            report,
            receipt_path,
            signature_path,
            trusted_key_path,
            configuration=original_document,
        )
    return report


def apply_receipt(
    report: dict,
    receipt_path,
    signature_path,
    trusted_public_key,
    *,
    configuration=None,
):
    """Verify an explicit signed admin receipt against the audited projection.

    The trusted PEM key must be provisioned independently by the workspace owner.
    Detached signature: openssl dgst -sha256 -sign <admin key> <JSON bytes>.
    The unsigned configuration cannot designate either key or receipt.
    """
    from copy import deepcopy
    import subprocess
    import tempfile

    def bounded(path, max_bytes):
        with Path(path).open("rb") as stream:
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("Policy attachment exceeds size limit")
        return data

    raw = bounded(receipt_path, 64 << 10)
    sig = bounded(signature_path, 4096)
    key = bounded(trusted_public_key, 16 << 10)
    doc = _strict_json(raw)
    version = doc.get("version") if isinstance(doc, dict) else None
    message = receipt_message(doc, configuration) if version == 2 else raw
    if not key.strip().startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise ValueError("Expected an independently trusted PEM public key")
    with tempfile.TemporaryDirectory() as work:
        for name, data in (("sig", sig), ("key", key)):
            (Path(work) / name).write_bytes(data)
        try:
            verified = subprocess.run(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    "key",
                    "-signature",
                    "sig",
                ],
                cwd=work,
                input=message,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            raise ValueError("Receipt signature verification unavailable") from None
    if verified.returncode:
        raise ValueError("Receipt signature verification failed")
    if (
        type(version) is not int
        or version not in (1, 2)
        or doc.get("projectionSha256") != report["source"]["sha256"]
    ):
        raise ValueError("Receipt does not apply to this projection")
    try:
        start = datetime.fromisoformat(doc["issuedAt"])
        end = datetime.fromisoformat(doc["expiresAt"])
        if not start <= datetime.now(timezone.utc) < end:
            raise ValueError
    except (KeyError, ValueError, TypeError):
        raise ValueError("Receipt is expired or outside its validity window") from None
    grants = doc.get("grants")
    if not isinstance(grants, list) or not grants or len(grants) > 256:
        raise ValueError("Receipt must supply scoped tool grants")
    result = deepcopy(report)
    servers = {x["name"]: x for x in result["details"]["servers"]}
    names = [x["name"] for x in result["details"]["servers"]]
    configured = None
    if version == 2:
        candidates = [configuration.get(k) for k in ("mcpServers", "servers")]
        if isinstance(configuration.get("mcp"), dict):
            candidates.append(configuration["mcp"].get("servers"))
        maps = [entries for entries in candidates if isinstance(entries, dict)]
        configured = maps[0] if len(maps) == 1 else {}
    for grant in grants:
        if not isinstance(grant, dict):
            raise ValueError("Invalid receipt grant")
        server = grant.get("server")
        tool = grant.get("tool")
        subject = grant.get("principal")
        access = grant.get("access")
        scope = grant.get("scope")
        if (
            not isinstance(server, str)
            or server not in servers
            or not isinstance(tool, str)
            or not LABEL.fullmatch(tool)
            or not isinstance(subject, str)
            or not LABEL.fullmatch(subject)
            or access not in ("read", "write", "send", "deny", "confirm")
            or not isinstance(scope, str)
        ):
            raise ValueError("Invalid receipt subject, tool or scope")
        safe_scope = _safe_path(scope)
        if safe_scope == "[redacted]" and scope != "*":
            raise ValueError("Unrepresentable receipt scope")
        binding = servers[server].get("receiptBinding")
        if version == 2:
            binding = (
                {
                    "kind": "signed_full_config_v2",
                    "signatureSha256": hashlib.sha256(sig).hexdigest(),
                    "trustedKeySha256": hashlib.sha256(key).hexdigest(),
                }
                if isinstance(configured.get(server), dict)
                and servers[server].get("transport") in ("stdio", "http")
                else None
            )
        if (
            not binding
            or names.count(server) != 1
            or servers[server].get("enabledClaim") is False
        ):
            # The signature is valid but redaction can collapse distinct inputs
            # onto the same projection. Never promote this row to a grant.
            result["details"].setdefault("unboundReceiptServers", [])
            if server not in result["details"]["unboundReceiptServers"]:
                result["details"]["unboundReceiptServers"].append(server)
            continue
        evidence = {
            "server": server,
            "tool": tool,
            "principal": subject,
            "access": access,
            "scope": "*" if scope == "*" else safe_scope,
            "issuedAt": start.isoformat(),
            "expiresAt": end.isoformat(),
            "layer": "deployment_authorization",
            "receiptSha256": hashlib.sha256(raw).hexdigest(),
            "deploymentBinding": binding,
        }
        if type(grant.get("confirmationRequired")) is bool:
            evidence["confirmationRequired"] = grant["confirmationRequired"]
        # Flow context is optional and must be asserted by the same signed authority.
        session = grant.get("executionContext")
        data_class = grant.get("dataClass")
        if isinstance(session, str) and LABEL.fullmatch(session):
            evidence["executionContext"] = session
            if data_class in ("private", "untrusted_input", "external_destination"):
                evidence["dataClass"] = data_class
        servers[server].setdefault("verifiedGrants", []).append(evidence)
        servers[server]["receiptBinding"] = binding
        servers[server]["effectiveAuthorization"] = "scoped"
        if access in {"write", "send"} and scope in {"*", "/", "~"}:
            result["findings"].append(
                {
                    "title": "Verified broad tool grant",
                    "severity": "medium",
                    "evidence": evidence,
                }
            )
    result["details"].update(flow_evidence(servers.values()))
    result["conditions"] = grant_conditions(
        g
        for s in servers.values()
        if s.get("enabledClaim") is not False
        for g in s.get("verifiedGrants", [])
    )
    if any(s.get("verifiedGrants") for s in servers.values()):
        result["coverage"]["effective_authorization"] = "partial"
        result["details"]["effectiveAuthorization"] = "verified_for_listed_grants"
    return result


def bound_grants(server):
    binding = server.get("receiptBinding")
    if (
        not isinstance(binding, dict)
        or binding.get("kind") not in {"anonymous_endpoint_v1", "signed_full_config_v2"}
        or server.get("enabledClaim") is False
    ):
        return []
    return [
        g
        for g in server.get("verifiedGrants", [])
        if g.get("deploymentBinding") == binding
    ]


def refresh_config_receipts(report):
    """Reinspect saved configuration blobs under today's binding and time rules."""
    details = report["details"]
    current = datetime.now(timezone.utc)
    expired, unbound = set(), set()
    remaining = []
    for server in details["servers"]:
        rows = server.get("verifiedGrants", [])
        if not rows:
            continue
        supported = bound_grants(server)
        kept = []
        for row in rows:
            try:
                valid = (
                    datetime.fromisoformat(row["issuedAt"])
                    <= current
                    < datetime.fromisoformat(row["expiresAt"])
                )
            except (ValueError, TypeError, KeyError):
                valid = False
            if row not in supported:
                unbound.add(server["name"])
            elif not valid:
                expired.add(row["receiptSha256"])
            else:
                kept.append(row)
        server["verifiedGrants"] = kept
        server["effectiveAuthorization"] = "scoped" if kept else "unknown"
        remaining.extend(kept)
    if expired or unbound:
        if expired:
            details["expiredReceiptDigests"] = sorted(expired)
        if unbound:
            details["unboundReceiptServers"] = sorted(
                unbound | set(details.get("unboundReceiptServers", []))
            )
        details["effectiveAuthorization"] = (
            "verified_for_listed_grants" if remaining else "unknown"
        )
        report["coverage"]["effective_authorization"] = (
            "partial" if remaining else "not_run"
        )
        report["findings"] = [
            f
            for f in report["findings"]
            if f.get("evidence", {}).get("layer") != "deployment_authorization"
            or f["evidence"] in remaining
        ]
        details.pop("combinationSignals", None)
        details.update(flow_evidence(details["servers"]))
        report["conditions"] = grant_conditions(remaining)
    return report


def flow_evidence(servers):
    """Scoped, current grants supplied by the caller; missing links remain explicit."""
    contexts = {}
    for server in servers:
        if server.get("enabledClaim") is False:
            continue
        for row in server.get("verifiedGrants", []):
            role = row.get("dataClass")
            ctx = row.get("executionContext")
            if not ctx:
                continue
            role = "write" if row["access"] == "write" else role
            if (
                role == "write"
                or (role in ("private", "untrusted_input") and row["access"] == "read")
                or (role == "external_destination" and row["access"] == "send")
            ):
                contexts.setdefault((row["principal"], ctx), {}).setdefault(
                    role, []
                ).append(row)
    combinations = []
    scopes = []
    for (principal, context), roles in contexts.items():
        scopes.append(
            {
                "principal": principal,
                "executionContext": context,
                "observedGrantEdges": sorted(roles),
                "missingGrantEdges": sorted(
                    {"private", "untrusted_input", "write", "external_destination"}
                    - roles.keys()
                ),
            }
        )
        if roles.keys() >= {"private", "untrusted_input", "external_destination"}:
            combinations.append(
                {
                    "principal": principal,
                    "executionContext": context,
                    "evidence": roles,
                    "status": "conditional",
                    "condition": "A shared agent session would need to route data between these tools.",
                    "confirmation": "required"
                    if all(
                        r.get("confirmationRequired") is True
                        for r in roles["external_destination"]
                    )
                    else "unconfirmed",
                }
            )
    return {"conditionalCombinations": combinations, "grantContexts": scopes}


def grant_conditions(grants):
    conditions = set()
    for grant in grants:
        if not all(
            isinstance(grant.get(k), str) for k in ("tool", "server", "scope", "access")
        ):
            continue
        label = f"{grant['server']}/{grant['tool']}"
        if grant["access"] == "read":
            conditions.add(
                f"{label} has a recorded read grant within {grant['scope']}."
            )
        if grant["access"] == "deny":
            conditions.add(
                f"The recorded policy prohibits {label} in {grant['scope']}."
            )
        if grant["access"] == "confirm":
            conditions.add(
                f"The recorded policy requires confirmation for {label} in {grant['scope']}."
            )
        if grant.get("confirmationRequired") is True and grant["access"] not in (
            "deny",
            "confirm",
        ):
            conditions.add(
                f"Obtain confirmation before {label} uses its {grant['access']} grant in {grant['scope']}."
            )
    return sorted(conditions)
