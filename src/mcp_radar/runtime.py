"""Client for a separately provisioned, trusted disposable-VM runner.

The owner-only Unix socket accepts newline-delimited JSON. No target paths or
commands are passed for host execution. The profile name selects an operator-
provisioned platform/image/entrypoint. See RUNNER.md for the wire contract.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import time
from datetime import datetime, timezone

MAX_FRAME = 1024 * 1024
MAX_ARTIFACT = 512 * 1024 * 1024
HEARTBEAT_SECONDS = 5
LEASE_SECONDS = 30


class CleanupPending(PermissionError):
    def __init__(self, run_id):
        self.run_id = run_id
        super().__init__(
            f"cleanup_pending: missing destruction receipt for run {run_id}"
        )


def _grant(lookup, grant_id, digest, profile, mode):
    grant = lookup(grant_id)
    if (
        not grant
        or grant.get("digest") != digest
        or grant.get("profile") != profile
        or grant.get("mode") != mode
        or grant.get("revoked", True)
    ):
        raise PermissionError("Grant missing, revoked or mismatched")
    try:
        expires = datetime.fromisoformat(grant["expiresAt"].replace("Z", "+00:00"))
    except (KeyError, ValueError, TypeError, AttributeError):
        raise PermissionError("Invalid grant expiration") from None
    if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
        raise PermissionError("Execution grant expired")
    return expires


def _send(sock, data):
    sock.sendall(json.dumps(data, ensure_ascii=True, allow_nan=False).encode() + b"\n")


class Frames:
    def __init__(self, sock):
        self.sock = sock
        self.data = bytearray()

    def read(self):
        while b"\n" not in self.data:
            part = self.sock.recv(16384)
            if not part:
                raise ConnectionError("Runner disconnected")
            self.data.extend(part)
            if len(self.data) > MAX_FRAME:
                raise ValueError("Runner response exceeds limit")
        line, _, rest = self.data.partition(b"\n")
        self.data = bytearray(rest)
        msg = json.loads(line)
        if not isinstance(msg, dict):
            raise ValueError("Invalid runner message")
        return msg


_GUEST_ARCHES = {
    "arm64": "arm64",
    "aarch64": "arm64",
    "amd64": "x86_64",
    "x86_64": "x86_64",
}


def _snapshot(message, run, profile, digest, mode, guest_os=None, guest_arch=None):
    if (
        message.get("type") != "result"
        or message.get("runId") != run
        or message.get("sha256") != digest
    ):
        raise ValueError("Unexpected runner result identity")
    if message.get("coverage") not in {"complete", "partial", "failed"}:
        raise ValueError("Invalid runner coverage")
    source = {
        "kind": "runtime",
        "transport": mode,
        "profile": profile,
        "sha256": digest,
    }
    details = {
        "runId": run,
        "profile": profile,
        "identityScope": "synthetic",
        "destroyed": True,
    }
    if "runnerEvidence" in message:
        evidence = message["runnerEvidence"]
        if (
            not isinstance(evidence, dict)
            or not isinstance(evidence.get("imageSeal"), str)
            or not re.fullmatch("[a-f0-9]{64}", evidence["imageSeal"])
            or evidence.get("guestOS") not in ("linux", "macos", "windows")
            or (guest_os and evidence["guestOS"] != guest_os)
            or evidence.get("guestArch") not in _GUEST_ARCHES
            or (guest_arch and _GUEST_ARCHES[evidence["guestArch"]] != guest_arch)
            or not isinstance(evidence.get("guestVersion"), str)
            or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}", evidence["guestVersion"]
            )
        ):
            raise ValueError("Invalid runner platform evidence")
        details["providerEvidence"] = {
            k: evidence[k]
            for k in ("imageSeal", "guestOS", "guestVersion", "guestArch")
        }
        guest_arch = _GUEST_ARCHES[evidence["guestArch"]]
    if "isolationChecks" in message:
        checks = message["isolationChecks"]
        counts = ("ipv4DefaultRoutes", "ipv6DefaultRoutes", "virtiofsMounts")
        if (
            guest_os != "macos"
            or not isinstance(checks, dict)
            or checks.get("networkAttachment") != "disconnected_datagram_pair"
            or any(
                type(checks.get(k)) is not int or not 0 <= checks[k] <= 1024
                for k in counts
            )
            or checks["virtiofsMounts"] != 0
        ):
            raise ValueError("Invalid macOS guest isolation evidence")
        details["isolationChecks"] = {
            k: checks[k] for k in ("networkAttachment", *counts)
        }
    if guest_arch:
        source["arch"] = guest_arch
    if isinstance(message.get("errors"), dict):
        details["errors"] = {
            k: v
            for k, v in message["errors"].items()
            if k
            in {
                "initialize",
                "tools/list",
                "resources/list",
                "resources/templates/list",
                "prompts/list",
            }
            and isinstance(v, str)
            and re.fullmatch(r"[a-z_]{1,64}", v)
        }
    if type(message.get("challengeMatched")) is bool:
        details["challengeMatched"] = message["challengeMatched"]
    prep = message.get("packagePreparation")
    if (
        isinstance(prep, dict)
        and prep.get("mode") == "dependency_free_tarball"
        and prep.get("installScriptsExecuted") is False
        and isinstance(prep.get("skippedHooks"), list)
    ):
        details["packagePreparation"] = {
            "mode": "dependency_free_tarball",
            "installScriptsExecuted": False,
            "skippedHooks": [
                k
                for k in prep["skippedHooks"]
                if k in ("preinstall", "install", "postinstall", "prepare")
            ],
        }
    if mode == "stdio":
        obj = message.get("objects")
        if not isinstance(obj, dict) or any(
            key not in {"tools", "resources", "resourceTemplates", "prompts"}
            or not isinstance(items, list)
            or len(items) > 5000
            or not all(isinstance(v, dict) for v in items)
            for key, items in obj.items()
        ):
            raise ValueError("Invalid guest metadata inventory")
        details.update(objects=obj, protocolVersion=message.get("protocolVersion"))
    else:
        events = message.get("events")
        if (
            not isinstance(events, list)
            or len(events) > 10000
            or not all(isinstance(v, dict) for v in events)
        ):
            raise ValueError("Invalid synthetic observation events")
        details["events"] = events
    return {
        "source": source,
        "findings": [],
        "coverage": {"runtime": message["coverage"]},
        "details": details,
    }


def _runner_path(runner_socket):
    if not runner_socket or not hasattr(socket, "AF_UNIX") or not hasattr(os, "getuid"):
        raise PermissionError("Disposable-VM runner unavailable for this host")
    path = Path(runner_socket)
    try:
        info = path.lstat()
        parent = path.parent.stat()
    except OSError:
        raise PermissionError("Disposable-VM runner socket unavailable") from None
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid != os.getuid()
        or parent.st_uid != os.getuid()
        or info.st_mode & 0o077
        or parent.st_mode & 0o077
    ):
        raise PermissionError(
            "Runner socket and parent must be private and owner-controlled"
        )
    return path


def reconcile_run(run_id, runner_socket):
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValueError("Expected a runner-issued hexadecimal run ID")
    path = _runner_path(runner_socket)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(8)
        sock.connect(str(path))
        _send(sock, {"type": "reconcile", "schemaVersion": 1, "runId": run_id})
        reply = Frames(sock).read()
    if reply.get("type") != "reconciliation" or reply.get("runId") != run_id:
        raise ValueError("Unexpected runner reconciliation receipt")
    status = reply.get("status")
    if status not in {"destroyed", "cleanup_pending"}:
        raise ValueError("Invalid cleanup status")
    return {"runId": run_id, "status": status, "destroyed": status == "destroyed"}


def observe_runtime(
    artifact: Path,
    source_digest: str,
    profile: str,
    grant_id: str,
    grant_lookup,
    *,
    mode="stdio",
    runner_socket: Path | None = None,
    guest_os=None,
    record_state=None,
):
    if mode not in {"stdio", "runtime"} or not re.fullmatch(r"[\w.-]{1,100}", profile):
        raise ValueError("Invalid runner mode or profile")
    if guest_os is not None and guest_os not in {"linux", "windows", "macos"}:
        raise ValueError("Unsupported guest OS")
    _grant(grant_lookup, grant_id, source_digest, profile, mode)
    bound_os = (grant_lookup(grant_id) or {}).get("guestOS")
    if bound_os and guest_os and bound_os != guest_os:
        raise PermissionError("Requested platform differs from the grant")
    guest_os = bound_os or guest_os
    path = _runner_path(runner_socket)
    with (
        Path(artifact).open("rb") as stream,
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock,
    ):
        status = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(status.st_mode)
            or status.st_size > MAX_ARTIFACT
            or hashlib.file_digest(stream, "sha256").hexdigest() != source_digest
        ):
            raise PermissionError("Execution requires a matching fixed artifact")
        stream.seek(0)
        run = secrets.token_hex(16)
        sock.settimeout(8)
        sock.connect(str(path))
        reader = Frames(sock)
        _send(
            sock,
            {
                "type": "prepare",
                "schemaVersion": 1,
                "mode": mode,
                "profile": profile,
                "sha256": source_digest,
                "size": status.st_size,
                "runId": run,
                "guestOS": guest_os,
            },
        )
        ready = reader.read()
        required = {
            "type": "ready",
            "runId": run,
            "isolation": "disposable-vm",
            "egress": "controlled",
            "hostMounts": False,
            "realCredentials": False,
            "watchdog": True,
        }
        if mode == "runtime":
            required["approvedFixtureDigest"] = source_digest
        if guest_os:
            required["guestOS"] = guest_os
        if any(ready.get(k) != v for k, v in required.items()):
            raise PermissionError(
                "Runner refused required isolation or synthetic profile"
            )
        guest_arch = ready.get("guestArch")
        if guest_arch is not None:
            if not isinstance(guest_arch, str) or guest_arch not in _GUEST_ARCHES:
                raise PermissionError(
                    "Runner supplied an unsupported guest architecture"
                )
            guest_arch = _GUEST_ARCHES[guest_arch]
        binding = {"profile": profile, "mode": mode, "sha256": source_digest}
        if any(key in ready and ready[key] != value for key, value in binding.items()):
            raise PermissionError(
                "Runner preparation does not bind the requested artifact and mode"
            )
        if record_state:
            record_state(run, "prepared")
        for chunk in iter(lambda: stream.read(128 * 1024), b""):
            sock.sendall(chunk)
        expires = _grant(grant_lookup, grant_id, source_digest, profile, mode)
        platform = ready.get("guestOS")
        deadline = time.monotonic() + (600 if platform == "windows" else 480)
        result = None
        receipt = False
        try:
            _send(
                sock,
                {
                    "type": "start",
                    "runId": run,
                    "grantExpiresAt": expires.isoformat(),
                    "leaseSeconds": LEASE_SECONDS,
                    "maxRuntimeSeconds": 300,
                },
            )
            sock.settimeout(1)
            next_check = time.monotonic()
            while not receipt:
                now = time.monotonic()
                if now >= deadline:
                    raise TimeoutError("Runner exceeded boot and execution budget")
                if now >= next_check:
                    expires = _grant(
                        grant_lookup, grant_id, source_digest, profile, mode
                    )
                    _send(
                        sock,
                        {
                            "type": "heartbeat",
                            "runId": run,
                            "leaseSeconds": LEASE_SECONDS,
                            "grantExpiresAt": expires.isoformat(),
                        },
                    )
                    next_check = now + HEARTBEAT_SECONDS
                try:
                    msg = reader.read()
                except socket.timeout:
                    continue
                if msg.get("type") == "destroyed" and msg.get("runId") == run:
                    receipt = True
                elif msg.get("type") == "result":
                    result = _snapshot(
                        msg, run, profile, source_digest, mode, platform, guest_arch
                    )
                else:
                    raise ValueError("Unexpected runner message")
        finally:
            if not receipt:
                try:
                    sock.settimeout(3)
                    _send(sock, {"type": "cancel", "runId": run})
                    end = time.monotonic() + 3
                    while time.monotonic() < end and not receipt:
                        sock.settimeout(max(0.01, end - time.monotonic()))
                        msg = reader.read()
                        receipt = (
                            msg.get("type") == "destroyed" and msg.get("runId") == run
                        )
                except (OSError, ValueError):
                    pass
                if not receipt:
                    if record_state:
                        record_state(run, "cleanup_pending")
                    raise CleanupPending(run)
            if receipt and record_state:
                record_state(run, "destroyed")
        _grant(grant_lookup, grant_id, source_digest, profile, mode)
        if result is None:
            raise ValueError("Runner destroyed the VM without an observation result")
        seal = ready.get("imageSha256")
        if isinstance(seal, str) and re.fullmatch(r"[a-f0-9]{64}", seal):
            result["details"]["registeredImageSha256"] = seal
        if platform in {"linux", "windows", "macos"}:
            result["details"]["guestOS"] = platform
            result["source"]["guestOS"] = platform
        return result
