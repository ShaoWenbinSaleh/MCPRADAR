"""Linux image entrypoint for fixed, self-authored stdio MCP fixtures."""

import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import tarfile
import tempfile
import time

from .remote import (
    DiscoveryClient,
    LISTS,
    MAX_RESPONSE,
    ObservationError,
    VERSIONS,
    _list_objects,
)


class GuestStdio:
    def __init__(self, process):
        self.process = process
        self.selector = selectors.DefaultSelector()
        self.selector.register(process.stdout, selectors.EVENT_READ)
        self.buffer = bytearray()
        self.deadline = time.monotonic() + 290
        self.remaining = 8 * (1024**2)
        self.seq = 0

    def call(self, method, params=None, *, notification=False):
        packet = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            packet["params"] = params
        if not notification:
            self.seq += 1
            packet["id"] = self.seq
        self.process.stdin.write(json.dumps(packet).encode() + b"\n")
        self.process.stdin.flush()
        if notification:
            return
        while time.monotonic() < self.deadline:
            if b"\n" in self.buffer:
                line, _, self.buffer = self.buffer.partition(b"\n")
                response = json.loads(line)
                if (
                    isinstance(response, dict)
                    and "method" not in response
                    and response.get("id") == self.seq
                ):
                    return DiscoveryClient._result(response, self.seq)
            elif self.selector.select(timeout=3):
                chunk = os.read(self.process.stdout.fileno(), 16384)
                if not chunk:
                    raise ObservationError("stdio_closed")
                self.remaining -= len(chunk)
                self.buffer.extend(chunk)
                if len(self.buffer) > MAX_RESPONSE or self.remaining < 0:
                    raise ObservationError("stdio_limit")
            else:
                raise ObservationError("stdio_timeout")
        raise ObservationError("stdio_deadline")


def _inventory(process):
    client = GuestStdio(process)
    version = None
    report = {"details": {"objects": {}, "pages": {}}, "findings": []}
    state = "failed"
    stage = "initialize"
    errors = {}
    try:
        result = client.call(
            "initialize",
            {
                "protocolVersion": VERSIONS[0],
                "capabilities": {},
                "clientInfo": {"name": "mcp-radar-guest", "version": "1"},
            },
        )
        version = result.get("protocolVersion")
        if version not in VERSIONS:
            raise ObservationError("unsupported_protocol_version")
        caps = result.get("capabilities")
        if not isinstance(caps, dict):
            raise ObservationError("invalid_capabilities")
        client.call("notifications/initialized", notification=True)
        state = "partial"
        for capability, method, field, identity in LISTS:
            if capability in caps:
                stage = method
                _list_objects(client, method, field, identity, report)
        state = "complete"
    except (ValueError, OSError, ObservationError, RecursionError) as exc:
        errors[stage] = (
            exc.reason
            if isinstance(exc, ObservationError)
            else "invalid_or_interrupted_frame"
        )
    finally:
        client.selector.close()
    return {
        "type": "inventory_result",
        "objects": report["details"]["objects"],
        "coverage": state,
        "protocolVersion": version,
        "errors": errors,
    }


def _npm_entry(artifact, destination, name):
    """Unpack a bounded, dependency-free, digest-approved npm fixture in the VM."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError("Expected a trusted bin name")
    destination.mkdir(mode=0o755)
    consumed = 0
    seen = set()
    with tarfile.open(artifact, "r|gz") as archive:
        for item in archive:
            parts = item.name.split("/")
            if (
                len(parts) < 2
                or parts[0] != "package"
                or len(parts) > 12
                or any(
                    p in {".", "..", ""}
                    or not re.fullmatch("[a-zA-Z0-9_@.+-]{1,100}", p)
                    for p in parts
                )
                or not item.isreg()
                or item.sparse
                or item.name in seen
                or len(seen) >= 256
            ):
                raise ValueError("Unsafe or unsupported fixture archive member")
            seen.add(item.name)
            consumed += item.size
            if consumed > (16 << 20):
                raise ValueError("Fixture archive exceeds its extraction budget")
            path = destination.joinpath(*parts[1:])
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(item) as source, path.open("xb") as output:
                while block := source.read(65536):
                    output.write(block)
            path.chmod(0o444)
    meta = json.loads((destination / "package.json").read_text())
    if any(
        meta.get(key)
        for key in (
            "dependencies",
            "optionalDependencies",
            "peerDependencies",
            "bundleDependencies",
            "bundledDependencies",
        )
    ):
        raise ValueError(
            "This fixture profile requires prepackaged dependency-free code"
        )
    entry = meta.get("bin", {})
    value = (
        entry.get(name)
        if isinstance(entry, dict)
        else entry
        if meta.get("name") == name
        else None
    )
    if not isinstance(value, str):
        raise ValueError("Missing approved fixture entry")
    value = value.removeprefix("./")
    if "package/" + value not in seen:
        raise ValueError("Missing approved fixture member")
    hooks = meta.get("scripts", {})
    if not isinstance(hooks, dict):
        raise ValueError("Invalid npm lifecycle declaration")
    return destination / value, sorted(
        set(hooks) & {"preinstall", "install", "postinstall", "prepare"}
    )


def _copy_device(payload, request, artifact):
    digest = hashlib.sha256()
    size = request["size"]
    if type(size) != int or not 0 < size <= 512 * 1024 * 1024:
        raise ValueError("Invalid payload length")
    with payload.open("rb", buffering=0) as src, artifact.open("xb") as dest:
        while size:
            part = src.read(min(size, 128 * 1024))
            if not part:
                raise ValueError("Truncated fixture")
            digest.update(part)
            dest.write(part)
            size -= len(part)
    if digest.hexdigest() != request["sha256"]:
        raise ValueError("Invalid fixture digest")
    artifact.chmod(0o555)


def _evidence(work, name):
    if not isinstance(name, str) or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", name
    ):
        raise ValueError(
            "Runtime evidence requires named files in the synthetic work directory"
        )
    try:
        fd = os.open(work / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as data:
        info = os.fstat(data.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > (1 << 20):
            raise ValueError("Synthetic evidence target is not a bounded regular file")
        body = data.read((1 << 20) + 1)
        if len(body) > (1 << 20):
            raise ValueError("Synthetic evidence changed size")
        return hashlib.sha256(body).hexdigest()


def _runtime(config, start, work):
    files = config.get("runtimeFiles")
    workflow = config.get("workflow")
    if (
        not isinstance(files, list)
        or not 1 <= len(files) <= 16
        or not isinstance(workflow, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", workflow)
    ):
        raise ValueError("Guest image did not approve a synthetic workflow")
    before = {key: _evidence(work, key) for key in files}
    process = start()
    try:
        status = process.wait(timeout=240)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
        status = None
    events = [{"operationId": workflow, "kind": "process_exit", "exitCode": status}]
    state = "complete" if status == 0 else "partial"
    for key, old in before.items():
        try:
            new = _evidence(work, key)
        except (OSError, ValueError):
            state = "partial"
            continue
        if new != old:
            events.append(
                {
                    "operationId": workflow,
                    "kind": "file_change",
                    "file": key,
                    "beforeSha256": old,
                    "afterSha256": new,
                }
            )
    return {"type": "runtime_result", "coverage": state, "events": events}


def main():
    import pwd

    if os.geteuid() != 0:
        raise PermissionError("Guest supervisor requires root in disposable image")
    control = Path("/dev/virtio-ports/org.mcp-radar.inventory")
    payload = Path("/dev/vdb")
    if not stat.S_ISCHR(control.stat().st_mode) or not stat.S_ISBLK(
        payload.stat().st_mode
    ):
        raise PermissionError("Required disposable guest devices unavailable")
    profile = Path("/etc/mcp-radar/guest.json")
    info = profile.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError("Untrusted guest profile")
    config = json.loads(profile.read_text(encoding="utf-8"))
    user = pwd.getpwnam("nobody")
    if user.pw_uid == 0:
        raise PermissionError("Dedicated fixture account required")
    with control.open("r+b", buffering=0) as channel:
        channel.write(b'{"type":"guest_ready"}\n')
        packet = json.loads(channel.readline(8192))
        if "profiles" in config:
            config = config["profiles"].get(packet.get("profile"), {})
        if (
            packet.get("type") not in {"inventory", "runtime"}
            or packet["sha256"] != config["artifactSha256"]
        ):
            raise PermissionError("Fixture denied by guest operator")
        dynamic = packet["type"] == "runtime"
        template = config.get("runtimeArgv" if dynamic else "argv")
        if (
            not isinstance(template, list)
            or not template
            or not all(isinstance(v, str) for v in template)
            or template.count("{artifact}") != 1
        ):
            raise ValueError("Guest profile must select exactly one fixture")
        with tempfile.TemporaryDirectory(prefix="mcp-radar-guest-") as tmp:
            root = Path(tmp)
            root.chmod(0o711)
            artifact = root / "fixture"
            _copy_device(payload, packet, artifact)
            skipped_hooks = []
            if "npmBin" in config:
                artifact, skipped_hooks = _npm_entry(
                    artifact, root / "package", config["npmBin"]
                )
            work = root / "work"
            work.mkdir(mode=0o700)
            os.chown(work, user.pw_uid, user.pw_gid)
            cmd = [str(artifact) if tok == "{artifact}" else tok for tok in template]
            env = {
                "HOME": str(work),
                "PATH": "/usr/bin:/bin",
                "LC_ALL": "C",
                "LANG": "C",
            }

            def start(extra_env=None):
                return subprocess.Popen(
                    cmd,
                    cwd=work,
                    env={**env, **(extra_env or {})},
                    stdin=subprocess.DEVNULL if dynamic else subprocess.PIPE,
                    stdout=subprocess.DEVNULL if dynamic else subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    user=user.pw_uid,
                    group=user.pw_gid,
                    extra_groups=[],
                    umask=0o077,
                    start_new_session=True,
                    close_fds=True,
                )

            if dynamic and config.get("witness") == "file_read_loopback":
                from .vm_linux_witness import observe_read

                result = observe_read(start, work, "owned-file-read")
            elif dynamic:
                result = _runtime(config, start, work)
            else:
                proc = start()
                try:
                    result = _inventory(proc)
                finally:
                    proc.kill()
                    proc.wait(timeout=3)
                    proc.stdin.close()
                    proc.stdout.close()
            if "npmBin" in config:
                result["packagePreparation"] = {
                    "mode": "dependency_free_tarball",
                    "installScriptsExecuted": False,
                    "skippedHooks": skipped_hooks,
                }
                if skipped_hooks and result["coverage"] == "complete":
                    result["coverage"] = "partial"
            channel.write(json.dumps(result, allow_nan=False).encode() + b"\n")


if __name__ == "__main__":
    main()
