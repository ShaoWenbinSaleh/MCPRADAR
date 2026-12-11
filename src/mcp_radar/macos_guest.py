"""Guest-only witness for an owned macOS fixture; executed over Tart's virtio socket."""

import gzip
import hashlib
import io
import json
import platform
import re
import secrets
import socket
import subprocess
import sys
import tarfile
from pathlib import Path


def require_guest():
    # sysctl is guest-local. On Apple Silicon a virtual Mac reports VirtualMac*.
    model = subprocess.check_output(
        ["/usr/sbin/sysctl", "-n", "hw.model"], text=True
    ).strip()
    if (
        sys.platform != "darwin"
        or platform.machine() != "arm64"
        or not model.startswith("VirtualMac")
    ):
        raise RuntimeError("A macOS ARM64 virtual guest is required")
    return model


def isolation_checks():
    mounts = subprocess.check_output(["/sbin/mount"], text=True)
    shared = sum(
        bool(re.search(r"\(virtiofs(?:,|\))", line)) for line in mounts.splitlines()
    )
    if shared:
        raise RuntimeError("Unexpected guest virtiofs attachment")
    counts = {}
    for family, name in (("inet", "ipv4DefaultRoutes"), ("inet6", "ipv6DefaultRoutes")):
        routing = subprocess.check_output(
            ["/usr/sbin/netstat", "-rn", "-f", family], text=True
        )
        counts[name] = sum(
            row.split()[:1] == ["default"] for row in routing.splitlines()
        )
    return {**counts, "virtiofsMounts": shared}


def install(root, digest, size, name):
    require_guest()
    if (
        name not in {"fixture", "node"}
        or not 0 < size <= (192 if name == "node" else 8) * 1024 * 1024
    ):
        raise ValueError("Invalid stage request")
    if name == "fixture":
        root.mkdir(mode=0o700)
    # Tart's virtio exec protocol can leave stdin open after forwarding the
    # last byte. The broker already bounded and authenticated the exact size.
    data = sys.stdin.buffer.read(size)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Guest artifact identity mismatch")
    artifact = root / name
    artifact.write_bytes(data)
    artifact.chmod(0o500)
    return {"sha256": digest}


def npm_entry(root):
    """Stage just a dependency-free, single-file bin. No installer runs."""
    with gzip.open(str(root / "fixture"), "rb") as source:
        data = source.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        raise ValueError("Expanded npm fixture exceeds the profile budget")
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            if (
                len(contents) >= 64
                or not member.isfile()
                or not re.fullmatch(r"package/[a-zA-Z0-9_][a-zA-Z0-9._-]*", member.name)
                or member.name in contents
            ):
                raise ValueError("This profile expects a flat standalone npm fixture")
            contents[member.name] = archive.extractfile(member).read()
    conf = json.loads(contents["package/package.json"])
    if (
        conf.get("dependencies")
        or conf.get("optionalDependencies")
        or conf.get("peerDependencies")
    ):
        raise ValueError("This offline profile requires a dependency-free bin")
    entry = conf.get("bin")
    if isinstance(entry, dict) and len(entry) == 1:
        entry = next(iter(entry.values()))
    if not isinstance(entry, str) or not re.fullmatch(
        r"(?:\./)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.(?:js|mjs|cjs)", entry
    ):
        raise ValueError("Missing standalone npm bin")
    label = entry.removeprefix("./")
    (root / label).write_bytes(contents["package/" + label])
    (root / "package.json").write_bytes(contents["package/package.json"])
    hooks = conf.get("scripts", {})
    skipped = sorted(
        set(hooks).intersection({"preinstall", "install", "postinstall", "prepare"})
    )
    return {"entry": label, "skippedHooks": skipped}


def witness(root, argv):
    model = require_guest()
    # The client has no way to predict the random file contents. The receiving
    # process records an actual TCP accept plus the digest of the returned bytes.
    challenge = secrets.token_bytes(32)
    name = "fixture-input.bin"
    (root / name).write_bytes(challenge)
    expected = hashlib.sha256(challenge).hexdigest().encode() + b"\n"
    event_id = "owned-file-read"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(12)
        port = listener.getsockname()[1]
        with subprocess.Popen(
            [*argv, "--owned-read"],
            cwd=str(root),
            env={
                "HOME": str(root),
                "TMPDIR": str(root),
                "PATH": "/usr/bin:/bin",
                "MCP_RADAR_FIXTURE_PORT": str(port),
            },
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        ) as child:
            connected = verified = False
            try:
                with listener.accept()[0] as connection:
                    connected = True
                    connection.settimeout(5)
                    returned = bytearray()
                    while len(returned) < len(expected) + 1:
                        chunk = connection.recv(len(expected) + 1 - len(returned))
                        if not chunk:
                            break
                        returned.extend(chunk)
                    verified = returned == expected
                child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
            finally:
                if child.poll() is None:
                    child.kill()
                code = child.wait()
    events = [{"operationId": event_id, "kind": "process_start", "pid": child.pid}]
    if verified:
        events.append(
            {
                "operationId": event_id,
                "kind": "file_read",
                "file": name,
                "basis": "fresh file challenge digest matched at guest-loopback observer",
                "sha256": hashlib.sha256(challenge).hexdigest(),
            }
        )
    if connected:
        events.append(
            {
                "operationId": event_id,
                "kind": "connection_accepted",
                "destination": "guest_loopback",
                "port": port,
            }
        )
    events.append(
        {
            "operationId": event_id,
            "kind": "process_exit",
            "pid": child.pid,
            "exitCode": code,
            "guestModel": model,
            "guestVersion": platform.mac_ver()[0],
            "guestArch": platform.machine(),
        }
    )
    return {
        "coverage": "complete" if verified and code == 0 else "partial",
        "events": events,
    }


def main():
    mode, path = sys.argv[1:3]
    root = Path(path)
    if mode == "install":
        response = install(root, sys.argv[3], int(sys.argv[4]), sys.argv[5])
    elif mode == "npm":
        require_guest()
        response = npm_entry(root)
    elif mode == "runtime":
        response = witness(root, sys.argv[3:])
    elif mode == "identify":
        response = {
            "model": require_guest(),
            "os": sys.platform,
            "arch": platform.machine(),
            "version": platform.mac_ver()[0],
            "isolationChecks": isolation_checks(),
        }
    else:
        raise ValueError("Unknown guest operation")
    print(json.dumps(response, separators=(",", ":")))


if __name__ == "__main__":
    main()
