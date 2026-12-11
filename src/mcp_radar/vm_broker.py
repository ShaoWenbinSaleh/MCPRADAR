"""Linux/QEMU disposable VM broker. Run separately on a dedicated runner host."""

import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import socket
import socketserver
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time

from .runtime import MAX_ARTIFACT, MAX_FRAME, LEASE_SECONDS


def _line(stream):
    raw = stream.readline(MAX_FRAME + 1)
    if not raw or len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
        raise ValueError("missing or oversized frame")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("invalid frame")
    return obj


def _write(stream, obj):
    stream.write(
        json.dumps(obj, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    )
    stream.flush()


def _read_profiles(path):
    path = Path(path).resolve(strict=True)
    _private(path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    profiles = {}
    images = {}
    for name, profile in doc.items():
        if not re.fullmatch(r"[\w.-]{1,100}", name) or profile.get("mode") not in {
            "stdio",
            "runtime",
        }:
            raise ValueError("Choose named stdio or owned runtime profiles")
        if profile.get("guestOS", "linux") != "linux":
            raise ValueError(
                "The bundled broker supports Linux guests; use a dedicated provider for this OS"
            )
        image = (path.parent / profile["image"]).resolve(strict=True)
        _private(image)
        if "," in str(image):
            raise ValueError("QEMU disk image path cannot contain a comma")
        identity = _disk_identity(image.stat())
        if identity not in images:
            with image.open("rb") as file:
                images[identity] = hashlib.file_digest(file, "sha256").hexdigest()
                if _disk_identity(os.fstat(file.fileno())) != identity:
                    raise ValueError("VM image changed while computing its digest")
        if images[identity] != profile["imageSha256"]:
            raise ValueError("VM image integrity check failed")
        digest = profile["artifactSha256"]
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Profile requires an approved fixture digest")
        arch = profile["arch"]
        if arch not in {"aarch64", "x86_64"}:
            raise ValueError("Unsupported VM architecture")
        profiles[name] = {
            "name": name,
            "mode": profile["mode"],
            "image": str(image),
            "diskIdentity": identity,
            "imageSha256": images[identity],
            "arch": arch,
            "guestArch": "arm64" if arch == "aarch64" else "x86_64",
            "artifactSha256": digest,
        }
    return profiles


def _disk_identity(stat_result):
    return (
        stat_result.st_dev,
        stat_result.st_ino,
        stat_result.st_size,
        stat_result.st_mtime_ns,
        stat_result.st_ctime_ns,
    )


def _private(path):
    info = path.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in {0, os.getuid()}
        or info.st_mode & 0o022
    ):
        raise PermissionError(
            "VM profile and disk must be trusted, regular, non-group-writable files"
        )


def qemu_command(profile, payload, channel, tcg=False):
    if (
        "diskIdentity" in profile
        and _disk_identity(Path(profile["image"]).stat()) != profile["diskIdentity"]
    ):
        raise ValueError("VM base image changed after its digest was verified")
    arch = profile["arch"]
    executable = shutil.which(f"qemu-system-{arch}")
    if not executable:
        raise ValueError(f"qemu-system-{arch} unavailable")
    if not tcg and not (
        sys.platform.startswith("linux")
        and platform.machine() == arch
        and os.access("/dev/kvm", os.R_OK | os.W_OK)
    ):
        raise ValueError(
            "A native Linux KVM runner is required; use --tcg only for fixture validation"
        )
    command = [
        executable,
        "-accel",
        "tcg" if tcg else "kvm",
        "-cpu",
        "max" if tcg else "host",
        "-smp",
        "2",
        "-m",
        "4096",
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-parallel",
        "none",
        "-nic",
        "none",
        "-object",
        "rng-random,filename=/dev/urandom,id=rng0",
        "-device",
        "virtio-rng-pci,rng=rng0",
        "-drive",
        f"file={profile['image']},if=virtio,format=raw,snapshot=on",
        "-drive",
        f"file={payload},if=virtio,format=raw,readonly=on",
        "-device",
        "virtio-serial-pci",
        "-chardev",
        f"socket,id=ctrl,path={channel},server=on,wait=off",
        "-device",
        "virtserialport,chardev=ctrl,name=org.mcp-radar.inventory",
    ]
    if arch == "aarch64":
        # The image operator provides matching read-only platform firmware.
        firmware = os.environ.get("MCP_RADAR_QEMU_EFI")
        if not firmware:
            raise ValueError("Set MCP_RADAR_QEMU_EFI to trusted AArch64 firmware")
        _private(Path(firmware))
        command += ["-machine", "virt", "-bios", str(Path(firmware).resolve())]
    return command


def _copy_payload(source, path, size, expected):
    digest = hashlib.sha256()
    remaining = size
    with path.open("xb") as output:
        while remaining:
            part = source.read(min(128 * 1024, remaining))
            if not part:
                raise ValueError("Incomplete artifact")
            remaining -= len(part)
            digest.update(part)
            output.write(part)
        # Virtio exposes whole sectors; the guest reads exactly the signed byte length.
        output.write(bytes((-size) % 512))
    if digest.hexdigest() != expected:
        raise ValueError("Artifact digest mismatch")


def _reader(stream, events, label):
    try:
        while True:
            events.put((label, _line(stream)), timeout=2)
            if label == "guest":
                break
    except (OSError, ValueError, queue.Full, RuntimeError):
        try:
            events.put(("closed", label), timeout=2)
        except queue.Full:
            pass


def _grant_until(msg, run):
    if msg.get("runId") != run:
        raise ValueError("Unexpected run ID")
    timestamp = datetime.fromisoformat(msg["grantExpiresAt"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("Invalid grant time")
    remaining = (timestamp - datetime.now(timezone.utc)).total_seconds()
    return time.monotonic() + max(0, min(remaining, LEASE_SECONDS))


def _vm(profile, payload, channel, start, stream, writer, size, tcg):
    run = start["runId"]
    expires = _grant_until(start, run)
    if expires <= time.monotonic():
        raise ValueError("Expired grant")
    env = {
        "PATH": os.defpath,
        "HOME": str(channel.parent),
        "TMPDIR": str(channel.parent),
    }
    watchdog = Path(__file__).with_name("vm_watchdog.py")
    command = [
        sys.executable,
        "-I",
        str(watchdog),
        *qemu_command(profile, payload, channel, tcg),
    ]
    process = subprocess.Popen(
        command,
        env=env,
        cwd=channel.parent,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    guest = None
    guest_stream = None
    events = queue.Queue(maxsize=16)
    thread = threading.Thread(
        target=_reader, args=(stream, events, "control"), daemon=True
    )
    thread.start()
    boot_deadline = time.monotonic() + 180
    runtime_deadline = None
    try:
        while time.monotonic() < min(expires, runtime_deadline or boot_deadline):
            if process.poll() is not None:
                raise RuntimeError("VM exited")
            if guest is None and channel.exists():
                guest = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    guest.connect(str(channel))
                except OSError:
                    guest.close()
                    guest = None
                else:
                    guest_stream = guest.makefile("rwb", buffering=0)
                    threading.Thread(
                        target=_reader,
                        args=(guest_stream, events, "guest"),
                        daemon=True,
                    ).start()
            try:
                side, packet = events.get(timeout=0.1)
            except queue.Empty:
                continue
            if side == "closed":
                raise RuntimeError("Lost runner channel")
            kind = packet.get("type")
            if side == "control" and kind == "heartbeat":
                # Registration is immutable; never extend past original grant time.
                expires = min(_grant_until(packet, run), _grant_until(start, run))
            elif side == "control" and kind == "cancel" and packet.get("runId") == run:
                return
            elif side == "guest" and kind == "guest_ready" and runtime_deadline is None:
                _write(
                    guest_stream,
                    {
                        "type": "inventory"
                        if profile.get("mode", "stdio") == "stdio"
                        else "runtime",
                        "size": size,
                        "sha256": profile["artifactSha256"],
                        "profile": profile.get("name"),
                    },
                )
                runtime_deadline = time.monotonic() + 300
                threading.Thread(
                    target=_reader, args=(guest_stream, events, "guest"), daemon=True
                ).start()
            elif (
                side == "guest"
                and kind in {"inventory_result", "runtime_result"}
                and runtime_deadline
            ):
                # Only the bounded, redacted inventory fields cross the VM boundary.
                if (
                    profile.get("mode", "stdio") == "stdio"
                    and kind == "inventory_result"
                ):
                    observation = {
                        "objects": packet["objects"],
                        "protocolVersion": packet.get("protocolVersion"),
                    }
                elif profile.get("mode") == "runtime" and kind == "runtime_result":
                    observation = {"events": packet["events"]}
                else:
                    raise ValueError("Guest response differs from approved workflow")
                for key in ("errors", "packagePreparation", "challengeMatched"):
                    if key in packet:
                        observation[key] = packet[key]
                _write(
                    writer,
                    {
                        "type": "result",
                        "runId": run,
                        "sha256": profile["artifactSha256"],
                        "coverage": packet["coverage"],
                        **observation,
                    },
                )
                return
            else:
                raise ValueError("Unexpected VM event")
        return
    except (ValueError, OSError, KeyError, TypeError, RuntimeError):
        # Invalid guest output and cancellation still require confirmed teardown.
        return
    finally:
        if guest is not None:
            try:
                guest.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            if guest_stream is not None:
                guest_stream.close()
            guest.close()
        process.stdin.close()
        # Only a successful watchdog exit proves that its QEMU child was reaped.
        if process.wait(timeout=15) != 0:
            raise RuntimeError("Guest teardown was not confirmed")


class Broker(
    socketserver.UnixStreamServer
    if hasattr(socketserver, "UnixStreamServer")
    else socketserver.TCPServer
):
    allow_reuse_address = False

    def receipt(self, run, *, record=False):
        return destruction_receipt(Path(self.server_address).parent, run, record=record)


def destruction_receipt(directory, run, *, record=False):
    ledger = directory / "destruction.sqlite3"
    with closing(sqlite3.connect(ledger)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS destroyed(run TEXT PRIMARY KEY, at TEXT NOT NULL)"
        )
        if record:
            db.execute(
                "INSERT OR IGNORE INTO destroyed VALUES(?,?)",
                (run, datetime.now(timezone.utc).isoformat()),
            )
        found = db.execute("SELECT 1 FROM destroyed WHERE run=?", (run,)).fetchone()
    return bool(found)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(20)
        run = None
        prepared = False
        started = False
        root = None
        try:
            prepare = _line(self.rfile)
            run = prepare.get("runId")
            if not isinstance(run, str) or not re.fullmatch(r"[0-9a-f]{32}", run):
                return
            if prepare.get("type") == "reconcile" and prepare.get("schemaVersion") == 1:
                state = "destroyed" if self.server.receipt(run) else "cleanup_pending"
                _write(
                    self.wfile,
                    {"type": "reconciliation", "runId": run, "status": state},
                )
                return
            profile = self.server.profiles.get(prepare.get("profile"))
            size = prepare.get("size")
            if not (
                prepare.get("type") == "prepare"
                and prepare.get("schemaVersion") == 1
                and profile
                and prepare.get("mode") == profile.get("mode", "stdio")
                and prepare.get("guestOS")
                in (None, getattr(self.server, "guest_os", "linux"))
                and not self.server.receipt(run)
                and type(size) is int
                and 0 < size <= MAX_ARTIFACT
                and prepare.get("sha256") == profile["artifactSha256"]
            ):
                _write(
                    self.wfile,
                    {
                        "type": "refused",
                        "runId": run,
                        "reason": "profile_or_platform_mismatch",
                    },
                )
                return
            with tempfile.TemporaryDirectory(prefix="mr-vm-", dir="/tmp") as folder:
                root = Path(folder)
                payload, channel = root / "artifact.raw", root / "control.sock"
                preflight = getattr(self.server, "preflight", qemu_command)
                try:
                    preflight(profile, payload, channel, self.server.tcg)
                except (ValueError, OSError):
                    _write(
                        self.wfile,
                        {
                            "type": "refused",
                            "runId": run,
                            "reason": "provider_unavailable",
                        },
                    )
                    return
                prepared = True
                _write(
                    self.wfile,
                    {
                        "type": "ready",
                        "runId": run,
                        "isolation": "disposable-vm",
                        "egress": "controlled",
                        "guestOS": getattr(self.server, "guest_os", "linux"),
                        "guestArch": getattr(
                            self.server,
                            "guest_arch",
                            profile.get("guestArch") or profile.get("arch"),
                        ),
                        **(
                            {"imageSha256": profile["imageSha256"]}
                            if profile.get("imageSha256")
                            else {}
                        ),
                        "hostMounts": False,
                        "realCredentials": False,
                        "watchdog": True,
                        "approvedFixtureDigest": profile["artifactSha256"],
                        "profile": prepare["profile"],
                        "mode": prepare["mode"],
                        "sha256": profile["artifactSha256"],
                    },
                )
                _copy_payload(self.rfile, payload, size, profile["artifactSha256"])
                start = _line(self.rfile)
                if start.get("type") != "start" or start.get("runId") != run:
                    raise ValueError("Preparation was cancelled before start")
                if _grant_until(start, run) <= time.monotonic():
                    raise ValueError("Execution grant expired before startup")
                # Handle client cancellation / loss while the VM is running.
                self.request.settimeout(LEASE_SECONDS)
                observe_vm = getattr(self.server, "observe_vm", _vm)
                started = True
                observe_vm(
                    profile,
                    payload,
                    channel,
                    start,
                    self.rfile,
                    self.wfile,
                    size,
                    self.server.tcg,
                )
            self.server.receipt(run, record=True)
            _write(self.wfile, {"type": "destroyed", "runId": run})
        except (
            ValueError,
            OSError,
            KeyError,
            TypeError,
            RuntimeError,
            subprocess.SubprocessError,
            sqlite3.Error,
        ):
            # A discarded preparation is safe to reconcile once the directory
            # is gone, even if the client disconnected before sending start.
            if prepared and not started and root is not None and not root.exists():
                self.server.receipt(run, record=True)
            return


@contextmanager
def _socket_guard(path):
    """Recover a stale socket left by a prior broker without unlinking a live socket."""
    import fcntl

    with path.with_name(path.name + ".lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if path.exists() or path.is_symlink():
            if not stat.S_ISSOCK(path.lstat().st_mode):
                raise PermissionError("Runner socket path already names another file")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(str(path))
                except ConnectionRefusedError:
                    path.unlink()
                else:
                    raise PermissionError("A runner is already listening")
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--profiles", required=True, type=Path)
    parser.add_argument(
        "--tcg",
        action="store_true",
        help="Use QEMU software emulation for a fixed fixture",
    )
    args = parser.parse_args()
    if os.name != "posix" or not hasattr(socket, "AF_UNIX"):
        parser.error("The Unix runner must be operated on a POSIX host")
    parent = args.socket.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        parser.error("Create an owner-only runner socket directory first")
    profiles = _read_profiles(args.profiles)
    os.umask(0o077)
    with _socket_guard(args.socket), Broker(str(args.socket), Handler) as server:
        server.profiles = profiles
        server.tcg = args.tcg
        try:
            server.serve_forever()
        finally:
            args.socket.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
