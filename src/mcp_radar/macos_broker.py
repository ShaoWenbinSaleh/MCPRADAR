"""macOS guest provider using an operator-owned Tart base, isolated virtio control and APFS clones."""

import argparse
import hashlib
import json
import os
import platform
import queue
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from .runtime import MAX_FRAME
from .vm_broker import (
    Broker,
    Handler,
    _grant_until,
    _private,
    _reader,
    _socket_guard,
    _write,
    destruction_receipt,
)
from .vm_guest import _inventory

_GUEST = Path(__file__).with_name("macos_guest.py")
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,70}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _base_files(home, name):
    if not _NAME.fullmatch(name):
        raise ValueError("Expected a local Tart base VM name")
    base = home / "vms" / name
    if base.is_symlink() or any(
        (base / n).is_symlink() for n in ("config.json", "disk.img", "nvram.bin")
    ):
        raise ValueError("Use a complete local clone of a clean Tart base")
    fields = {n: base / n for n in ("config.json", "disk.img", "nvram.bin")}
    if {p.name for p in base.iterdir()} - (set(fields) | {"manifest.json"}):
        raise ValueError("Use a stopped base without auxiliary disks or saved VM state")
    for p in fields.values():
        _private(p)
    conf = json.loads(fields["config.json"].read_bytes())
    if (conf.get("os"), conf.get("arch")) != ("darwin", "arm64"):
        raise ValueError("Expected a macOS ARM64 base")
    return fields


def _sealed_image(home, name):
    fields = _base_files(home, name)
    identities = {n: _identity(f) for n, f in fields.items()}
    parts = {}
    for key, path in fields.items():
        with path.open("rb") as stream:
            parts[key] = hashlib.file_digest(stream, "sha256").hexdigest()
    seal = hashlib.sha256(
        json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    if identities != {n: _identity(f) for n, f in _base_files(home, name).items()}:
        raise ValueError("Base changed during snapshot verification")
    return seal, identities


def image_seal(home, name):
    """Hash a stable local base (disk, NVRAM and guest configuration)."""
    return _sealed_image(home, name)[0]


def _profiles(path, tart, home):
    _private(path)
    _private(tart)
    if sys.platform != "darwin" or platform.machine() != "arm64":
        raise ValueError("This provider requires Apple Silicon macOS")
    if home.stat().st_uid != os.getuid() or home.stat().st_mode & 0o077:
        raise ValueError("Use a dedicated mode-0700 Tart home")
    profiles = json.loads(path.read_bytes())
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("Expected at least one macOS profile")
    seals = {}
    for label, p in profiles.items():
        if (
            not _NAME.fullmatch(label)
            or p.get("guestOS") != "macos"
            or p.get("mode") not in {"stdio", "runtime"}
            or p.get("format") not in {"python", "native", "npm"}
            or not _DIGEST.fullmatch(p.get("artifactSha256", ""))
        ):
            raise ValueError("Invalid digest, mode or fixture format in macOS profile")
        arguments = p.get("arguments", [])
        if (
            not isinstance(arguments, list)
            or len(arguments) > 16
            or any(
                not isinstance(arg, str)
                or not re.fullmatch(r"[A-Za-z0-9_./=-]{1,128}", arg)
                for arg in arguments
            )
            or (p["mode"] != "stdio" and arguments)
        ):
            raise ValueError("Invalid fixed stdio arguments in the trusted profile")
        if p["format"] == "npm":
            node = Path(p["nodeExecutable"]).resolve(strict=True)
            _private(node)
            if node.stat().st_size > 192 * 1024 * 1024:
                raise ValueError("Pinned Node executable exceeds profile budget")
            with node.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != p["nodeSha256"]:
                    raise ValueError("Node executable digest mismatch")
            p["nodeExecutable"] = str(node)
        name = p["baseVM"]
        if name not in seals:
            seals[name] = _sealed_image(home, name)
        seal, identities = seals[name]
        if seal != p["imageSeal"]:
            raise ValueError("macOS base image seal mismatch")
        p["baseStats"] = identities
        p["guestArch"] = "arm64"
        p.update(tart=str(tart), home=str(home))
    return profiles


def _identity(path):
    s = path.stat()
    return [s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def _preflight(profile, _payload, _channel, _tcg):
    fields = _base_files(Path(profile["home"]), profile["baseVM"])
    if {n: _identity(f) for n, f in fields.items()} != profile["baseStats"]:
        raise ValueError(
            "Base changed after verification; restart and reverify its seal"
        )


def _env(profile):
    return {
        "TART_HOME": profile["home"],
        "HOME": profile["home"],
        "CI": "1",
        "DO_NOT_TRACK": "1",
        "TART_NO_AUTO_PRUNE": "1",
        "PATH": os.defpath,
        "LC_ALL": "C",
    }


def isolated_run_argv(tart, name, network_fd):
    # A connected AF_UNIX datagram pair whose peer is never forwarded. The guest has
    # no path to the host IP stack, LAN or Internet. Tart exec uses virtio sockets.
    return [
        tart,
        "run",
        name,
        "--no-graphics",
        "--no-audio",
        "--no-clipboard",
        "--no-usb-accessories",
        "--no-keyboard",
        "--no-pointer",
        "--net-fd",
        str(network_fd),
    ]


def _process(command, stop, deadline, *, data=None, capture=True, environment):
    """Run a fixed control utility, with bounded output and cooperative cancellation."""
    if stop.is_set() or time.monotonic() >= deadline:
        raise TimeoutError("Grant or guest operation ended before launch")
    # File-backed stdin keeps the VZ transfer advancing even when an operation
    # outlasts a single watchdog poll. Every document is bounded before staging.
    with tempfile.TemporaryFile() as incoming, tempfile.TemporaryFile() as output:
        if data is not None:
            incoming.write(data)
            incoming.seek(0)
        with subprocess.Popen(
            command,
            stdin=incoming if data is not None else subprocess.DEVNULL,
            stdout=output if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=environment,
        ) as proc:
            try:
                while not stop.is_set() and time.monotonic() < deadline:
                    if output.tell() > MAX_FRAME:
                        raise ValueError("Oversize guest control response")
                    try:
                        proc.wait(timeout=0.2)
                    except subprocess.TimeoutExpired:
                        continue
                    if proc.returncode:
                        raise RuntimeError(
                            f"Tart {command[1]} exited with status {proc.returncode}"
                        )
                    output.seek(0)
                    value = output.read(MAX_FRAME + 1)
                    if len(value) > MAX_FRAME:
                        raise ValueError("Oversize guest response")
                    return value
                raise TimeoutError("Grant or guest operation ended")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


def _guest_command(tart, name, python, *args, input_bytes=False):
    # The guest agent executes the trusted controller as the image user. The target
    # runs as nobody. No operator-provided command string passes through a shell.
    return [
        tart,
        "exec",
        *(["-i"] if input_bytes else []),
        name,
        "/usr/bin/sudo",
        "-n",
        "-u",
        "nobody",
        python,
        "-I",
        "-c",
        _GUEST.read_text(encoding="utf-8"),
        *map(str, args),
    ]


@contextmanager
def _clone_vm(spec, cancel):
    profile = spec["profile"]
    tart, base, name = profile["tart"], profile["baseVM"], "mr-" + spec["run"]
    vm_path = Path(profile["home"]) / "vms" / name
    if vm_path.exists() or vm_path.is_symlink():
        raise ValueError("Refusing to reuse a VM name")
    env = _env(profile)
    ready_by = time.monotonic() + 180
    vm = None
    try:
        _preflight(profile, None, None, False)
        _process(
            [tart, "clone", base, name, "--prune-limit", "0"],
            cancel,
            ready_by,
            environment=env,
        )
        _preflight(profile, None, None, False)
        _process(
            [tart, "set", name, "--cpu", "2", "--memory", "4096"],
            cancel,
            ready_by,
            environment=env,
        )
        channel, sink = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with channel, sink:
            if cancel.is_set() or time.monotonic() >= ready_by:
                raise TimeoutError("Grant ended before VM launch")
            vm = subprocess.Popen(
                isolated_run_argv(tart, name, channel.fileno()),
                pass_fds=(channel.fileno(),),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
            )
            guest_tmp = "/private/tmp/mcp-radar-" + spec["run"]
            while (
                vm.poll() is None
                and not cancel.is_set()
                and time.monotonic() < ready_by
            ):
                try:
                    data = _process(
                        _guest_command(
                            tart, name, "/usr/bin/python3", "identify", guest_tmp
                        ),
                        cancel,
                        min(time.monotonic() + 5, ready_by),
                        environment=env,
                    )
                    guest = json.loads(data)
                    if guest.get("os") != "darwin" or not guest.get(
                        "model", ""
                    ).startswith("VirtualMac"):
                        raise ValueError("Unexpected guest identity")
                    break
                except (TimeoutError, RuntimeError):
                    cancel.wait(0.5)
            else:
                if cancel.is_set():
                    raise TimeoutError("macOS observation was cancelled during boot")
                if vm.poll() is not None:
                    raise RuntimeError(
                        f"Tart guest exited during boot with status {vm.returncode}"
                    )
                raise TimeoutError("macOS guest control unavailable within boot budget")
            yield name, guest_tmp, guest
    finally:
        if vm is not None and vm.poll() is None:
            vm.terminate()
            try:
                vm.wait(timeout=8)
            except subprocess.TimeoutExpired:
                vm.kill()
                vm.wait(timeout=5)
        if vm_path.exists():
            result = subprocess.run(
                [tart, "delete", name],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                timeout=15,
                check=False,
            )
            if result.returncode != 0 or vm_path.exists():
                raise RuntimeError("macOS guest destruction unconfirmed")


def _guest_job(spec, cancel, name, guest_tmp, identity):
    p = spec["profile"]
    env = _env(p)
    deadline = time.monotonic() + 300
    with Path(spec["payload"]).open("rb") as stream:
        data = stream.read(spec["size"])
    python = "/usr/bin/python3"
    digest = p["artifactSha256"]
    installed = _process(
        _guest_command(
            p["tart"],
            name,
            python,
            "install",
            guest_tmp,
            digest,
            len(data),
            "fixture",
            input_bytes=True,
        ),
        cancel,
        deadline,
        data=data,
        environment=env,
    )
    if json.loads(installed).get("sha256") != digest:
        raise ValueError("Failed to bind macOS guest artifact")
    target = (
        [python, "-I", guest_tmp + "/fixture"]
        if p["format"] == "python"
        else [guest_tmp + "/fixture"]
    )
    skipped = []
    if p["format"] == "npm":
        with Path(p["nodeExecutable"]).open("rb") as stream:
            node_bytes = stream.read(192 * 1024 * 1024 + 1)
        if hashlib.sha256(node_bytes).hexdigest() != p["nodeSha256"]:
            raise ValueError("Node executable changed after profile registration")
        command = _guest_command(
            p["tart"],
            name,
            python,
            "install",
            guest_tmp,
            p["nodeSha256"],
            len(node_bytes),
            "node",
            input_bytes=True,
        )
        _process(command, cancel, deadline, data=node_bytes, environment=env)
        entry = json.loads(
            _process(
                _guest_command(p["tart"], name, python, "npm", guest_tmp),
                cancel,
                deadline,
                environment=env,
            )
        )
        if not _NAME.fullmatch(entry["entry"]):
            raise ValueError("Invalid staged npm entrypoint")
        target = [guest_tmp + "/node", guest_tmp + "/" + entry["entry"]]
        skipped = entry["skippedHooks"]
    if p["mode"] == "runtime":
        raw = _process(
            _guest_command(p["tart"], name, python, "runtime", guest_tmp, *target),
            cancel,
            deadline,
            environment=env,
        )
        reply = json.loads(raw)
    else:
        command = [
            p["tart"],
            "exec",
            "-i",
            name,
            "/usr/bin/sudo",
            "-n",
            "-u",
            "nobody",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "HOME=" + guest_tmp,
            "TMPDIR=" + guest_tmp,
            *target,
            *p.get("arguments", []),
        ]
        with subprocess.Popen(
            command,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                output = queue.Queue(1)

                def read_inventory():
                    try:
                        output.put(_inventory(proc))
                    except (ValueError, OSError, RecursionError):
                        output.put(None)

                threading.Thread(target=read_inventory, daemon=True).start()
                while not cancel.is_set() and time.monotonic() < deadline:
                    try:
                        reply = output.get(timeout=0.2)
                        if reply is None:
                            raise RuntimeError("Incomplete guest stdio inventory")
                        break
                    except queue.Empty:
                        continue
                else:
                    raise TimeoutError("macOS stdio observation expired")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    # Only output the fixed result fields understood by the CLI.
    out = {
        k: reply[k]
        for k in ("coverage", "protocolVersion", "objects", "events", "errors")
        if k in reply
    }
    if p["format"] == "npm":
        out["packagePreparation"] = {
            "mode": "dependency_free_tarball",
            "installScriptsExecuted": False,
            "skippedHooks": skipped,
        }
        if skipped and out["coverage"] == "complete":
            out["coverage"] = "partial"
    out["runnerEvidence"] = {
        "imageSeal": p["imageSeal"],
        "guestOS": "macos",
        "guestVersion": identity["version"],
        "guestArch": identity["arch"],
    }
    out["isolationChecks"] = {
        "networkAttachment": "disconnected_datagram_pair",
        **identity["isolationChecks"],
    }
    return out


def _worker(spec_path):
    spec = json.loads(Path(spec_path).read_bytes())
    cancel = threading.Event()

    def watch_owner():
        # A stalled broker can keep a pipe open. Expiry is enforced here as
        # well as at the CLI and broker, even when the broker is SIGSTOPed.
        fd = sys.stdin.fileno()
        deadline = time.monotonic() + 30
        expiry = datetime.fromisoformat(spec["grantExpiresAt"])
        while time.monotonic() < deadline and datetime.now(UTC) < expiry:
            readable, _, _ = select.select([fd], [], [], 0.25)
            if readable:
                if not os.read(fd, 256):
                    break
                deadline = time.monotonic() + 30
        cancel.set()

    threading.Thread(target=watch_owner, daemon=True).start()
    result = None
    try:
        with _clone_vm(spec, cancel) as (name, guest_tmp, identity):
            try:
                result = _guest_job(spec, cancel, name, guest_tmp, identity)
            except (ValueError, RuntimeError, OSError) as exc:
                print("macOS guest job: " + str(exc), file=sys.stderr)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print("macOS session: " + str(exc), file=sys.stderr)
    # A receipt is only safe after this independently supervised process has
    # removed the exclusively owned fresh clone and its VZ process has exited.
    target = Path(spec["profile"]["home"]) / "vms" / ("mr-" + spec["run"])
    if target.exists() or target.is_symlink():
        return 1
    if result is None:
        result = {
            "coverage": "failed",
            **(
                {"events": []}
                if spec["profile"]["mode"] == "runtime"
                else {"objects": {}, "protocolVersion": None}
            ),
        }
    # Result travels via an unlinked temporary descriptor. The supervisor can
    # remove the staged bytes and record a receipt even after broker SIGKILL.
    folder = Path(spec_path).parent
    if Path(spec["payload"]).parent != folder or {f.name for f in folder.iterdir()} != {
        "macos-session.json",
        "artifact.raw",
    }:
        return 1
    Path(spec["payload"]).unlink()
    Path(spec_path).unlink()
    folder.rmdir()
    destruction_receipt(
        Path(spec["profile"]["receiptDirectory"]), spec["run"], record=True
    )
    print(json.dumps(result), flush=True)
    return 0


def _observe(profile, payload, channel, start, stream, writer, size, _tcg):
    run = start["runId"]
    lease = _grant_until(start, run)
    if lease <= time.monotonic() or size > 8 * 1024 * 1024:
        raise ValueError("Expired grant or oversized fixture")
    spec_path = channel.parent / "macos-session.json"
    spec_path.write_text(
        json.dumps(
            {
                "profile": profile,
                "run": run,
                "payload": str(payload),
                "size": size,
                "grantExpiresAt": start["grantExpiresAt"],
            }
        )
    )
    boot = (
        "import sys;sys.path.insert(0,sys.argv.pop(1));"
        "from mcp_radar.macos_broker import _worker;sys.exit(_worker(sys.argv[1]))"
    )
    with tempfile.TemporaryFile() as result_file:
        actor = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-c",
                boot,
                str(Path(__file__).resolve().parents[1]),
                str(spec_path),
            ],
            stdin=subprocess.PIPE,
            stdout=result_file,
        )
        events = queue.Queue(maxsize=16)
        threading.Thread(
            target=_reader, args=(stream, events, "control"), daemon=True
        ).start()
        try:
            deadline = time.monotonic() + 480
            while time.monotonic() < min(lease, deadline) and actor.poll() is None:
                try:
                    side, packet = events.get(timeout=0.2)
                except queue.Empty:
                    continue
                if side != "control" or packet.get("type") != "heartbeat":
                    break
                lease = min(_grant_until(packet, run), _grant_until(start, run))
                if lease > time.monotonic():
                    try:
                        actor.stdin.write(b".")
                        actor.stdin.flush()
                    except BrokenPipeError:
                        break
        finally:
            try:
                actor.stdin.close()
            except BrokenPipeError:
                pass
            if actor.wait(timeout=45) != 0:
                raise RuntimeError("macOS guest destruction unconfirmed")
        if os.fstat(result_file.fileno()).st_size > MAX_FRAME:
            raise ValueError("Oversized macOS observation")
        result_file.seek(0)
        result = json.load(result_file)
    _write(
        writer,
        {"type": "result", "runId": run, "sha256": profile["artifactSha256"], **result},
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--home",
        required=True,
        type=Path,
        help="Private mode-0700 Tart home containing the trusted base",
    )
    parser.add_argument(
        "--seal",
        metavar="BASE",
        help="Hash the complete configured offline base and exit",
    )
    parser.add_argument("--tart", type=Path)
    parser.add_argument("--socket", type=Path)
    parser.add_argument("--profiles", type=Path)
    args = parser.parse_args()
    home = args.home.resolve(strict=True)
    if args.seal:
        print(image_seal(home, args.seal))
        return
    if not all((args.tart, args.socket, args.profiles)):
        parser.error("Supply --tart, --socket and --profiles to serve")
    profiles = _profiles(args.profiles, args.tart.resolve(strict=True), home)
    parent = args.socket.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        parser.error("Use a private owner-only socket directory")
    for profile in profiles.values():
        profile["receiptDirectory"] = str(args.socket.parent.resolve())
    os.umask(0o077)
    with _socket_guard(args.socket), Broker(str(args.socket), Handler) as server:
        server.profiles = profiles
        server.tcg = False
        server.guest_os = "macos"
        server.guest_arch = "arm64"
        server.preflight = _preflight
        server.observe_vm = _observe
        try:
            server.serve_forever()
        finally:
            args.socket.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
