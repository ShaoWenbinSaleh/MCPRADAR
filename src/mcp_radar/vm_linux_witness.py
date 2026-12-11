"""Linux guest witnesses for an operator-owned process, within one synthetic operation."""

import ctypes
from contextlib import ExitStack
import hashlib
import os
import secrets
import socket
import struct
import subprocess


def observe_read(start, work, operation):
    """Register a kernel read watch and listen on guest loopback before launch."""
    filename = "fixture-input.bin"
    content = secrets.token_bytes(32)
    challenge = work / filename
    with challenge.open("xb") as f:
        f.write(content)
    challenge.chmod(0o444)
    kernel = ctypes.CDLL(None, use_errno=True)
    access_mask = 0x00000001  # IN_ACCESS, from linux/inotify.h
    with ExitStack() as stack:
        fd = kernel.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        stack.callback(os.close, fd)
        wd = kernel.inotify_add_watch(fd, os.fsencode(challenge), access_mask)
        if wd < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch failed")
        server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(1)
        port = server.getsockname()[1]
        process = start({"MCP_RADAR_FIXTURE_PORT": str(port)})
        events = [
            {"operationId": operation, "kind": "process_start", "pid": process.pid}
        ]
        try:
            code = process.wait(timeout=240)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            code = None
        events.append(
            {
                "operationId": operation,
                "kind": "process_exit",
                "pid": process.pid,
                "exitCode": code,
            }
        )
        try:
            record = os.read(fd, 65536)
        except BlockingIOError:
            record = b""
        witnessed = any(
            watch == wd and flags & access_mask
            for watch, flags, _, _ in struct.iter_unpack("=iIII", record)
        )
        if witnessed:
            events.append(
                {
                    "operationId": operation,
                    "kind": "file_read",
                    "file": filename,
                    "basis": "inotify.IN_ACCESS",
                }
            )
        matched = False
        try:
            connection, peer = server.accept()
            with connection:
                connection.settimeout(1)
                if peer[0] == "127.0.0.1":
                    events.append(
                        {
                            "operationId": operation,
                            "kind": "connection_accepted",
                            "destination": "guest_loopback",
                            "port": port,
                        }
                    )
                    with connection.makefile("rb") as source:
                        reply = source.readline(66)
                    matched = secrets.compare_digest(
                        reply, hashlib.sha256(content).hexdigest().encode() + b"\n"
                    )
        except TimeoutError:
            pass
        return {
            "type": "runtime_result",
            "coverage": "complete"
            if witnessed and matched and code == 0
            else "partial",
            "events": events,
            "challengeMatched": matched,
        }
