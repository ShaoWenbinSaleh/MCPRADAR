"""Opt-in guest startup cancellation against the QEMU provider on the local host."""

import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

SOCKET = os.environ.get("MCP_RADAR_LINUX_CANCEL_SOCKET")


@unittest.skipUnless(
    SOCKET, "requires local Linux QEMU broker with the owned notes profiles"
)
class RealShutdown(unittest.TestCase):
    def test_revoke_kill_and_discard_preparation(self):
        from mcp_radar.runtime import Frames, _send

        elf = Path(os.environ["MCP_RADAR_LINUX_ACCEPT_ELF"])
        disk = Path(os.environ["MCP_RADAR_LINUX_ACCEPT_IMAGE"]).resolve()
        evidence = {}
        with tempfile.TemporaryDirectory() as tmp:
            for cause in ("revoked", "client_killed", "prepare_disconnected"):
                root = Path(tmp) / cause
                argv = [sys.executable, "-m", "mcp_radar", "-w", str(root)]

                def cli(*args, argv=argv):
                    p = subprocess.run(
                        argv + list(map(str, args)),
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=35,
                    )
                    self.assertIn(p.returncode, (0, 3), p.stderr)
                    return json.loads(p.stdout)

                cli("init", root)
                src = cli("ingest", "binary", elf, "--subject", "shutdown-test")
                if cause == "prepare_disconnected":
                    run = secrets.token_hex(16)
                    with socket.socket(socket.AF_UNIX) as conn:
                        conn.settimeout(10)
                        conn.connect(SOCKET)
                        _send(
                            conn,
                            {
                                "type": "prepare",
                                "schemaVersion": 1,
                                "runId": run,
                                "mode": "stdio",
                                "guestOS": "linux",
                                "profile": "notes-linux-elf",
                                "sha256": src["digest"],
                                "size": elf.stat().st_size,
                            },
                        )
                        ready = Frames(conn).read()
                        self.assertEqual(ready["type"], "ready")
                        self.assertEqual(
                            [ready["sha256"], ready["guestOS"], ready["mode"]],
                            [src["digest"], "linux", "stdio"],
                        )
                    receipt = cli("reconcile", run, "--runner-socket", SOCKET)
                    self.assertTrue(receipt["destroyed"])
                    evidence[cause] = {"receipt": receipt, "startSent": False}
                    continue
                expiry = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
                grant = cli(
                    "grant",
                    src["sourceId"],
                    "--profile",
                    "notes-linux-elf",
                    "--guest-os",
                    "linux",
                    "--expires",
                    expiry,
                )["grantId"]
                argv_observe = argv + [
                    "observe",
                    src["sourceId"],
                    "--grant",
                    grant,
                    "--profile",
                    "notes-linux-elf",
                    "--transport",
                    "stdio",
                    "--runner-socket",
                    SOCKET,
                ]
                proc = subprocess.Popen(
                    argv_observe,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                pid = None
                try:
                    deadline = time.monotonic() + 25
                    while time.monotonic() < deadline:
                        lines = subprocess.check_output(
                            ["ps", "-axo", "pid=,command="], text=True
                        ).splitlines()
                        for line in lines:
                            parts = line.strip().split(None, 1)
                            if len(parts) != 2:
                                continue
                            command = parts[1]
                            if (
                                "qemu-system-" in command.split()[0]
                                and "file="
                                + str(disk)
                                + ",if=virtio,format=raw,snapshot=on"
                                in command
                            ):
                                pid = int(parts[0])
                        if pid:
                            break
                        if proc.poll() is not None:
                            self.fail(
                                "Observer exited before VM boot: "
                                + proc.stderr.read()[:300]
                                + proc.stdout.read()[:300]
                            )
                        time.sleep(0.1)
                    self.assertIsNotNone(
                        pid, "A real disposable QEMU process must be running"
                    )
                    run = cli("list")["recentVmRuns"][0]["runId"]
                    if cause == "client_killed":
                        proc.kill()
                    else:
                        cli("revoke", grant)
                    out, err = proc.communicate(timeout=20)
                    receipt = cli("reconcile", run, "--runner-socket", SOCKET)
                    self.assertTrue(receipt["destroyed"])
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                    if cause == "revoked":
                        self.assertEqual(proc.returncode, 4, err)
                        doc = json.loads(out)
                        self.assertEqual(doc["coverage"]["runtime"], "not_run")
                        self.assertNotIn("objects", doc["details"])
                    else:
                        self.assertEqual(proc.returncode, -9)
                        self.assertFalse(cli("list")["reports"])
                    evidence[cause] = {
                        "receipt": receipt,
                        "observedQemuPid": pid,
                        "qemuProcessGone": True,
                        "observerExitCode": proc.returncode,
                        "retainedRuntimeObservation": False,
                    }
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    proc.stdout.close()
                    proc.stderr.close()
        if where := os.environ.get("MCP_RADAR_LINUX_ACCEPT_REPORTS"):
            (Path(where) / "shutdown.json").write_text(
                json.dumps(evidence, indent=2) + "\n"
            )
