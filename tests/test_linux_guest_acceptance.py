"""End-to-end R1/D3 against a provisioned GNU/Linux VM with owned fixtures."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CONNECTION = os.environ.get("MCP_RADAR_LINUX_ACCEPT_SOCKET")
FIXTURE = Path(__file__).parent / "fixtures" / "linux-vm-notes"


@unittest.skipUnless(CONNECTION, "requires the Linux notes fixture guest and broker")
class LinuxAcceptance(unittest.TestCase):
    def test_npm_native_fault_and_file_read(self):
        elf = Path(os.environ["MCP_RADAR_LINUX_ACCEPT_ELF"])
        with tempfile.TemporaryDirectory() as folder:
            temp = Path(folder)
            workspace = temp / "workspace"
            if os.environ.get("MCP_RADAR_LINUX_ACCEPT_REPORTS"):
                # A retained private workspace lets the cross-source tests use
                # the actual runner reports and authorization history.
                workspace = Path(
                    tempfile.mkdtemp(
                        prefix="notes-accept-", dir=Path(CONNECTION).parent
                    )
                )
                print(f"Retained acceptance workspace: {workspace}", flush=True)
            package = temp / "notes.tgz"
            subprocess.run([sys.executable, FIXTURE / "build.py", package], check=True)
            receipts = {}
            inventories = []

            def cli(*args):
                cmd = [
                    sys.executable,
                    "-m",
                    "mcp_radar",
                    "-w",
                    str(workspace),
                    *map(str, args),
                ]
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=510
                )
                self.assertIn(
                    result.returncode, (0, 3), result.stderr or result.stdout[:240]
                )
                return json.loads(result.stdout)

            def save(name, content):
                if destination := os.environ.get("MCP_RADAR_LINUX_ACCEPT_REPORTS"):
                    where = Path(destination)
                    where.mkdir(exist_ok=True, parents=True)
                    (where / (name + ".json")).write_text(
                        json.dumps(content, indent=2) + "\n"
                    )

            cli("init", workspace)
            for name, kind, artifact, mode in (
                ("npm", "npm", package, "stdio"),
                ("elf", "binary", elf, "stdio"),
                ("fault", "binary", elf, "stdio"),
                ("observe", "binary", elf, "runtime"),
            ):
                with self.subTest(profile=name):
                    src = cli(
                        "ingest", kind, artifact, "--subject", "mcp-radar-owned-notes"
                    )["sourceId"]
                    expires = (
                        datetime.now(timezone.utc) + timedelta(minutes=10)
                    ).isoformat()
                    profile = "notes-linux-" + name
                    grant = cli(
                        "grant",
                        src,
                        "--guest-os",
                        "linux",
                        "--mode",
                        mode,
                        "--profile",
                        profile,
                        "--expires",
                        expires,
                    )
                    report = cli(
                        "observe",
                        src,
                        "--transport",
                        mode,
                        "--profile",
                        profile,
                        "--grant",
                        grant["grantId"],
                        "--runner-socket",
                        CONNECTION,
                    )
                    details = report["details"]
                    save(name, report)
                    self.assertEqual(details["guestOS"], "linux")
                    self.assertIn(report["source"]["arch"], ("arm64", "x86_64"))
                    self.assertRegex(
                        details["registeredImageSha256"], r"^[a-f0-9]{64}$"
                    )
                    self.assertTrue(details["destroyed"])
                    self.assertEqual(
                        report["source"]["sha256"],
                        hashlib.sha256(artifact.read_bytes()).hexdigest(),
                    )
                    receipt = cli(
                        "reconcile", details["runId"], "--runner-socket", CONNECTION
                    )
                    self.assertTrue(receipt["destroyed"])
                    receipts[name] = receipt
                    self.assertEqual(
                        report["coverage"]["runtime"],
                        "partial" if name == "fault" else "complete",
                        details,
                    )
                    if name == "observe":
                        self.assertTrue(details["challengeMatched"])
                        self.assertEqual(
                            {e["kind"] for e in details["events"]},
                            {
                                "process_start",
                                "process_exit",
                                "file_read",
                                "connection_accepted",
                            },
                        )
                        self.assertTrue(
                            all(
                                e["operationId"] == "owned-file-read"
                                for e in details["events"]
                            )
                        )
                    else:
                        tools = details["objects"]["tools"]
                        self.assertEqual([o["name"] for o in tools], ["vm_echo"])
                        if name == "fault":
                            self.assertIn("prompts/list", details["errors"])
                        else:
                            inventories.append(tools)
                        if name == "npm":
                            self.assertFalse(
                                details["packagePreparation"]["installScriptsExecuted"]
                            )
            self.assertEqual(len(inventories), 2)
            self.assertEqual(inventories[0], inventories[1])
            self.assertEqual(len({r["runId"] for r in receipts.values()}), 4)
            save("destruction", receipts)


class GuestPackagePreparation(unittest.TestCase):
    def test_pinned_fixture_unpacking_and_invalid_entry(self):
        from mcp_radar.vm_guest import _npm_entry

        with tempfile.TemporaryDirectory() as folder:
            temp = Path(folder)
            package = temp / "notes.tgz"
            subprocess.run([sys.executable, FIXTURE / "build.py", package], check=True)
            entry, hooks = _npm_entry(package, temp / "ready", "radar-notes")
            self.assertEqual(entry.read_bytes(), (FIXTURE / "server.js").read_bytes())
            self.assertEqual(hooks, [])
            with self.assertRaisesRegex(ValueError, "approved fixture entry"):
                _npm_entry(package, temp / "unknown", "absent")
