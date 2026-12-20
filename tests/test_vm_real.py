"""Opt-in cross-boundary acceptance against a provisioned disposable Linux guest."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path


@unittest.skipUnless(
    os.environ.get("MCP_RADAR_VM_TEST_SOCKET"),
    "requires dedicated operator-provisioned VM runner",
)
class RealGuestTests(unittest.TestCase):
    def test_stdio_and_owned_file_operation(self):
        fixture = Path(__file__).parent / "fixtures" / "owned_vm_fixture.py"
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "workspace"

            def cli(*args):
                process = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "mcp_radar",
                        "--workspace",
                        str(workspace),
                        *map(str, args),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=510,
                )
                self.assertIn(process.returncode, (0, 3), process.stderr)
                return json.loads(process.stdout)

            cli("init", workspace)
            source = cli("ingest", "binary", fixture, "--subject", "owned-VM-fixture")[
                "sourceId"
            ]
            for mode in ("stdio", "runtime"):
                profile = "linux-" + mode
                expires = (
                    datetime.now(UTC) + timedelta(minutes=10)
                ).isoformat()
                grant = cli(
                    "grant",
                    source,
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
                    source,
                    "--transport",
                    mode,
                    "--profile",
                    profile,
                    "--grant",
                    grant["grantId"],
                    "--runner-socket",
                    os.environ["MCP_RADAR_VM_TEST_SOCKET"],
                )
                self.assertTrue(report["details"]["destroyed"])
                self.assertEqual(report["details"]["guestOS"], "linux")
                receipt = cli(
                    "reconcile",
                    report["details"]["runId"],
                    "--runner-socket",
                    os.environ["MCP_RADAR_VM_TEST_SOCKET"],
                )
                self.assertEqual(receipt["status"], "destroyed")
                self.assertEqual(report["coverage"]["runtime"], "complete")
                if mode == "stdio":
                    self.assertEqual(
                        [
                            item["name"]
                            for item in report["details"]["objects"]["tools"]
                        ],
                        ["vm_echo"],
                    )
                else:
                    events = report["details"]["events"]
                    self.assertIn(
                        {
                            "operationId": "owned-file-write",
                            "kind": "process_exit",
                            "exitCode": 0,
                        },
                        events,
                    )
                    self.assertIn(
                        {
                            "operationId": "owned-file-write",
                            "kind": "file_change",
                            "file": "observed.txt",
                            "beforeSha256": None,
                            "afterSha256": hashlib.sha256(
                                b"synthetic first-run"
                            ).hexdigest(),
                        },
                        events,
                    )
